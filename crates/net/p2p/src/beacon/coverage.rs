//! What each connected peer has been seen to do for this node, as opposed to
//! what it says about itself.
//!
//! A peer names the subnets it is on in its ENR and `MetaData`, and the
//! columns it custodies through its custody group count. Both are claims, and
//! a claim is free: three peers advertising every subnet and joining none would
//! satisfy a search that counted claims, and leave the subnet silent. So the
//! claims rank candidates worth dialing, and what is kept here decides whether
//! this node has what it was looking for:
//!
//! - [`Coverage`]: the gossipsub topics each peer has joined, as gossipsub
//!   itself reported, and the fork digest its last accepted `Status` was on.
//! - [`CustodyLedger`]: what came of asking each peer for the columns it
//!   custodies, and whose turn it is to be asked.
//!
//! Beacon only. Lean has neither columns nor a `MetaData` to disbelieve, and
//! stays on what records advertise.

use std::collections::hash_map::RandomState;
use std::collections::{HashMap, VecDeque};
use std::hash::BuildHasher;
use std::time::{Duration, Instant};

use ethlambda_state_transition::beacon::das::compute_subnet_for_data_column_sidecar;
use ethlambda_types::beacon::constants::{
    DATA_COLUMN_SIDECAR_SUBNET_COUNT, SYNC_COMMITTEE_SUBNET_COUNT,
};
use ethlambda_types::beacon::primitives::{ForkDigest, Slot};
use ethlambda_types::primitives::H256;
use libp2p::PeerId;

use super::constants::ATTESTATION_SUBNET_COUNT;
use super::fork_schedule::ForkSchedule;
use super::topics;

/// A gossip subnet, as its topic names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Subnet {
    Attestation(u64),
    SyncCommittee(u64),
    Column(u64),
}

impl Subnet {
    /// The digest and subnet `topic` names, or `None` for a topic that names
    /// no subnet, or one this chain does not have.
    ///
    /// The name is rebuilt from what was read out of it and compared, so there
    /// is one spelling of each subnet: an index with a leading zero, a digest
    /// in capitals or a path with a part too many is some other topic, which
    /// no message of this chain's is ever published on.
    fn parse(schedule: &ForkSchedule, topic: &str) -> Option<(ForkDigest, Self)> {
        let digest = topics::topic_digest(topic)?;
        schedule.fork_for_digest(digest)?;
        let kind = topics::topic_kind(topic)?;
        let (subnet, name) = if let Some(id) = topics::attestation_subnet(kind) {
            let name = topics::attestation_topic_name(digest, id);
            (Self::Attestation(id), name)
        } else if let Some(id) = topics::sync_committee_subnet(kind) {
            let name = topics::sync_committee_topic_name(digest, id);
            (Self::SyncCommittee(id), name)
        } else {
            let id = topics::data_column_subnet(kind)?;
            (Self::Column(id), topics::data_column_topic_name(digest, id))
        };
        let exists = match subnet {
            Self::Attestation(id) => id < ATTESTATION_SUBNET_COUNT,
            Self::SyncCommittee(id) => id < SYNC_COMMITTEE_SUBNET_COUNT as u64,
            Self::Column(id) => id < DATA_COLUMN_SIDECAR_SUBNET_COUNT,
        };
        (exists && name == topic).then_some((digest, subnet))
    }
}

// Each family fits the bit field that holds it.
const _: () = assert!(
    ATTESTATION_SUBNET_COUNT <= u64::BITS as u64
        && SYNC_COMMITTEE_SUBNET_COUNT as u64 <= u8::BITS as u64
        && DATA_COLUMN_SIDECAR_SUBNET_COUNT <= u128::BITS as u64
);

/// The subnets one peer has joined under one digest, a bit each.
///
/// A field per family: subnet 3 exists in all of them and means three
/// different things.
#[derive(Debug, Clone, Copy, Default)]
struct Joined {
    attestation: u64,
    sync_committee: u8,
    column: u128,
}

impl Joined {
    fn set(&mut self, subnet: Subnet, joined: bool) {
        match subnet {
            Subnet::Attestation(id) => {
                let bit = 1 << id;
                self.attestation = (self.attestation & !bit) | if joined { bit } else { 0 };
            }
            Subnet::SyncCommittee(id) => {
                let bit = 1 << id;
                self.sync_committee = (self.sync_committee & !bit) | if joined { bit } else { 0 };
            }
            Subnet::Column(id) => {
                let bit = 1 << id;
                self.column = (self.column & !bit) | if joined { bit } else { 0 };
            }
        }
    }

    fn has(&self, subnet: Subnet) -> bool {
        match subnet {
            Subnet::Attestation(id) => self.attestation & (1 << id) != 0,
            Subnet::SyncCommittee(id) => self.sync_committee & (1 << id) != 0,
            Subnet::Column(id) => self.column & (1 << id) != 0,
        }
    }

    fn is_empty(&self) -> bool {
        self.attestation == 0 && self.sync_committee == 0 && self.column == 0
    }
}

/// Which subnets each connected peer is on, as gossipsub reported it.
///
/// Kept under the digest each topic names, for every digest the chain
/// schedules. Peers join the next digest's topics ahead of its boundary, so
/// when the chain crosses it what they joined there is already known, and what
/// they were on under the digest left behind stops counting by itself.
#[derive(Debug, Default)]
pub(crate) struct Coverage {
    joined: HashMap<PeerId, HashMap<ForkDigest, Joined>>,
    /// The digest each peer's last accepted `Status` was on. A peer counts
    /// towards nothing without one on the digest asked about.
    status: HashMap<PeerId, ForkDigest>,
}

impl Coverage {
    /// Note that `peer` joined `topic`. Joining twice, as a peer on two
    /// transports may report, is joining once.
    pub(crate) fn subscribed(&mut self, schedule: &ForkSchedule, peer: PeerId, topic: &str) {
        if let Some((digest, subnet)) = Subnet::parse(schedule, topic) {
            self.joined
                .entry(peer)
                .or_default()
                .entry(digest)
                .or_default()
                .set(subnet, true);
        }
    }

    /// Note that `peer` left `topic`.
    pub(crate) fn unsubscribed(&mut self, schedule: &ForkSchedule, peer: &PeerId, topic: &str) {
        let Some((digest, subnet)) = Subnet::parse(schedule, topic) else {
            return;
        };
        let Some(digests) = self.joined.get_mut(peer) else {
            return;
        };
        if let Some(joined) = digests.get_mut(&digest) {
            joined.set(subnet, false);
            if joined.is_empty() {
                digests.remove(&digest);
            }
        }
        if digests.is_empty() {
            self.joined.remove(peer);
        }
    }

    /// Note that `peer` gave a `Status` on `digest` this node accepts.
    pub(crate) fn status_accepted(&mut self, peer: PeerId, digest: ForkDigest) {
        self.status.insert(peer, digest);
    }

    /// Forget everything about `peer`: its last connection closed, or its
    /// `Status` put it on another network.
    pub(crate) fn forget(&mut self, peer: &PeerId) {
        self.joined.remove(peer);
        self.status.remove(peer);
    }

    /// What `peer` has joined under `digest`, out of `digests`, its entry in
    /// `joined`, or `None` unless its last accepted `Status` was on `digest`
    /// too. Every question about which subnets a peer covers goes through here,
    /// so the two conditions are checked in one place. The entry is passed in
    /// so that a walk over `joined` does not look each peer up again.
    fn joined_on<'a>(
        &self,
        peer: &PeerId,
        digests: &'a HashMap<ForkDigest, Joined>,
        digest: ForkDigest,
    ) -> Option<&'a Joined> {
        if !self.has_status_on(peer, digest) {
            return None;
        }
        digests.get(&digest)
    }

    fn is_on(&self, peer: &PeerId, digest: ForkDigest, subnet: Subnet) -> bool {
        self.joined
            .get(peer)
            .and_then(|digests| self.joined_on(peer, digests, digest))
            .is_some_and(|joined| joined.has(subnet))
    }

    /// Whether `peer`'s last accepted `Status` was on `digest`.
    pub(crate) fn has_status_on(&self, peer: &PeerId, digest: ForkDigest) -> bool {
        self.status.get(peer) == Some(&digest)
    }

    /// Whether `peer` is on the topic `column`'s sidecars are published on
    /// under `digest`.
    pub(crate) fn is_on_column(&self, peer: &PeerId, digest: ForkDigest, column: u64) -> bool {
        let subnet = compute_subnet_for_data_column_sidecar(column);
        self.is_on(peer, digest, Subnet::Column(subnet))
    }

    /// How many peers are on each attestation subnet under `digest`. A subnet
    /// nobody is on is left out.
    pub(crate) fn peers_per_attestation_subnet(&self, digest: ForkDigest) -> HashMap<u64, usize> {
        // Each peer is looked up once and its bits walked, not asked about
        // subnet by subnet: the dial loop calls this on the P2P actor up to
        // twice a tick, for every connected peer.
        let mut peers = [0usize; ATTESTATION_SUBNET_COUNT as usize];
        for (peer, digests) in &self.joined {
            let Some(joined) = self.joined_on(peer, digests, digest) else {
                continue;
            };
            let mut subnets = joined.attestation;
            while subnets != 0 {
                if let Some(count) = peers.get_mut(subnets.trailing_zeros() as usize) {
                    *count = count.saturating_add(1);
                }
                subnets &= subnets - 1;
            }
        }
        (0..).zip(peers).filter(|(_, count)| *count > 0).collect()
    }
}

/// Peers whose last turn is remembered, well over what this node ever holds.
const MAX_REMEMBERED_TURNS: usize = 1_024;

/// `(peer, column)` pairs whose empty answers, or whose cooldown, are
/// remembered at once. Both outlive the peer's connection, so they are bounded
/// by count as well as by time: past this, what has expired goes, and then
/// what expires soonest.
const MAX_REMEMBERED_STRIKES: usize = 4_096;

/// Distinct blocks a custodian may answer empty for, within
/// [`EMPTY_ANSWER_WINDOW`], before a column is asked of others first.
pub(crate) const EMPTY_ANSWERS_BEFORE_COOLDOWN: usize = 3;

/// How long an empty answer counts for.
pub(crate) const EMPTY_ANSWER_WINDOW: Duration = Duration::from_secs(120);

/// How long a cooled-down column is asked of others first.
pub(crate) const COLUMN_COOLDOWN: Duration = Duration::from_secs(60);

/// What came of asking each custodian for its columns, and in what order they
/// take turns.
///
/// Two custodians of a column are otherwise alike, so something has to break
/// the tie. Breaking it by peer id asks the same one for every block, and lets
/// a peer choose to be it by grinding keys until its id sorts first. Here the
/// one asked longest ago goes first, and among those never asked the order is
/// a hash keyed with a secret of this process's, different for every block.
#[derive(Debug, Default)]
pub(crate) struct CustodyLedger {
    tie_break: RandomState,
    /// How many requests have been assigned, the clock
    /// [`Self::last_assigned`] is read on.
    assignments: u64,
    /// When each peer was last asked. Outlives its connection, or a peer could
    /// go back to the front of the line by reconnecting.
    last_assigned: HashMap<PeerId, u64>,
    /// The blocks each peer lately answered empty for, per column.
    empty_answers: HashMap<(PeerId, u64), VecDeque<(H256, Instant)>>,
    /// Until when each cooled-down column is asked of others first.
    cooling: HashMap<(PeerId, u64), Instant>,
    /// The columns each peer has delivered to this node, a bit each.
    delivered: HashMap<PeerId, u128>,
    /// The slot each peer says its blocks and columns start at, as it said it.
    available_from: HashMap<PeerId, Slot>,
}

impl CustodyLedger {
    /// Where `peer` stands in line for a request about `root`: the lowest goes
    /// first.
    pub(crate) fn turn(&self, peer: &PeerId, root: &H256) -> (u64, u64) {
        let last = self.last_assigned.get(peer).copied().unwrap_or(0);
        (last, self.tie_break.hash_one((root.0, peer)))
    }

    /// Note that a request was just given to `peer`. Returns where it stood
    /// before, for [`Self::give_back_turn`] should the request not go out.
    pub(crate) fn assigned(&mut self, peer: PeerId) -> Option<u64> {
        self.assignments += 1;
        let before = self.last_assigned.insert(peer, self.assignments);
        // Each entry is one assignment, the last of its peer, so what is kept
        // is at most half the bound: the cut is not made again soon.
        if self.last_assigned.len() > MAX_REMEMBERED_TURNS {
            let recent = self.assignments - MAX_REMEMBERED_TURNS as u64 / 2;
            self.last_assigned.retain(|_, last| *last > recent);
        }
        before
    }

    /// Put `peer` back where it stood `before` a request it was given and
    /// never sent ([`Self::assigned`]).
    pub(crate) fn give_back_turn(&mut self, peer: PeerId, before: Option<u64>) {
        match before {
            Some(last) => self.last_assigned.insert(peer, last),
            None => self.last_assigned.remove(&peer),
        };
    }

    /// Note that `peer`, a custodian of `column`, answered with nothing at all
    /// for `root`, a block it has had time to receive. The third such block
    /// within [`EMPTY_ANSWER_WINDOW`] starts a cooldown of this column for this
    /// peer. Returns whether it did.
    pub(crate) fn note_empty_answer(
        &mut self,
        peer: PeerId,
        column: u64,
        root: H256,
        now: Instant,
    ) -> bool {
        let answers = self.empty_answers.entry((peer, column)).or_default();
        answers.retain(|(_, at)| now.saturating_duration_since(*at) < EMPTY_ANSWER_WINDOW);
        // One block asked about over and over is one block.
        if answers.iter().all(|(seen, _)| *seen != root) {
            answers.push_back((root, now));
        }
        if answers.len() < EMPTY_ANSWERS_BEFORE_COOLDOWN {
            self.bound_empty_answers(now);
            return false;
        }
        self.empty_answers.remove(&(peer, column));
        self.cooling.insert((peer, column), now + COLUMN_COOLDOWN);
        self.bound_cooling(now);
        true
    }

    /// Hold [`Self::empty_answers`] to [`MAX_REMEMBERED_STRIKES`]: drop the
    /// windows that have run out, then the ones that run out soonest.
    fn bound_empty_answers(&mut self, now: Instant) {
        if self.empty_answers.len() <= MAX_REMEMBERED_STRIKES {
            return;
        }
        self.empty_answers.retain(|_, answers| {
            answers
                .back()
                .is_some_and(|(_, at)| now.saturating_duration_since(*at) < EMPTY_ANSWER_WINDOW)
        });
        while self.empty_answers.len() > MAX_REMEMBERED_STRIKES {
            let oldest = self
                .empty_answers
                .iter()
                .min_by_key(|(_, answers)| answers.back().map(|(_, at)| *at))
                .map(|(key, _)| *key);
            let Some(oldest) = oldest else {
                break;
            };
            self.empty_answers.remove(&oldest);
        }
    }

    /// Hold [`Self::cooling`] to [`MAX_REMEMBERED_STRIKES`] the same way.
    fn bound_cooling(&mut self, now: Instant) {
        if self.cooling.len() <= MAX_REMEMBERED_STRIKES {
            return;
        }
        self.cooling.retain(|_, until| now < *until);
        while self.cooling.len() > MAX_REMEMBERED_STRIKES {
            let soonest = self
                .cooling
                .iter()
                .min_by_key(|(_, until)| **until)
                .map(|(key, _)| *key);
            let Some(soonest) = soonest else {
                break;
            };
            self.cooling.remove(&soonest);
        }
    }

    /// Note that `peer` delivered `column`: whatever its earlier empty answers
    /// meant, it has the column to give.
    pub(crate) fn note_delivery(&mut self, peer: PeerId, column: u64) {
        self.empty_answers.remove(&(peer, column));
        self.cooling.remove(&(peer, column));
        if let Some(bit) = column_bit(column) {
            *self.delivered.entry(peer).or_default() |= bit;
        }
    }

    pub(crate) fn has_delivered(&self, peer: &PeerId, column: u64) -> bool {
        self.delivered
            .get(peer)
            .zip(column_bit(column))
            .is_some_and(|(delivered, bit)| delivered & bit != 0)
    }

    /// Whether `column` is to be asked of others before `peer` at `now`.
    pub(crate) fn is_cooling(&self, peer: &PeerId, column: u64, now: Instant) -> bool {
        self.cooling
            .get(&(*peer, column))
            .is_some_and(|until| now < *until)
    }

    /// Note the `earliest_available_slot` of `peer`'s `Status`.
    ///
    /// Kept as it was said, wherever it lies. A node that took on more custody
    /// groups across a restart serves their columns only from the slot after
    /// the highest block it stored, which can lie past its head and past the
    /// current slot both (this node says so too), and every block below that
    /// slot is one it has said it lacks. A floor far past the present is no
    /// way out of custody either: below it the peer is asked last, and it does
    /// not count towards a column's custodians while its floor lies past the
    /// slot after the current one (`undersupplied_custody_columns`).
    pub(crate) fn note_available_from(&mut self, peer: PeerId, slot: Slot) {
        self.available_from.insert(peer, slot);
    }

    /// Whether `peer` says it can serve `slot`. One that has not said where its
    /// columns start is held to its custody.
    pub(crate) fn claims_to_serve(&self, peer: &PeerId, slot: Slot) -> bool {
        self.available_from
            .get(peer)
            .is_none_or(|from| *from <= slot)
    }

    /// Whether `peer` has said, in its `Status`, that it serves `slot`.
    pub(crate) fn says_it_serves(&self, peer: &PeerId, slot: Slot) -> bool {
        self.available_from
            .get(peer)
            .is_some_and(|from| *from <= slot)
    }

    /// Forget what `peer`, whose last connection closed, said and did over it.
    ///
    /// Not whose turn it is, nor its empty answers and cooldowns, which run
    /// out by themselves: otherwise leaving and coming back would put a peer
    /// at the front of the line, and end a cooldown it earned the moment it
    /// started.
    pub(crate) fn forget(&mut self, peer: &PeerId) {
        self.delivered.remove(peer);
        self.available_from.remove(peer);
    }
}

fn column_bit(column: u64) -> Option<u128> {
    (column < u128::BITS as u64).then(|| 1 << column)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::primitives::Root;

    const FULU: u64 = 1_000;
    const GLOAS: u64 = 5_000;

    /// Fulu, then gloas, and their digests.
    fn schedule() -> (ForkSchedule, ForkDigest, ForkDigest) {
        let config = Config::mainnet()
            .with_fork_epoch(ForkName::Fulu, FULU)
            .with_fork_epoch(ForkName::Gloas, GLOAS);
        let schedule = ForkSchedule::new(&config, Root::ZERO);
        let fulu = schedule.digest_at(GLOAS - 1);
        let gloas = schedule.digest_at(GLOAS);
        assert_ne!(fulu, gloas);
        (schedule, fulu, gloas)
    }

    #[test]
    fn a_subnet_is_covered_by_peers_seen_on_its_topic_and_by_no_others() {
        let (schedule, fulu, _) = schedule();
        let mut coverage = Coverage::default();
        let on_7 = topics::attestation_topic_name(fulu, 7);
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        for peer in &peers[..3] {
            coverage.subscribed(&schedule, *peer, &on_7);
            coverage.status_accepted(*peer, fulu);
        }
        // Over its other transport too: still one peer.
        coverage.subscribed(&schedule, peers[0], &on_7);
        // A peer with its Status and no subscription.
        coverage.status_accepted(peers[3], fulu);
        let covered = |coverage: &Coverage| coverage.peers_per_attestation_subnet(fulu);
        assert_eq!(covered(&coverage), HashMap::from([(7, 3)]));

        coverage.unsubscribed(&schedule, &peers[0], &on_7);
        assert_eq!(covered(&coverage), HashMap::from([(7, 2)]));
        coverage.forget(&peers[1]);
        assert_eq!(covered(&coverage), HashMap::from([(7, 1)]));
        // Leaving a topic it is not on changes nothing.
        coverage.unsubscribed(&schedule, &peers[0], &on_7);
        assert_eq!(covered(&coverage), HashMap::from([(7, 1)]));
    }

    #[test]
    fn a_peer_covers_nothing_until_its_status_is_on_the_digest() {
        let (schedule, fulu, gloas) = schedule();
        let mut coverage = Coverage::default();
        let peer = PeerId::random();
        coverage.subscribed(&schedule, peer, &topics::attestation_topic_name(fulu, 7));
        assert!(coverage.peers_per_attestation_subnet(fulu).is_empty());
        coverage.status_accepted(peer, gloas);
        assert!(coverage.peers_per_attestation_subnet(fulu).is_empty());
        coverage.status_accepted(peer, fulu);
        assert_eq!(coverage.peers_per_attestation_subnet(fulu)[&7], 1);
    }

    /// The count by its definition: every peer asked about every subnet. How
    /// `peers_per_attestation_subnet` counted before it walked each peer's
    /// bits, and what the benchmark below measures it against.
    fn asking_about_each_subnet(coverage: &Coverage, digest: ForkDigest) -> HashMap<u64, usize> {
        let mut peers = HashMap::new();
        for peer in coverage.joined.keys() {
            for id in 0..ATTESTATION_SUBNET_COUNT {
                if coverage.is_on(peer, digest, Subnet::Attestation(id)) {
                    *peers.entry(id).or_insert(0) += 1;
                }
            }
        }
        peers
    }

    /// The count agrees with [`Coverage::is_on`] on every subnet, the first
    /// and last included, for peers on several, on all and on none.
    #[test]
    fn the_count_is_what_asking_each_peer_about_each_subnet_gives() {
        let (schedule, fulu, gloas) = schedule();
        let mut coverage = Coverage::default();
        let last = ATTESTATION_SUBNET_COUNT - 1;
        let all: Vec<u64> = (0..=last).collect();
        let joined: [&[u64]; 5] = [&[0, last], &[7, 8, last], &all, &[], &[0]];
        let peers: Vec<PeerId> = joined.iter().map(|_| PeerId::random()).collect();
        for (peer, subnets) in peers.iter().zip(joined) {
            coverage.status_accepted(*peer, fulu);
            for id in subnets {
                let name = topics::attestation_topic_name(fulu, *id);
                coverage.subscribed(&schedule, *peer, &name);
            }
        }
        // Joined, but last heard from on another digest.
        coverage.status_accepted(peers[4], gloas);

        let expected = asking_about_each_subnet(&coverage, fulu);
        assert_eq!(expected[&0], 2);
        assert_eq!(expected[&last], 3);
        assert_eq!(coverage.peers_per_attestation_subnet(fulu), expected);
    }

    /// Prints the time of one count, against asking every peer about every
    /// subnet, for peers on two subnets each (what the spec has a node keep)
    /// and on all of them. The peers are the same in every run. Run with:
    ///
    /// ```text
    /// cargo test --release -p ethlambda-p2p --lib bench_subnet_count -- --ignored --nocapture
    /// ```
    #[test]
    #[ignore = "benchmark: prints timings"]
    fn bench_subnet_count() {
        use std::hint::black_box;

        /// The median and the fastest of 1,001 calls, in microseconds.
        fn time(count: impl Fn() -> HashMap<u64, usize>) -> (f64, f64) {
            let mut micros: Vec<f64> = (0..1_001)
                .map(|_| {
                    let start = Instant::now();
                    black_box(count());
                    start.elapsed().as_secs_f64() * 1e6
                })
                .collect();
            micros.sort_by(f64::total_cmp);
            (micros[micros.len() / 2], micros[0])
        }

        let (schedule, fulu, _) = schedule();
        println!("| Peers | Subnets each | Before, median (min) | After, median (min) | Ratio |");
        println!("|---:|---:|---:|---:|---:|");
        for peers in [100u64, 200, 600] {
            for subnets in [2, ATTESTATION_SUBNET_COUNT] {
                let mut coverage = Coverage::default();
                for n in 0..peers {
                    let mut secret = [0; 32];
                    secret[..8].copy_from_slice(&n.to_le_bytes());
                    let key = libp2p::identity::Keypair::ed25519_from_bytes(secret)
                        .expect("32 bytes are a key");
                    let peer = key.public().to_peer_id();
                    coverage.status_accepted(peer, fulu);
                    for i in 0..subnets {
                        let id = (n + i) % ATTESTATION_SUBNET_COUNT;
                        let name = topics::attestation_topic_name(fulu, id);
                        coverage.subscribed(&schedule, peer, &name);
                    }
                }
                let expected = asking_about_each_subnet(&coverage, fulu);
                assert_eq!(expected.values().sum::<usize>() as u64, peers * subnets);
                assert_eq!(coverage.peers_per_attestation_subnet(fulu), expected);

                let (before, before_min) =
                    time(|| asking_about_each_subnet(black_box(&coverage), fulu));
                let (after, after_min) =
                    time(|| black_box(&coverage).peers_per_attestation_subnet(fulu));
                println!(
                    "| {peers} | {subnets} | {before:.1} µs ({before_min:.1}) \
                     | {after:.1} µs ({after_min:.1}) | {:.0}x |",
                    before / after
                );
            }
        }
    }

    /// Subnet 3 of each family is a different subnet.
    #[test]
    fn the_subnet_families_are_kept_apart() {
        let (schedule, fulu, _) = schedule();
        let peer = PeerId::random();
        let names = [
            topics::attestation_topic_name(fulu, 3),
            topics::sync_committee_topic_name(fulu, 3),
            topics::data_column_topic_name(fulu, 3),
        ];
        let subnets = [
            Subnet::Attestation(3),
            Subnet::SyncCommittee(3),
            Subnet::Column(3),
        ];
        for (joined, name) in names.iter().enumerate() {
            let mut coverage = Coverage::default();
            coverage.status_accepted(peer, fulu);
            coverage.subscribed(&schedule, peer, name);
            for (asked, subnet) in subnets.iter().enumerate() {
                let is_on = coverage.is_on(&peer, fulu, *subnet);
                assert_eq!(is_on, asked == joined, "{name} read as {subnet:?}");
            }
        }
    }

    /// What was joined ahead of a boundary counts from the crossing on, and
    /// what was joined under the digest left behind does not.
    #[test]
    fn a_digest_switch_counts_only_what_was_joined_under_the_new_digest() {
        let (schedule, fulu, gloas) = schedule();
        let mut coverage = Coverage::default();
        let (early, late) = (PeerId::random(), PeerId::random());
        for peer in [early, late] {
            coverage.subscribed(&schedule, peer, &topics::attestation_topic_name(fulu, 7));
        }
        coverage.subscribed(&schedule, early, &topics::attestation_topic_name(gloas, 9));

        // Each has told us it crossed.
        coverage.status_accepted(early, gloas);
        coverage.status_accepted(late, gloas);
        assert_eq!(
            coverage.peers_per_attestation_subnet(gloas),
            HashMap::from([(9, 1)])
        );
        assert!(coverage.peers_per_attestation_subnet(fulu).is_empty());
    }

    #[test]
    fn a_topic_that_names_no_subnet_of_this_chain_is_not_recorded() {
        let (schedule, fulu, _) = schedule();
        let digest = hex::encode(fulu);
        let peer = PeerId::random();
        let mut coverage = Coverage::default();
        let foreign = topics::attestation_topic_name([0xde, 0xad, 0xbe, 0xef], 3);
        let names = [
            foreign,
            topics::attestation_topic_name(fulu, ATTESTATION_SUBNET_COUNT),
            topics::sync_committee_topic_name(fulu, SYNC_COMMITTEE_SUBNET_COUNT as u64),
            topics::data_column_topic_name(fulu, DATA_COLUMN_SIDECAR_SUBNET_COUNT),
            topics::attestation_topic_name(fulu, u64::MAX),
            topics::topic_name(fulu, "beacon_block"),
            topics::topic_name(fulu, "beacon_attestation_"),
            format!("/eth2/{digest}/beacon_attestation_03/ssz_snappy"),
            format!("/eth2/{digest}/beacon_attestation_3/ssz"),
            format!("/eth2/{digest}/beacon_attestation_3/ssz_snappy/more"),
            format!("/eth3/{digest}/beacon_attestation_3/ssz_snappy"),
            format!("/eth2/0x{digest}/beacon_attestation_3/ssz_snappy"),
            "beacon_attestation_3".to_owned(),
            String::new(),
        ];
        for name in names {
            coverage.subscribed(&schedule, peer, &name);
            assert!(coverage.joined.is_empty(), "{name:?} was recorded");
        }
    }

    fn block_root(block: u64) -> H256 {
        let mut root = [0; 32];
        root[..8].copy_from_slice(&block.to_le_bytes());
        H256(root)
    }

    #[test]
    fn custodians_of_one_column_take_turns() {
        let mut ledger = CustodyLedger::default();
        let mut peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        peers.sort();
        let mut asked: HashMap<PeerId, usize> = HashMap::new();
        for block in 0..40u64 {
            let root = block_root(block);
            let next = *peers
                .iter()
                .min_by_key(|peer| ledger.turn(peer, &root))
                .expect("there are peers");
            ledger.assigned(next);
            *asked.entry(next).or_default() += 1;
        }
        for peer in &peers {
            assert_eq!(asked.get(peer), Some(&10));
        }
    }

    /// Among peers never asked, the first is not the one whose id sorts first,
    /// which a peer could grind for: it changes with the block.
    #[test]
    fn who_is_asked_first_does_not_follow_the_peer_ids() {
        let ledger = CustodyLedger::default();
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let mut first: HashMap<PeerId, usize> = HashMap::new();
        for block in 0..400u64 {
            let root = block_root(block);
            let next = peers.iter().min_by_key(|peer| ledger.turn(peer, &root));
            *first.entry(*next.expect("there are peers")).or_default() += 1;
        }
        // A quarter each, give or take far more than chance would.
        for peer in &peers {
            let times = first.get(peer).copied().unwrap_or(0);
            assert!((40..=200).contains(&times), "first {times} times of 400");
        }
    }

    #[test]
    fn three_blocks_answered_empty_cool_one_column_of_one_peer() {
        let mut ledger = CustodyLedger::default();
        let start = Instant::now();
        let at = |seconds| start + Duration::from_secs(seconds);
        let root = H256::repeat_byte;
        let (peer, other) = (PeerId::random(), PeerId::random());

        assert!(!ledger.note_empty_answer(peer, 5, root(1), at(0)));
        assert!(!ledger.note_empty_answer(peer, 5, root(2), at(1)));
        // The same blocks again are not more blocks.
        assert!(!ledger.note_empty_answer(peer, 5, root(1), at(2)));
        assert!(!ledger.note_empty_answer(peer, 5, root(2), at(3)));
        // The first has aged out by the time a third comes.
        assert!(!ledger.note_empty_answer(peer, 5, root(3), at(120)));
        assert!(ledger.note_empty_answer(peer, 5, root(4), at(120)));

        assert!(ledger.is_cooling(&peer, 5, at(179)));
        assert!(!ledger.is_cooling(&peer, 5, at(180)));
        assert!(!ledger.is_cooling(&peer, 6, at(121)));
        assert!(!ledger.is_cooling(&other, 5, at(121)));
        // Served, the cooldown starts from nothing again.
        assert!(!ledger.note_empty_answer(peer, 5, root(5), at(181)));
    }

    /// A delivery ends a cooldown. Leaving and coming back does not, nor does
    /// it wipe the empty answers that lead to one; what the peer said and did
    /// over the connection goes with it.
    #[test]
    fn a_delivery_ends_a_cooldown_and_a_reconnect_does_not() {
        let now = Instant::now();
        let peer = PeerId::random();
        let mut ledger = CustodyLedger::default();
        let cool = |ledger: &mut CustodyLedger| {
            for byte in 1..=3 {
                ledger.note_empty_answer(peer, 5, H256::repeat_byte(byte), now);
            }
            assert!(ledger.is_cooling(&peer, 5, now));
        };
        cool(&mut ledger);
        ledger.note_delivery(peer, 5);
        assert!(!ledger.is_cooling(&peer, 5, now));
        assert!(ledger.has_delivered(&peer, 5));
        assert!(!ledger.has_delivered(&peer, 6));

        cool(&mut ledger);
        ledger.note_empty_answer(peer, 6, H256::repeat_byte(1), now);
        ledger.note_empty_answer(peer, 6, H256::repeat_byte(2), now);
        ledger.note_available_from(peer, 10);
        assert!(!ledger.claims_to_serve(&peer, 9));
        ledger.forget(&peer);
        assert!(ledger.is_cooling(&peer, 5, now));
        assert!(!ledger.is_cooling(&peer, 5, now + COLUMN_COOLDOWN));
        assert!(ledger.note_empty_answer(peer, 6, H256::repeat_byte(3), now));
        assert!(!ledger.has_delivered(&peer, 5));
        assert!(ledger.claims_to_serve(&peer, 0));
    }

    /// What outlives a connection is bounded: what ran out goes first, and
    /// then what runs out soonest.
    #[test]
    fn strikes_kept_past_a_connection_are_bounded() {
        let start = Instant::now();
        let mut ledger = CustodyLedger::default();
        let cool = |ledger: &mut CustodyLedger, peer: PeerId, at: Instant| {
            for byte in 1..=3 {
                ledger.note_empty_answer(peer, 5, H256::repeat_byte(byte), at);
            }
        };
        let first = PeerId::random();
        cool(&mut ledger, first, start);
        for _ in 0..MAX_REMEMBERED_STRIKES + 16 {
            let at = start + Duration::from_secs(1);
            cool(&mut ledger, PeerId::random(), at);
            ledger.note_empty_answer(PeerId::random(), 5, H256::repeat_byte(9), at);
            assert!(ledger.cooling.len() <= MAX_REMEMBERED_STRIKES);
            assert!(ledger.empty_answers.len() <= MAX_REMEMBERED_STRIKES);
        }
        assert!(
            !ledger.cooling.contains_key(&(first, 5)),
            "the soonest to run out goes"
        );
        let late = start + COLUMN_COOLDOWN + Duration::from_secs(2);
        let last = PeerId::random();
        cool(&mut ledger, last, late);
        assert!(ledger.is_cooling(&last, 5, late));
        assert_eq!(ledger.cooling.len(), 1, "everything else ran out");
    }

    /// A request that was never sent costs its peer no turn: it stands where
    /// it did, whether it had been asked before or not.
    #[test]
    fn a_turn_given_back_leaves_the_peer_where_it_stood() {
        let mut ledger = CustodyLedger::default();
        let root = H256::repeat_byte(1);
        let [asked, never] = [PeerId::random(), PeerId::random()];
        ledger.assigned(asked);
        let stood = [asked, never].map(|peer| ledger.turn(&peer, &root));
        for peer in [asked, never] {
            let before = ledger.assigned(peer);
            assert!(ledger.turn(&peer, &root) > stood[0]);
            ledger.give_back_turn(peer, before);
        }
        assert_eq!([asked, never].map(|peer| ledger.turn(&peer, &root)), stood);
        assert_eq!(
            ledger.last_assigned.len(),
            1,
            "nothing is kept of a turn never had"
        );
    }

    /// Leaving and coming back is not a way to be asked first, and the turns
    /// remembered for it do not pile up.
    #[test]
    fn a_turn_outlives_the_connection_and_the_memory_of_it_is_bounded() {
        let mut ledger = CustodyLedger::default();
        let root = H256::repeat_byte(1);
        let (first, second) = (PeerId::random(), PeerId::random());
        ledger.assigned(first);
        ledger.assigned(second);
        ledger.forget(&second);
        assert!(ledger.turn(&first, &root) < ledger.turn(&second, &root));

        for _ in 0..3 * MAX_REMEMBERED_TURNS {
            ledger.assigned(PeerId::random());
            assert!(ledger.last_assigned.len() <= MAX_REMEMBERED_TURNS);
        }
    }

    /// Whatever slot a peer says its columns start at is the slot it is held
    /// to: before its head, after it, past the present, as for a node whose
    /// custody grew across a restart, or never. A peer that has said nothing is
    /// held to all of it, and the last thing it said is what counts.
    #[test]
    fn a_peer_is_held_to_the_floor_it_names_wherever_it_lies() {
        let mut ledger = CustodyLedger::default();
        let peer = PeerId::random();
        assert!(ledger.claims_to_serve(&peer, 0));
        for from in [50, 101, 112, u64::MAX] {
            ledger.note_available_from(peer, from);
            assert!(!ledger.claims_to_serve(&peer, from - 1), "from {from}");
            assert!(ledger.claims_to_serve(&peer, from), "from {from}");
        }
        ledger.note_available_from(peer, 0);
        assert!(ledger.claims_to_serve(&peer, 0));
    }
}
