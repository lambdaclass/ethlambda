//! The head slot this node's peers report in `Status`, published on the
//! [`Store`] as the sync tracker's evidence that the network is ahead of this
//! node.
//!
//! Lighthouse and Prysm both decide "I am behind" against what their peers
//! report rather than against blocks they have imported: a node whose import
//! has stalled, or that is still catching up, has imported nothing recent, so
//! its own blocks cannot tell it the network moved on. The published value is
//! the highest report, as in Lighthouse, where a single `Advanced` peer starts
//! a range sync. A peer's head is a claim, not a verified block, so it is
//! bounded four ways: a head past the wall clock is dropped (both clients
//! refuse such a `Status` at the handshake); a head this node has already
//! imported is not a lead, since it says nothing about blocks the node lacks
//! (a peer on a lighter fork whose tip we hold is not ahead of us); the sync
//! tracker requires the node's own head to trail the clock, so no claim can
//! stop a node that is current; and the tracker gives up on a lead its head
//! does not advance towards (`SyncThresholds::stall_window`), so a claim
//! nobody delivers costs one window, not a stall's whole length.
//!
//! Peers send `Status` once per connection, so a claim would go stale while
//! the peer stays connected. `SyncThresholds::status_refresh_slots` paces a
//! re-request, the way Lighthouse re-statuses every 300 s and Prysm every half
//! epoch. The pace is per peer, counted from that peer's own last exchange,
//! and no slot asks more than its share of the peers (see
//! [`PeerHeads::due_for_refresh`]), so a node with hundreds of peers spreads
//! the requests over the interval instead of sending them all at once. A
//! report counts for `SyncThresholds::report_lifetime` after it arrived, so a
//! peer that stays connected but stops answering does not keep its claim.

use std::collections::{HashMap, HashSet};
use std::time::Instant;

use ethlambda_network_api::sync::SyncThresholds;
use ethlambda_storage::{Chain, Store};
use ethlambda_types::primitives::H256;
use libp2p::PeerId;
use tracing::{debug, warn};

use crate::P2PServer;
use crate::beacon::handler::StatusVersion;

/// Slots a `Status` head may sit past the wall clock and still count: Lighthouse's
/// `FUTURE_SLOT_TOLERANCE` and Prysm's `maxFutureStatusHeadSlot`.
pub(crate) const FUTURE_HEAD_TOLERANCE: u64 = 1;

/// This chain's sync thresholds. The chain actor's tracker judges the gate by
/// the same ones, which is why they live in `ethlambda-network-api`: the
/// refresh cadence ([`SyncThresholds::status_refresh_slots`]) and the lead a
/// refresh answer needs before it starts a range sync
/// ([`SyncThresholds::peer_lead`]) cannot drift from the gate they serve.
pub(crate) fn thresholds(store: &Store) -> SyncThresholds {
    match store.chain() {
        Chain::Lean => SyncThresholds::LEAN,
        Chain::Beacon => SyncThresholds::beacon(),
    }
}

/// What became of a reported head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Report {
    /// Counted towards the network head.
    Counted,
    /// A block this node has already imported: the peer is not ahead of it,
    /// whatever its slot, so it does not count.
    Held,
    /// Past the wall clock: dropped, along with the peer's earlier report.
    Future,
    /// From a peer that is no longer connected: a `Status` handled after its
    /// disconnect, whose head [`forget`] would never clear.
    Disconnected,
}

/// The peers whose `Status` heads do not count towards the network head, by
/// reason, each peer under one reason only; see [`PeerHeads::held_back`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct HeldBack {
    pub(crate) suspects: usize,
    pub(crate) cooling: usize,
    pub(crate) future: usize,
}

/// A peer's run of failed range requests: when the last one failed, and how
/// many in a row since its last successful answer.
#[derive(Debug, Clone, Copy)]
struct RangeFailures {
    last: u64,
    streak: u32,
}

/// Why a peer is a suspect: the highest slot it handed over that the head
/// did not reach, and the wall-clock slot it became one at.
#[derive(Debug, Clone, Copy)]
struct Suspicion {
    through: u64,
    since: u64,
}

/// Stall windows a peer stays a suspect for at most, if the head never
/// passes what it handed over: an execution client that was down while an
/// honest peer's blocks were handed over must not keep that peer out for
/// good.
const SUSPICION_WINDOWS: u64 = 4;

/// Range failures in a row after which a peer becomes a suspect for the head
/// it claims, or the higher head it was being synced towards (see
/// [`PeerHeads::suspects`] and [`note_range_failure`]). A cooldown alone
/// runs out, and with the head moving on by gossip each return of the claim
/// would start the stall window over: held as a suspect, the claim stays out
/// until the head passes that head, or for [`SUSPICION_WINDOWS`] stall
/// windows.
const SUSPECT_AFTER_FAILURES: u32 = 3;

/// Refresh intervals after which a `Status` request still out is taken as
/// lost; see `PeerHeads::awaiting_answer`. As long as a report counts
/// (`SyncThresholds::report_lifetime`).
const LOST_AFTER_INTERVALS: u64 = 4;

/// Most doublings of a failed peer's cooldown: 8 refresh intervals (16 slots
/// on lean, 128 on beacon). A slow honest peer that keeps timing out loses
/// its lead for that long at most.
const MAX_COOLDOWN_DOUBLINGS: u32 = 3;

/// A peer's reported head, and the wall-clock slot the report arrived at.
#[derive(Debug, Clone, Copy)]
struct Claim {
    head_slot: u64,
    root: H256,
    reported_at: u64,
}

/// Every connected peer's latest `Status` head, and the per-peer state of the
/// `Status` exchange that keeps it fresh.
#[derive(Debug, Default)]
pub(crate) struct PeerHeads {
    /// The head each peer last reported, while it stays connected, the head
    /// is not one this node holds, and the report is not older than
    /// `SyncThresholds::report_lifetime`.
    heads: HashMap<PeerId, Claim>,
    /// Peers that have answered a `Status` of ours with their own on this
    /// connection. The first answer carrying a `Status` is the handshake's,
    /// and every later one is a refresh's, which needs a larger lead to start
    /// a range sync. An error answer (`RateLimited`, say) or a failed request
    /// carries no head and does not count: after a handshake that got none,
    /// the first `Status` the peer does send is the first head this node
    /// learns of it, and is judged as the handshake's would have been. No
    /// refresh goes out while the handshake is (see
    /// [`Self::awaiting_answer`]), so the answers cannot arrive out of order.
    answered: HashSet<PeerId>,
    /// Peers whose `Status` request (the handshake or a refresh) is still
    /// out, neither answered nor failed, with the wall-clock slot it went out
    /// at. They are not refreshed meanwhile, or a refresh answered before a
    /// slow handshake answer would be taken for the handshake's. One out for
    /// [`LOST_AFTER_INTERVALS`] refresh intervals is taken as lost: libp2p
    /// ends a request long before that (its timeout is 10 s), so only one
    /// that never went anywhere (the swarm closing under the send) is still
    /// out by then, and it must not keep its peer from being asked again. No
    /// answer can come for it, so the order [`Self::answered`] relies on
    /// still holds.
    awaiting_answer: HashMap<PeerId, u64>,
    /// Each peer's failed range requests (a refused answer, an empty
    /// one the peer did not bear out, a
    /// timeout) since the head last reached blocks it handed over. A peer that has just failed is
    /// cooling down (see [`Self::range_cooling_down`]): it is not synced
    /// towards, and its claim does not count towards the network head, for a
    /// refresh interval doubled for every further failure in a row.
    ///
    /// Not synced towards, because its own `Status` requests are not rate
    /// limited and the highest head gets the next batch, so a peer claiming a
    /// head it does not serve could otherwise take every batch. Not counted,
    /// because a lead its peer has just failed to serve is no evidence the
    /// node is behind: during a network-wide stall, when every node trails the
    /// clock, such a claim would otherwise idle the node for a stall window
    /// after every block the network manages to make.
    range_failures: HashMap<PeerId, RangeFailures>,
    /// Peers whose range blocks left the head where it was for a whole window
    /// (see `P2PServer::expire_range_watermark`). Like a peer cooling down,
    /// they are not synced towards and their claims do not count, but until
    /// the head passes the highest slot they handed over (or
    /// [`SUSPICION_WINDOWS`] stall windows pass), and no later answer of
    /// theirs clears it: they were not serving a chain the head can follow.
    /// Kept across a reconnect, which would otherwise shed it, and dropped
    /// only on those two conditions, which also bound how many are held.
    suspects: HashMap<PeerId, Suspicion>,
    /// The wall-clock slot of each connected peer's last `Status` request
    /// that was acted on: at most one a slot (see [`Self::inbound_due`]).
    inbound_at: HashMap<PeerId, u64>,
    /// Peers that refused both `Status` versions on this connection, which
    /// the refresh no longer asks.
    muted: HashSet<PeerId>,
    /// The wall-clock slot the refresh last asked peers at; see
    /// [`Self::begin_refresh_slot`].
    refreshed_at: Option<u64>,
    /// The wall-clock slot of each connected peer's last `Status` exchange, in
    /// either direction: the last time it told us its head, or we asked.
    last_exchange: HashMap<PeerId, u64>,
    /// Beacon peers that refused `status/2` on this connection, asked in
    /// `status/1` instead. A peer that merely asked in `status/1` is not one:
    /// it may speak both, and only `status/2` says where its history starts.
    without_status_v2: HashSet<PeerId>,
    /// Connected peers whose latest `Status` head sat past the wall clock, with
    /// the wall-clock slot it arrived at: like a claim, it stops counting once
    /// older than `SyncThresholds::report_lifetime`. A
    /// few are liars; most of them at once points at this node's own clock
    /// running slow, which drops every honest claim and leaves the node
    /// reading as synced however far behind it is (see
    /// [`Self::slow_clock_warning_due`]).
    future: HashMap<PeerId, u64>,
    /// The wall-clock slot of the last warning that most peers report a head
    /// past the clock.
    slow_clock_warned_at: Option<u64>,
}

impl PeerHeads {
    /// Record `peer`'s head, unless it sits past `wall_slot` by more than
    /// [`FUTURE_HEAD_TOLERANCE`] or names a block this node already `held`.
    /// A peer whose head is dropped loses any earlier report too: a peer that
    /// claims the future is not one to believe about the present, and one
    /// whose head we hold is no longer ahead of us. Either way the exchange
    /// postpones `peer`'s next refresh.
    pub(crate) fn record(
        &mut self,
        peer: PeerId,
        head_slot: u64,
        root: H256,
        wall_slot: u64,
        held: bool,
    ) -> Report {
        self.last_exchange.insert(peer, wall_slot);
        if head_slot > wall_slot.saturating_add(FUTURE_HEAD_TOLERANCE) {
            self.heads.remove(&peer);
            self.future.insert(peer, wall_slot);
            return Report::Future;
        }
        self.future.remove(&peer);
        if held {
            self.heads.remove(&peer);
            return Report::Held;
        }
        let claim = Claim {
            head_slot,
            root,
            reported_at: wall_slot,
        };
        self.heads.insert(peer, claim);
        Report::Counted
    }

    /// Forget the failure runs whose longest cooldown ran out by `wall_slot`:
    /// kept across a reconnect, which would otherwise reset a peer's backoff,
    /// they are dropped only once they no longer matter.
    pub(crate) fn prune_range_failures(&mut self, wall_slot: u64, interval: u64) {
        // A run quiet for its longest cooldown is over: kept longer, a peer
        // failing now and then would reach the suspicion threshold from
        // failures far apart, and a run outliving the suspicion it led to
        // would renew it at the next failure.
        let longest = interval.saturating_mul(1 << MAX_COOLDOWN_DOUBLINGS);
        self.range_failures
            .retain(|_, failures| failures.last.saturating_add(longest) > wall_slot);
    }

    /// Drop every report older than `lifetime` slots at `wall_slot`, one past
    /// the clock included: a peer that sent one and then stopped answering says
    /// nothing about this node's clock any more. Returns whether any claim that
    /// counted was dropped.
    pub(crate) fn expire(&mut self, wall_slot: u64, lifetime: u64) -> bool {
        let fresh = |reported_at: u64| reported_at.saturating_add(lifetime) >= wall_slot;
        self.future.retain(|_, reported_at| fresh(*reported_at));
        let before = self.heads.len();
        self.heads.retain(|_, claim| fresh(claim.reported_at));
        self.heads.len() != before
    }

    /// Forget a disconnected peer, all but its suspicion and its run of range
    /// failures: a reconnect must not shed either. Both are bounded on their
    /// own (see `Self::clear_suspects` and `Self::prune_range_failures`).
    pub(crate) fn forget(&mut self, peer: &PeerId) {
        self.heads.remove(peer);
        self.answered.remove(peer);
        self.awaiting_answer.remove(peer);
        self.muted.remove(peer);
        self.inbound_at.remove(peer);
        self.last_exchange.remove(peer);
        self.without_status_v2.remove(peer);
        self.future.remove(peer);
    }

    /// Whether to warn, at `wall_slot`, that most of the `connected` peers,
    /// and at least two, report a head past the wall clock: at most once
    /// every `every` slots. Returns how many do when it is time. One peer
    /// alone, even the only one connected, is as likely to be lying as to
    /// show a slow clock, so a node with a single peer gets no warning.
    ///
    /// The tolerance stays as it is: a head past the clock is what a lying
    /// peer sends, and the clock is what bounds it. But a node whose clock
    /// runs two slots slow drops every honest claim that way, never syncs
    /// towards any peer, and reads as synced however far behind it is, with
    /// nothing above `debug` to say why.
    pub(crate) fn slow_clock_warning_due(
        &mut self,
        wall_slot: u64,
        connected: usize,
        every: u64,
    ) -> Option<usize> {
        let future = self.future.len();
        let due = self
            .slow_clock_warned_at
            .is_none_or(|warned_at| warned_at.saturating_add(every) <= wall_slot);
        (due && future >= 2 && future.saturating_mul(2) > connected).then(|| {
            self.slow_clock_warned_at = Some(wall_slot);
            future
        })
    }

    /// The network's head as the peers report it: the highest counted report
    /// from a peer not cooling down from a failed range request (see
    /// [`Self::range_cooling_down`]), `None` with none at all. What `publish`
    /// computes, less its check against the blocks this node holds.
    #[cfg(test)]
    pub(crate) fn network_head(&self, wall_slot: u64, interval: u64) -> Option<u64> {
        self.top_claim(wall_slot, interval)
            .map(|(_, head_slot, _)| head_slot)
    }

    /// The claim [`Self::network_head`] reads: the highest that counts, with
    /// its peer and root.
    fn top_claim(&self, wall_slot: u64, interval: u64) -> Option<(PeerId, u64, H256)> {
        self.heads
            .iter()
            .filter(|(peer, _)| !self.range_cooling_down(peer, wall_slot, interval))
            .filter(|(peer, _)| !self.suspects.contains_key(peer))
            .max_by_key(|(_, claim)| claim.head_slot)
            .map(|(peer, claim)| (*peer, claim.head_slot, claim.root))
    }

    /// Whether any peer is a suspect.
    #[cfg(test)]
    pub(crate) fn has_suspects(&self) -> bool {
        !self.suspects.is_empty()
    }

    /// The claims held back from the network head at `wall_slot`: how many
    /// peers are suspects, how many others are cooling down from a failed
    /// range request, and how many others still last reported a head past
    /// the wall clock. The first two count peers since disconnected, whose
    /// suspicion and failure runs outlive the connection.
    pub(crate) fn held_back(&self, wall_slot: u64, interval: u64) -> HeldBack {
        let cooling = |peer: &PeerId| self.range_cooling_down(peer, wall_slot, interval);
        let cooling_down = self
            .range_failures
            .keys()
            .filter(|peer| !self.suspects.contains_key(*peer))
            .filter(|peer| cooling(peer))
            .count();
        let future = self
            .future
            .keys()
            .filter(|peer| !self.suspects.contains_key(*peer) && !cooling(peer))
            .count();
        HeldBack {
            suspects: self.suspects.len(),
            cooling: cooling_down,
            future,
        }
    }

    /// Whether `peer` is a suspect (see [`Self::suspects`]).
    pub(crate) fn is_suspect(&self, peer: &PeerId) -> bool {
        self.suspects.contains_key(peer)
    }

    /// Make `peer` a suspect for the blocks it handed over through slot
    /// `through`, as of `wall_slot`. Suspected again, it is answerable for
    /// more, but its time still runs from when it was first suspected, so a
    /// suspicion stays bounded however often it is renewed.
    pub(crate) fn suspect(&mut self, peer: PeerId, through: u64, wall_slot: u64) {
        let suspicion = self.suspects.entry(peer).or_insert(Suspicion {
            through,
            since: wall_slot,
        });
        suspicion.through = suspicion.through.max(through);
    }

    /// Clear the suspects the head at `head_slot` has passed, or that have
    /// been suspects for `lifetime` slots at `wall_slot`. Returns whether any
    /// was cleared.
    pub(crate) fn clear_suspects(&mut self, head_slot: u64, wall_slot: u64, lifetime: u64) -> bool {
        let before = self.suspects.len();
        self.suspects.retain(|_, suspicion| {
            head_slot < suspicion.through && suspicion.since.saturating_add(lifetime) > wall_slot
        });
        self.suspects.len() != before
    }

    /// Drop `peer`'s claim, returning whether it had one.
    pub(crate) fn drop_claim(&mut self, peer: &PeerId) -> bool {
        self.heads.remove(peer).is_some()
    }

    /// The connected peers to re-ask for their `Status` at `wall_slot`, at
    /// most one slot's share of them.
    ///
    /// A peer falls due `interval` slots after its last exchange. Each call
    /// sends at most `connected / interval` (rounded up) of the due peers,
    /// longest-waiting first, so 200 peers that connected together are
    /// re-asked across a whole interval rather than in one burst, and from
    /// then on stay spread out. A peer seen here for the first time is still
    /// in its handshake, so it counts as having just exchanged. The peers
    /// returned count as asked at `wall_slot`.
    pub(crate) fn due_for_refresh(
        &mut self,
        connected: impl IntoIterator<Item = PeerId>,
        wall_slot: u64,
        interval: u64,
    ) -> Vec<PeerId> {
        let interval = interval.max(1);
        let awaiting = |asked: &u64| {
            asked.saturating_add(interval.saturating_mul(LOST_AFTER_INTERVALS)) > wall_slot
        };
        // The share is of the peers that can be asked: counting muted ones
        // (or ones awaiting an answer) would inflate it for the rest.
        let mut connected_count = 0usize;
        let mut due = Vec::new();
        for peer in connected {
            let last = *self.last_exchange.entry(peer).or_insert(wall_slot);
            if self.awaiting_answer.get(&peer).is_some_and(awaiting) || self.muted.contains(&peer) {
                continue;
            }
            connected_count += 1;
            if last.saturating_add(interval) <= wall_slot {
                due.push((last, peer));
            }
        }
        let per_slot = connected_count.div_ceil(usize::try_from(interval).unwrap_or(usize::MAX));
        due.sort_unstable_by_key(|(last, _)| *last);
        due.truncate(per_slot);
        due.into_iter()
            .map(|(_, peer)| {
                self.last_exchange.insert(peer, wall_slot);
                peer
            })
            .collect()
    }

    /// Note that `peer` failed a range request at `wall_slot`.
    pub(crate) fn note_range_failure(&mut self, peer: PeerId, wall_slot: u64) {
        let failures = self.range_failures.entry(peer).or_insert(RangeFailures {
            last: wall_slot,
            streak: 0,
        });
        failures.last = wall_slot;
        failures.streak = failures.streak.saturating_add(1);
    }

    /// How many range requests `peer` has failed in a row.
    pub(crate) fn failure_streak(&self, peer: &PeerId) -> u32 {
        self.range_failures
            .get(peer)
            .map_or(0, |failures| failures.streak)
    }

    /// The head `peer` last claimed, slot and root, while its claim stands.
    fn claim(&self, peer: &PeerId) -> Option<(u64, H256)> {
        self.heads
            .get(peer)
            .map(|claim| (claim.head_slot, claim.root))
    }

    /// The slot of [`Self::claim`].
    pub(crate) fn claimed_head(&self, peer: &PeerId) -> Option<u64> {
        self.claim(peer).map(|(head_slot, _)| head_slot)
    }

    /// Note that the head reached blocks `peer` handed over, ending its run of
    /// failures.
    pub(crate) fn note_range_success(&mut self, peer: &PeerId) {
        self.range_failures.remove(peer);
    }

    /// Whether `peer` is cooling down from a failed range request at
    /// `wall_slot`: for `interval` slots after the failure, doubled for every
    /// earlier failure in the same run, up to [`MAX_COOLDOWN_DOUBLINGS`].
    pub(crate) fn range_cooling_down(&self, peer: &PeerId, wall_slot: u64, interval: u64) -> bool {
        self.range_failures.get(peer).is_some_and(|failures| {
            let doublings = failures
                .streak
                .saturating_sub(1)
                .min(MAX_COOLDOWN_DOUBLINGS);
            let cooldown = interval.saturating_mul(1 << doublings);
            failures.last.saturating_add(cooldown) > wall_slot
        })
    }

    /// Whether a `Status` request from `peer` at `wall_slot` is to be acted
    /// on: the first in each slot is, later ones are only answered.
    pub(crate) fn inbound_due(&mut self, peer: PeerId, wall_slot: u64) -> bool {
        self.inbound_at.insert(peer, wall_slot) != Some(wall_slot)
    }

    /// Stop refreshing `peer`, which speaks neither `Status` version.
    pub(crate) fn mute(&mut self, peer: PeerId) {
        self.muted.insert(peer);
    }

    /// Whether the refresh may ask peers at `wall_slot`: once a slot, so a
    /// timer that fires twice in one does not ask two shares.
    pub(crate) fn begin_refresh_slot(&mut self, wall_slot: u64) -> bool {
        self.refreshed_at.replace(wall_slot) != Some(wall_slot)
    }

    /// Note that a `Status` request to `peer` (the handshake, or a refresh)
    /// has gone out. No other is sent until it is over (or taken as lost; see
    /// [`Self::awaiting_answer`]), so answers come back
    /// in the order the requests went out: a slow answer can neither be
    /// taken for the handshake's nor overwrite a newer one's head.
    ///
    /// The exception is the `Status` that probes a lean peer silent for 45 s,
    /// which waits for nothing. The handshake is long over by then, and an
    /// older head recorded over a newer one lasts until the next refresh.
    pub(crate) fn begin_status_request(&mut self, peer: PeerId, wall_slot: u64) {
        self.awaiting_answer.insert(peer, wall_slot);
    }

    /// Whether a `Status` request to `peer` is outstanding.
    pub(crate) fn is_awaiting_answer(&self, peer: &PeerId) -> bool {
        self.awaiting_answer.contains_key(peer)
    }

    /// Note that `peer`'s outstanding `Status` request is over, answered or
    /// failed, so it may be refreshed again.
    pub(crate) fn end_status_request(&mut self, peer: &PeerId) {
        self.awaiting_answer.remove(peer);
    }

    /// Note an answer from `peer` carrying its `Status`, to one of ours,
    /// returning whether it is a refresh's: every such answer on a connection
    /// after the first, which is the handshake's (see [`Self::answered`]).
    pub(crate) fn answer_is_refresh(&mut self, peer: PeerId) -> bool {
        !self.answered.insert(peer)
    }

    /// Note that `peer` refused `status/2`.
    pub(crate) fn note_without_status_v2(&mut self, peer: PeerId) {
        self.without_status_v2.insert(peer);
    }

    /// The `Status` version to ask `peer` in: `status/2` unless it refused it
    /// on this connection.
    pub(crate) fn status_version(&self, peer: &PeerId) -> StatusVersion {
        if self.without_status_v2.contains(peer) {
            StatusVersion::V1
        } else {
            StatusVersion::V2
        }
    }
}

/// Whether this node has already imported `root`: its own head, or any block
/// it holds a post-state for. On either chain: `Store::head` is the head key
/// both share (`Store::beacon_head` reads it too), and `has_state` covers
/// beacon states. A block whose state was pruned below finality reads as not
/// held, which is harmless: a head that old leads this node by nothing. A
/// pending or held block has no post-state, so it does not count, the same as
/// a block the node has never seen.
pub(crate) fn holds_block(store: &Store, root: &H256) -> bool {
    store.head().is_ok_and(|head| head == *root)
        || store
            .has_state(root)
            .inspect_err(
                |err| warn!(%err, "State lookup failed; counting the peer's head as a lead"),
            )
            .unwrap_or(false)
}

/// Record the head `peer` reported in a `Status` (request or answer) and
/// republish the network head. Returns what became of it: only a
/// [`Report::Counted`] head is worth looking for a range to sync towards.
pub(crate) fn observe(
    server: &mut P2PServer,
    peer: PeerId,
    head_slot: u64,
    head_root: H256,
) -> Report {
    if !server.connected_peers.contains_key(&peer) {
        return Report::Disconnected;
    }
    let wall_slot = crate::wall_clock_slot(&server.store);
    let held = holds_block(&server.store, &head_root);
    let report = server
        .peer_heads
        .record(peer, head_slot, head_root, wall_slot, held);
    if report == Report::Future {
        debug!(
            %peer,
            peer_head_slot = head_slot,
            wall_slot,
            "Ignoring a Status head past the wall clock"
        );
        let connected_peers = server.connected_peers.len();
        let every = thresholds(&server.store).stall_window;
        if let Some(future_peers) =
            server
                .peer_heads
                .slow_clock_warning_due(wall_slot, connected_peers, every)
        {
            warn!(
                wall_slot,
                peer_head_slot = head_slot,
                future_peers,
                connected_peers,
                "Most peers report a head past this node's wall clock; their heads are \
                 ignored, so the node neither syncs towards them nor reads as syncing. \
                 Check the local clock (NTP)"
            );
        }
    }
    // A head at or below slots the peer answered empty takes its word back,
    // and so does one past the clock. Counted as a failure, or a peer could
    // answer empty, lower its claim, raise it, and take batch after batch.
    // So is leaving a batch behind: a peer could be asked for one, say it has
    // nothing to give before answering, and claim a new head a slot later.
    let withdrawn = match report {
        Report::Future => true,
        Report::Held => {
            takes_empty_answers_back(server, &peer, head_slot, &head_root)
                || leaves_batch_behind(server, &peer, &head_root)
        }
        Report::Counted | Report::Disconnected => {
            takes_empty_answers_back(server, &peer, head_slot, &head_root)
                || drops_below_the_cursor(server, &peer, head_slot)
        }
    };
    if withdrawn {
        fail_owed_answers(server, &peer);
    }
    // Not synced from on a head it merged in before: one claiming the future
    // is not to be believed about the present, and one whose head this node
    // holds has nothing left to give it.
    if matches!(report, Report::Future | Report::Held) {
        leave_range_session(server, &peer);
    }
    publish(server);
    report
}

/// Whether a head at `head_slot` with root `head_root` takes back what `peer`
/// answered empty, by being at or below the last slot of it.
///
/// A head whose block this node has on record is at that block's own slot,
/// whatever slot the `Status` gave it. Judged by the claimed one alone, a peer
/// could name a block from below the gap at a slot above it, and leave the
/// session as one whose head is held, with its empty answers never settled.
fn takes_empty_answers_back(
    server: &P2PServer,
    peer: &PeerId,
    head_slot: u64,
    head_root: &H256,
) -> bool {
    let Some(through) = unsettled_through(server, peer) else {
        return false;
    };
    let stored_slot = server
        .store
        .stored_block_slot(head_root)
        .inspect_err(|err| warn!(%err, "Block slot lookup failed; judging a peer's head by the slot it claims"))
        .ok()
        .flatten();
    head_slot <= through || stored_slot.is_some_and(|slot| slot <= through)
}

/// Whether `peer`, whose head is the block `root` this node holds, leaves the
/// batch it was asked for behind it: the block is from below the batch's last
/// slot.
///
/// One from there or above shows the batch imported some other way: the peer
/// claimed the block, gossip delivered it, and nobody needs the batch any more.
/// Judged by the slot of the block on record, as empty answers are, and not by
/// the claim on record: a peer could name a block about to import at a slot it
/// made up. A read that fails is this node's doing, and held against nobody.
fn leaves_batch_behind(server: &P2PServer, peer: &PeerId, root: &H256) -> bool {
    let Some(through) = batch_owed_by(server, peer) else {
        return false;
    };
    server
        .store
        .stored_block_slot(root)
        .inspect_err(
            |err| warn!(%err, "Block slot lookup failed; not judging the batch a peer leaves"),
        )
        .is_ok_and(|slot| slot.is_none_or(|slot| slot < through))
}

/// Whether a claim at `head_slot` puts `peer` below the slots the session asks
/// for next, with a batch asked of it on a higher one: merged in, it would take
/// the peer out of the session ([`RangeSyncState::merge_peer`]).
fn drops_below_the_cursor(server: &P2PServer, peer: &PeerId, head_slot: u64) -> bool {
    batch_owed_by(server, peer).is_some()
        && server
            .range_sync_state
            .as_ref()
            .is_some_and(|state| head_slot < state.current_range.start)
}

/// The last slot of the batch in flight, if `peer` owes the session it.
fn batch_owed_by(server: &P2PServer, peer: &PeerId) -> Option<u64> {
    server.range_sync_state.as_ref()?.batch_owed_by(peer)
}

/// The last slot `peer` answered empty through, if nothing has settled its
/// word yet.
fn unsettled_through(server: &P2PServer, peer: &PeerId) -> Option<u64> {
    server.range_sync_state.as_ref()?.empty_through(peer)
}

/// Fail the peers whose empty range answers nothing has settled for a stall
/// window. Their claims count towards the network head meanwhile, so one that
/// answered empty as slowly as it can, up to a head it does not serve, would
/// otherwise keep this node reading as behind for as long as that took. Time
/// the session spent waiting on other peers is not counted.
pub(crate) fn fail_overdue_empty_answers(server: &mut P2PServer, wall_slot: u64) {
    let window = thresholds(&server.store).stall_window;
    let slot_ms = server.store.config().time_grid().milliseconds_per_slot;
    let overdue = server
        .range_sync_state
        .as_ref()
        .map(|state| state.overdue_empty_answers(wall_slot, window, Instant::now(), slot_ms))
        .unwrap_or_default();
    for peer in overdue {
        fail_unsettled_empty_answers(server, &peer);
    }
}

/// Fail the peers that answered empty for slots where a block another peer
/// delivered has since imported, once each; see [`crate::Contradiction`]. A
/// block still waiting, or refused, is held against nobody.
///
/// Told by [`Store::has_admitted_block`] rather than by [`holds_block`]: the
/// block's state may have been pruned since the last look, and a block the
/// execution client refused keeps its own.
pub(crate) fn fail_contradicted_peers(server: &mut P2PServer) {
    let mut admitted: HashMap<H256, bool> = HashMap::new();
    let mut contradicted: HashMap<PeerId, u64> = HashMap::new();
    for contradiction in &server.contradictions {
        let block = contradiction.block;
        let imported = *admitted.entry(block).or_insert_with(|| {
            server
                .store
                .has_admitted_block(&block)
                .inspect_err(|err| warn!(%err, "Block lookup failed; taking the block for one not imported yet"))
                .unwrap_or(false)
        });
        if imported {
            let through = contradicted.entry(contradiction.peer).or_default();
            *through = contradiction.through.max(*through);
        }
    }
    server
        .contradictions
        .retain(|contradiction| !contradicted.contains_key(&contradiction.peer));
    for (peer, through) in contradicted {
        fail_empty_answers(server, &peer, through);
    }
}

/// Fail `peer` for the slots it answered empty, if nothing has settled its
/// word for them yet.
fn fail_unsettled_empty_answers(server: &mut P2PServer, peer: &PeerId) {
    if let Some(through) = unsettled_through(server, peer) {
        fail_empty_answers(server, peer, through);
    }
}

/// Fail `peer`, which takes its claim back or is gone, for what it owes the
/// session: the slots it answered empty with nothing to settle its word yet,
/// and the batch in flight, if it was asked for it. Once for both.
fn fail_owed_answers(server: &mut P2PServer, peer: &PeerId) {
    let owed = unsettled_through(server, peer).max(batch_owed_by(server, peer));
    if let Some(through) = owed {
        fail_empty_answers(server, peer, through);
    }
}

/// Count `peer`'s answers through slot `through`, empty or never given, as a
/// failure, and take it out of the range session. Outside of any answer, so the
/// batch in flight, which may be another peer's, stays out.
///
/// Counted whether or not the peer is still connected.
fn fail_empty_answers(server: &mut P2PServer, peer: &PeerId, through: u64) {
    debug!(%peer, through, "Failing a peer for range answers it did not bear out or give");
    // Out of the session before the failure publishes the network head, which
    // looks at every peer with empty answers and would fail this one again.
    let end_slot = session_head(server, peer).map_or(through, |head| head.max(through));
    leave_range_session(server, peer);
    record_range_failure(server, peer, end_slot);
}

/// The head the range session is being synced towards for `peer`.
fn session_head(server: &P2PServer, peer: &PeerId) -> Option<u64> {
    let state = server.range_sync_state.as_ref()?;
    state.peer_set.get(peer).copied()
}

/// Take `peer` out of the range session, so no later batch goes to it on a
/// head it merged in before. While other peers remain, a request of its
/// already out stays out, and its end lets the session ask for the batch
/// again: blocks that come from a peer no longer in the session are not taken.
/// With none left the session ends, and its requests with it
/// (`end_range_session`): answered after a later session started, one would
/// complete that session's batch instead.
///
/// Holds nothing against the peer. One that leaves empty answers unsettled, or
/// the batch in flight behind, is failed for them by the caller
/// ([`fail_owed_answers`]), unless its head is one this node holds from above
/// them. What the peer still answers is dropped, whatever it left for.
fn leave_range_session(server: &mut P2PServer, peer: &PeerId) {
    let emptied = server.range_sync_state.as_mut().is_some_and(|state| {
        state.remove_peer(peer);
        state.peer_set.is_empty()
    });
    if emptied {
        server.end_range_session();
    }
}

/// Forget a disconnected peer's head and its place in the range session,
/// and republish the network head. Its batch in flight, if any, ends on
/// its own (libp2p reports the closed connection to each request), so with
/// other peers left the session needs nothing more; with none left it ends.
///
/// Empty answers it leaves unsettled are a failure, and so is a batch it was
/// asked for and has not answered: a peer that comes back would otherwise be
/// asked first again, on the same claim, for as many batches as it likes to
/// reconnect for. An honest peer whose connection dropped pays one cooldown for
/// it.
pub(crate) fn forget(server: &mut P2PServer, peer: &PeerId) {
    fail_owed_answers(server, peer);
    server.peer_heads.forget(peer);
    leave_range_session(server, peer);
    publish(server);
}

/// Drop `peer`'s claim and republish the network head, for a peer whose
/// latest `Status` came from a fork digest this node does not sync from: its
/// earlier report is not about the chain being followed any more, and
/// neither is the head it joined the range session on. What it owes the session
/// is a failure, as on a disconnect ([`forget`]).
pub(crate) fn drop_claim(server: &mut P2PServer, peer: &PeerId) {
    fail_owed_answers(server, peer);
    leave_range_session(server, peer);
    if server.peer_heads.drop_claim(peer) {
        publish(server);
    }
}

/// Make each `(peer, through)` a suspect, as of `wall_slot`, for the blocks
/// it handed over through slot `through` (see [`PeerHeads::suspects`]), and
/// republish the network head without their claims, once for them all.
pub(crate) fn suspect(
    server: &mut P2PServer,
    suspects: impl IntoIterator<Item = (PeerId, u64)>,
    wall_slot: u64,
) {
    for (peer, through) in suspects {
        server.peer_heads.suspect(peer, through, wall_slot);
    }
    publish(server);
}

/// Clear the suspects the head at `head_slot` has passed or that have served
/// their time at `wall_slot`, republishing the network head with their
/// claims if any was.
pub(crate) fn clear_suspects(server: &mut P2PServer, head_slot: u64, wall_slot: u64) {
    let lifetime = thresholds(&server.store)
        .stall_window
        .saturating_mul(SUSPICION_WINDOWS);
    if server
        .peer_heads
        .clear_suspects(head_slot, wall_slot, lifetime)
    {
        publish(server);
    }
}

/// Note a failed range request from `peer`, whose last slot is `end_slot`,
/// which starts or extends its cooldown, and republish the network head
/// without its claim. Only while it is connected: libp2p reports a closed
/// connection before the request it failed, and what a peer that disconnects
/// owes the range session is counted then, once ([`forget`]).
pub(crate) fn note_range_failure(server: &mut P2PServer, peer: &PeerId, end_slot: u64) {
    if server.connected_peers.contains_key(peer) {
        record_range_failure(server, peer, end_slot);
    }
}

/// [`note_range_failure`] for a peer connected or not.
fn record_range_failure(server: &mut P2PServer, peer: &PeerId, end_slot: u64) {
    let wall_slot = crate::wall_clock_slot(&server.store);
    server.peer_heads.note_range_failure(*peer, wall_slot);
    // Suspected through the highest of the head it claims, the head the range
    // session planned towards for it, and the last slot of the request it
    // failed. The peer controls its claim: a `Status` lowering it to a head
    // just above ours (a root this node does not hold) leaves its place in
    // the session at the old head, and suspicion through the lowered claim
    // would clear at the next tick. Each of the three may be missing (a claim
    // expired or dropped while the request was out, a peer that left the
    // session); the request's last slot never is.
    let session_head = session_head(server, peer);
    if server.peer_heads.failure_streak(peer) >= SUSPECT_AFTER_FAILURES {
        let claimed_head = server.peer_heads.claimed_head(peer);
        let through = [claimed_head, session_head]
            .into_iter()
            .flatten()
            .fold(end_slot, u64::max);
        server.peer_heads.suspect(*peer, through, wall_slot);
    }
    publish(server);
}

/// Publish the network head as of now, dropping reports past their lifetime
/// first, so no path republishes one between the refresh timer's ticks. Run
/// once a slot too, since a report or a cooldown running out changes the
/// network head with nothing else happening.
///
/// A claim whose head this node has imported since it arrived (a block
/// fetched by root, a lighter branch imported later) is no lead any more, and
/// is dropped here rather than counting until the peer's next `Status`; its
/// peer leaves the range session, as on a `Status` showing that head, and is
/// failed if the head takes its empty answers back or leaves its batch behind.
/// Checked from the top, so a publish normally costs one lookup. The claims of
/// the peers with empty answers to settle are checked wherever they stand, at
/// one more each: such a peer would otherwise wait below any higher claim.
pub(crate) fn publish(server: &mut P2PServer) {
    let wall_slot = crate::wall_clock_slot(&server.store);
    let thresholds = thresholds(&server.store);
    let interval = thresholds.status_refresh_slots;
    server
        .peer_heads
        .expire(wall_slot, thresholds.report_lifetime());
    server.peer_heads.prune_range_failures(wall_slot, interval);
    let mut taken_back = Vec::new();
    let unsettled = server
        .range_sync_state
        .as_ref()
        .map(|state| state.unsettled_peers())
        .unwrap_or_default();
    for peer in unsettled {
        if let Some((head_slot, root)) = server.peer_heads.claim(&peer)
            && holds_block(&server.store, &root)
        {
            drop_held_claim(server, peer, head_slot, &root, &mut taken_back);
        }
    }
    let network_head = loop {
        match server.peer_heads.top_claim(wall_slot, interval) {
            Some((peer, head_slot, root)) if holds_block(&server.store, &root) => {
                drop_held_claim(server, peer, head_slot, &root, &mut taken_back);
            }
            top => break top.map(|(_, head_slot, _)| head_slot),
        }
    };
    server.store.set_network_head(network_head);
    let held_back = server.peer_heads.held_back(wall_slot, interval);
    crate::metrics::set_sync_peers_held_back(held_back);
    // Last, since each failure publishes again. That finds none of these
    // peers: their claims are gone.
    for peer in taken_back {
        fail_owed_answers(server, &peer);
    }
}

/// Drop `peer`'s claim, whose head this node now holds. The peer goes in
/// `taken_back` if that head takes its empty answers back or is from below the
/// batch asked of it, and otherwise leaves the range session, as on a `Status`
/// showing a held head: it has nothing left to give, and its answer to that
/// batch, on its way, is not held against it.
fn drop_held_claim(
    server: &mut P2PServer,
    peer: PeerId,
    head_slot: u64,
    root: &H256,
    taken_back: &mut Vec<PeerId>,
) {
    server.peer_heads.drop_claim(&peer);
    if takes_empty_answers_back(server, &peer, head_slot, root)
        || leaves_batch_behind(server, &peer, root)
    {
        taken_back.push(peer);
    } else {
        leave_range_session(server, &peer);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn beacon_refresh() -> u64 {
        SyncThresholds::beacon().status_refresh_slots
    }

    #[test]
    fn the_held_back_count_splits_suspects_from_peers_cooling_down() {
        let mut heads = PeerHeads::default();
        let (suspect, cooling, counted) = (PeerId::random(), PeerId::random(), PeerId::random());
        heads.note_range_failure(suspect, 10);
        heads.suspect(suspect, 100, 10);
        heads.note_range_failure(cooling, 10);
        heads.record(counted, 10, H256::ZERO, 10, false);
        // Past the clock too: counted under the one reason it already has.
        heads.record(cooling, 12, H256::ZERO, 10, false);
        let ahead = PeerId::random();
        heads.record(ahead, 12, H256::ZERO, 10, false);
        let held_back = |suspects, cooling, future| HeldBack {
            suspects,
            cooling,
            future,
        };
        assert_eq!(heads.held_back(10, 4), held_back(1, 1, 1));
        // The cooldown runs out; the suspicion stays.
        assert_eq!(heads.held_back(14, 4), held_back(1, 0, 2));
        // A head back within the clock counts again.
        heads.record(ahead, 11, H256::ZERO, 10, false);
        assert_eq!(heads.held_back(14, 4), held_back(1, 0, 1));
    }

    /// A head past the clock ages out with the claims: a peer that reported one
    /// and then stopped answering, still connected, leaves both the held-back
    /// count and the slow-clock majority after a report's lifetime. One that
    /// keeps reporting it stays.
    #[test]
    fn a_head_past_the_clock_is_forgotten_after_a_reports_lifetime() {
        let lifetime = SyncThresholds::LEAN.report_lifetime();
        let interval = SyncThresholds::LEAN.status_refresh_slots;
        let mut heads = PeerHeads::default();
        let (silent, repeating) = (PeerId::random(), PeerId::random());
        for peer in [silent, repeating] {
            assert_eq!(
                heads.record(peer, 1_000, H256::ZERO, 100, false),
                Report::Future
            );
        }
        heads.record(repeating, 1_000, H256::ZERO, 101, false);

        let last = 100 + lifetime;
        assert!(!heads.expire(last, lifetime));
        assert_eq!(heads.held_back(last, interval).future, 2);
        assert_eq!(heads.slow_clock_warning_due(last, 3, 1), Some(2));

        assert!(
            !heads.expire(last + 1, lifetime),
            "it never counted as a claim"
        );
        assert_eq!(heads.held_back(last + 1, interval).future, 1);
        assert_eq!(heads.slow_clock_warning_due(last + 1, 3, 1), None);
        heads.expire(last + 2, lifetime);
        assert_eq!(heads.held_back(last + 2, interval).future, 0);
    }

    #[test]
    fn most_peers_past_the_clock_is_a_warning_now_and_then() {
        // Finding: a node whose own clock runs two slots slow took every
        // honest `Status` for one past the clock and dropped it, so it never
        // synced and read as synced however far behind, with only a `debug!`
        // to say why.
        let mut heads = PeerHeads::default();
        let every = 16;
        let peers: Vec<_> = (0..4).map(|_| PeerId::random()).collect();
        // Half of them is no majority.
        for peer in &peers[..2] {
            heads.record(*peer, 103, H256::ZERO, 100, false);
        }
        assert_eq!(heads.slow_clock_warning_due(100, peers.len(), every), None);
        heads.record(peers[2], 103, H256::ZERO, 100, false);
        assert_eq!(
            heads.slow_clock_warning_due(100, peers.len(), every),
            Some(3)
        );
        // Not again until `every` slots have passed.
        assert_eq!(
            heads.slow_clock_warning_due(100 + every - 1, peers.len(), every),
            None
        );
        assert_eq!(
            heads.slow_clock_warning_due(100 + every, peers.len(), every),
            Some(3)
        );
        // Peers back within the clock, or gone, no longer count.
        heads.record(peers[0], 101, H256::ZERO, 100, false);
        heads.forget(&peers[1]);
        assert_eq!(
            heads.slow_clock_warning_due(100 + 2 * every, peers.len() - 1, every),
            None
        );
    }

    #[test]
    fn one_peer_past_the_clock_is_no_warning() {
        // Finding: with one peer connected, its head past the clock alone
        // warned of a slow local clock, which a single lying peer can send.
        let mut heads = PeerHeads::default();
        let every = 16;
        let (first, second) = (PeerId::random(), PeerId::random());
        heads.record(first, 103, H256::ZERO, 100, false);
        assert_eq!(heads.slow_clock_warning_due(100, 1, every), None);
        // Two of two are.
        heads.record(second, 103, H256::ZERO, 100, false);
        assert_eq!(heads.slow_clock_warning_due(100, 2, every), Some(2));
    }

    #[test]
    fn no_report_is_no_network_head() {
        assert_eq!(PeerHeads::default().network_head(0, 1), None);
    }

    #[test]
    fn the_highest_report_counts() {
        // A stale or still-syncing peer does not veto a fresher one.
        let mut heads = PeerHeads::default();
        heads.record(PeerId::random(), 100, H256::ZERO, 100, false);
        heads.record(PeerId::random(), 40, H256::ZERO, 100, false);
        assert_eq!(heads.network_head(0, 1), Some(100));
    }

    #[test]
    fn one_current_peer_among_stale_ones_is_enough() {
        // Finding: nodes restarted together, behind, and peered with each
        // other and one healthy peer. Their own reports must not outvote the
        // one peer that is current; the sync tracker's stall window is what
        // bounds a single peer that lies.
        let mut heads = PeerHeads::default();
        heads.record(PeerId::random(), 600, H256::ZERO, 600, false);
        heads.record(PeerId::random(), 50, H256::ZERO, 600, false);
        heads.record(PeerId::random(), 50, H256::ZERO, 600, false);
        assert_eq!(heads.network_head(0, 1), Some(600));
    }

    #[test]
    fn a_head_this_node_holds_is_not_a_lead() {
        // Finding: peers on a lighter fork whose tip we imported report a
        // higher slot than our head, but we are not missing anything from
        // them.
        let mut heads = PeerHeads::default();
        let on_lighter_fork = PeerId::random();
        assert_eq!(
            heads.record(on_lighter_fork, 110, H256::ZERO, 110, true),
            Report::Held
        );
        assert_eq!(heads.network_head(0, 1), None);
        // A peer that had reported an unknown head is dropped once its head is
        // one we hold.
        heads.record(on_lighter_fork, 109, H256::ZERO, 110, false);
        heads.record(on_lighter_fork, 110, H256::ZERO, 110, true);
        assert_eq!(heads.network_head(0, 1), None);
    }

    #[test]
    fn a_head_past_the_clock_is_dropped_with_the_peers_earlier_report() {
        let mut heads = PeerHeads::default();
        let liar = PeerId::random();
        assert_eq!(
            heads.record(liar, 90, H256::ZERO, 100, false),
            Report::Counted
        );
        assert_eq!(
            heads.record(liar, 100 + FUTURE_HEAD_TOLERANCE, H256::ZERO, 100, false),
            Report::Counted
        );
        assert_eq!(
            heads.record(
                liar,
                100 + FUTURE_HEAD_TOLERANCE + 1,
                H256::ZERO,
                100,
                false
            ),
            Report::Future
        );
        assert_eq!(heads.network_head(0, 1), None);
    }

    #[test]
    fn a_later_report_replaces_an_earlier_one() {
        // Latest, not highest: a peer that reorged to a lower head is believed.
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.record(peer, 100, H256::ZERO, 100, false);
        heads.record(peer, 95, H256::ZERO, 100, false);
        assert_eq!(heads.network_head(0, 1), Some(95));
    }

    #[test]
    fn a_disconnected_peer_is_forgotten() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.record(peer, 100, H256::ZERO, 100, false);
        assert!(!heads.answer_is_refresh(peer));
        heads.note_without_status_v2(peer);
        heads.forget(&peer);
        assert_eq!(heads.network_head(0, 1), None);
        // The next connection's first answer is its handshake's again.
        assert!(!heads.answer_is_refresh(peer));
        heads.forget(&peer);
        // And its next handshake opens on `status/2` again.
        assert_eq!(heads.status_version(&peer), StatusVersion::V2);
        // A reconnect is a fresh handshake, not a refresh that is overdue.
        assert!(heads.due_for_refresh([peer], 1_000, 4).is_empty());
    }

    #[test]
    fn a_peer_is_asked_in_status_2_until_it_refuses_it() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        assert_eq!(heads.status_version(&peer), StatusVersion::V2);
        heads.note_without_status_v2(peer);
        assert_eq!(heads.status_version(&peer), StatusVersion::V1);
    }

    #[test]
    fn a_peer_is_re_asked_one_interval_after_its_last_exchange() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        // First seen at slot 10, mid-handshake.
        assert!(heads.due_for_refresh([peer], 10, 4).is_empty());
        assert!(heads.due_for_refresh([peer], 13, 4).is_empty());
        assert_eq!(heads.due_for_refresh([peer], 14, 4), vec![peer]);
        // Asked at 14, so not again until 18.
        assert!(heads.due_for_refresh([peer], 17, 4).is_empty());
        assert_eq!(heads.due_for_refresh([peer], 18, 4), vec![peer]);
    }

    #[test]
    fn a_status_from_the_peer_postpones_its_refresh() {
        // A peer that sent us its `Status` at slot 12 is as fresh as one we
        // asked then.
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.due_for_refresh([peer], 10, 4);
        heads.record(peer, 12, H256::ZERO, 12, false);
        assert!(heads.due_for_refresh([peer], 14, 4).is_empty());
        assert_eq!(heads.due_for_refresh([peer], 16, 4), vec![peer]);
    }

    #[test]
    fn peers_that_connected_together_are_re_asked_across_an_interval() {
        // A beacon node's default 200 peers, all connected at slot 0 and due
        // together one interval later: no slot asks more than its share of
        // them, and every one is asked within the interval after they fell
        // due.
        let peers: Vec<PeerId> = (0..200).map(|_| PeerId::random()).collect();
        let share = peers.len().div_ceil(beacon_refresh() as usize);
        let mut heads = PeerHeads::default();
        heads.due_for_refresh(peers.iter().copied(), 0, beacon_refresh());
        let mut asked = HashSet::new();
        for slot in beacon_refresh()..2 * beacon_refresh() {
            let batch = heads.due_for_refresh(peers.iter().copied(), slot, beacon_refresh());
            assert!(
                batch.len() <= share,
                "slot {slot} asked {} peers",
                batch.len()
            );
            asked.extend(batch);
        }
        assert_eq!(asked.len(), peers.len());
    }

    #[test]
    fn a_peer_is_not_refreshed_while_its_handshake_is_out() {
        // Finding: a refresh answered before a slow handshake answer was
        // taken for the handshake's, and could start a one-block range sync.
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.begin_status_request(peer, 10);
        heads.due_for_refresh([peer], 10, 4);
        assert!(heads.due_for_refresh([peer], 20, 4).is_empty());
        heads.end_status_request(&peer);
        assert_eq!(heads.due_for_refresh([peer], 20, 4), vec![peer]);
    }

    #[test]
    fn a_status_request_that_never_ends_is_taken_as_lost() {
        // Finding: a request whose send went nowhere raised no failure, so
        // its peer stayed awaiting an answer, and was never asked again for
        // the rest of the connection.
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.due_for_refresh([peer], 10, 4);
        heads.begin_status_request(peer, 10);
        let lost_at = 10 + LOST_AFTER_INTERVALS * 4;
        assert!(heads.due_for_refresh([peer], lost_at - 1, 4).is_empty());
        assert_eq!(heads.due_for_refresh([peer], lost_at, 4), vec![peer]);
    }

    #[test]
    fn a_muted_peer_is_not_refreshed_until_it_reconnects() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.due_for_refresh([peer], 10, 4);
        heads.mute(peer);
        assert!(heads.due_for_refresh([peer], 20, 4).is_empty());
        heads.forget(&peer);
        heads.due_for_refresh([peer], 30, 4);
        assert_eq!(heads.due_for_refresh([peer], 40, 4), vec![peer]);
    }

    #[test]
    fn the_share_counts_only_peers_that_can_be_asked() {
        // Finding: muted peers and peers awaiting an answer counted towards
        // the share, inflating it for the rest.
        let mut heads = PeerHeads::default();
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        heads.due_for_refresh(peers.iter().copied(), 10, 2);
        heads.mute(peers[0]);
        heads.mute(peers[1]);
        // Two can be asked, so one a slot over an interval of two.
        let asked = heads.due_for_refresh(peers.iter().copied(), 20, 2);
        assert_eq!(asked.len(), 1);
    }

    #[test]
    fn the_refresh_asks_once_a_slot() {
        let mut heads = PeerHeads::default();
        assert!(heads.begin_refresh_slot(10));
        assert!(!heads.begin_refresh_slot(10));
        assert!(heads.begin_refresh_slot(11));
    }

    #[test]
    fn one_inbound_status_a_slot_is_acted_on() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        assert!(heads.inbound_due(peer, 10));
        assert!(!heads.inbound_due(peer, 10));
        assert!(heads.inbound_due(peer, 11));
        heads.forget(&peer);
        assert!(heads.inbound_due(peer, 11));
    }

    #[test]
    fn only_the_first_answer_on_a_connection_is_the_handshakes() {
        // Finding: a mark per peer swapped the two when a slow handshake
        // answer arrived after the first refresh had gone out, so the refresh
        // answer started a one-block range sync that raced gossip.
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        assert!(!heads.answer_is_refresh(peer));
        assert!(heads.answer_is_refresh(peer));
        assert!(heads.answer_is_refresh(peer));
    }

    #[test]
    fn a_peer_that_failed_a_range_request_cools_down_for_an_interval() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        assert!(!heads.range_cooling_down(&peer, 100, 2));
        heads.note_range_failure(peer, 100);
        assert!(heads.range_cooling_down(&peer, 100, 2));
        assert!(heads.range_cooling_down(&peer, 101, 2));
        assert!(!heads.range_cooling_down(&peer, 102, 2));
        // A reconnect does not reset it, or a peer could shed its backoff by
        // reconnecting; it is pruned once it no longer matters.
        heads.note_range_failure(peer, 200);
        heads.forget(&peer);
        assert!(heads.range_cooling_down(&peer, 200, 2));
        heads.prune_range_failures(200 + 2 * (2 << MAX_COOLDOWN_DOUBLINGS), 2);
        assert!(heads.range_failures.is_empty());
    }

    #[test]
    fn each_failure_in_a_row_doubles_the_cooldown_until_a_success() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.note_range_failure(peer, 100);
        heads.note_range_failure(peer, 102);
        assert!(heads.range_cooling_down(&peer, 105, 2));
        assert!(!heads.range_cooling_down(&peer, 106, 2));
        heads.note_range_failure(peer, 106);
        assert!(heads.range_cooling_down(&peer, 113, 2));
        assert!(!heads.range_cooling_down(&peer, 114, 2));
        // Capped.
        for wall in 200..220 {
            heads.note_range_failure(peer, wall);
        }
        let cap = 2 << MAX_COOLDOWN_DOUBLINGS;
        assert!(heads.range_cooling_down(&peer, 219 + cap - 1, 2));
        assert!(!heads.range_cooling_down(&peer, 219 + cap, 2));
        // A successful answer ends the run.
        heads.note_range_success(&peer);
        heads.note_range_failure(peer, 300);
        assert!(!heads.range_cooling_down(&peer, 302, 2));
    }

    #[test]
    fn a_suspect_is_cleared_once_the_head_passes_what_it_handed_over_or_its_time_is_up() {
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.record(peer, 500, H256::ZERO, 100, false);
        heads.suspects.insert(
            peer,
            Suspicion {
                through: 300,
                since: 100,
            },
        );
        assert_eq!(heads.network_head(100, 2), None);
        // A head that moved, but not past what it handed over.
        assert!(!heads.clear_suspects(250, 110, 64));
        // A reconnect does not shed it.
        heads.forget(&peer);
        assert!(heads.is_suspect(&peer));
        // Past it: cleared.
        assert!(heads.clear_suspects(300, 120, 64));
        assert!(!heads.is_suspect(&peer));
        // Or once its time is up, the head never getting there; being
        // suspected again later does not restart it.
        heads.suspect(peer, 300, 100);
        heads.suspect(peer, 400, 150);
        assert!(!heads.clear_suspects(0, 163, 64));
        assert!(heads.clear_suspects(0, 164, 64));
    }

    #[test]
    fn a_cooling_peers_claim_does_not_count() {
        // Finding: during a network-wide stall every node trails the clock,
        // so a peer claiming a head it never serves idled the node for a
        // stall window after every block the network made.
        let mut heads = PeerHeads::default();
        let liar = PeerId::random();
        let honest = PeerId::random();
        heads.record(liar, 500, H256::ZERO, 500, false);
        heads.record(honest, 400, H256::ZERO, 500, false);
        assert_eq!(heads.network_head(500, 2), Some(500));
        heads.note_range_failure(liar, 500);
        assert_eq!(heads.network_head(501, 2), Some(400));
        assert_eq!(heads.network_head(502, 2), Some(500));
        // A digest the node does not sync from takes the claim away for good.
        assert!(heads.drop_claim(&liar));
        assert!(!heads.drop_claim(&liar));
        assert_eq!(heads.network_head(600, 2), Some(400));
    }

    #[test]
    fn a_report_counts_for_its_lifetime_and_no_longer() {
        // Finding: a connected peer that stopped answering kept its last
        // head in the network head for as long as it stayed connected.
        let lifetime = SyncThresholds::LEAN.report_lifetime();
        let refresh = SyncThresholds::LEAN.status_refresh_slots;
        let mut heads = PeerHeads::default();
        let peer = PeerId::random();
        heads.record(peer, 100, H256::ZERO, 100, false);
        // A refresh that times out (10 s, under 3 lean slots) and the one
        // after it come and go before the claim does.
        assert!(!heads.expire(100 + 2 * refresh + 3, lifetime));
        assert!(!heads.expire(100 + lifetime, lifetime));
        assert_eq!(heads.network_head(0, 1), Some(100));
        assert!(heads.expire(100 + lifetime + 1, lifetime));
        assert_eq!(heads.network_head(0, 1), None);
        // A fresh report counts again.
        heads.record(peer, 120, H256::ZERO, 120, false);
        assert_eq!(heads.network_head(0, 1), Some(120));
    }
}
