//! Ethereum mainnet's wire: topic names, req/resp protocol ids, ENR entries,
//! and fork-aware decode.
//!
//! Not the bootnode list: that is operator-facing configuration rather than
//! wire format, and lives with mainnet's genesis in the binary's `beacon`
//! module.
//!
//! Nothing here is shared with lean. What *is* shared is one layer down: the
//! discv5 stack in [`crate::discovery`], the `ssz_snappy` framing and the
//! chunk-per-item response loop in [`crate::req_resp::encoding`], and
//! `compute_message_id` in [`crate`], all of which are the beacon spec's to
//! begin with. Both chains serve blocks as a chunk per block, so that loop is
//! written once and handed the two things the chains disagree about: how wide
//! the `<context-bytes>` field is, and how a chunk body becomes a block.

pub(crate) mod batched;
pub mod builder_market;
pub(crate) mod cl_telemetry;
pub mod column_checks;
pub(crate) mod coverage;
pub mod decode;
pub mod deferred_columns;
pub mod encoding;
pub mod engine_columns;
pub mod envelope_checks;
pub mod fork_schedule;
pub mod handler;
pub mod messages;
pub mod parked_votes;
#[cfg(test)]
mod pq_interop_tests;
pub mod protocols;
pub mod scoring;
pub mod size_bounds;
pub mod subnets;
pub mod swarm;
pub mod sync_committee;
pub mod topics;
pub mod transition;
pub mod validator_custody;
pub mod verdict;

use std::collections::BTreeMap;

use ethlambda_network_api::MetaDataController;
use ethlambda_storage::Store;
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::primitives::{Epoch, ForkDigest, Root, Slot};
use tracing::{info, warn};

/// Everything the beacon wire needs after startup has computed it.
///
/// `config` and `genesis_time` are carried rather than looked up because the
/// fork a gossip payload decodes under is derived from its slot, and that
/// derivation must use the same schedule the fork digest was computed from.
pub struct BeaconWire {
    /// The digest this node publishes under and advertises in `Status`. Moves
    /// at each boundary of [`Self::schedule`]; see [`transition`].
    pub fork_digest: ForkDigest,
    /// The fork `fork_digest` was computed at.
    ///
    /// What a message published now is in. A received message's fork comes from
    /// its own topic's digest through [`Self::schedule`] instead, since while a
    /// boundary's window is open this node is subscribed under two digests.
    pub fork: ForkName,
    /// Every digest the chain will use, and when to join and leave each.
    pub schedule: fork_schedule::ForkSchedule,
    /// The topics under `fork_digest`.
    pub topics: topics::BeaconTopics,
    /// The topics of every other digest the subscription window holds: the
    /// next one from [`fork_schedule::SUBSCRIBE_LEAD_EPOCHS`] ahead of its
    /// boundary, the previous one until [`fork_schedule::UNSUBSCRIBE_LAG_EPOCHS`]
    /// after. Empty outside a window.
    pub window_topics: Vec<topics::BeaconTopics>,
    pub config: Config,
    pub genesis_time: u64,
    /// The chain every fork digest is bound to.
    ///
    /// Carried alongside `fork_digest`, which is only the *current* one:
    /// a block response labels each chunk with the digest of that block's own
    /// epoch, so serving history means computing digests this node never runs
    /// on. See [`encoding`]'s module docs for the rule.
    pub genesis_validators_root: Root,
    /// Advertised in `Ping` responses and in `MetaData`. Started above every
    /// number this data directory's node served before by
    /// [`Self::resume_metadata_seq_number`], and bumped through
    /// [`Self::bump_metadata_seq_number`] when the digest switches, when
    /// `syncnets` changes, and when validator custody raises
    /// `custody_group_count`. Both record it in the store before a peer can
    /// be told it.
    pub metadata_seq_number: u64,
    /// The columns this node custodies, carried alongside `topics` so the
    /// gossip handler and the request handlers can check what this node
    /// promises to serve without recomputing it from the node id.
    pub custody_columns: Vec<u64>,
    /// The custody group count `MetaData` v3 advertises. Starts at the ENR's
    /// `cgc`, the count startup custodied for; [`validator_custody`] may
    /// raise it at runtime, never past what `custody_columns` covers, and
    /// bumps the sequence number when it does.
    pub custody_group_count: u64,
    /// The first slot from which this node holds every column in
    /// `custody_columns`: the anchor's, unless startup raised the custody
    /// set past what the data directory held before (see
    /// `ethlambda_storage::CustodyRecord`). `Status` v2 reports the later of
    /// this and the anchor as `earliest_available_slot`.
    pub custody_since_slot: Slot,
    /// The attached validators and what the once-an-epoch run keeps between
    /// runs. See [`validator_custody`].
    pub validator_custody: validator_custody::ValidatorCustody,
    /// The attestation subnets this node backbones, from the same node id.
    ///
    /// The subnets of every fork before PQ; [`Self::attestation_subnets_at`]
    /// answers for any fork. `build_metadata` advertises that answer in
    /// `attnets`, so what this node claims to serve is what it actually
    /// subscribed to.
    pub attestation_subnets: Vec<u64>,
    /// The sync committee subnets joined on a validator client's request, each
    /// with the epoch (exclusive) it is needed until.
    ///
    /// Held here rather than on `P2PServer` because it is *advertised*:
    /// `build_metadata` derives `syncnets` from its keys. Never in the ENR,
    /// which cannot be replaced at runtime.
    pub sync_committee_subnets: BTreeMap<u64, Epoch>,
    /// The `MetaData` above as the Beacon API's `/eth/v1/node/identity` reads
    /// it, republished by [`Self::resume_metadata_seq_number`] and
    /// [`Self::bump_metadata_seq_number`].
    pub metadata: MetaDataController,
}

impl BeaconWire {
    /// Start `metadata_seq_number` above every number a previous run of this
    /// data directory's node may have served, record it, and republish it for
    /// the Beacon API. Called once, by `P2P::spawn` before discovery or the
    /// swarm starts, so no peer is answered before it.
    ///
    /// Peers keep the last `MetaData` they read from a node, and Prysm counts
    /// a `Ping` whose number is below it against the node, disconnecting it
    /// with `Goodbye` 3 and refusing it after five. A restart that started
    /// over from zero did exactly that to every Prysm peer that had seen a
    /// bump. See [`starting_metadata_seq_number`] for the number chosen.
    ///
    /// Fails closed. A recorded number that cannot be read or does not
    /// decode, or a start whose own number cannot be recorded, is returned as
    /// the error and refuses the start, with the row and this wire left as
    /// they were. Taking an unreadable record for nothing recorded would
    /// serve 0 below the number peers hold, and recording that 0 would carry
    /// the loss into every later start.
    pub fn resume_metadata_seq_number(
        &mut self,
        store: &Store,
    ) -> Result<(), ethlambda_storage::Error> {
        let recorded = store.p2p_metadata_seq_number()?;
        let seq_number = starting_metadata_seq_number(recorded);
        store.raise_p2p_metadata_seq_number(seq_number)?;
        if recorded == Some(u64::MAX) {
            warn_seq_number_saturated(seq_number);
        }
        self.metadata_seq_number = seq_number;
        self.publish_metadata();
        info!(
            seq_number,
            ?recorded,
            "Serving MetaData from a sequence number above any served before"
        );
        Ok(())
    }

    /// Bump `metadata_seq_number` after a change to what `MetaData`
    /// advertises, record it in `store`, and republish it for the Beacon API.
    ///
    /// The one way the sequence number moves once the node runs, so the copy
    /// the Beacon API reports cannot fall behind what peers are told, and the
    /// next start begins above it. At `u64::MAX` it stays there, with a
    /// warning, rather than wrap to a number below every one served.
    pub fn bump_metadata_seq_number(&mut self, store: &Store) {
        match self.metadata_seq_number.checked_add(1) {
            Some(next) => self.metadata_seq_number = next,
            None => warn_seq_number_saturated(self.metadata_seq_number),
        }
        record_metadata_seq_number(store, self.metadata_seq_number);
        self.publish_metadata();
    }

    /// Publish the current `MetaData` to [`Self::metadata`]'s readers.
    pub fn publish_metadata(&self) {
        self.metadata.set(handler::advertised_metadata(self));
    }

    /// The attestation subnets this node is subscribed to under a digest of
    /// `fork`: its backbone, or at PQ the network's one subnet. See
    /// [`topics::attestation_subnets_at`].
    pub fn attestation_subnets_at(&self, fork: ForkName) -> Vec<u64> {
        topics::attestation_subnets_at(fork, &self.attestation_subnets, &self.config)
    }

    /// The held digests whose fork has aggregators and sync committees, so
    /// whose attestation and sync committee subnets are joined on demand:
    /// every one but PQ's.
    pub fn digests_with_on_demand_subnets(&self) -> impl Iterator<Item = ForkDigest> {
        self.held_topics()
            .map(|topics| topics.fork_digest)
            .filter(|&digest| {
                let fork = self.schedule.fork_for_digest(digest).unwrap_or(self.fork);
                topics::has_on_demand_subnets(fork)
            })
    }

    /// Every topic set this node is subscribed to: the current digest's, then
    /// the window's.
    pub fn held_topics(&self) -> impl Iterator<Item = &topics::BeaconTopics> {
        std::iter::once(&self.topics).chain(self.window_topics.iter())
    }

    /// The digest a message for `slot` is published under: the one the schedule
    /// names for that slot's epoch, rather than whichever this node has
    /// switched to so far, so a slot-B block goes out on the new topics even if
    /// the switch has not run yet.
    pub fn digest_for_slot(&self, slot: Slot) -> ForkDigest {
        self.schedule
            .digest_at(slot / ethlambda_types::beacon::preset::slots_per_epoch())
    }

    /// [`Self::digest_for_slot`], but only if this node holds that digest's
    /// topics: a slot far in the past or beyond the next boundary names a digest
    /// nobody is listening to, and publishing there would only fan out to peers
    /// that never subscribed.
    pub fn publish_digest(&self, slot: Slot) -> Option<ForkDigest> {
        Some(self.digest_for_slot(slot)).filter(|&digest| self.holds_digest(digest))
    }

    /// Whether this node is subscribed under `digest`, so whether a peer on it
    /// is on a digest this node still speaks.
    pub fn holds_digest(&self, digest: ForkDigest) -> bool {
        self.held_topics()
            .any(|topics| topics.fork_digest == digest)
    }

    /// The slot the wall clock is in, from this chain's genesis and slot
    /// duration. Zero before genesis.
    pub fn wall_slot(&self) -> Slot {
        let genesis_ms = self.genesis_time.saturating_mul(1000);
        ethlambda_types::time::unix_now_ms().saturating_sub(genesis_ms)
            / self.config.slot_duration_ms.max(1)
    }

    /// The two values the codec needs to put a block chunk on or off the wire.
    pub fn codec_context(&self) -> BeaconContext {
        BeaconContext {
            config: self.config.clone(),
            genesis_validators_root: self.genesis_validators_root,
        }
    }
}

/// The `MetaData` sequence number a start serves: `0` with nothing recorded,
/// as the specification starts it, else one past `recorded`, the highest
/// number the data directory recorded.
///
/// One past rather than `recorded` itself: a restart may advertise other
/// `syncnets` or another `custody_group_count` than the number last served
/// stood for, and the specification has every change to `MetaData` move the
/// number, so a peer holding the old `MetaData` reads it again.
///
/// The number is independent of the ENR's `seq`, which the specification
/// says it is ("entirely independent of the ENR sequence number"), so it is
/// not seeded from it or from the clock. What a record cannot cover is a
/// directory wiped under a kept `--node-key` and runtime bumps whose writes
/// failed: those start below a number peers may hold, as every start did
/// before the number was recorded. A record that cannot be read refuses the
/// start instead ([`BeaconWire::resume_metadata_seq_number`]).
///
/// A record at `u64::MAX` starts there rather than wrapping to 0, which peers
/// would take as a number below the one they hold.
pub(crate) fn starting_metadata_seq_number(recorded: Option<u64>) -> u64 {
    recorded.map_or(0, |recorded| recorded.saturating_add(1))
}

/// Warn that the `MetaData` sequence number is at `u64::MAX` and can move no
/// further, so a peer holding the last `MetaData` is not sent back for a
/// changed one.
fn warn_seq_number_saturated(seq_number: u64) {
    warn!(
        seq_number,
        "The MetaData sequence number is at its maximum and stays there: peers are not told to \
         read MetaData again when it changes"
    );
}

/// Record a runtime bump's `seq_number` in `store` as served, before a peer
/// is told it. The store never lowers the row, so this cannot undo a higher
/// number recorded earlier.
///
/// A failed write is logged and the number is served anyway rather than
/// holding back a change peers need to re-read `MetaData` for: the next write
/// that succeeds records a number past it, and only a restart before one does
/// starts below it ([`starting_metadata_seq_number`]). The start's own write
/// is not made here: it refuses the start when it fails
/// ([`BeaconWire::resume_metadata_seq_number`]).
fn record_metadata_seq_number(store: &Store, seq_number: u64) {
    let _ = store
        .raise_p2p_metadata_seq_number(seq_number)
        .inspect_err(|err| {
            warn!(
                %err,
                seq_number, "Could not record the MetaData sequence number in the data directory"
            )
        });
}

/// The beacon chain's identity, as the request/response codec needs it.
///
/// A block chunk's `<context-bytes>` are a function of the block's slot, the
/// fork schedule and the chain, so the codec cannot compute them from the
/// payload alone the way it can for every other beacon protocol. `P2PServer`
/// holds the same two values on its [`BeaconWire`], but the codec runs below
/// the actor and never sees it, so it is handed its own copy at
/// [`crate::build_swarm`] time. Lean's half of the codec needs nothing, which is
/// why this is an `Option` there rather than a second codec type.
#[derive(Debug, Clone)]
pub struct BeaconContext {
    pub config: Config,
    pub genesis_validators_root: Root,
}

/// Beacon-chain networking constants.
///
/// `ethlambda_types::beacon::config::Config` carries the networking values a
/// `config.yaml` sets, but this crate runs on compile-time constants instead,
/// because some of them size a type (the `attnets` bitfield). Startup refuses a
/// network whose `Config` disagrees with any of them, so the two never differ
/// on a running node and `/eth/v1/config/spec` can report the `Config`'s.
///
/// `ATTESTATION_SUBNET_COUNT` lives here, with the code that reads it. The
/// other two are re-exported from the types crate because something outside
/// networking reads them too: `CUSTODY_REQUIREMENT` the availability check,
/// `SYNC_COMMITTEE_SUBNET_COUNT` the sync subcommittee container and
/// `/eth/v1/config/spec`.
pub mod constants {
    /// `ATTESTATION_SUBNET_COUNT`. The `attnets` bitfield is this wide even
    /// though this node subscribes to none of them.
    pub const ATTESTATION_SUBNET_COUNT: u64 = 64;

    /// The width of `MetaData`'s `syncnets`. Re-exported so the bitfield and
    /// the sync subcommittee size divide by one value.
    pub use ethlambda_types::beacon::constants::SYNC_COMMITTEE_SUBNET_COUNT;

    /// Re-exported rather than redefined: the floor of every custody count
    /// this node advertises (the `cgc` ENR entry, the `MetaDataV3` field) and
    /// accepts from a peer must name one value, and das-core is where it is
    /// defined.
    pub use ethlambda_types::beacon::constants::CUSTODY_REQUIREMENT;
}
