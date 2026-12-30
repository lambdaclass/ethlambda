//! Gloas block production and payload envelope publication, for gloas and
//! for the forks that keep gloas's flow, heze and PQ: the block and the
//! envelope are each the slot's fork's container ([`ProposedBlock`], the
//! fork-tagged [`ExecutionPayloadEnvelope`](containers::ExecutionPayloadEnvelope)),
//! and every response is tagged with that fork.
//!
//! A PQ block differs in what it carries, not in how it is built: its
//! `randao_reveal` is a leanVRF proof (the query parameter is the hex of its
//! SSZ encoding), its attestations are packed from the pool of single
//! attestations within the fork's signature budgets
//! ([`compute_block_attestations`]), its slashings are PQ's, and it carries
//! no payload attestations and no sync aggregate. `GET
//! /eth/v3/validator/blocks/{slot}` at a PQ slot is served from here too, as
//! `produceBlockV4` with `include_payload` set: PQ has no blinded blocks.
//!
//! `POST /eth/v4/validator/blocks/{slot}` (`produceBlockV4`) builds a
//! self-built block with this node's own execution client and hands the
//! validator client the block, and, with `include_payload`, the unsigned
//! envelope that reveals its payload plus the blobs and cell proofs. The three
//! pieces come back separately because a gloas proposer signs the block and
//! the envelope on their own: the block goes out first through
//! `POST /eth/v2/beacon/blocks` (see `proposal.rs`), the envelope after it
//! through `POST /eth/v1/beacon/execution_payload_envelopes`, which also
//! publishes the data columns of the blobs (a builder's duty in gloas, which a
//! self-building proposer therefore takes on).
//!
//! `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`
//! serves the envelope back for a validator client that asked for the block
//! with `include_payload=false`.
//!
//! The node always builds a local payload when it has an execution client, and
//! may instead build on a bid it saw over p2p (`bid_selection` decides, from the
//! request's `BuilderConfig`). A bid-won block comes back bare: the builder
//! reveals the payload, so nothing is cached here and this node never signs or
//! publishes an envelope for it. The `builders` entries of the config (bid
//! requests to a builder's URL, each with the proposer's signed
//! `BuilderRequestAuth`) are decoded and left alone: this node does not yet ask
//! builders for bids over HTTP (`docs/spec_deviations.md`).
//!
//! A self-built payload's fee recipient and gas target come from the signed
//! proposer preferences for the slot when this node holds them.
//!
//! What `produceBlockV4` builds is kept in a small cache, keyed by slot and
//! block root and holding the current and the previous slot only, so the
//! envelope and the blobs can be served and published without the caller
//! sending them back (`Eth-Blob-Data-Included: false`). The cache is bounded
//! by entries and by bytes as well ([`MAX_CACHED_PAYLOADS`],
//! [`MAX_CACHED_PAYLOAD_BYTES`]), since a caller can ask for any number of
//! productions within one slot. Cache pressure never fails a production: one
//! the cache cannot hold is still answered `200`, only not cached (a warning
//! is logged), and its envelope must then come back with its blobs
//! (`include_payload=true`, `Eth-Blob-Data-Included: true`).
//!
//! Productions made with `skip_randao_verification`, which anyone may ask for,
//! evict each other oldest first and never evict or downgrade one whose
//! RANDAO reveal was verified against the proposer's key; they are
//! evicted first to make room for a verified one. A verified production that
//! still finds no room evicts the oldest verified ones, earlier slot first.
//! A reveal is only per proposer and epoch, and public once the proposer's
//! first block of the epoch is gossiped, so replaying it can still rotate a
//! held verified production out; it can never make `produceBlockV4` fail.
//! Entries are shared rather than copied when read.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{DefaultBodyLimit, Path, Query, State, rejection::QueryRejection},
    http::{HeaderMap, HeaderValue},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{
    BuildAttributes, EventBus, FeeRecipients, PreparedPayloads, SyncStatusController, Topic,
    metrics::SyncStatus,
    payload_attributes::{
        FeeRecipientSource, GloasProposal, ProposalError, building_forkchoice_state,
        gloas_fee_recipient, payload_attributes_v4, prepare_gloas_proposal,
    },
};
use ethlambda_engine::{
    CustodyColumns, EngineClient, EngineError,
    building::{BuiltGloasPayload, PayloadId},
    types::ClientVersionV1,
};
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    block_production::{
        Operations, empty_sync_aggregate, pack_operations, verified_sync_aggregate,
    },
    bls,
    builder_market::SharedBuilderMarket,
    execution_block_hash::compute_execution_block_hash,
    fork_choice::{gloas_verify_data_column_sidecar, gloas_verify_data_column_sidecar_kzg_proofs},
    gloas_block_production::{
        GloasBidBlockInputs, GloasBlockInputs, GloasPayloadInputs, GloasProduced, ProposalRequests,
        apply_parent_execution_payload, assemble_gloas_block, assemble_gloas_block_on_bid,
        bid_is_includable, gloas_data_column_sidecars, pack_gloas_attestations,
        pack_payload_attestations, parse_gloas_execution_requests,
    },
    gossip::execution_payload_bid::is_gas_limit_target_compatible,
    helpers::{accessors::get_domain, misc::compute_signing_root, pq::is_valid_vrf_proof},
    observation::PackingObservation,
    payload_attestation_pool::SharedPayloadAttestationPool,
    pq_block_production::{
        PqBidBlockInputs, PqBlockInputs, assemble_pq_block, assemble_pq_block_on_bid,
        choose_pq_attester_slashings, choose_pq_proposer_slashings,
        compute_block_attestations_observed,
    },
    stf::{
        ExecutionEngine,
        block::{BlockProcessingOptions, RandaoVerification},
        gloas::{
            envelope_execution_requests_list, verify_execution_payload_envelope,
            verify_execution_payload_envelope_signature,
        },
    },
    sync_committee_pool::SharedSyncCommitteePool,
};
use ethlambda_storage::{
    ActiveBalanceCache, CommitteeCache, PubkeyIndexCache, Store, pools::VerifiedVote,
};
use ethlambda_telemetry::pq_events::{
    Reference, Stamp,
    link::{self, DutyRevision},
    orbit,
    publication::Role,
};
use ethlambda_types::{
    beacon::{
        config::Config,
        constants,
        containers::{
            self, BeaconState, DataColumnSidecar, ProposedBlock, SignedExecutionPayloadBid,
            SignedExecutionPayloadEnvelope, SignedProposerPreferences, altair::SyncAggregate,
            deneb::Blob, gloas, heze, pq,
        },
        fork::ForkName,
        primitives::{
            BlsSignature, Bytes32, ExecutionAddress, ExecutionBlockHash, HashTreeRoot as _,
            KzgProof, Slot,
        },
        signing::compute_epoch_at_slot,
    },
    primitives::H256,
};
use libssz::{SszDecode as _, SszEncode as _};
use libssz_derive::{SszDecode, SszEncode};
use serde::Deserialize;
use tracing::{debug, info, warn};

use crate::beacon::publication::{import_status, proposer_equivocates};
use crate::beacon::{
    ApiError, BodyEncoding,
    admission::RpcAdmission,
    bid_selection::{LocalCandidate, PayloadChoice, bid_total_gwei, choose_payload, wei_u128},
    builder_config::{BuilderConfig, decode_builder_config, usable_entries},
    emit_accepted,
    graffiti::{self, OwnVersion},
    proposal::{
        Blobs, CellKzgProofs, PAYLOAD_BUILD_WINDOW, decimal, operation_candidates, prepared_build,
        randao_verification, refuse_future_slot, require_gloas_slot,
    },
    ptc::require_gloas_or_absent,
    validator::head,
};
use crate::shared::content::{Encoding, with_consensus_version};
// The node's custody set as the Beacon API's handles carry it, renamed so it
// cannot be confused with the engine's bitfield of the same name.
use crate::CustodyColumns as NodeCustodyColumns;

/// How long `publishExecutionPayloadEnvelope` waits for a block this node has
/// not imported yet.
///
/// A validator client publishes the envelope right after `publishBlockV2`
/// returns, and that returns once the block is handed to the network actor, not
/// once the chain actor has imported it, so the envelope routinely arrives
/// first.
const BLOCK_WAIT: Duration = Duration::from_secs(4);
const BLOCK_POLL_INTERVAL: Duration = Duration::from_millis(50);
/// How long loading a block the wait found (its decode and its post-state)
/// may queue and run for, at least, however close to [`BLOCK_WAIT`]'s end the
/// block was found: a block found by the wait's last look still gets this long
/// to load rather than being refused because the wait's own deadline has
/// passed. The whole wait is bounded by `BLOCK_WAIT + BLOCK_LOAD_GRACE`.
const BLOCK_LOAD_GRACE: Duration = Duration::from_secs(2);

/// The most productions [`PayloadCache`] holds at once. A validator client
/// asks once per proposal, so the current and previous slot need two; the
/// rest is room for retries and for several validator clients on one node.
const MAX_CACHED_PAYLOADS: usize = 16;

/// The most bytes [`PayloadCache`] holds at once, counting each entry's
/// envelope (its SSZ size), blobs and cell proofs. One production is at most
/// tens of MiB (see `MAX_PUBLISH_BODY_BYTES`), so this keeps several.
const MAX_CACHED_PAYLOAD_BYTES: usize = 128 * 1024 * 1024;

/// What `produceBlockV4` built for one block, kept for the envelope endpoints.
#[derive(Debug, Clone)]
struct CachedPayload {
    envelope: containers::ExecutionPayloadEnvelope,
    blobs: Vec<Vec<u8>>,
    cell_proofs: Vec<KzgProof>,
}

impl CachedPayload {
    /// The bytes this entry holds, as the cache counts them against
    /// [`MAX_CACHED_PAYLOAD_BYTES`].
    fn size(&self) -> usize {
        let blobs: usize = self.blobs.iter().map(Vec::len).sum();
        let proofs = self.cell_proofs.len() * std::mem::size_of::<KzgProof>();
        self.envelope.encoded_len() + blobs + proofs
    }
}

/// One held production, with the bytes it is counted for.
#[derive(Debug)]
struct CacheEntry {
    size: usize,
    /// Whether the production's RANDAO reveal was verified against the
    /// proposer's key, rather than skipped (`skip_randao_verification`). A
    /// verified entry is evicted only to make room for another verified one.
    verified: bool,
    /// When the entry was held, among every entry the cache ever held: the
    /// order evictions take the oldest first in, which the `(slot, root)` key
    /// does not give.
    seq: u64,
    payload: Arc<CachedPayload>,
}

#[derive(Debug, Default)]
struct CacheEntries {
    by_key: BTreeMap<(Slot, H256), CacheEntry>,
    bytes: usize,
    /// The `seq` the next held entry gets.
    next_seq: u64,
    /// The highest slot a production was held for. Only it and the slot
    /// before it are live, so at most two slots share the cache.
    highest_slot: Slot,
}

impl CacheEntries {
    fn remove(&mut self, key: &(Slot, H256)) {
        if let Some(entry) = self.by_key.remove(key) {
            self.bytes -= entry.size;
        }
    }

    /// The keys of the entries other than `key` whose verification is
    /// `verified`, oldest first: earlier slots before later ones, and within a
    /// slot in the order they were held.
    fn eviction_order(&self, key: &(Slot, H256), verified: bool) -> Vec<(Slot, H256)> {
        let mut candidates: Vec<(Slot, u64, (Slot, H256))> = self
            .by_key
            .iter()
            .filter(|(held, entry)| *held != key && entry.verified == verified)
            .map(|(held, entry)| (held.0, entry.seq, *held))
            .collect();
        candidates.sort_unstable();
        candidates.into_iter().map(|(_, _, held)| held).collect()
    }
}

/// The current and previous slots' productions, by `(slot, block root)`,
/// bounded by [`MAX_CACHED_PAYLOADS`] entries and [`MAX_CACHED_PAYLOAD_BYTES`]
/// bytes. `skip_randao_verification` productions rotate oldest first among
/// themselves and never evict or downgrade a verified one; a verified one
/// evicts unverified ones first, then the oldest verified ones. A production
/// the cache cannot hold is simply not held: block production never fails
/// for want of room. Entries are shared: reading one copies no blob.
///
/// One cache serves the production, envelope and block publication routes
/// alike ([`super::routes`]), and keeps the record of what this node built
/// ([`BuiltBlocks`]) beside the productions.
#[derive(Debug, Clone, Default)]
pub(crate) struct PayloadCache {
    entries: Arc<Mutex<CacheEntries>>,
    built: BuiltBlocks,
}

/// The most blocks [`BuiltBlocks`] remembers. A production costs a caller
/// nothing with `skip_randao_verification`, so the record is bounded like the
/// cache; past it, the earliest are forgotten, and a publication of one is
/// then reported as an API caller's.
const MAX_BUILT_BLOCKS: usize = 64;

/// The blocks this node built for the current and previous slot, by `(slot,
/// block root)`, each with the block hash of its own payload when it was
/// built on one (none on a builder's bid). Kept only while the `cl` profile
/// measures, for its publications: one of these blocks, or the envelope of
/// its own payload, is published as this node's own ([`Role::built_for`]),
/// anything else as an API submission of unknown provenance.
#[derive(Debug, Clone, Default)]
pub(crate) struct BuiltBlocks(Arc<Mutex<BuiltRoots>>);

/// Each built block's `(slot, root)`, with its own payload's block hash.
type BuiltRoots = BTreeMap<(Slot, H256), Option<H256>>;

impl BuiltBlocks {
    /// Note a block this node built, unless the `cl` profile is off: only
    /// then is its root computed.
    fn note(&self, slot: Slot, block_root: impl FnOnce() -> H256, payload_hash: Option<H256>) {
        if ethlambda_telemetry::pq_events::cl::is_enabled() {
            self.record(slot, block_root(), payload_hash);
        }
    }

    fn record(&self, slot: Slot, block_root: H256, payload_hash: Option<H256>) {
        let mut built = self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let highest = built
            .last_key_value()
            .map_or(slot, |((held, _), _)| slot.max(*held));
        let keep_from = highest.saturating_sub(1);
        if slot < keep_from {
            return;
        }
        built.insert((slot, block_root), payload_hash);
        built.retain(|(held, _), _| *held >= keep_from);
        while built.len() > MAX_BUILT_BLOCKS {
            built.pop_first();
        }
    }

    fn held(&self, slot: Slot, block_root: H256) -> Option<Option<H256>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(slot, block_root))
            .copied()
    }

    /// The publication role of the block `(slot, block_root)`: originator for
    /// one this node built, naming its proposer's duty, else an API
    /// submission.
    pub(crate) fn block_role(&self, slot: Slot, block_root: H256, proposer_index: u64) -> Role {
        match self.held(slot, block_root) {
            Some(_) => Role::built_for(slot, proposer_index),
            None => Role::ApiSubmission,
        }
    }

    /// The publication role of an envelope revealing `block_hash` for the
    /// block `(slot, block_root)`: originator when it reveals the payload
    /// this node built that block on, else an API submission.
    fn envelope_role(
        &self,
        slot: Slot,
        block_root: H256,
        block_hash: H256,
        proposer_index: u64,
    ) -> Role {
        match self.held(slot, block_root) {
            Some(Some(own)) if own == block_hash => Role::built_for(slot, proposer_index),
            _ => Role::ApiSubmission,
        }
    }
}

impl PayloadCache {
    /// Hold `payload` for `(slot, block_root)`, replacing what was held for
    /// that pair, and say whether it is held. `verified` says whether the
    /// production's RANDAO reveal was verified against the proposer's key.
    ///
    /// Only the highest slot held and the one before it are live: a slot
    /// older than both is not held and leaves the cache as it was, and a newer
    /// one drops every slot before the one preceding it. A production larger
    /// than [`MAX_CACHED_PAYLOAD_BYTES`] on its own is not held either, and
    /// evicts nothing.
    ///
    /// When holding it would pass [`MAX_CACHED_PAYLOADS`] or
    /// [`MAX_CACHED_PAYLOAD_BYTES`], the oldest unverified productions are
    /// evicted first, earlier slot first and then in the order they were held.
    /// An unverified production evicts nothing else: unverified requests cost
    /// nothing to make, so they may only displace each other, and when that
    /// does not make room it is not held and nothing is evicted. A verified
    /// one goes on to evict the oldest verified productions, in the same
    /// order, so it is always held. The evictions are planned in full before
    /// any is made.
    ///
    /// Replacing a pair never downgrades it: a verified entry stays verified
    /// whatever the replacement was. The room it makes is still the request's
    /// own: an unverified replacement evicts no verified production either,
    /// and when it would have to, it is not held and the entry stays as it
    /// was.
    fn insert(
        &self,
        slot: Slot,
        block_root: H256,
        payload: Arc<CachedPayload>,
        verified: bool,
    ) -> bool {
        let mut cache = self
            .entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let highest_slot = cache.highest_slot.max(slot);
        let keep_from = highest_slot.saturating_sub(1);
        // Holding it would make a third live slot.
        if slot < keep_from {
            return false;
        }
        cache.highest_slot = highest_slot;
        let stale: Vec<(Slot, H256)> = cache
            .by_key
            .keys()
            .filter(|(held_slot, _)| *held_slot < keep_from)
            .copied()
            .collect();
        for stale in &stale {
            cache.remove(stale);
        }

        let size = payload.size();
        if size > MAX_CACHED_PAYLOAD_BYTES {
            // No eviction could make room for it, so none is made.
            return false;
        }
        let key = (slot, block_root);
        let replaced = cache.by_key.get(&key);
        let stays_verified = verified || replaced.is_some_and(|entry| entry.verified);
        // A replacement takes the room of the entry it replaces.
        let (replaced_entries, replaced_bytes) = replaced.map_or((0, 0), |entry| (1, entry.size));
        let mut entries = cache.by_key.len() - replaced_entries + 1;
        let mut bytes = cache.bytes - replaced_bytes + size;

        // The evictions are planned in full before any is made, so a
        // production left without room leaves the cache as it was.
        let fits = |entries: usize, bytes: usize| {
            entries <= MAX_CACHED_PAYLOADS && bytes <= MAX_CACHED_PAYLOAD_BYTES
        };
        let mut evictions = Vec::new();
        if !fits(entries, bytes) {
            let mut candidates = cache.eviction_order(&key, false);
            if verified {
                candidates.extend(cache.eviction_order(&key, true));
            }
            for candidate in candidates {
                if fits(entries, bytes) {
                    break;
                }
                let Some(entry) = cache.by_key.get(&candidate) else {
                    continue;
                };
                entries -= 1;
                bytes -= entry.size;
                evictions.push(candidate);
            }
            if !fits(entries, bytes) {
                return false;
            }
        }
        for evicted in &evictions {
            cache.remove(evicted);
        }
        cache.remove(&key);
        let seq = cache.next_seq;
        cache.next_seq = seq.wrapping_add(1);
        cache.bytes += size;
        cache.by_key.insert(
            key,
            CacheEntry {
                size,
                verified: stays_verified,
                seq,
                payload,
            },
        );
        true
    }

    /// What this node built, read by the publication routes.
    pub(crate) fn built(&self) -> &BuiltBlocks {
        &self.built
    }

    fn get(&self, slot: Slot, block_root: H256) -> Option<Arc<CachedPayload>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .by_key
            .get(&(slot, block_root))
            .map(|entry| entry.payload.clone())
    }
}

/// Gloas's `BlockContents`, the Beacon API's envelope for a self-built block
/// with its payload: not a consensus container, so it lives with the API.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct GloasBlockContents {
    pub(crate) block: gloas::BeaconBlock,
    pub(crate) execution_payload_envelope: gloas::ExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// Heze's `BlockContents`: gloas's, with heze's block and envelope.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct HezeBlockContents {
    pub(crate) block: heze::BeaconBlock,
    pub(crate) execution_payload_envelope: heze::ExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// PQ's `BlockContents`: gloas's, with PQ's block and envelope.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct PqBlockContents {
    pub(crate) block: pq::BeaconBlock,
    pub(crate) execution_payload_envelope: pq::ExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// `BlockContents` of the fork a block was produced for.
#[derive(Debug, Clone, PartialEq, serde::Serialize)]
#[serde(untagged)]
pub(crate) enum BlockContents {
    Gloas(GloasBlockContents),
    Heze(HezeBlockContents),
    Pq(Box<PqBlockContents>),
}

impl BlockContents {
    /// `None` when the block and the envelope are different forks'
    /// containers, which production never pairs.
    fn new(
        block: ProposedBlock,
        envelope: containers::ExecutionPayloadEnvelope,
        kzg_proofs: CellKzgProofs,
        blobs: Blobs,
    ) -> Option<Self> {
        match (block, envelope) {
            (
                ProposedBlock::Gloas(block),
                containers::ExecutionPayloadEnvelope::Gloas(execution_payload_envelope),
            ) => Some(Self::Gloas(GloasBlockContents {
                block,
                execution_payload_envelope,
                kzg_proofs,
                blobs,
            })),
            (
                ProposedBlock::Heze(block),
                containers::ExecutionPayloadEnvelope::Heze(execution_payload_envelope),
            ) => Some(Self::Heze(HezeBlockContents {
                block,
                execution_payload_envelope,
                kzg_proofs,
                blobs,
            })),
            (
                ProposedBlock::Pq(block),
                containers::ExecutionPayloadEnvelope::Pq(execution_payload_envelope),
            ) => Some(Self::Pq(Box::new(PqBlockContents {
                block: *block,
                execution_payload_envelope,
                kzg_proofs,
                blobs,
            }))),
            _ => None,
        }
    }

    fn to_ssz(&self) -> Vec<u8> {
        match self {
            Self::Gloas(contents) => contents.to_ssz(),
            Self::Heze(contents) => contents.to_ssz(),
            Self::Pq(contents) => contents.to_ssz(),
        }
    }
}

/// Gloas's `SignedExecutionPayloadEnvelopeContents`, what the stateless form of
/// `publishExecutionPayloadEnvelope` receives.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct GloasSignedEnvelopeContents {
    pub(crate) signed_execution_payload_envelope: gloas::SignedExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// Heze's `SignedExecutionPayloadEnvelopeContents`.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct HezeSignedEnvelopeContents {
    pub(crate) signed_execution_payload_envelope: heze::SignedExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

/// PQ's `SignedExecutionPayloadEnvelopeContents`.
#[derive(Debug, Clone, PartialEq, SszEncode, SszDecode, serde::Serialize, serde::Deserialize)]
pub(crate) struct PqSignedEnvelopeContents {
    pub(crate) signed_execution_payload_envelope: pq::SignedExecutionPayloadEnvelope,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::seq")]
    pub(crate) kzg_proofs: CellKzgProofs,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::ssz_hex_seq")]
    pub(crate) blobs: Blobs,
}

#[cfg(test)]
pub(crate) fn routes() -> Router<Store> {
    routes_sharing(PayloadCache::default())
}

/// The routes, on the payload cache `cache` that the block publication route
/// shares ([`super::proposal::routes_sharing`]).
pub(crate) fn routes_sharing(cache: PayloadCache) -> Router<Store> {
    Router::new()
        .route("/eth/v4/validator/blocks/{slot}", post(post_produce_block))
        .route("/eth/v3/validator/blocks/{slot}", get(get_produce_block_v3))
        .route(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
            get(get_envelope),
        )
        .route(
            "/eth/v1/beacon/execution_payload_envelopes",
            post(post_envelope).layer(DefaultBodyLimit::max(super::MAX_PUBLISH_BODY_BYTES)),
        )
        .layer(Extension(cache))
}

fn consensus_version(headers: &HeaderMap) -> Option<ForkName> {
    headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse)
}

#[derive(Debug, Deserialize)]
struct ProduceQuery {
    /// Read as the slot's fork's reveal ([`RandaoReveal::parse`]).
    randao_reveal: String,
    #[serde(default)]
    graffiti: Option<Bytes32>,
    include_payload: bool,
    /// A flag with no value, validated by [`randao_verification`] rather than
    /// parsed here, so a bad value gets its own message and not the generic
    /// query rejection.
    #[serde(default)]
    skip_randao_verification: Option<String>,
}

/// The handles block production reads, as the router supplies them.
struct ProduceHandles {
    engine: Option<EngineClient>,
    ptc_pool: SharedPayloadAttestationPool,
    market: SharedBuilderMarket,
    sync_pool: SharedSyncCommitteePool,
    fee_recipients: FeeRecipients,
    custody: NodeCustodyColumns,
    cache: PayloadCache,
    own_version: Arc<ClientVersionV1>,
    sync_status: SyncStatusController,
    ahead: Option<PreparedPayloads>,
    admission: RpcAdmission,
}

/// `POST /eth/v4/validator/blocks/{slot}`.
#[allow(clippy::too_many_arguments)]
async fn post_produce_block(
    Path(slot): Path<String>,
    query: Result<Query<ProduceQuery>, QueryRejection>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(ptc_pool): Extension<SharedPayloadAttestationPool>,
    Extension(market): Extension<SharedBuilderMarket>,
    Extension(sync_pool): Extension<SharedSyncCommitteePool>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    Extension(custody): Extension<NodeCustodyColumns>,
    Extension(cache): Extension<PayloadCache>,
    Extension(OwnVersion(own_version)): Extension<OwnVersion>,
    Extension(sync_status): Extension<SyncStatusController>,
    ahead: Option<Extension<PreparedPayloads>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    // Before anything is produced: an `Accept` refusing both encodings can be
    // answered no other way, and producing first would waste a build.
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    let Ok(Query(query)) = query else {
        return ApiError::BadRequest(
            "randao_reveal and include_payload are required, graffiti is a 32-byte hex string",
        )
        .into_response();
    };
    // Optional, since a caller may leave it out; given, it must name gloas,
    // heze or PQ, and a value that names no fork at all is refused too. Which
    // of them is checked against the slot's fork below.
    if let Err(err) = require_gloas_or_absent(&headers) {
        return err.into_response();
    }
    let handles = ProduceHandles {
        engine,
        ptc_pool,
        market,
        sync_pool,
        fee_recipients,
        custody,
        cache,
        own_version,
        sync_status,
        ahead: ahead.map(|Extension(ahead)| ahead),
        admission: RpcAdmission::of(admission),
    };
    produce_block_response(
        &store,
        &handles,
        slot,
        query,
        || decode_builder_config(&headers, &body),
        &headers,
        encoding,
        None,
    )
    .await
}

/// `GET /eth/v3/validator/blocks/{slot}` (`produceBlockV3`). A PQ slot is
/// built here, as `produceBlockV4` with `include_payload` set: PQ has no
/// blinded blocks, so the block always comes with its payload, and the
/// response says it is not blinded. The query's `builder_boost_factor` weighs
/// p2p bids as `produceBlockV4`'s builder config would. Every other slot goes
/// to the fulu producer in `proposal.rs`, which serves fulu only.
#[allow(clippy::too_many_arguments)]
async fn get_produce_block_v3(
    Path(slot_text): Path<String>,
    uri: axum::http::Uri,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(ptc_pool): Extension<SharedPayloadAttestationPool>,
    Extension(market): Extension<SharedBuilderMarket>,
    Extension(sync_pool): Extension<SharedSyncCommitteePool>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    Extension(custody): Extension<NodeCustodyColumns>,
    Extension(cache): Extension<PayloadCache>,
    Extension(own_version): Extension<OwnVersion>,
    Extension(sync_status): Extension<SyncStatusController>,
    builder: Option<Extension<Arc<crate::beacon::builder_flow::Builder>>>,
    ahead: Option<Extension<PreparedPayloads>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let pq_slot = slot_text
        .parse::<Slot>()
        .ok()
        .filter(|&slot| store.config().fork_at_epoch(compute_epoch_at_slot(slot)) == ForkName::Pq);
    let Some(slot) = pq_slot else {
        let query = match Query::try_from_uri(&uri) {
            Ok(query) => query,
            Err(rejection) => return rejection.into_response(),
        };
        return crate::beacon::proposal::get_block(
            Path(slot_text),
            query,
            State(store),
            Extension(engine),
            Extension(sync_pool),
            Extension(fee_recipients),
            Extension(own_version),
            Extension(sync_status),
            builder,
            ahead,
            admission,
            headers,
        )
        .await;
    };
    // Before anything is produced: an `Accept` refusing both encodings can be
    // answered no other way, and producing first would waste a build.
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };

    #[derive(Debug, Deserialize)]
    struct V3Query {
        randao_reveal: String,
        #[serde(default)]
        graffiti: Option<H256>,
        #[serde(default)]
        skip_randao_verification: Option<String>,
        #[serde(default)]
        builder_boost_factor: Option<u64>,
    }
    let Ok(Query(query)) = Query::<V3Query>::try_from_uri(&uri) else {
        return ApiError::BadRequest("randao_reveal is required, graffiti is a 32-byte hex string")
            .into_response();
    };
    let OwnVersion(own_version) = own_version;
    let handles = ProduceHandles {
        engine,
        ptc_pool,
        market,
        sync_pool,
        fee_recipients,
        custody,
        cache,
        own_version,
        sync_status,
        ahead: ahead.map(|Extension(ahead)| ahead),
        admission: RpcAdmission::of(admission),
    };
    let builder_boost_factor = query.builder_boost_factor.unwrap_or(100);
    let request = ProduceQuery {
        randao_reveal: query.randao_reveal,
        graffiti: query.graffiti,
        include_payload: true,
        skip_randao_verification: query.skip_randao_verification,
    };
    produce_block_response(
        &store,
        &handles,
        slot,
        request,
        || {
            Ok(BuilderConfig {
                min_bid: 0,
                builder_boost_factor,
                builders: Default::default(),
            })
        },
        &headers,
        encoding,
        Some(false),
    )
    .await
}

/// Both production endpoints past their own parameters: the slot and the
/// reveal checked, then the block built and rendered. `builder_config` is
/// read where `produceBlockV4` always read its body, after the reveal.
#[allow(clippy::too_many_arguments)]
async fn produce_block_response(
    store: &Store,
    handles: &ProduceHandles,
    slot: Slot,
    query: ProduceQuery,
    builder_config: impl FnOnce() -> Result<BuilderConfig, ApiError>,
    headers: &HeaderMap,
    encoding: Encoding,
    blinded: Option<bool>,
) -> Response {
    // Ahead of the engine check: a slot this node cannot build is a 400 on any
    // node, not a 503 on one with no execution client.
    if let Err(err) = require_gloas_slot(
        &store.config(),
        slot,
        "this endpoint serves gloas, heze and pq slots only",
    )
    .and_then(|()| refuse_future_slot(&store.config(), slot))
    {
        return err.into_response();
    }
    // The block is the slot's fork's; a header naming another fork asks for a
    // container this slot does not have.
    let slot_fork = store.config().fork_at_epoch(compute_epoch_at_slot(slot));
    if consensus_version(headers).is_some_and(|fork| fork != slot_fork) {
        return ApiError::BadRequest("Eth-Consensus-Version must be the slot's fork")
            .into_response();
    }
    // Ahead of the engine check, like the slot check above: a bad reveal or
    // flag is the caller's mistake, a 400 on any node. The reveal is the
    // slot's fork's, so it is read once the slot is known to be served.
    let (randao_reveal, randao) = match RandaoReveal::parse(slot_fork, &query.randao_reveal)
        .and_then(|reveal| {
            let randao = reveal.verification(query.skip_randao_verification.as_deref())?;
            Ok((reveal, randao))
        }) {
        Ok(parsed) => parsed,
        Err(err) => return err.into_response(),
    };
    let builder_config = match builder_config() {
        Ok(config) => config,
        Err(err) => return err.into_response(),
    };
    let builders = usable_entries(&builder_config, slot);
    if builders > 0 {
        debug!(%slot, builders, "Not consulting the builder entries of the block production request");
    }
    // Before the head is read, as `produceBlockV3` does.
    if handles.sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    // Without an execution client a block can only be built on a bid, so a node
    // holding none for the slot has nothing to offer.
    if handles.engine.is_none() && !handles.market.has_bids_for_slot(slot) {
        return ApiError::ServiceUnavailable(
            "no execution client configured to build a payload with",
        )
        .into_response();
    }

    let graffiti = query.graffiti.unwrap_or(Bytes32::ZERO);
    // The Orbit profile's construction attempt starts here, before the head
    // is read and advanced. Each step notes what it establishes as it does,
    // from whichever task runs it, so a later failure, or a caller that gives
    // up on the request, loses none of it.
    let mut attempt = (slot_fork == ForkName::Pq)
        .then(|| orbit::ProposalAttempt::start(slot))
        .flatten();
    // A measuring validator client names the duty revision it asks for (an
    // ethlambda-private header): the attempt's record names it back, and the
    // answer names the attempt, so the two processes' records join.
    let serves = headers
        .get(link::DUTY_HEADER)
        .and_then(|value| value.to_str().ok())
        .and_then(DutyRevision::parse);
    let name_attempt = serves.is_some();
    if let (Some(attempt), Some(duty)) = (attempt.as_mut(), serves) {
        attempt.serves(duty);
    }
    let construction = attempt.as_ref().map(orbit::ProposalAttempt::construction);
    let attempt: SharedAttempt = Arc::new(Mutex::new(attempt));
    let answer = AnswerPlan {
        encoding,
        include_payload: query.include_payload,
        verified: matches!(randao, RandaoVerification::Verify),
        cache: handles.cache.clone(),
        slot,
        blinded,
        attempt: attempt.clone(),
    };
    let produced = produce(
        store,
        &handles.admission,
        handles.engine.as_ref(),
        &handles.market,
        &builder_config,
        &handles.ptc_pool,
        &handles.sync_pool,
        &handles.fee_recipients,
        &handles.custody,
        handles.ahead.as_ref(),
        &handles.own_version,
        slot,
        randao_reveal,
        randao,
        graffiti,
        construction,
        answer,
    )
    .await;
    let Answer {
        body,
        included,
        payload_value,
        fork,
        named,
    } = match produced {
        Ok(answer) => answer,
        Err(err) => {
            // Unless the answer closed it as built, before a later step
            // failed.
            let open = attempt
                .lock()
                .expect("proposal attempt lock poisoned")
                .take();
            if let Some(attempt) = open {
                attempt.finish(orbit::AttemptEnd::FailedConstruction);
            }
            return err.into_response();
        }
    };
    let content_type = match encoding {
        Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
        Encoding::Json => crate::JSON_CONTENT_TYPE,
    };
    let mut response = crate::beacon::body_response(body.into(), content_type);
    let response_headers = response.headers_mut();
    response_headers.insert(
        "eth-execution-payload-included",
        HeaderValue::from_static(if included { "true" } else { "false" }),
    );
    if let Ok(value) = HeaderValue::from_str(&payload_value) {
        response_headers.insert("eth-execution-payload-value", value);
    }
    // Not computed: nothing here reads it, and the bid comparison compares
    // execution payload values only.
    response_headers.insert("eth-consensus-block-value", HeaderValue::from_static("0"));
    if let Some(blinded) = blinded {
        response_headers.insert(
            "eth-execution-payload-blinded",
            HeaderValue::from_static(if blinded { "true" } else { "false" }),
        );
    }
    if let Some(attempt) = named.filter(|_| name_attempt)
        && let Ok(value) = HeaderValue::from_str(&link::attempt_header(&attempt))
    {
        response_headers.insert(link::ATTEMPT_HEADER, value);
    }
    with_consensus_version(response, fork)
}

/// What the packer's own observation says, as the construction reports it.
/// `slashings` are the attester slashings the block carries beside the votes.
fn measured_packing(
    observed: &PackingObservation,
    slashings: &[pq::AttesterSlashing],
) -> orbit::Packing {
    let slashing_signatures = slashings
        .iter()
        .map(|slashing| {
            slashing.attestation_1.signature.len() + slashing.attestation_2.signature.len()
        })
        .sum::<usize>();
    orbit::Packing {
        started: observed.started.map(Stamp::from),
        finished: observed.finished.map(Stamp::from),
        completed: observed.completed,
        eligible: observed.eligible.map(|eligible| orbit::Eligible {
            core: eligible.core,
            orbit: eligible.orbit,
            complete: eligible.complete,
        }),
        selected_core: observed.selected_core,
        selected_orbit: observed.selected_orbit,
        attester_slashing_selected: Some(slashing_signatures as u64),
        ordinary_limit: observed.ordinary_limit,
    }
}

/// The Orbit profile's construction attempt, shared by the request and the
/// blocking task that answers it: the answer closes it as built once the
/// candidate's root is known, the request as failed when production fails
/// before that, and one neither closes (the request abandoned) reports itself
/// cancelled when the last holder drops it.
type SharedAttempt = Arc<Mutex<Option<orbit::ProposalAttempt>>>;

/// Close `attempt` as built, with the candidate's root when the path computed
/// one (the bid path computes no unsigned block root). The attempt's
/// reference once its record is queued, for the answer to name.
fn attempt_built(attempt: &SharedAttempt, candidate_root: Option<H256>) -> Option<Reference> {
    let mut attempt = attempt
        .lock()
        .expect("proposal attempt lock poisoned")
        .take()?;
    if let Some(root) = candidate_root {
        attempt.set_candidate_root(root.0);
    }
    let reference = attempt.reference().clone();
    attempt
        .finish(orbit::AttemptEnd::Built)
        .then_some(reference)
}

/// How a production endpoint answers once the block is built: what it is
/// encoded as, whether the payload goes with it, and where a self-built
/// payload is kept for the envelope routes.
struct AnswerPlan {
    encoding: Encoding,
    include_payload: bool,
    /// Whether the reveal was verified, which decides what a cached
    /// production may displace (see `PayloadCache::insert`).
    verified: bool,
    cache: PayloadCache,
    slot: Slot,
    /// `Some` for `produceBlockV3`, which also says whether the block is
    /// blinded (never, here) in its own field and header.
    blinded: Option<bool>,
    attempt: SharedAttempt,
}

/// `produceBlockV4`'s body and the headers it sets.
struct Answer {
    body: Vec<u8>,
    included: bool,
    payload_value: String,
    /// The block's fork, gloas, heze or PQ, which the response is tagged with.
    fork: ForkName,
    /// The Orbit proposal attempt the answer closed as built, once its record
    /// is queued: named back to a measuring validator client.
    named: Option<Reference>,
}

/// The answer for `production`, encoded as `plan` says. A self-built
/// production is kept in the payload cache first. Blocking: the body can run
/// to megabytes of blobs.
fn answer(production: Production, plan: AnswerPlan) -> Result<Answer, ApiError> {
    match production {
        Production::Bid { block, bid } => {
            // Built on the builder's payload: no envelope of ours to name.
            plan.cache
                .built()
                .note(plan.slot, || block.block_root(), None);
            let named = attempt_built(&plan.attempt, None);
            let payload_value = bid_payload_value(&bid);
            let fork = block.fork();
            let body = match plan.encoding {
                Encoding::Ssz => block.to_ssz(),
                Encoding::Json => block_json(fork, &payload_value, false, plan.blinded, &block)?,
            };
            Ok(Answer {
                body,
                included: false,
                payload_value,
                fork,
                named,
            })
        }
        Production::Local(Produced {
            built,
            block,
            envelope,
            payload_value,
        }) => {
            let block_root = block.block_root();
            let named = attempt_built(&plan.attempt, Some(block_root));
            let fork = block.fork();
            let payload_hash = envelope.payload().block_hash;
            plan.cache
                .built()
                .note(plan.slot, || block_root, Some(payload_hash));
            let cached = Arc::new(CachedPayload {
                envelope,
                blobs: built.blobs_bundle.blobs,
                cell_proofs: built.blobs_bundle.proofs,
            });
            // An unverified production only displaces other unverified ones
            // (see `PayloadCache::insert`). One the cache cannot hold is still
            // served: the caller then has the envelope and blobs only if it
            // asked for them, and must send them back with the envelope.
            let slot = plan.slot;
            let verified = plan.verified;
            if !plan
                .cache
                .insert(slot, block_root, cached.clone(), verified)
            {
                warn!(
                    %slot,
                    verified,
                    include_payload = plan.include_payload,
                    "Payload cache has no room for this production; serving it uncached"
                );
            }
            let included = plan.include_payload;
            let body = if included {
                let (Ok(kzg_proofs), Ok(blobs)) = (
                    CellKzgProofs::try_from(cached.cell_proofs.clone()),
                    blobs_list(cached.blobs.clone()),
                ) else {
                    return Err(ApiError::Internal(
                        "the blobs bundle exceeds the block's bounds",
                    ));
                };
                let Some(contents) =
                    BlockContents::new(block, cached.envelope.clone(), kzg_proofs, blobs)
                else {
                    return Err(ApiError::Internal(
                        "the block and its envelope are not one fork's",
                    ));
                };
                match plan.encoding {
                    Encoding::Ssz => contents.to_ssz(),
                    Encoding::Json => {
                        block_json(fork, &payload_value, true, plan.blinded, &contents)?
                    }
                }
            } else {
                match plan.encoding {
                    Encoding::Ssz => block.to_ssz(),
                    Encoding::Json => {
                        block_json(fork, &payload_value, false, plan.blinded, &block)?
                    }
                }
            };
            Ok(Answer {
                body,
                included,
                payload_value,
                fork,
                named,
            })
        }
    }
}

/// A bid's total payment in Wei, the unit `Eth-Execution-Payload-Value` is in.
fn bid_payload_value(bid: &SignedExecutionPayloadBid) -> String {
    (u128::from(bid_total_gwei(bid.message())) * 1_000_000_000).to_string()
}

/// `produceBlockV4`'s JSON body, its fields in the order the `json!` value it
/// replaced wrote them (sorted by name).
#[derive(serde::Serialize)]
struct ProducedBlockJson<'a, T> {
    consensus_block_value: &'static str,
    data: &'a T,
    /// `produceBlockV3`'s alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    execution_payload_blinded: Option<bool>,
    execution_payload_included: bool,
    execution_payload_value: &'a str,
    version: &'static str,
}

/// `produceBlockV4`'s JSON body, written straight from the typed block,
/// without an intermediate `serde_json::Value` of the whole block and its
/// blobs.
fn block_json<T: serde::Serialize>(
    fork: ForkName,
    payload_value: &str,
    included: bool,
    blinded: Option<bool>,
    data: &T,
) -> Result<Vec<u8>, ApiError> {
    crate::beacon::to_json_bytes(&ProducedBlockJson {
        consensus_block_value: "0",
        data,
        execution_payload_blinded: blinded,
        execution_payload_included: included,
        execution_payload_value: payload_value,
        version: fork.as_str(),
    })
}

/// The block's RANDAO reveal as the slot's fork signs it: a BLS signature up
/// to heze, a leanVRF proof at PQ.
#[derive(Debug, Clone)]
pub(crate) enum RandaoReveal {
    Bls(BlsSignature),
    Vrf(Box<pq::VrfProof>),
}

impl RandaoReveal {
    /// `text` as `fork`'s reveal: the BLS signature's hex, or at PQ the hex of
    /// the leanVRF proof's SSZ encoding.
    fn parse(fork: ForkName, text: &str) -> Result<Self, ApiError> {
        if fork == ForkName::Pq {
            let proof = hex::decode(text.strip_prefix("0x").unwrap_or(text))
                .ok()
                .and_then(|bytes| pq::VrfProof::from_ssz_bytes(&bytes).ok())
                .ok_or(ApiError::BadRequest(
                    "randao_reveal is not a leanVRF proof: PQ's is the hex of its SSZ encoding",
                ))?;
            return Ok(Self::Vrf(Box::new(proof)));
        }
        serde_json::from_value(serde_json::Value::String(text.to_owned()))
            .map(Self::Bls)
            .map_err(|_| ApiError::BadRequest("randao_reveal is not a BLS signature"))
    }

    /// [`randao_verification`] for this reveal. A leanVRF proof can be left
    /// unchecked only when it is the all-zero proof, which verifies against
    /// no key, as BLS's point at infinity does.
    fn verification(&self, skip: Option<&str>) -> Result<RandaoVerification, ApiError> {
        match self {
            Self::Bls(signature) => randao_verification(skip, signature),
            Self::Vrf(proof) => match skip {
                None => Ok(RandaoVerification::Verify),
                Some("") if proof.iter().all(|node| *node == Default::default()) => {
                    Ok(RandaoVerification::Skip)
                }
                Some("") => Err(ApiError::BadRequest(
                    "randao_reveal must be the all-zero proof when skip_randao_verification is set",
                )),
                Some(_) => Err(ApiError::BadRequest(
                    "skip_randao_verification does not take a value",
                )),
            },
        }
    }
}

fn blobs_list(blobs: Vec<Vec<u8>>) -> Result<Blobs, ()> {
    let blobs = blobs
        .into_iter()
        .map(|blob| Blob::try_from(blob).map_err(|_| ()))
        .collect::<Result<Vec<_>, ()>>()?;
    Blobs::try_from(blobs).map_err(|_| ())
}

/// What `produceBlockV4` built for one block.
// Short-lived (one per request), so boxing the larger variant buys nothing.
#[allow(clippy::large_enum_variant)]
enum Production {
    /// A block on this node's own payload, with the envelope that reveals it.
    Local(Produced),
    /// A block committing to a builder's bid. The builder reveals the payload,
    /// so there is no envelope and nothing to cache.
    Bid {
        block: ProposedBlock,
        bid: SignedExecutionPayloadBid,
    },
}

/// A self-built block.
struct Produced {
    built: BuiltGloasPayload,
    block: ProposedBlock,
    envelope: containers::ExecutionPayloadEnvelope,
    payload_value: String,
}

/// This node's own payload for the slot, checked and ready to assemble.
struct LocalBuild {
    built: BuiltGloasPayload,
    execution_requests: ProposalRequests,
}

/// What the build needs from the chain, read and advanced off the runtime.
struct Prepared {
    state: BeaconState,
    inputs: GloasPayloadInputs,
    proposer: u64,
    head_root: H256,
    head_slot: Slot,
    /// The parent envelope's requests when building on its full payload and
    /// the parent is gloas or later; empty otherwise.
    parent_requests: ProposalRequests,
    /// The proposer's signed preferences for the slot, when this node holds
    /// them under the slot's dependent root.
    preferences: Option<SignedProposerPreferences>,
    /// What the chain says of the gas limit of the payload the build extends
    /// ([`verified_parent_payload_gas_limit`]).
    parent_payload_gas_limit: ParentPayloadGasLimit,
    /// What the block's state transition may leave unchecked: the reveal, when
    /// the caller set `skip_randao_verification`.
    options: BlockProcessingOptions<'static>,
    /// The store's shared pubkey table, which every state transition of the
    /// proposal resolves execution requests and the sync committee through
    /// (a fresh one would ingest the whole registry each time).
    pubkey_indices: Arc<PubkeyIndexCache>,
    /// The store's shared total-active-balance cache, which applying the
    /// parent payload's requests reads its churn limits through (a fresh one
    /// would walk the whole registry for a total block import already knows).
    active_balances: Arc<ActiveBalanceCache>,
}

/// The block for `slot`, encoded as `plan` says.
///
/// The CPU-heavy halves run on the blocking pool under the proposal gate
/// (`RpcAdmission::proposal_jobs`), so block production never queues behind
/// the registry reads and large bodies the other gates admit, nor behind a
/// flood of duty or `liveness` requests filling the duty gate: preparing the
/// proposal (the head state advanced to the slot), and then, once the
/// execution client's payload and the market's bids are in, everything else
/// in one task: the pools' candidates copied out under their locks and
/// aggregated after, the block assembled (packing checks every operation's
/// signature, and the state transition computes the state root), and the
/// answer encoded. No permit is held across the engine's build or the bids'
/// wait.
#[allow(clippy::too_many_arguments)]
async fn produce(
    store: &Store,
    admission: &RpcAdmission,
    engine: Option<&EngineClient>,
    market: &SharedBuilderMarket,
    builder_config: &BuilderConfig,
    ptc_pool: &SharedPayloadAttestationPool,
    sync_pool: &SharedSyncCommitteePool,
    fee_recipients: &FeeRecipients,
    custody: &NodeCustodyColumns,
    ahead: Option<&PreparedPayloads>,
    own_version: &ClientVersionV1,
    slot: Slot,
    randao_reveal: RandaoReveal,
    randao: RandaoVerification,
    graffiti: Bytes32,
    construction: Option<orbit::Construction>,
    plan: AnswerPlan,
) -> Result<Answer, ApiError> {
    let prepare_store = store.clone();
    let prepare_market = market.clone();
    let reveal_for_check = randao_reveal.clone();
    let prepare_construction = construction.clone();
    let prepared = admission
        .proposal_jobs
        .run_blocking(move || {
            prepare(
                &prepare_store,
                &prepare_market,
                slot,
                &reveal_for_check,
                randao,
                prepare_construction.as_ref(),
            )
        })
        .await??;
    // Read once for the slot: the local payload pays this recipient and every
    // bid is held to it, so a `prepare_beacon_proposer` call landing while the
    // engine builds cannot leave the two on different recipients.
    let fee_recipient = gloas_fee_recipient(
        fee_recipients,
        prepared.proposer,
        prepared.preferences.as_ref(),
    );

    // The local build first: bids keep arriving while the engine works, and
    // are read once it is done. The execution client's version is asked
    // alongside the build rather than before it, so a healthy execution client
    // costs the block nothing for its version and a silent one costs it at most
    // the version's own timeout.
    let (local, el_version) = tokio::join!(
        async {
            match engine {
                Some(engine) => Some(
                    build_local(
                        store,
                        engine,
                        fee_recipient,
                        custody,
                        &prepared,
                        ahead,
                        slot,
                    )
                    .await,
                ),
                None => None,
            }
        },
        async {
            match engine {
                Some(engine) => graffiti::execution_client_version(engine, own_version).await,
                None => None,
            }
        },
    );
    let graffiti = graffiti::with_client_versions(graffiti, el_version.as_ref(), own_version);
    let (local, local_error) = match local {
        Some(Ok(local)) => (Some(local), None),
        Some(Err(err)) => (None, Some(err)),
        None => (None, None),
    };
    let bids = candidate_bids(market, fee_recipient, &prepared);
    let candidate = local.as_ref().map(|local| LocalCandidate {
        value_wei: wei_u128(&local.built.block_value),
        should_override_builder: local.built.should_override_builder,
    });
    let choice = choose_payload(
        candidate.as_ref(),
        &bids,
        builder_config.min_bid,
        builder_config.builder_boost_factor,
    );

    let store = store.clone();
    let (ptc_pool, sync_pool) = (ptc_pool.clone(), sync_pool.clone());
    admission
        .proposal_jobs
        .run_blocking(move || {
            let body = body_candidates(
                &store,
                &ptc_pool,
                &sync_pool,
                &prepared,
                randao_reveal,
                construction,
            )?;
            let production = assemble_production(
                &store.config(),
                &prepared,
                choice,
                local,
                local_error,
                body,
                graffiti,
                slot,
            )?;
            answer(production, plan)
        })
        .await?
}

/// The block `choice` names, built from `candidates`: on the winning bid,
/// falling back to the local payload when that block fails to build, or on
/// the local payload. Blocking: packing and the block's state transition.
#[allow(clippy::too_many_arguments)]
fn assemble_production(
    config: &Config,
    prepared: &Prepared,
    choice: Option<PayloadChoice>,
    local: Option<LocalBuild>,
    local_error: Option<ApiError>,
    body: BodyCandidates,
    graffiti: Bytes32,
    slot: Slot,
) -> Result<Production, ApiError> {
    // Moved into the local block's assembly when no bid wins, cloned only
    // for a bid block that a failed bid may yet hand back to the local one.
    let mut body = Some(body);
    if let Some(PayloadChoice::Bid(bid)) = choice {
        let builder_index = bid.message().builder_index;
        let value_gwei = bid_total_gwei(bid.message());
        let for_bid = if local.is_some() {
            body.clone()
        } else {
            body.take()
        };
        // Isolated, as its own task used to be: a bid block that panics in
        // its assembly falls back to the local payload rather than taking
        // the local block down with it.
        let assembled = for_bid.and_then(|for_bid| {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                assemble_on_bid(config, prepared, bid.clone(), for_bid, graffiti)
            }))
            .ok()
        });
        match assembled {
            Some(Ok(block)) => {
                info!(
                    %slot,
                    builder_index,
                    value_gwei,
                    "Produced gloas block on a builder bid"
                );
                return Ok(Production::Bid { block, bid });
            }
            _ if local.is_some() => {
                warn!(%slot, builder_index, "The winning bid failed to build; using the local payload");
            }
            _ => {
                return Err(ApiError::ServiceUnavailable(
                    "the winning bid failed to build",
                ));
            }
        }
    }

    let Some(local) = local else {
        return Err(local_error.unwrap_or(ApiError::ServiceUnavailable(
            "no execution client and no viable builder bid for the slot",
        )));
    };
    let LocalBuild {
        built,
        execution_requests,
    } = local;
    let payload_value = decimal(&built.block_value);
    let body = body.ok_or(ApiError::Internal("the block's candidates were lost"))?;
    let GloasProduced { block, envelope } =
        assemble(config, prepared, &built, execution_requests, body, graffiti)?;
    info!(
        %slot,
        fork = block.fork().as_str(),
        proposer = block.proposer_index(),
        attestations = block.attestation_count(),
        payload_attestations = block.payload_attestation_count(),
        graffiti = %graffiti::display(&block.graffiti()),
        blobs = built.blobs_bundle.blobs.len(),
        "Produced gloas block"
    );
    Ok(Production::Local(Produced {
        built,
        block,
        envelope,
        payload_value,
    }))
}

/// The pooled bids this node could build on at the prepared slot: on the same
/// parent payload the local build extends, with its `prev_randao`, paying the
/// proposer's fee recipient, at a gas limit compatible with the proposer's
/// target, and packable into a block on the advanced state. Value descending.
///
/// gloas `validator.md` requires the fee recipient and the gas limit of every
/// external builder's bid, however the bid was obtained (consensus-specs
/// #5916); heze keeps the rule. Both are the proposer's signed preferences'
/// when this node holds them, else the ones the self-build uses:
/// `prepare_beacon_proposer`'s or `--fallback-fee-recipient`'s recipient, and
/// the parent bid's gas limit as the target. The recipient is
/// `fee_recipient`, [`gloas_fee_recipient`]'s answer read once for the whole
/// production, so it is the one the local build was asked to pay. With none
/// of those recipients known there is no recipient to hold a bid to (the zero
/// address the self-build falls back to is not the proposer's), so no bid is
/// taken. Nor is one while this node does not know the gas limit of the
/// payload the bids extend, which theirs steps from
/// ([`parent_payload_gas_limit`]).
///
/// Bids on the head's parent (a proposer reorg) are not considered.
fn candidate_bids(
    market: &SharedBuilderMarket,
    (fee_recipient, source): (ExecutionAddress, FeeRecipientSource),
    prepared: &Prepared,
) -> Vec<SignedExecutionPayloadBid> {
    let slot = prepared.state.slot();
    let Some(parent_gas_limit) = parent_payload_gas_limit(market, prepared) else {
        debug!(%slot, "The parent payload's gas limit is unknown; taking no bid");
        return Vec::new();
    };
    if source == FeeRecipientSource::Unknown {
        debug!(%slot, "The proposer's fee recipient is unknown; taking no bid");
        return Vec::new();
    }
    let target_gas_limit = prepared.inputs.target_gas_limit;
    // A PQ block commits to a bid signed with leanXMSS, an earlier one to a
    // BLS-signed bid; the market holds both around the fork.
    let pq_slot = prepared.state.fork_name() == ForkName::Pq;
    market
        .bids_for(slot, prepared.head_root, prepared.inputs.head_block_hash)
        .into_iter()
        .filter(|signed| {
            let bid = signed.message();
            signed.is_pq() == pq_slot
                && bid.prev_randao == prepared.inputs.prev_randao
                && bid.fee_recipient == fee_recipient
                && is_gas_limit_target_compatible(parent_gas_limit, bid.gas_limit, target_gas_limit)
                && bid_is_includable(&prepared.state, bid, &prepared.parent_requests)
        })
        .collect()
}

/// The gas limit of the execution payload the prepared build extends, the one
/// whose block hash is `inputs.head_block_hash`: the chain's
/// ([`verified_parent_payload_gas_limit`], read while preparing), else, only
/// when the chain does not hold that payload, the one the builder market
/// recorded from its envelope. Unknown when the walk for it reached
/// [`MAX_PARENT_PAYLOAD_WALK`] or failed to read a block or envelope: the
/// payload may still be on the chain, so a market entry does not stand in for
/// it.
///
/// The chain comes first because it is what this node verified: a builder
/// market entry is whatever envelope was last recorded under that hash.
fn parent_payload_gas_limit(market: &SharedBuilderMarket, prepared: &Prepared) -> Option<u64> {
    match prepared.parent_payload_gas_limit {
        ParentPayloadGasLimit::Verified(gas_limit) => Some(gas_limit),
        ParentPayloadGasLimit::Absent => market
            .known_payload(prepared.inputs.head_block_hash)
            .map(|known| known.gas_limit),
        ParentPayloadGasLimit::WalkLimitReached => None,
        ParentPayloadGasLimit::ReadError => None,
    }
}

/// The most blocks [`verified_parent_payload_gas_limit`] walks past, from the
/// head down, looking for the one that names the parent payload: two epochs of
/// blocks that each skipped their payload. Production waits on the walk, so it
/// is bounded; a chain that has missed more payloads than that in a row takes
/// no bid, and the local build goes ahead.
const MAX_PARENT_PAYLOAD_WALK: usize = 64;

/// What the head's chain says of the gas limit of the payload a build extends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParentPayloadGasLimit {
    /// The chain names the payload: its verified envelope's gas limit, its
    /// bid's, or a pre-gloas block's own payload's.
    Verified(u64),
    /// The chain does not hold the payload.
    Absent,
    /// The walk passed [`MAX_PARENT_PAYLOAD_WALK`] blocks without finding the
    /// payload or the end of the blocks built on it.
    WalkLimitReached,
    /// The store failed to read or decode a block or envelope on the walk.
    ReadError,
}

/// The gas limit of the execution payload whose block hash is `parent_hash`,
/// the one a build on `head_root`'s chain, advanced to `state`, extends, as
/// the chain names it. Blocking: it may read stored blocks and envelopes.
///
/// Gloas and heze alike: a heze state and block carry gloas's bid, and a heze
/// envelope gloas's payload, so the walk reads the gloas-family view of the
/// state, each block's bid and each envelope's payload, whichever fork's
/// container holds them.
///
/// First the advanced state's latest bid, when the build extends that bid's
/// own payload: the head's bid, whose payload's gas limit must be the bid's
/// (a head of either fork is built on full only once its envelope verified),
/// or, at the gloas fork, the bid the upgrade seeded from the last pre-gloas
/// payload's header. Only when the bid's block hash differs from its parent
/// block hash: with the two equal, the hash cannot say which branch the build
/// is on. `process_execution_payload_bid` refuses such a bid, so this only
/// guards a state it did not produce.
///
/// Else the head's chain, walked back from the head: a block with a bid (gloas
/// or heze) whose bid is for `parent_hash` and whose verified envelope this
/// node stores, or the first pre-gloas block, whose own payload it may be
/// (every payload before it is older still). The walk stops at a block with a
/// bid that neither is for `parent_hash` nor builds on it, since every block
/// between the payload and the head builds on it, and at a block the store
/// does not hold. Every such block builds on `parent_hash`, so the state
/// transition already keeps any of them from committing to it too; the
/// verified envelope is asked for anyway, so the answer is the gas limit of a
/// payload this node verified rather than of a bid. It walks past at most
/// [`MAX_PARENT_PAYLOAD_WALK`] blocks.
///
/// [`ParentPayloadGasLimit::Absent`] when the chain does not hold the payload:
/// below a checkpoint anchor, for an anchor or genesis block whose envelope is
/// not stored, or once the execution client found the payload invalid
/// (`Store::remove_verified_payload`). A block or envelope the store fails to
/// read or decode is an error, never an absence: the builder market's entry
/// stands in for an absent payload only, so `prepare` records the error as
/// [`ParentPayloadGasLimit::ReadError`], which takes no bid.
fn verified_parent_payload_gas_limit(
    store: &Store,
    state: &BeaconState,
    head_root: H256,
    parent_hash: ExecutionBlockHash,
) -> Result<ParentPayloadGasLimit, ethlambda_storage::Error> {
    if let Some(inner) = state.gloas_family() {
        let bid = inner.latest_execution_payload_bid;
        if bid.block_hash == parent_hash && bid.parent_block_hash != parent_hash {
            return Ok(ParentPayloadGasLimit::Verified(bid.gas_limit));
        }
    }
    let mut root = head_root;
    let mut walked_past = 0;
    loop {
        let Some(block) = store.get_signed_block(&root)? else {
            return Ok(ParentPayloadGasLimit::Absent);
        };
        let Some(bid) = block.execution_payload_bid() else {
            let named =
                pre_gloas_payload(&block).filter(|&(block_hash, _)| block_hash == parent_hash);
            return Ok(
                named.map_or(ParentPayloadGasLimit::Absent, |(_, gas_limit)| {
                    ParentPayloadGasLimit::Verified(gas_limit)
                }),
            );
        };
        if bid.block_hash == parent_hash {
            let verified = store
                .get_execution_payload_envelope(&root)?
                .filter(|envelope| envelope.payload().block_hash == parent_hash);
            if let Some(envelope) = verified {
                return Ok(ParentPayloadGasLimit::Verified(
                    envelope.payload().gas_limit,
                ));
            }
        } else if bid.parent_block_hash != parent_hash {
            return Ok(ParentPayloadGasLimit::Absent);
        }
        if walked_past == MAX_PARENT_PAYLOAD_WALK {
            return Ok(ParentPayloadGasLimit::WalkLimitReached);
        }
        walked_past += 1;
        root = block.parent_root();
    }
}

/// A pre-gloas block's own payload as `(block_hash, gas_limit)`; `None` for a
/// gloas or heze block, which carries a bid instead, and for one before
/// bellatrix.
fn pre_gloas_payload(block: &containers::SignedBeaconBlock) -> Option<(ExecutionBlockHash, u64)> {
    use containers::SignedBeaconBlock as Block;
    match block {
        Block::Bellatrix(block) => {
            let payload = &block.message.body.execution_payload;
            Some((payload.block_hash, payload.gas_limit))
        }
        Block::Capella(block) => {
            let payload = &block.message.body.execution_payload;
            Some((payload.block_hash, payload.gas_limit))
        }
        Block::Deneb(block) => {
            let payload = &block.message.body.execution_payload;
            Some((payload.block_hash, payload.gas_limit))
        }
        Block::Electra(block) | Block::Fulu(block) => {
            let payload = &block.message.body.execution_payload;
            Some((payload.block_hash, payload.gas_limit))
        }
        Block::Phase0(_)
        | Block::Altair(_)
        | Block::Gloas(_)
        | Block::Heze(_)
        | Block::Pq(_)
        | Block::Lean(_) => None,
    }
}

/// The chain-side half of production, shared with the `payload_attributes`
/// event ([`prepare_gloas_proposal`]), then the reveal's check. The parent and
/// the proposer are noted in `construction` as each is known: the proposer as
/// soon as the advanced state names it, before the payload inputs, so a
/// failure there or a bad reveal is a failure of a construction that had both.
///
/// A `503` on an optimistic head, before anything is built or any bid is
/// chosen: an optimistic node must not propose (`optimistic-sync.md`), and a
/// block on an external bid is still a block on that head. From gloas on the
/// head is the node fork choice picked
/// ([`crate::shared::optimistic::head_at_is_optimistic`]).
fn prepare(
    store: &Store,
    market: &SharedBuilderMarket,
    slot: Slot,
    randao_reveal: &RandaoReveal,
    randao: RandaoVerification,
    construction: Option<&orbit::Construction>,
) -> Result<Prepared, ApiError> {
    let (head_root, head_state) = head(store)?;
    if crate::shared::optimistic::head_at_is_optimistic(store, head_state.slot(), head_root) {
        return Err(ApiError::ServiceUnavailable(
            "the head's execution payload has not been validated yet",
        ));
    }
    if let Some(construction) = construction {
        construction.parent_chosen(head_root.0);
    }
    let proposer_known = |proposer| {
        if let Some(construction) = construction {
            construction.proposer_known(proposer);
        }
    };
    let proposal =
        prepare_gloas_proposal(store, market, head_root, &head_state, slot, proposer_known)
            .map_err(|err| match err {
                ProposalError::NotAfterHead => {
                    ApiError::BadRequest("slot is not after the head block")
                }
                ProposalError::ParentEnvelopeMissing => ApiError::ServiceUnavailable(
                    "the parent's payload envelope is not held to build on",
                ),
                ProposalError::Internal(message) => ApiError::Internal(message),
            })?;
    if randao == RandaoVerification::Verify {
        verify_randao_reveal(&proposal.state, proposal.proposer, randao_reveal)?;
    }
    let GloasProposal {
        state,
        inputs,
        proposer,
        head_root,
        head_slot,
        parent_requests,
        preferences,
        pubkey_indices,
    } = proposal;
    // A failed read costs the slot its external bids, not its block: the local
    // build needs nothing the walk reads.
    let parent_payload_gas_limit =
        verified_parent_payload_gas_limit(store, &state, head_root, inputs.head_block_hash)
            .unwrap_or_else(|err| {
                warn!(
                    %slot,
                    %err,
                    "Reading the head's chain for the parent payload failed; taking no external bid"
                );
                ParentPayloadGasLimit::ReadError
            });
    Ok(Prepared {
        state,
        inputs,
        proposer,
        head_root,
        head_slot,
        parent_requests,
        preferences,
        parent_payload_gas_limit,
        options: BlockProcessingOptions {
            randao,
            ..Default::default()
        },
        pubkey_indices,
        active_balances: store.active_balance_cache(),
    })
}

/// A reveal that does not verify would fail the block's own state transition
/// later with an opaque error; here it is the caller's mistake and says so.
/// A PQ state takes a leanVRF proof for its slot, an earlier one a BLS
/// signature over the epoch.
fn verify_randao_reveal(
    state: &BeaconState,
    proposer: u64,
    randao_reveal: &RandaoReveal,
) -> Result<(), ApiError> {
    let randao_reveal = match (state.fork_name(), randao_reveal) {
        (ForkName::Pq, RandaoReveal::Vrf(proof)) => {
            let valid = is_valid_vrf_proof(state, proposer, state.slot(), proof)
                .map_err(|_| ApiError::Internal("the proposer is not in the registry"))?;
            return if valid {
                Ok(())
            } else {
                Err(ApiError::BadRequest("invalid randao_reveal"))
            };
        }
        (ForkName::Pq, RandaoReveal::Bls(_)) | (_, RandaoReveal::Vrf(_)) => {
            return Err(ApiError::BadRequest(
                "randao_reveal is not the slot's fork's reveal",
            ));
        }
        (_, RandaoReveal::Bls(signature)) => *signature,
    };
    let epoch = compute_epoch_at_slot(state.slot());
    let domain = get_domain(state, constants::DOMAIN_RANDAO, Some(epoch));
    let signing_root = compute_signing_root(epoch.hash_tree_root(), domain);
    let pubkey = bls::IndexedPubkey {
        index: proposer,
        pubkey: state
            .validator(proposer)
            .map_err(|_| ApiError::Internal("the proposer is not in the registry"))?
            .pubkey,
    };
    if bls::verify(&pubkey, signing_root, &randao_reveal) {
        Ok(())
    } else {
        Err(ApiError::BadRequest("invalid randao_reveal"))
    }
}

/// Ask the execution client to build on the chosen parent payload for the
/// prepared slot, collect what it built and check it is consistent.
async fn build_local(
    store: &Store,
    engine: &EngineClient,
    fee_recipient: (ExecutionAddress, FeeRecipientSource),
    custody: &NodeCustodyColumns,
    prepared: &Prepared,
    ahead: Option<&PreparedPayloads>,
    slot: Slot,
) -> Result<LocalBuild, ApiError> {
    let built = build_payload(store, engine, fee_recipient, custody, prepared, ahead).await?;
    let bundle = &built.blobs_bundle;
    if bundle.commitments.len() != bundle.blobs.len()
        || bundle.proofs.len()
            != bundle.blobs.len() * ethlambda_types::beacon::preset::CELLS_PER_EXT_BLOB
    {
        warn!(%slot, "The execution client's blobs bundle is inconsistent");
        return Err(ApiError::ServiceUnavailable(
            "the execution client returned an inconsistent blobs bundle",
        ));
    }
    // Parsed as the slot's fork's requests: heze's list may carry the two
    // registration kinds, a gloas one must not.
    let execution_requests =
        parse_gloas_execution_requests(prepared.state.fork_name(), &built.execution_requests)
            .map_err(|_| ApiError::Internal("the execution client's request list is malformed"))?;
    Ok(LocalBuild {
        built,
        execution_requests,
    })
}

/// The self-built payload's fee recipient, as [`gloas_fee_recipient`] resolved
/// it, logged with where it came from: the proposer's signed preferences, else
/// `prepare_beacon_proposer`'s, else `--fallback-fee-recipient`, else the zero
/// address.
fn fee_recipient_for(
    proposer: u64,
    (recipient, source): (ExecutionAddress, FeeRecipientSource),
) -> ExecutionAddress {
    match source {
        FeeRecipientSource::Preferences => {
            debug!(
                proposer,
                "Using the signed proposer preferences' fee recipient"
            );
        }
        FeeRecipientSource::Prepared => {
            debug!(
                proposer,
                "Using the fee recipient from prepare_beacon_proposer"
            );
        }
        FeeRecipientSource::Fallback => {
            debug!(
                proposer,
                "No fee recipient for the proposer; using --fallback-fee-recipient"
            );
        }
        FeeRecipientSource::Unknown => {
            warn!(
                proposer,
                "No fee recipient for the proposer and no --fallback-fee-recipient; using the zero address"
            );
        }
    }
    recipient
}

/// The execution client's payload for the prepared slot, on the chosen parent
/// payload.
///
/// The chain actor starts the build a third of a slot ahead, and again when
/// its inputs change ([`PreparedPayloads`]). When one of those builds has
/// exactly these attributes it is collected ([`prepared_build`]: at once, the
/// execution client having filled it since, unless it started less than
/// [`PAYLOAD_BUILD_WINDOW`] ago). Otherwise the build starts here and is
/// collected after [`PAYLOAD_BUILD_WINDOW`], as on fulu.
async fn build_payload(
    store: &Store,
    engine: &EngineClient,
    fee_recipient: (ExecutionAddress, FeeRecipientSource),
    custody: &NodeCustodyColumns,
    prepared: &Prepared,
    ahead: Option<&PreparedPayloads>,
) -> Result<BuiltGloasPayload, ApiError> {
    let fee_recipient = fee_recipient_for(prepared.proposer, fee_recipient);
    let forkchoice =
        building_forkchoice_state(store, prepared.head_root, prepared.inputs.head_block_hash);
    let attributes = payload_attributes_v4(&prepared.inputs, fee_recipient);
    let slot = prepared.inputs.slot_number;
    let key = BuildAttributes::V4(attributes.clone());
    if let Some(payload_id) = prepared_build(ahead, slot, forkchoice.head_block_hash, &key).await {
        match collect_build(engine, slot, payload_id).await {
            Ok(built) => {
                info!(%slot, "Collected the payload build started ahead of the slot");
                return Ok(built);
            }
            Err(err) => {
                warn!(%slot, %err, "Collecting the payload build started ahead failed; building now");
            }
        }
    }
    let custody_columns = CustodyColumns::from_indices(custody.0.iter().copied());
    let (status, payload_id) = engine
        .forkchoice_updated_v4_with_attributes(&forkchoice, &attributes, custody_columns)
        .await
        .map_err(|err| {
            warn!(%err, "forkchoiceUpdatedV4 with payload attributes failed");
            ApiError::ServiceUnavailable("the execution client did not start building")
        })?;
    let Some(payload_id) = payload_id else {
        warn!(status = ?status.status, "The execution client declined to build a payload");
        return Err(ApiError::ServiceUnavailable(
            "the execution client declined to build a payload",
        ));
    };
    tokio::time::sleep(PAYLOAD_BUILD_WINDOW).await;
    collect_build(engine, slot, payload_id)
        .await
        .map_err(|err| {
            warn!(%err, "getPayloadV6 failed");
            ApiError::ServiceUnavailable("the execution client did not return a payload")
        })
}

/// What [`collect_build`] does after a `getPayloadV6` for a build fails.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AfterFailedCollect {
    /// Ask for the same build once more.
    AskAgain,
    /// Give the build up: the caller starts a new one, or has no block.
    GiveUp,
}

/// Whether a failed `getPayloadV6` is worth asking again for the same build.
///
/// Only when no answer arrived whole: the connection was cut or reset, under
/// the body or before it ([`EngineError::Transport`]), or what arrived does
/// not parse ([`EngineError::Decode`], which a body truncated by a clean close
/// also is). The build is then most likely still there: on hegota-devnet-0 a
/// Nethermind behind ethpandaops' rpc-snooper logged its answer, the body was
/// cut a millisecond later, and the same id was still served half a second
/// after. Asking again costs a round trip where a new build costs
/// [`PAYLOAD_BUILD_WINDOW`] and more.
///
/// Not after an answer ([`EngineError::Rpc`], an unknown id, say), nor after
/// [`EngineError::Timeout`]: `getPayload` must answer at once, so one that
/// took its whole timeout would likely take another, and the slot cannot
/// spare it. Nor after a call that never went out.
fn after_failed_collect(err: &EngineError) -> AfterFailedCollect {
    match err {
        EngineError::Transport(_) | EngineError::Decode(_) => AfterFailedCollect::AskAgain,
        EngineError::Rpc { .. }
        | EngineError::Timeout(_)
        | EngineError::Jwt(_)
        | EngineError::EnvelopeMismatch(_) => AfterFailedCollect::GiveUp,
    }
}

/// `getPayloadV6` for `payload_id`, asked once more when the first answer was
/// lost on its way ([`after_failed_collect`]).
async fn collect_build(
    engine: &EngineClient,
    slot: u64,
    payload_id: PayloadId,
) -> Result<BuiltGloasPayload, EngineError> {
    let err = match engine.get_payload_v6(payload_id).await {
        Ok(built) => return Ok(built),
        Err(err) => err,
    };
    if after_failed_collect(&err) == AfterFailedCollect::GiveUp {
        return Err(err);
    }
    warn!(%slot, %err, "getPayloadV6 lost its answer; asking for the same build again");
    engine
        .get_payload_v6(payload_id)
        .await
        .inspect(|_| info!(%slot, "Collected the payload build on the second ask"))
}

/// What the pools offer a block, before it is checked against the block's
/// pre-state.
#[derive(Clone)]
struct Candidates {
    attestations: Vec<containers::electra::Attestation>,
    /// Slashings, exits and credential changes, in the pool's electra shapes.
    operations: Operations,
    payload_attestations: Vec<containers::gloas::PayloadAttestationMessage>,
    /// What the committee signed at the previous slot over this block's parent.
    sync_aggregate: Option<SyncAggregate>,
}

/// What the pools offer a PQ block, before it is checked against the block's
/// pre-state: single votes, which the block aggregates per data, and PQ's
/// slashings. There are no payload attestations, sync aggregate, exits or
/// BLS credential changes at PQ.
#[derive(Clone)]
struct PqCandidates {
    votes: Vec<Arc<VerifiedVote>>,
    proposer_slashings: Vec<pq::ProposerSlashing>,
    attester_slashings: Vec<pq::AttesterSlashing>,
    /// The construction this packs for, when it is measured.
    construction: Option<orbit::Construction>,
}

/// What the pools offer a block of the prepared slot's fork, with the reveal
/// its body carries.
// Short-lived (one per request), so boxing the larger variant buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Clone)]
enum BodyCandidates {
    Gloas {
        candidates: Candidates,
        randao_reveal: BlsSignature,
    },
    Pq {
        candidates: PqCandidates,
        randao_reveal: Box<pq::VrfProof>,
    },
}

/// Reads the pools for a block on `prepared`, as its fork's body takes them:
/// each copied out under its pool's lock, the attestation buckets' BLS
/// aggregation and the sync aggregate's run after the attestation pool's lock
/// is released. Blocking.
fn body_candidates(
    store: &Store,
    ptc_pool: &SharedPayloadAttestationPool,
    sync_pool: &SharedSyncCommitteePool,
    prepared: &Prepared,
    randao_reveal: RandaoReveal,
    construction: Option<orbit::Construction>,
) -> Result<BodyCandidates, ApiError> {
    let slot = prepared.state.slot();
    match (prepared.state.fork_name(), randao_reveal) {
        (ForkName::Pq, RandaoReveal::Vrf(randao_reveal)) => {
            // Without attester slashings while EIP-8560 applies to the block,
            // as in `operation_candidates`.
            let without_attester_slashings = store.eip_8560_applies(compute_epoch_at_slot(slot));
            // The slashings first and the votes last, so the instant the vote
            // pool is copied, under its lock, is the one that fixes the whole
            // input: nothing either pool takes after it reaches this block.
            // That instant is the measured construction's selection cut.
            let (proposer_slashings, attester_slashings) = {
                let pool = store.operation_pool();
                let attester_slashings = if without_attester_slashings {
                    Vec::new()
                } else {
                    pool.pq_attester_slashings()
                };
                (pool.pq_proposer_slashings(), attester_slashings)
            };
            let votes = {
                let pool = store.single_attestation_pool();
                let votes = pool.votes();
                if let Some(construction) = &construction {
                    construction.input_fixed(Stamp::now());
                }
                votes
            };
            Ok(BodyCandidates::Pq {
                candidates: PqCandidates {
                    votes,
                    proposer_slashings,
                    attester_slashings,
                    construction,
                },
                randao_reveal,
            })
        }
        (ForkName::Pq, RandaoReveal::Bls(_)) | (_, RandaoReveal::Vrf(_)) => Err(
            ApiError::BadRequest("randao_reveal is not the slot's fork's reveal"),
        ),
        (_, RandaoReveal::Bls(randao_reveal)) => {
            // The pool's lock is held only for the copy: every bucket's BLS
            // aggregation runs after the guard is dropped, so gossip inserts
            // and API reads never wait on it.
            let snapshot = store.attestation_pool().snapshot_block_candidates();
            let attestations = snapshot.aggregate();
            // Without attester slashings while EIP-8560 applies to the block.
            let operations = operation_candidates(store, slot);
            let payload_attestations = ptc_pool
                .lock()
                .expect("payload attestation pool lock poisoned")
                .messages_for(slot.saturating_sub(1), prepared.head_root);
            // What the committee signed at the previous slot over this block's
            // parent; `assemble` verifies it against the block's own pre-state.
            let sync_aggregate = sync_pool
                .lock()
                .expect("sync committee pool lock poisoned")
                .sync_aggregate(slot.saturating_sub(1), prepared.head_root);
            Ok(BodyCandidates::Gloas {
                candidates: Candidates {
                    attestations,
                    operations,
                    payload_attestations,
                    sync_aggregate,
                },
                randao_reveal,
            })
        }
    }
}

/// The body contents [`Candidates`] pack to against a block's pre-state.
struct Packed {
    attestations: Vec<containers::gloas::Attestation>,
    operations: Operations,
    payload_attestations: Vec<containers::gloas::PayloadAttestation>,
    sync_aggregate: SyncAggregate,
}

impl Packed {
    /// A body with nothing in it beyond what the chain requires, the fallback
    /// when a packed one fails to build.
    fn bare() -> Self {
        Self {
            attestations: Vec::new(),
            operations: Operations::default(),
            payload_attestations: Vec::new(),
            sync_aggregate: empty_sync_aggregate(),
        }
    }

    fn is_bare(&self) -> bool {
        self.attestations.is_empty()
            && self.operations.is_empty()
            && self.payload_attestations.is_empty()
            && self.sync_aggregate == empty_sync_aggregate()
    }
}

/// Each candidate list packed against `prepared.state`, the block's pre-state:
/// what `process_block` would accept, in the order it applies them. The sync
/// aggregate is verified exactly as `process_sync_aggregate` will check it; a
/// candidate that fails becomes the empty aggregate rather than a block the
/// chain would refuse. The slashings, exits and credential changes are packed
/// against that state with the parent payload applied (see
/// [`parent_payload_applied`]).
fn pack(config: &Config, prepared: &Prepared, candidates: Candidates) -> Packed {
    let Prepared {
        state,
        head_root,
        head_slot,
        ..
    } = prepared;
    let applied = parent_payload_applied(config, prepared);
    Packed {
        attestations: pack_gloas_attestations(state, candidates.attestations),
        operations: pack_operations(
            applied.as_ref().unwrap_or(state),
            candidates.operations,
            config,
        ),
        payload_attestations: pack_payload_attestations(
            state,
            *head_root,
            *head_slot,
            candidates.payload_attestations,
            config,
        ),
        sync_aggregate: candidates
            .sync_aggregate
            .map_or_else(empty_sync_aggregate, |candidate| {
                verified_sync_aggregate(state, candidate)
            }),
    }
}

/// The body contents [`PqCandidates`] pack to against a block's pre-state.
#[derive(Default)]
struct PqPacked {
    attestations: Vec<pq::Attestation>,
    proposer_slashings: Vec<pq::ProposerSlashing>,
    attester_slashings: Vec<pq::AttesterSlashing>,
}

impl PqPacked {
    fn is_bare(&self) -> bool {
        self.attestations.is_empty()
            && self.proposer_slashings.is_empty()
            && self.attester_slashings.is_empty()
    }
}

/// [`pack`] for a PQ block: the slashings against the pre-state with the
/// parent payload applied, as block processing meets them, then the
/// attestations the pooled votes make up (`compute_block_attestations`). The block's parent is the
/// head, so the head's slot is what a head vote's timeliness is measured
/// from.
///
/// A measured construction's packing is the attestations'.
fn pack_pq(config: &Config, prepared: &Prepared, candidates: PqCandidates) -> PqPacked {
    let state = &prepared.state;
    let applied = parent_payload_applied(config, prepared);
    let (proposer_slashings, slashed) = choose_pq_proposer_slashings(
        applied.as_ref().unwrap_or(state),
        candidates.proposer_slashings,
        config,
    );
    let attester_slashings =
        choose_pq_attester_slashings(slashed, candidates.attester_slashings, config);
    let mut observed = candidates.construction.as_ref().map(|construction| {
        let mut observed = PackingObservation::default();
        construction.packing_started(Stamp::from(observed.start()));
        observed
    });
    let attestations = compute_block_attestations_observed(
        state,
        &candidates.votes,
        prepared.head_slot,
        &CommitteeCache::default(),
        observed.as_mut(),
    );
    if let Some((construction, observed)) = candidates.construction.as_ref().zip(observed) {
        construction.packed(measured_packing(&observed, &attester_slashings));
    }
    let attestations = attestations.unwrap_or_else(|err| {
        warn!(slot = state.slot(), %err, "Packing the pooled votes failed; proposing without attestations");
        Vec::new()
    });
    PqPacked {
        attestations,
        proposer_slashings,
        attester_slashings,
    }
}

/// `prepared.state` with the parent payload's execution requests applied, the
/// state a gloas block's operations actually meet: `process_block` runs
/// `process_parent_execution_payload` before `process_operations`. A parent
/// withdrawal request may already have started a validator's exit or queued a
/// partial withdrawal for it, and a consolidation request exits its source,
/// so a pooled exit for that validator passes on `prepared.state` alone and
/// then fails the block, whose retry drops everything else with it.
///
/// `None` when there is nothing to apply (`parent_requests` is empty unless
/// the block builds on a full gloas parent) or the requests do not apply,
/// which fails the block whatever is packed.
fn parent_payload_applied(config: &Config, prepared: &Prepared) -> Option<BeaconState> {
    if prepared.parent_requests == ProposalRequests::default() {
        return None;
    }
    let mut applied = prepared.state.clone();
    // The shared cache is sound here: `prepared.state` is advanced to the
    // block's slot, as block processing's states are (see
    // `active_balance_key`).
    apply_parent_execution_payload(
        &mut applied,
        &prepared.parent_requests,
        config,
        &prepared.active_balances,
        &prepared.pubkey_indices,
    )
    .inspect_err(|err| warn!(%err, "Applying the parent payload's requests failed"))
    .ok()?;
    Some(applied)
}

/// The pure half: the pooled operations and the built payload into a block and
/// its envelope, as the prepared slot's fork builds them.
///
/// Takes the built payload by reference: its blobs bundle stays with the
/// caller, which keeps it for the envelope routes, and only the payload and
/// the commitments the block carries are copied into it.
fn assemble(
    config: &Config,
    prepared: &Prepared,
    built: &BuiltGloasPayload,
    execution_requests: ProposalRequests,
    body: BodyCandidates,
    graffiti: Bytes32,
) -> Result<GloasProduced, ApiError> {
    match body {
        BodyCandidates::Gloas {
            candidates,
            randao_reveal,
        } => assemble_gloas(
            config,
            prepared,
            built,
            execution_requests,
            candidates,
            randao_reveal,
            graffiti,
        ),
        BodyCandidates::Pq {
            candidates,
            randao_reveal,
        } => assemble_pq(
            config,
            prepared,
            built,
            execution_requests,
            candidates,
            *randao_reveal,
            graffiti,
        ),
    }
}

/// [`assemble`] for a PQ block, with the same fallback to a bare body.
fn assemble_pq(
    config: &Config,
    prepared: &Prepared,
    built: &BuiltGloasPayload,
    execution_requests: ProposalRequests,
    candidates: PqCandidates,
    randao_reveal: pq::VrfProof,
    graffiti: Bytes32,
) -> Result<GloasProduced, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let inputs = |packed: PqPacked| PqBlockInputs {
        randao_reveal: randao_reveal.clone(),
        graffiti,
        attestations: packed.attestations,
        proposer_slashings: packed.proposer_slashings,
        attester_slashings: packed.attester_slashings,
        parent_execution_requests: parent_requests.clone(),
        execution_payload: built.execution_payload.clone(),
        blob_kzg_commitments: built.blobs_bundle.commitments.clone(),
        execution_requests: execution_requests.clone(),
    };
    let packed = pack_pq(config, prepared, candidates);
    let bare = packed.is_bare();
    let produced = match assemble_pq_block(state, inputs(packed), config, pubkey_indices, *options)
    {
        Ok(produced) => produced,
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "PQ block with operations failed to build; retrying without");
            assemble_pq_block(
                state,
                inputs(PqPacked::default()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))?
        }
        Err(_) => return Err(ApiError::Internal("the block failed to build")),
    };
    Ok(GloasProduced {
        block: produced.block,
        envelope: produced.envelope,
    })
}

/// [`assemble`] for a gloas or heze block.
fn assemble_gloas(
    config: &Config,
    prepared: &Prepared,
    built: &BuiltGloasPayload,
    execution_requests: ProposalRequests,
    candidates: Candidates,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
) -> Result<GloasProduced, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let commitments = &built.blobs_bundle.commitments;
    let inputs = |packed: Packed| GloasBlockInputs {
        sync_aggregate: packed.sync_aggregate,
        randao_reveal,
        graffiti,
        attestations: packed.attestations,
        operations: packed.operations,
        payload_attestations: packed.payload_attestations,
        parent_execution_requests: parent_requests.clone(),
        execution_payload: built.execution_payload.clone(),
        blob_kzg_commitments: commitments.clone(),
        execution_requests: execution_requests.clone(),
    };
    let packed = pack(config, prepared, candidates);
    let bare = packed.is_bare();
    match assemble_gloas_block(state, inputs(packed), config, pubkey_indices, *options) {
        Ok(produced) => Ok(produced),
        // The packers check every operation's signature against this state, and
        // the sync aggregate was verified, so this should not happen; but a
        // block without them still earns the proposal, and one that fails to
        // build earns nothing.
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "Block with operations failed to build; retrying without");
            assemble_gloas_block(
                state,
                inputs(Packed::bare()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))
        }
        Err(_) => Err(ApiError::Internal("the block failed to build")),
    }
}

/// [`assemble`] for a block that commits to a builder's bid: no payload, no
/// envelope. `process_block` on the block enforces the bid's own rules. The
/// body carries the same packed contents a self-built block would, sync
/// aggregate and operations included.
fn assemble_on_bid(
    config: &Config,
    prepared: &Prepared,
    signed_bid: SignedExecutionPayloadBid,
    body: BodyCandidates,
    graffiti: Bytes32,
) -> Result<ProposedBlock, ApiError> {
    match (body, signed_bid) {
        (
            BodyCandidates::Gloas {
                candidates,
                randao_reveal,
            },
            SignedExecutionPayloadBid::Gloas(signed_bid),
        ) => assemble_gloas_on_bid(
            config,
            prepared,
            signed_bid,
            candidates,
            randao_reveal,
            graffiti,
        ),
        (
            BodyCandidates::Pq {
                candidates,
                randao_reveal,
            },
            SignedExecutionPayloadBid::Pq(signed_bid),
        ) => assemble_pq_on_bid(
            config,
            prepared,
            *signed_bid,
            candidates,
            *randao_reveal,
            graffiti,
        ),
        _ => Err(ApiError::Internal("the bid is not the slot's fork's")),
    }
}

/// [`assemble_on_bid`] for a PQ block.
fn assemble_pq_on_bid(
    config: &Config,
    prepared: &Prepared,
    signed_bid: pq::SignedExecutionPayloadBid,
    candidates: PqCandidates,
    randao_reveal: pq::VrfProof,
    graffiti: Bytes32,
) -> Result<ProposedBlock, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let inputs = |packed: PqPacked| PqBidBlockInputs {
        randao_reveal: randao_reveal.clone(),
        graffiti,
        attestations: packed.attestations,
        proposer_slashings: packed.proposer_slashings,
        attester_slashings: packed.attester_slashings,
        parent_execution_requests: parent_requests.clone(),
        signed_bid: signed_bid.clone(),
    };
    let packed = pack_pq(config, prepared, candidates);
    let bare = packed.is_bare();
    match assemble_pq_block_on_bid(state, inputs(packed), config, pubkey_indices, *options) {
        Ok(block) => Ok(block),
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "PQ bid block with operations failed to build; retrying without");
            assemble_pq_block_on_bid(
                state,
                inputs(PqPacked::default()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))
        }
        Err(_) => Err(ApiError::Internal("the block failed to build")),
    }
}

/// [`assemble_on_bid`] for a gloas or heze block.
fn assemble_gloas_on_bid(
    config: &Config,
    prepared: &Prepared,
    signed_bid: gloas::SignedExecutionPayloadBid,
    candidates: Candidates,
    randao_reveal: BlsSignature,
    graffiti: Bytes32,
) -> Result<ProposedBlock, ApiError> {
    let Prepared {
        state,
        parent_requests,
        options,
        pubkey_indices,
        ..
    } = prepared;
    let inputs = |packed: Packed| GloasBidBlockInputs {
        randao_reveal,
        graffiti,
        attestations: packed.attestations,
        operations: packed.operations,
        payload_attestations: packed.payload_attestations,
        parent_execution_requests: parent_requests.clone(),
        signed_bid: signed_bid.clone(),
        sync_aggregate: packed.sync_aggregate,
    };
    let packed = pack(config, prepared, candidates);
    let bare = packed.is_bare();
    match assemble_gloas_block_on_bid(state, inputs(packed), config, pubkey_indices, *options) {
        Ok(block) => Ok(block),
        Err(err) if !bare => {
            warn!(slot = state.slot(), %err, "Bid block with operations failed to build; retrying without");
            assemble_gloas_block_on_bid(
                state,
                inputs(Packed::bare()),
                config,
                pubkey_indices,
                *options,
            )
            .map_err(|_| ApiError::Internal("the block failed to build"))
        }
        Err(_) => Err(ApiError::Internal("the block failed to build")),
    }
}

/// `GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`.
///
/// The envelope carries a whole execution payload, so it is encoded on the
/// blocking pool under the proposal gate (`RpcAdmission::proposal_jobs`), a
/// `503` when that gate and its queue are full: the proposer's next step,
/// never queued behind registry reads or a flood of duty requests. A malformed path, a production the cache
/// does not hold and an unacceptable `Accept` are answered before it.
async fn get_envelope(
    Path((slot, block_root)): Path<(String, String)>,
    Extension(cache): Extension<PayloadCache>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
) -> Response {
    let Ok(slot) = slot.parse::<Slot>() else {
        return ApiError::BadRequest("invalid slot").into_response();
    };
    let Some(block_root) = parse_root(&block_root) else {
        return ApiError::BadRequest("invalid beacon_block_root").into_response();
    };
    let Some(cached) = cache.get(slot, block_root) else {
        return ApiError::NotFound("execution payload envelope not available for the slot")
            .into_response();
    };
    // The envelope is its block's fork's container, and is tagged as that.
    let fork = cached.envelope.fork();
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let encoded = RpcAdmission::of(admission)
        .proposal_jobs
        .run_blocking(move || match encoding {
            Encoding::Ssz => Ok(cached.envelope.to_ssz()),
            Encoding::Json => crate::beacon::to_json_bytes(&EnvelopeJson {
                data: &cached.envelope,
                version: fork.as_str(),
            }),
        })
        .await;
    let body = match encoded {
        Ok(Ok(body)) => body,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };
    let content_type = match encoding {
        Encoding::Ssz => crate::SSZ_CONTENT_TYPE,
        Encoding::Json => crate::JSON_CONTENT_TYPE,
    };
    with_consensus_version(
        crate::beacon::body_response(body.into(), content_type),
        fork,
    )
}

/// The envelope route's JSON body, its fields in the order the `json!` value
/// it replaced wrote them (sorted by name).
#[derive(serde::Serialize)]
struct EnvelopeJson<'a> {
    data: &'a containers::ExecutionPayloadEnvelope,
    version: &'static str,
}

/// The blobs and cell proofs an envelope's data columns are built from: the
/// ones the request carried, or the cached production's, shared rather than
/// copied.
enum BlobSource {
    Supplied(Vec<Vec<u8>>, Vec<KzgProof>),
    Cached(Arc<CachedPayload>),
}

impl BlobSource {
    fn blobs(&self) -> &[Vec<u8>] {
        match self {
            Self::Supplied(blobs, _) => blobs,
            Self::Cached(cached) => &cached.blobs,
        }
    }

    fn cell_proofs(&self) -> &[KzgProof] {
        match self {
            Self::Supplied(_, proofs) => proofs,
            Self::Cached(cached) => &cached.cell_proofs,
        }
    }
}

pub(crate) fn parse_root(text: &str) -> Option<H256> {
    if !text.starts_with("0x") {
        return None;
    }
    H256::from_hex_str(text).ok()
}

/// The block and its post-state for `root`, waiting up to `timeout` for the
/// chain actor to import them.
///
/// Each look is the cheap one: whether the block's row and its post-state are
/// stored (point reads, no decode). Only once both are does one task on the
/// blocking pool, under `admission`'s publish gate, decode the block and load
/// the state, so a publish waiting for its block takes no permit while it
/// waits and is never refused by a busy gate for a look that found nothing. A
/// gate that refuses the load is the caller's `503`; a failed read is a look
/// that found nothing.
///
/// `timeout` bounds the wait for the block to appear. The load of a block
/// found is bounded by its own deadline, the wait's or [`BLOCK_LOAD_GRACE`]
/// after the look that found it, whichever is later: it queues for its permit
/// no later than that ([`Gate::run_blocking_by`](crate::beacon::admission::Gate::run_blocking_by)),
/// so a busy gate refuses then (the same `503`, the block being stored)
/// rather than holding the request for the gate's own, longer, bound, and a
/// load still running then is the same `503`, its task running on to the end
/// and holding the permit until it returns. So a block found by the wait's
/// last look still loads, and the whole wait ends within `timeout +
/// BLOCK_LOAD_GRACE`.
///
/// With an event bus, the wait also wakes on every `block` event, which the
/// chain actor publishes once an import has stored the block and its
/// post-state, so the envelope is checked the moment its block lands rather
/// than at the next poll. The subscription is taken before the first look,
/// so an import between a look and the wait still wakes it. The poll stays as
/// a fallback, for an import the bus says nothing of (a block already stored
/// whose post-state arrives later) or one whose event the subscription
/// missed, and the deadline is the same either way.
async fn wait_for_block(
    store: &Store,
    admission: &RpcAdmission,
    events: Option<&EventBus>,
    root: H256,
    timeout: Duration,
) -> Result<Option<(containers::SignedBeaconBlock, Arc<BeaconState>)>, ApiError> {
    wait_for_block_polling(store, admission, events, root, timeout, BLOCK_POLL_INTERVAL).await
}

/// [`wait_for_block`], looking again every `poll` at most, and never past the
/// deadline.
async fn wait_for_block_polling(
    store: &Store,
    admission: &RpcAdmission,
    events: Option<&EventBus>,
    root: H256,
    timeout: Duration,
    poll: Duration,
) -> Result<Option<(containers::SignedBeaconBlock, Arc<BeaconState>)>, ApiError> {
    let bounds = WaitBounds {
        timeout,
        poll,
        load_grace: BLOCK_LOAD_GRACE,
    };
    wait_for_block_loading(store, admission, events, root, bounds, load_block_and_state).await
}

/// The bounds of [`wait_for_block_loading`]: how long the block may take to
/// appear, how often to look, and how long a found block's load may take at
/// least.
#[derive(Clone, Copy)]
struct WaitBounds {
    timeout: Duration,
    poll: Duration,
    load_grace: Duration,
}

/// The block and its post-state for `root`, as stored.
fn load_block_and_state(
    store: &Store,
    root: H256,
) -> Option<(containers::SignedBeaconBlock, Arc<BeaconState>)> {
    match (store.get_signed_block(&root), store.get_state(&root)) {
        (Ok(Some(block)), Ok(Some(state))) => Some((block, state)),
        _ => None,
    }
}

/// [`wait_for_block_polling`] within `bounds`, a found block loaded by
/// `load` on the blocking pool.
async fn wait_for_block_loading<L>(
    store: &Store,
    admission: &RpcAdmission,
    events: Option<&EventBus>,
    root: H256,
    bounds: WaitBounds,
    load: L,
) -> Result<Option<(containers::SignedBeaconBlock, Arc<BeaconState>)>, ApiError>
where
    L: Fn(&Store, H256) -> Option<(containers::SignedBeaconBlock, Arc<BeaconState>)>
        + Clone
        + Send
        + 'static,
{
    let deadline = Instant::now() + bounds.timeout;
    let mut imports = events.map(|events| events.subscribe_topics(&[Topic::Block]));
    loop {
        if store.try_has_block(&root).unwrap_or(false) && store.has_state(&root).unwrap_or(false) {
            let load_deadline = deadline.max(Instant::now() + bounds.load_grace);
            let (reader, load) = (store.clone(), load.clone());
            let found = admission
                .publish_jobs
                .run_blocking_by(tokio::time::Instant::from_std(load_deadline), move || {
                    load(&reader, root)
                })
                .await?;
            if found.is_some() {
                return Ok(found);
            }
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
        let next_look = (Instant::now() + bounds.poll).min(deadline);
        let poll = tokio::time::sleep_until(tokio::time::Instant::from_std(next_look));
        match imports.as_mut() {
            Some(subscription) => {
                tokio::select! {
                    received = subscription.recv() => {
                        // A closed bus wakes nothing again: back to polling.
                        if received.is_none() {
                            imports = None;
                        }
                    }
                    () = poll => {}
                }
            }
            None => poll.await,
        }
    }
}

/// The blobs and cell proofs an envelope POST carries in its body, when it
/// carries any.
type SuppliedBlobs = Option<(Vec<Vec<u8>>, Vec<KzgProof>)>;

/// An envelope POST's body as `fork`'s containers (the request's
/// `Eth-Consensus-Version`: the bytes do not say which), gloas's, heze's or PQ's:
/// `SignedExecutionPayloadEnvelopeContents` (the envelope with its blobs and
/// cell proofs) when `blob_data_included`, a bare
/// `SignedExecutionPayloadEnvelope` otherwise. Run on the blocking pool.
fn decode_envelope_body(
    fork: ForkName,
    encoding: BodyEncoding,
    blob_data_included: bool,
    body: &[u8],
) -> Result<(SignedExecutionPayloadEnvelope, SuppliedBlobs), ApiError> {
    fn supplied(blobs: &Blobs, kzg_proofs: &CellKzgProofs) -> SuppliedBlobs {
        let blobs = blobs.iter().map(|blob| blob.to_vec()).collect::<Vec<_>>();
        Some((blobs, kzg_proofs.to_vec()))
    }
    let not_contents = || {
        ApiError::BadRequest("the body is not the fork's SignedExecutionPayloadEnvelopeContents")
    };
    let not_envelope =
        || ApiError::BadRequest("the body is not the fork's SignedExecutionPayloadEnvelope");
    match (fork, blob_data_included) {
        (ForkName::Heze, true) => {
            let contents = encoding
                .decode::<HezeSignedEnvelopeContents>(body)
                .ok_or_else(not_contents)?;
            let blobs = supplied(&contents.blobs, &contents.kzg_proofs);
            Ok((contents.signed_execution_payload_envelope.into(), blobs))
        }
        (ForkName::Pq, true) => {
            let contents = encoding
                .decode::<PqSignedEnvelopeContents>(body)
                .ok_or_else(not_contents)?;
            let blobs = supplied(&contents.blobs, &contents.kzg_proofs);
            Ok((contents.signed_execution_payload_envelope.into(), blobs))
        }
        (_, true) => {
            let contents = encoding
                .decode::<GloasSignedEnvelopeContents>(body)
                .ok_or_else(not_contents)?;
            let blobs = supplied(&contents.blobs, &contents.kzg_proofs);
            Ok((contents.signed_execution_payload_envelope.into(), blobs))
        }
        (ForkName::Heze, false) => {
            let signed = encoding
                .decode::<heze::SignedExecutionPayloadEnvelope>(body)
                .ok_or_else(not_envelope)?;
            Ok((signed.into(), None))
        }
        (ForkName::Pq, false) => {
            let signed = encoding
                .decode::<pq::SignedExecutionPayloadEnvelope>(body)
                .ok_or_else(not_envelope)?;
            Ok((signed.into(), None))
        }
        (_, false) => {
            let signed = encoding
                .decode::<gloas::SignedExecutionPayloadEnvelope>(body)
                .ok_or_else(not_envelope)?;
            Ok((signed.into(), None))
        }
    }
}

/// `broadcast_validation` on the envelope POST: the levels every publication
/// endpoint shares (`beacon::publication`). At `consensus` the envelope also
/// goes through `verify_execution_payload_envelope` against its block's
/// post-state; at `consensus_and_equivocation` an envelope whose block's
/// proposer has another block for the slot that this node holds is refused,
/// checked once its data columns have verified, immediately before the
/// broadcast.
use crate::beacon::publication::BroadcastValidation as EnvelopeValidation;

#[derive(Debug, Deserialize)]
struct EnvelopeQuery {
    broadcast_validation: Option<String>,
}

/// `POST /eth/v1/beacon/execution_payload_envelopes`, JSON or SSZ by
/// `Content-Type`.
///
/// The envelope must fulfill the bid of a gloas block this node holds (waiting
/// briefly for the block, see [`BLOCK_WAIT`]), naming the bid's builder, gas
/// limit and block hash, with a payload that hashes to that block hash
/// (`compute_execution_block_hash`), carry the proposer's signature
/// under `DOMAIN_BEACON_BUILDER`, pass the rest of gossip's rules
/// (`gossip::envelope::publication_checks`: the block's slot, parent root,
/// randao and requests root, the transaction count, and the post-state's
/// parent hash, timestamp and withdrawals), at every level, since peers
/// penalize a node that sends them an envelope that fails one, and come with
/// the blobs the bid commits to,
/// from the body (`Eth-Blob-Data-Included: true`) or from what
/// `produceBlockV4` cached (`false`). The data columns are built from the
/// blobs, checked against the bid's commitments, and gossiped with the
/// envelope. Their cell proofs are verified when the blobs came in the body
/// and differ from the ones `produceBlockV4` cached for the block: cached
/// ones, and blobs and proofs sent back byte for byte as cached, are this
/// node's own execution client's (see the check).
/// `broadcast_validation` adds the consensus checks, and the equivocation
/// check after them (see [`EnvelopeValidation`]).
// An axum handler takes each extractor as an argument.
#[allow(clippy::too_many_arguments)]
async fn post_envelope(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(cache): Extension<PayloadCache>,
    events: Option<Extension<EventBus>>,
    admission: Option<Extension<RpcAdmission>>,
    Query(query): Query<EnvelopeQuery>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let validation = match EnvelopeValidation::parse(query.broadcast_validation.as_deref()) {
        Ok(validation) => validation,
        Err(err) => return err.into_response(),
    };
    post_envelope_emitting(
        &store,
        &p2p,
        &cache,
        events.as_deref(),
        &RpcAdmission::of(admission),
        &headers,
        body,
        BLOCK_WAIT,
        validation,
    )
    .await
}

/// [`post_envelope_emitting`] without an event bus, for the handler's tests.
#[cfg(test)]
async fn post_envelope_waiting(
    store: &Store,
    p2p: &RpcToP2PRef,
    cache: &PayloadCache,
    headers: &HeaderMap,
    body: &[u8],
    block_wait: Duration,
) -> Response {
    post_envelope_emitting(
        store,
        p2p,
        cache,
        None,
        &RpcAdmission::default(),
        headers,
        Bytes::copy_from_slice(body),
        block_wait,
        EnvelopeValidation::Gossip,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn post_envelope_emitting(
    store: &Store,
    p2p: &RpcToP2PRef,
    cache: &PayloadCache,
    events: Option<&EventBus>,
    admission: &RpcAdmission,
    headers: &HeaderMap,
    body: Bytes,
    block_wait: Duration,
    validation: EnvelopeValidation,
) -> Response {
    // The header says which fork's container the body is: the bytes do not.
    let Some(fork @ (ForkName::Gloas | ForkName::Heze | ForkName::Pq)) = consensus_version(headers)
    else {
        return ApiError::BadRequest("Eth-Consensus-Version must be gloas, heze or izar")
            .into_response();
    };
    let encoding = match BodyEncoding::from_headers(headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let blob_data_included = match headers
        .get("eth-blob-data-included")
        .and_then(|value| value.to_str().ok())
    {
        Some("true") => true,
        Some("false") => false,
        _ => {
            return ApiError::BadRequest("Eth-Blob-Data-Included must be true or false")
                .into_response();
        }
    };
    // Admitted before the decode: a body with blobs runs to megabytes.
    let decoded = admission
        .publish_jobs
        .run_blocking(move || decode_envelope_body(fork, encoding, blob_data_included, &body))
        .await;
    let (signed, supplied) = match decoded {
        Ok(Ok(decoded)) => decoded,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };

    let block_root = signed.beacon_block_root();
    let Some((block, post_state)) =
        (match wait_for_block(store, admission, events, block_root, block_wait).await {
            Ok(found) => found,
            Err(err) => return err.into_response(),
        })
    else {
        return ApiError::BadRequest("unknown block: the envelope's block is not held")
            .into_response();
    };
    let Some(bid) = block.execution_payload_bid().cloned() else {
        return ApiError::BadRequest("the envelope's block is not a gloas block").into_response();
    };
    // A heze block's envelope is heze's container, a gloas block's gloas's.
    if signed.fork() != block.fork_name() {
        return ApiError::BadRequest("the envelope is not its block's fork's container")
            .into_response();
    }
    let block_slot = block.slot();
    let proposer_index = block.proposer_index();
    // Gossip's `[REJECT]` rules on the bid's builder, gas limit and block
    // hash, at every level: the builder market records what this node
    // publishes as the payload under its block hash, so an envelope claiming
    // another gas limit would replace the one the bid commits to.
    if signed.builder_index() != bid.builder_index
        || signed.payload().gas_limit != bid.gas_limit
        || signed.payload().block_hash != bid.block_hash
    {
        return ApiError::BadRequest("the envelope does not fulfill the block's bid")
            .into_response();
    }

    // Blobs sent back byte for byte as this node's own production of the
    // block cached them are that production's, whose proofs this node's
    // execution client already checked (see below), so they are taken from
    // the cache. A validator client sends them back whenever it got them,
    // which is every self-built proposal, and verifying them again held every
    // such envelope back 0.5 to 1.2 s on orb-devnet-0. Any other blobs are
    // the caller's, and are verified.
    let blob_source = match supplied {
        Some((blobs, cell_proofs)) => match cache.get(block_slot, block_root) {
            Some(cached) if cached.blobs == blobs && cached.cell_proofs == cell_proofs => {
                BlobSource::Cached(cached)
            }
            _ => BlobSource::Supplied(blobs, cell_proofs),
        },
        None => match cache.get(block_slot, block_root) {
            Some(cached) => BlobSource::Cached(cached),
            None if bid.blob_kzg_commitments.is_empty() => {
                BlobSource::Supplied(Vec::new(), Vec::new())
            }
            None => {
                return ApiError::BadRequest(
                    "no cached blobs for the block: send them with Eth-Blob-Data-Included: true",
                )
                .into_response();
            }
        },
    };
    if blob_source.blobs().len() != bid.blob_kzg_commitments.len() {
        return ApiError::BadRequest("the blobs do not match the bid's commitments")
            .into_response();
    }
    let verify_cell_proofs = matches!(blob_source, BlobSource::Supplied(..));

    // The signature, the block hash and the columns' proofs are CPU-bound;
    // off the runtime.
    let commitments: Vec<_> = bid.blob_kzg_commitments.iter().copied().collect();
    let envelope_for_check = signed.clone();
    let config = store.config();
    let gossip_store = store.clone();
    let checked = admission
        .publish_jobs
        .run_blocking(move || {
            // Gossip's other rules, at every level: against the block (its
            // slot, parent root, randao, requests root, transaction count),
            // its post-state (parent hash, timestamp, withdrawals), the
            // finalized slot and the envelope's own limits. Peers reject an
            // envelope that fails one, and penalize the node that sent it.
            ethlambda_state_transition::beacon::gossip::envelope::publication_checks(
                &gossip_store,
                &block,
                &post_state,
                &envelope_for_check,
            )
            .map_err(|outcome| {
                crate::beacon::proposal::publication_refusal("envelope", &outcome)
            })?;
            // The signature next: an envelope nobody authorized is refused
            // before the block hash builds its tries over every transaction
            // and withdrawal of the payload.
            if !verify_execution_payload_envelope_signature(&post_state, &envelope_for_check)
                .map_err(|_| ApiError::BadRequest("the envelope's signer is unknown"))?
            {
                return Err(ApiError::BadRequest("invalid envelope signature"));
            }
            // Gossip's `[REJECT]` rule that the block hash is the hash of the
            // header the payload describes (consensus-specs #5770), at every
            // level. The bid commits to the block hash only, so without it a
            // payload with any other fields under that hash would pass the
            // gossip level and be recorded in the builder market as the
            // payload under that hash.
            // The requests are hashed in their EIP-7685 encoding, as the
            // envelope's fork lists them.
            let payload = envelope_for_check.payload();
            let computed = compute_execution_block_hash(
                payload,
                envelope_for_check.parent_beacon_block_root(),
                &envelope_execution_requests_list(&envelope_for_check),
            );
            if computed != payload.block_hash {
                return Err(ApiError::BadRequest(
                    "the envelope's payload does not hash to its block_hash",
                ));
            }
            if validation >= EnvelopeValidation::Consensus {
                verify_execution_payload_envelope(
                    &post_state,
                    &envelope_for_check,
                    &config,
                    &ExecutionEngine::valid(),
                )
                .map_err(|_| ApiError::BadRequest("the envelope fails the consensus checks"))?;
            }
            let (blobs, cell_proofs) = (blob_source.blobs(), blob_source.cell_proofs());
            let sidecars = if blobs.is_empty() {
                Vec::new()
            } else {
                let sidecars =
                    gloas_data_column_sidecars(block_root, block_slot, blobs, cell_proofs)
                        .map_err(|_| {
                            ApiError::BadRequest("the blobs and proofs do not form valid columns")
                        })?;
                // The cell proofs of cached blobs are not verified here: they came
                // from this node's own execution client (`engine_getPayload`'s
                // blobs bundle), which checked them when it admitted their blob
                // transactions (EIP-7594 has the sender compute them and the node
                // verify them). Verifying them, one batch per column, is nearly
                // all of what publishing costs: 0.5 s for one blob and 1.3 s for
                // eight on a laptop, against milliseconds to build the columns,
                // and it held pq-devnet-0's envelopes back 1.3 to 3.4 s. They are
                // still verified once, after they are gossiped: p2p puts this
                // node's own copy of each column through the chain checks, KZG
                // proofs included, before it is stored. Blobs sent in the body
                // that are not this node's cached ones come from the caller,
                // and their proofs are verified here.
                let verified = sidecars.iter().all(|sidecar| {
                    gloas_verify_data_column_sidecar(sidecar, &commitments)
                        && (!verify_cell_proofs
                            || gloas_verify_data_column_sidecar_kzg_proofs(sidecar, &commitments)
                                .unwrap_or(false))
                });
                if !verified {
                    return Err(ApiError::BadRequest(
                        "the data columns do not verify against the bid's commitments",
                    ));
                }
                sidecars
            };
            Ok(sidecars)
        })
        .await;
    let sidecars = match checked {
        Ok(Ok(sidecars)) => sidecars,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };

    // The equivocation decision at the publication boundary: after every
    // other check, the columns' included, so nothing between it and the
    // broadcast can let a second block for the slot slip in unseen.
    if validation >= EnvelopeValidation::ConsensusAndEquivocation {
        match proposer_equivocates(store, block_slot, proposer_index, block_root) {
            Ok(false) => {}
            Ok(true) => {
                return ApiError::BadRequest("the envelope's block is an equivocation")
                    .into_response();
            }
            Err(err) => return err.into_response(),
        }
    }
    let sidecars: Vec<DataColumnSidecar> =
        sidecars.into_iter().map(DataColumnSidecar::Gloas).collect();
    let accepted = GossipEvent::ExecutionPayloadGossip {
        slot: block_slot,
        builder_index: signed.builder_index(),
        block_hash: signed.payload().block_hash,
        block_root,
    };
    // The `cl` profile's handoff of this envelope: after the API's own
    // checks, before the p2p actor's mailbox and everything after it. The
    // signed envelope's root is left unexposed: only telemetry would hash
    // the whole payload for it.
    let role = cache.built().envelope_role(
        block_slot,
        block_root,
        signed.payload().block_hash,
        proposer_index,
    );
    let publication = ethlambda_telemetry::pq_events::cl::publication(
        ethlambda_telemetry::pq_events::cl::Object::Envelope {
            slot: signed.payload().slot_number,
            beacon_block_root: block_root.0,
            builder_index: signed.builder_index(),
            execution_block_hash: signed.payload().block_hash.0,
            signed_envelope_root: None,
        },
        role,
    );
    if p2p
        .publish_execution_payload_envelope(Box::new(signed), sidecars, publication.clone())
        .is_err()
    {
        if let Some(publication) = publication {
            publication.refused();
        }
        return ApiError::Internal("the network actor is not running").into_response();
    }
    emit_accepted(events, GossipEventKind::ExecutionPayloadGossip, || accepted);
    // `200` once this node has verified the envelope too, `202` when it went
    // out but was not integrated in time.
    import_status(|| store.has_verified_payload(&block_root))
        .await
        .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{RecordingNetwork, beacon_store_with_config};
    use axum::http::{StatusCode, header};
    use axum::{body::Body, http::Request};
    use ethlambda_state_transition::beacon::gloas_block_production::gloas_payload_inputs;
    use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
        config, post_state, produce as produce_block, sign_block, sign_envelope, state_to_build_on,
    };
    // These fixtures are gloas's, so the tests below read a production as
    // gloas's own containers, and name the requests by the one type block
    // production carries them in.
    use ProposalRequests as ExecutionRequests;
    use ethlambda_state_transition::beacon::gloas_block_production::test_support::Produced as GloasProduced;
    use ethlambda_types::beacon::containers::gloas::SignedExecutionPayloadEnvelope;

    /// A production on a gloas state, as gloas's own containers.
    fn gloas_only(produced: super::GloasProduced) -> GloasProduced {
        let (block, envelope) = produced.into_gloas().expect("a gloas state");
        GloasProduced { block, envelope }
    }
    use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_proposer_index;
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use ethlambda_state_transition::beacon::stf::gloas::get_execution_requests_list;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    async fn respond(app: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// A build's `getPayloadV6` is asked again only when its answer was lost
    /// on the way (a cut or reset connection, a body that does not parse),
    /// never after an answer, a timeout, or a call that never went out.
    #[test]
    fn only_a_lost_answer_asks_for_the_same_build_again() {
        use AfterFailedCollect::{AskAgain, GiveUp};

        let cut = EngineError::Transport(
            "reading the response body: error decoding response body".to_string(),
        );
        let truncated = EngineError::Decode("EOF while parsing (in a body of 7 bytes)".to_string());
        assert_eq!(after_failed_collect(&cut), AskAgain);
        assert_eq!(after_failed_collect(&truncated), AskAgain);

        let unknown_payload = EngineError::Rpc {
            code: -38001,
            message: "Unknown payload".to_string(),
        };
        let slow = EngineError::Timeout(ethlambda_engine::client::ENGINE_GET_PAYLOAD_TIMEOUT);
        let unsent = EngineError::Jwt("no secret".to_string());
        let mismatch = EngineError::EnvelopeMismatch("another block".to_string());
        for err in [unknown_payload, slow, unsent, mismatch] {
            assert_eq!(after_failed_collect(&err), GiveUp, "{err:?}");
        }
    }

    /// A store holding a fulu head, under a schedule that puts every slot at
    /// gloas: the head is behind the fork, as on a node running across it.
    fn gloas_scheduled_store() -> (Store, Slot) {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let head_slot = state.slot();
        let (store, _root) = beacon_store_with_config(state, config());
        (store, head_slot)
    }

    fn produce_app(store: Store, engine: Option<EngineClient>) -> Router {
        produce_app_with_sync(store, engine, SyncStatus::Synced)
    }

    fn produce_app_with_sync(
        store: Store,
        engine: Option<EngineClient>,
        sync: SyncStatus,
    ) -> Router {
        with_node_extensions(routes().with_state(store), engine, sync)
    }

    /// `app` with every extension `produceBlockV4` reads but the payload
    /// cache, which `routes()` layers itself.
    fn with_node_extensions(app: Router, engine: Option<EngineClient>, sync: SyncStatus) -> Router {
        app.layer(Extension(engine))
            .layer(Extension(SyncStatusController::new(sync)))
            .layer(Extension(SharedSyncCommitteePool::default()))
            .layer(Extension(SharedPayloadAttestationPool::default()))
            .layer(Extension(SharedBuilderMarket::default()))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(NodeCustodyColumns::default()))
            .layer(Extension(OwnVersion(Arc::new(ClientVersionV1 {
                code: "LA".to_string(),
                name: "ethlambda".to_string(),
                version: "ethlambda/test".to_string(),
                commit: "0x3c4d7e8f".to_string(),
            }))))
    }

    fn produce_request(slot: Slot, query: &str, body: &str) -> Request<Body> {
        Request::post(format!(
            "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{}{query}",
            "00".repeat(96)
        ))
        .header("eth-consensus-version", "gloas")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap()
    }

    #[tokio::test]
    async fn an_envelope_over_the_default_body_limit_is_not_a_413() {
        let (store, _) = gloas_scheduled_store();
        let network: RpcToP2PRef = std::sync::Arc::new(RecordingNetwork::default());
        let app = routes().with_state(store).layer(Extension(network));
        let request = Request::post("/eth/v1/beacon/execution_payload_envelopes")
            .header("eth-consensus-version", "gloas")
            .header("eth-blob-data-included", "true")
            .header(header::CONTENT_TYPE, crate::SSZ_CONTENT_TYPE)
            .body(Body::from(vec![0u8; 3 * 1024 * 1024]))
            .unwrap();
        let (status, _) = respond(app, request).await;
        assert_ne!(status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    const EMPTY_CONFIG: &str = r#"{"min_bid":"0","builder_boost_factor":"0","builders":[]}"#;

    #[tokio::test]
    async fn producing_a_pre_gloas_slot_is_a_400_even_with_no_execution_client() {
        let state = with_signing_validators_at(ForkName::Fulu, 64);
        let head_slot = state.slot();
        // Mainnet's gloas epoch is far past this slot.
        let (store, _root) = beacon_store_with_config(state, Config::mainnet());
        let app = produce_app(store, None);
        let (status, json) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "this endpoint serves gloas, heze and pq slots only"
        );
    }

    #[tokio::test]
    async fn producing_without_an_execution_client_is_a_503() {
        let (store, head_slot) = gloas_scheduled_store();
        let app = produce_app(store, None);
        let (status, _) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The syncing refusal precedes the execution-client one, so the message
    /// tells the two apart.
    #[tokio::test]
    async fn producing_on_a_syncing_node_is_a_503() {
        let (store, head_slot) = gloas_scheduled_store();
        let app = produce_app_with_sync(store, None, SyncStatus::Syncing);
        let (status, json) = respond(
            app,
            produce_request(head_slot + 1, "&include_payload=true", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["message"], "the node is syncing");
    }

    #[tokio::test]
    async fn the_randao_skip_flag_is_refused_with_a_value_or_a_real_reveal() {
        let (store, head_slot) = gloas_scheduled_store();
        let slot = head_slot + 1;
        let infinity = hex::encode(bls::G2_POINT_AT_INFINITY);
        let with_reveal = |reveal: &str, flag: &str| {
            Request::post(format!(
                "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{reveal}&include_payload=true{flag}"
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(EMPTY_CONFIG))
            .unwrap()
        };

        // A reveal that is not the point at infinity cannot ask to skip.
        let (status, json) = respond(
            produce_app(store.clone(), None),
            with_reveal(&"00".repeat(96), "&skip_randao_verification"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "randao_reveal must be the point at infinity when skip_randao_verification is set"
        );

        // The flag takes no value, `true` included.
        let (status, json) = respond(
            produce_app(store.clone(), None),
            with_reveal(&infinity, "&skip_randao_verification=true"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(
            json["message"],
            "skip_randao_verification does not take a value"
        );

        // Without the flag the infinity reveal is checked like any other, and
        // the request gets as far as the engine check.
        let (status, _) = respond(produce_app(store, None), with_reveal(&infinity, "")).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn a_missing_include_payload_or_an_undecodable_body_is_a_400() {
        let (store, head_slot) = gloas_scheduled_store();
        let (status, _) = respond(
            produce_app(store.clone(), None),
            produce_request(head_slot + 1, "", EMPTY_CONFIG),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, json) = respond(
            produce_app(store.clone(), None),
            produce_request(head_slot + 1, "&include_payload=true", "not a config"),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["message"], "the body is not a BuilderConfig");

        // A wrong fork header is refused too.
        let request = Request::post(format!(
            "/eth/v4/validator/blocks/{}?randao_reveal=0x{}&include_payload=true",
            head_slot + 1,
            "00".repeat(96)
        ))
        .header("eth-consensus-version", "fulu")
        .body(Body::from(EMPTY_CONFIG))
        .unwrap();
        let (status, _) = respond(produce_app(store, None), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    /// `Eth-Consensus-Version` may be left out, but a value that names no
    /// fork, or one other than gloas, is a 400; a `Content-Type` other than
    /// the two the endpoint takes is a 415, a near miss included, while either
    /// of the two in another case is the same media type. Past those checks a
    /// node without an execution client answers 503, which is how the
    /// accepted cases show they got through.
    #[tokio::test]
    async fn the_headers_are_checked_strictly() {
        let (store, head_slot) = gloas_scheduled_store();
        let path = format!(
            "/eth/v4/validator/blocks/{}?randao_reveal=0x{}&include_payload=true",
            head_slot + 1,
            "00".repeat(96)
        );
        let cases: [(Option<&str>, Option<&str>, StatusCode); 11] = [
            (
                None,
                Some("application/json"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Some("gloas"),
                Some("Application/JSON"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            (
                Some("gloas"),
                Some("APPLICATION/JSON; charset=utf-8"),
                StatusCode::SERVICE_UNAVAILABLE,
            ),
            // Read as SSZ, which the JSON body is not: a 400, not a 415.
            (
                Some("gloas"),
                Some("Application/Octet-Stream"),
                StatusCode::BAD_REQUEST,
            ),
            (Some("gloas"), None, StatusCode::SERVICE_UNAVAILABLE),
            (
                Some("garbage"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (Some(""), Some("application/json"), StatusCode::BAD_REQUEST),
            (
                Some("GLOAS"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("fulu"),
                Some("application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                Some("gloas"),
                Some("text/plain"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                Some("gloas"),
                Some("application/octet-streamjunk"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
        ];
        for (version, content_type, expected) in cases {
            let mut request = Request::post(&path);
            if let Some(version) = version {
                request = request.header("eth-consensus-version", version);
            }
            if let Some(content_type) = content_type {
                request = request.header(header::CONTENT_TYPE, content_type);
            }
            let request = request.body(Body::from(EMPTY_CONFIG)).unwrap();
            let (status, json) = respond(produce_app(store.clone(), None), request).await;
            assert_eq!(status, expected, "{version:?} {content_type:?}: {json}");
            assert_eq!(json["code"], expected.as_u16());
        }
    }

    #[test]
    fn a_builder_config_decodes_as_json_or_ssz() {
        let mut headers = HeaderMap::new();
        assert_eq!(
            decode_builder_config(&headers, EMPTY_CONFIG.as_bytes())
                .unwrap()
                .builders
                .len(),
            0
        );
        assert!(decode_builder_config(&headers, b"{}").is_err());

        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(crate::SSZ_CONTENT_TYPE),
        );
        // min_bid, boost factor, then the offset of an empty builders list.
        let mut ssz = vec![0u8; 16];
        ssz.extend_from_slice(&20u32.to_le_bytes());
        assert_eq!(
            decode_builder_config(&headers, &ssz)
                .unwrap()
                .builders
                .len(),
            0
        );
        assert!(decode_builder_config(&headers, &ssz[..19]).is_err());
    }

    #[test]
    fn the_cache_keeps_the_current_and_previous_slot_only() {
        let cache = PayloadCache::default();
        let state = state_to_build_on();
        let produced = produce_block(&state, true, Vec::new()).unwrap();
        let entry = Arc::new(CachedPayload {
            envelope: produced.envelope.into(),
            blobs: Vec::new(),
            cell_proofs: Vec::new(),
        });
        for slot in [10, 11, 12] {
            let held = cache.insert(slot, H256::repeat_byte(slot as u8), entry.clone(), true);
            assert!(held, "room in the cache");
        }
        assert!(cache.get(10, H256::repeat_byte(10)).is_none());
        assert!(cache.get(11, H256::repeat_byte(11)).is_some());
        assert!(cache.get(12, H256::repeat_byte(12)).is_some());
        // The root is part of the key: a re-orged block gets no envelope.
        assert!(cache.get(12, H256::repeat_byte(99)).is_none());
    }

    /// The slots the cache holds productions for.
    fn held_slots(cache: &PayloadCache) -> Vec<Slot> {
        let entries = cache.entries.lock().unwrap();
        let mut slots: Vec<Slot> = entries.by_key.keys().map(|(slot, _)| *slot).collect();
        slots.dedup();
        slots
    }

    /// Once a slot is held, a production for a slot before the one preceding
    /// it is not held, verified or not, and leaves the cache as it was: it
    /// cannot make a third live slot, nor drop the two live ones' productions.
    #[test]
    fn a_slot_older_than_the_two_live_ones_is_not_held() {
        let cache = PayloadCache::default();
        let entry = cached_payload(0);
        assert!(cache.insert(12, honest_root(1), entry.clone(), true));
        assert!(cache.insert(11, honest_root(2), entry.clone(), true));
        let before = held(&cache);
        for slot in [0, 9, 10] {
            for verified in [true, false] {
                assert!(
                    !cache.insert(slot, honest_root(3), entry.clone(), verified),
                    "{slot} {verified}"
                );
            }
        }
        assert_eq!(held(&cache), before);
        assert_eq!(held_slots(&cache), vec![11, 12]);
        assert!(cache.get(11, honest_root(2)).is_some());
        assert!(cache.get(12, honest_root(1)).is_some());

        // The previous slot is still live, for verified and unverified ones.
        assert!(cache.insert(11, nth_root(0), entry.clone(), false));
        assert!(cache.insert(11, honest_root(4), entry.clone(), true));
        assert_eq!(held_slots(&cache), vec![11, 12]);

        // A later slot moves the window: slot 11 drops, 12 stays, and 11 is
        // then the stale one.
        assert!(cache.insert(13, honest_root(5), entry.clone(), true));
        assert_eq!(held_slots(&cache), vec![12, 13]);
        assert!(!cache.insert(11, honest_root(6), entry.clone(), true));
        assert_eq!(held_slots(&cache), vec![12, 13]);
    }

    /// A production holding `blob_bytes` of blobs, for the cache's bounds.
    /// The blob is zeroed memory, which the allocator maps lazily, so even a
    /// cap-sized one costs the test next to nothing.
    fn cached_payload(blob_bytes: usize) -> Arc<CachedPayload> {
        let state = state_to_build_on();
        let produced = produce_block(&state, true, Vec::new()).unwrap();
        Arc::new(CachedPayload {
            envelope: produced.envelope.into(),
            blobs: vec![vec![0u8; blob_bytes]],
            cell_proofs: Vec::new(),
        })
    }

    /// `base` again with `blob_bytes` of blobs, without building another
    /// block for it.
    fn resized(base: &CachedPayload, blob_bytes: usize) -> Arc<CachedPayload> {
        Arc::new(CachedPayload {
            envelope: base.envelope.clone(),
            blobs: vec![vec![0u8; blob_bytes]],
            cell_proofs: Vec::new(),
        })
    }

    /// The entries held and the bytes counted for them, after checking that
    /// the count is the held entries' own sizes added up.
    fn held(cache: &PayloadCache) -> (usize, usize) {
        let entries = cache.entries.lock().unwrap();
        let sizes: usize = entries.by_key.values().map(|entry| entry.size).sum();
        assert_eq!(entries.bytes, sizes, "the byte count is the held entries'");
        (entries.by_key.len(), entries.bytes)
    }

    /// Whether the entry held for `(slot, root)` is verified, or `None` when
    /// none is held.
    fn held_verified(cache: &PayloadCache, slot: Slot, root: H256) -> Option<bool> {
        let entries = cache.entries.lock().unwrap();
        entries
            .by_key
            .get(&(slot, root))
            .map(|entry| entry.verified)
    }

    /// The `i`th production's root. The roots descend as `i` grows, so the
    /// cache's map, ordered by `(slot, root)`, holds them in the reverse of
    /// the order they arrived in: an eviction that went by the map's order
    /// instead of the arrival order would take the newest.
    fn nth_root(i: usize) -> H256 {
        H256::repeat_byte(u8::MAX - u8::try_from(i).unwrap())
    }

    /// The root of a production whose reveal was verified, distinct from
    /// every [`nth_root`] the tests use.
    fn honest_root(i: u8) -> H256 {
        H256::repeat_byte(i)
    }

    /// Past [`MAX_CACHED_PAYLOADS`], an unverified production evicts the
    /// oldest unverified one, in the order they arrived, so they stay within
    /// the bound however many arrive. Past [`MAX_CACHED_PAYLOAD_BYTES`] too.
    #[test]
    fn unverified_productions_rotate_within_both_bounds() {
        let cache = PayloadCache::default();
        let entry = cached_payload(0);
        for i in 0..MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), false));
        }
        for i in MAX_CACHED_PAYLOADS..3 * MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), false));
            assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
            let oldest_kept = i + 1 - MAX_CACHED_PAYLOADS;
            assert!(cache.get(10, nth_root(oldest_kept - 1)).is_none(), "{i}");
            for kept in oldest_kept..=i {
                assert!(cache.get(10, nth_root(kept)).is_some(), "{i}: {kept}");
            }
        }

        let third = MAX_CACHED_PAYLOAD_BYTES / 3 + 1;
        let bytes = PayloadCache::default();
        for i in 0..2 {
            assert!(bytes.insert(10, nth_root(i), resized(&entry, third), false));
        }
        for i in 2..5 {
            assert!(bytes.insert(10, nth_root(i), resized(&entry, third), false));
            let (count, held_bytes) = held(&bytes);
            assert_eq!(count, 2, "{i}");
            assert!(held_bytes <= MAX_CACHED_PAYLOAD_BYTES);
            assert!(bytes.get(10, nth_root(i - 2)).is_none(), "{i}");
            assert!(bytes.get(10, nth_root(i - 1)).is_some(), "{i}");
            assert!(bytes.get(10, nth_root(i)).is_some(), "{i}");
        }
    }

    /// A cache full of unverified productions makes room for a verified one,
    /// in the slot they were made for and in the next one, by evicting the
    /// oldest unverified ones; the verified one already held is kept.
    #[test]
    fn a_verified_production_evicts_unverified_ones_to_make_room() {
        let cache = PayloadCache::default();
        let entry = cached_payload(0);
        for i in 0..MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), false));
        }

        assert!(cache.insert(10, honest_root(1), entry.clone(), true));
        assert_eq!(held_verified(&cache, 10, honest_root(1)), Some(true));
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
        assert!(cache.get(10, nth_root(0)).is_none(), "the oldest made room");
        assert!(cache.get(10, nth_root(1)).is_some());

        // Slot 10 is the previous slot now, so its productions are still live.
        assert!(cache.insert(11, honest_root(2), entry.clone(), true));
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
        assert!(cache.get(11, honest_root(2)).is_some());
        assert!(cache.get(10, honest_root(1)).is_some(), "verified, so kept");
        assert!(cache.get(10, nth_root(1)).is_none(), "the oldest made room");
        for i in 2..MAX_CACHED_PAYLOADS {
            assert!(cache.get(10, nth_root(i)).is_some(), "{i}");
        }

        // The same under the byte bound.
        let third = MAX_CACHED_PAYLOAD_BYTES / 3 + 1;
        let bytes = PayloadCache::default();
        for i in 0..2 {
            assert!(bytes.insert(10, nth_root(i), resized(&entry, third), false));
        }
        let honest = resized(&entry, third);
        assert!(bytes.insert(10, honest_root(1), honest, true));
        assert!(bytes.get(10, nth_root(0)).is_none());
        assert!(bytes.get(10, nth_root(1)).is_some());
        assert!(bytes.get(10, honest_root(1)).is_some());
        assert_eq!(held(&bytes).0, 2);
    }

    /// However many unverified productions follow a verified one, entry by
    /// entry or byte by byte, none evicts it, and an unverified replacement
    /// of its pair leaves it verified. When evicting every unverified
    /// production would still leave no room, an unverified one is not held
    /// and evicts nothing, verified productions alone at the bound included.
    #[test]
    fn unverified_productions_never_evict_or_downgrade_a_verified_one() {
        let cache = PayloadCache::default();
        let entry = cached_payload(0);
        assert!(cache.insert(10, honest_root(1), entry.clone(), true));
        for i in 0..2 * MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), false));
            assert!(cache.get(10, honest_root(1)).is_some(), "{i}");
        }
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);

        // The same pair again replaces and takes no new room, and what is
        // read back is the entry held, shared rather than copied.
        let replacement = cached_payload(0);
        assert!(cache.insert(10, honest_root(1), replacement.clone(), false));
        assert_eq!(held_verified(&cache, 10, honest_root(1)), Some(true));
        let read = cache.get(10, honest_root(1)).expect("held");
        assert!(Arc::ptr_eq(&read, &replacement), "shared, not copied");
        assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
        for i in 2 * MAX_CACHED_PAYLOADS..3 * MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), false));
            assert_eq!(held_verified(&cache, 10, honest_root(1)), Some(true), "{i}");
        }

        // An unverified replacement of a verified pair evicts no other
        // verified production to make room: one that would have to is not
        // held, and the pair keeps what it held.
        let half_bytes = MAX_CACHED_PAYLOAD_BYTES / 2 - entry.size();
        let pair = PayloadCache::default();
        let first = resized(&entry, half_bytes);
        assert!(pair.insert(10, honest_root(1), first.clone(), true));
        assert!(pair.insert(10, honest_root(2), resized(&entry, half_bytes), true));
        let before = held(&pair);
        let larger = resized(&entry, half_bytes + 1);
        assert!(!pair.insert(10, honest_root(1), larger, false));
        assert_eq!(held(&pair), before);
        let read = pair.get(10, honest_root(1)).expect("held");
        assert!(Arc::ptr_eq(&read, &first), "the pair keeps what it held");
        assert!(pair.get(10, honest_root(2)).is_some());

        // Near the byte bound: the unverified productions rotate past the
        // verified one.
        let third = MAX_CACHED_PAYLOAD_BYTES / 3 + 1;
        let bytes = PayloadCache::default();
        let honest = resized(&entry, third);
        assert!(bytes.insert(10, honest_root(1), honest, true));
        for i in 0..4 {
            assert!(bytes.insert(10, nth_root(i), resized(&entry, third), false));
            assert!(bytes.get(10, honest_root(1)).is_some(), "{i}");
            assert!(bytes.get(10, nth_root(i)).is_some(), "{i}");
            assert_eq!(held(&bytes).0, 2, "{i}");
        }

        // Evicting every unverified production would still not make room, so
        // none is evicted and the new one is not held.
        let planned = PayloadCache::default();
        for (slot, i) in [(10, 1), (11, 2)] {
            let verified = resized(&entry, third);
            assert!(planned.insert(slot, honest_root(i), verified, true));
        }
        assert!(planned.insert(11, nth_root(0), entry.clone(), false));
        let before = held(&planned);
        assert!(!planned.insert(11, nth_root(1), resized(&entry, third), false));
        assert_eq!(held(&planned), before);
        assert!(planned.get(11, nth_root(0)).is_some());

        // Verified productions alone at the entry bound, across both live
        // slots, leave an unverified one no room at all.
        let full = PayloadCache::default();
        let slot_of = |i: usize| if i < MAX_CACHED_PAYLOADS / 2 { 10 } else { 11 };
        for i in 0..MAX_CACHED_PAYLOADS {
            assert!(full.insert(slot_of(i), nth_root(i), entry.clone(), true));
        }
        let extra = nth_root(MAX_CACHED_PAYLOADS);
        let before = held(&full);
        assert!(!full.insert(10, extra, entry.clone(), false));
        assert!(!full.insert(11, extra, entry.clone(), false));
        assert_eq!(held(&full), before);
        for i in 0..MAX_CACHED_PAYLOADS {
            let verified = held_verified(&full, slot_of(i), nth_root(i));
            assert_eq!(verified, Some(true), "{i}");
        }
    }

    /// A verified production that finds no room once every unverified one is
    /// gone evicts the oldest verified ones, earlier slot first and then in
    /// the order they were held, so it is always held: a cache filled with
    /// productions made with a replayed reveal (public once the proposer's
    /// first block of the epoch is gossiped) cannot keep the proposer out.
    /// Unverified ones still go first, however new; the bounds hold
    /// throughout; and replacing a held pair takes no new room.
    #[test]
    fn a_verified_production_past_the_bounds_evicts_the_oldest_verified_one() {
        let entry = cached_payload(0);

        // Entry bound: verified productions rotate oldest first.
        let cache = PayloadCache::default();
        for i in 0..MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), true));
        }
        for i in MAX_CACHED_PAYLOADS..2 * MAX_CACHED_PAYLOADS {
            assert!(cache.insert(10, nth_root(i), entry.clone(), true), "{i}");
            assert_eq!(held(&cache).0, MAX_CACHED_PAYLOADS);
            let oldest_kept = i + 1 - MAX_CACHED_PAYLOADS;
            assert!(cache.get(10, nth_root(oldest_kept - 1)).is_none(), "{i}");
            for kept in oldest_kept..=i {
                assert!(cache.get(10, nth_root(kept)).is_some(), "{i}: {kept}");
            }
        }
        // Replacing a held pair at the bound evicts nothing.
        let before = held(&cache);
        let oldest = nth_root(MAX_CACHED_PAYLOADS);
        assert!(cache.insert(10, oldest, entry.clone(), true));
        assert_eq!(held(&cache), before);
        for kept in MAX_CACHED_PAYLOADS..2 * MAX_CACHED_PAYLOADS {
            assert!(cache.get(10, nth_root(kept)).is_some(), "{kept}");
        }

        // Unverified productions go first, even ones newer than every
        // verified one; only then the oldest verified one, from the earlier
        // slot.
        let half = MAX_CACHED_PAYLOADS / 2;
        let honest = |i: usize| honest_root(u8::try_from(i + 1).unwrap());
        let mixed = PayloadCache::default();
        for i in 0..half {
            assert!(mixed.insert(10, honest(i), entry.clone(), true));
        }
        for i in 0..half {
            assert!(mixed.insert(10, nth_root(i), entry.clone(), false));
        }
        for i in 0..half {
            assert!(mixed.insert(11, honest(half + i), entry.clone(), true));
            assert!(mixed.get(10, nth_root(i)).is_none(), "{i}");
            for j in 0..half {
                assert_eq!(held_verified(&mixed, 10, honest(j)), Some(true), "{i}: {j}");
            }
        }
        assert!(mixed.insert(11, honest(2 * half), entry.clone(), true));
        assert!(
            mixed.get(10, honest(0)).is_none(),
            "the oldest verified one"
        );
        assert!(mixed.get(10, honest(1)).is_some());
        assert_eq!(held(&mixed).0, MAX_CACHED_PAYLOADS);

        // The earlier slot's go first, even when held after the later slot's.
        let slots = PayloadCache::default();
        for i in 0..half {
            assert!(slots.insert(11, nth_root(i), entry.clone(), true));
        }
        for i in half..MAX_CACHED_PAYLOADS {
            assert!(slots.insert(10, nth_root(i), entry.clone(), true));
        }
        assert!(slots.insert(11, honest_root(1), entry.clone(), true));
        assert!(
            slots.get(10, nth_root(half)).is_none(),
            "the earlier slot's oldest"
        );
        for i in 0..half {
            assert!(slots.get(11, nth_root(i)).is_some(), "{i}");
        }

        // Byte bound: two productions of half the cache fill it, and a third,
        // however small, evicts the older. A replacement counts its bytes
        // once.
        let envelope_size = entry.size();
        let half_bytes = MAX_CACHED_PAYLOAD_BYTES / 2 - envelope_size;
        assert_eq!(
            resized(&entry, half_bytes).size(),
            MAX_CACHED_PAYLOAD_BYTES / 2
        );
        let bytes = PayloadCache::default();
        for i in 0..2 {
            assert!(bytes.insert(10, nth_root(i), resized(&entry, half_bytes), true));
        }
        assert_eq!(held(&bytes), (2, MAX_CACHED_PAYLOAD_BYTES));
        assert!(bytes.insert(10, nth_root(2), entry.clone(), true));
        assert!(bytes.get(10, nth_root(0)).is_none());
        assert!(bytes.get(10, nth_root(1)).is_some());
        assert!(bytes.get(10, nth_root(2)).is_some());
        let before = held(&bytes);
        assert!(before.1 <= MAX_CACHED_PAYLOAD_BYTES);
        assert!(bytes.insert(10, nth_root(1), resized(&entry, half_bytes), true));
        assert_eq!(held(&bytes), before, "counted once");
    }

    /// A production larger than the cache on its own is not held, verified or
    /// not, and evicts nothing. One exactly the cache's size fits: an
    /// unverified one only where unverified ones are all that is held, a
    /// verified one by evicting everything else.
    #[test]
    fn an_oversized_production_is_not_held_and_evicts_nothing() {
        let entry = cached_payload(0);
        let envelope_size = entry.size();
        let cache = PayloadCache::default();
        assert!(cache.insert(10, honest_root(1), entry.clone(), true));
        assert!(cache.insert(10, nth_root(0), entry.clone(), false));
        let before = held(&cache);
        let over = resized(&entry, MAX_CACHED_PAYLOAD_BYTES + 1 - envelope_size);
        assert_eq!(over.size(), MAX_CACHED_PAYLOAD_BYTES + 1);
        for slot in [10, 11] {
            for verified in [true, false] {
                let held_now = cache.insert(slot, honest_root(2), over.clone(), verified);
                assert!(!held_now, "{slot} {verified}");
                assert_eq!(held(&cache), before);
            }
        }
        assert!(cache.get(10, honest_root(1)).is_some());
        assert!(cache.get(10, nth_root(0)).is_some());

        let exact = resized(&entry, MAX_CACHED_PAYLOAD_BYTES - envelope_size);
        assert_eq!(exact.size(), MAX_CACHED_PAYLOAD_BYTES);
        assert!(!cache.insert(10, nth_root(1), exact.clone(), false));
        assert_eq!(held(&cache), before);
        assert!(cache.insert(10, honest_root(3), exact.clone(), true));
        assert_eq!(held(&cache), (1, MAX_CACHED_PAYLOAD_BYTES));

        let unverified = PayloadCache::default();
        assert!(unverified.insert(10, nth_root(0), entry.clone(), false));
        assert!(unverified.insert(10, nth_root(1), exact, false));
        assert_eq!(held(&unverified), (1, MAX_CACHED_PAYLOAD_BYTES));
    }

    /// Any sequence of productions, verified or not, of any size, for live
    /// and stale slots as the slot advances, keeps the cache within both
    /// bounds with an exact byte count and only live slots held. A verified
    /// production for a live slot that is not larger than the cache is always
    /// held, and an unverified one never evicts or downgrades a verified one.
    #[test]
    fn the_cache_stays_within_its_bounds_whatever_arrives() {
        let entry = cached_payload(0);
        let envelope_size = entry.size();
        let payloads: Vec<Arc<CachedPayload>> = [
            0,
            MAX_CACHED_PAYLOAD_BYTES / 7,
            MAX_CACHED_PAYLOAD_BYTES / 3,
            MAX_CACHED_PAYLOAD_BYTES / 2 - envelope_size,
            MAX_CACHED_PAYLOAD_BYTES - envelope_size,
            MAX_CACHED_PAYLOAD_BYTES,
        ]
        .into_iter()
        .map(|blob_bytes| resized(&entry, blob_bytes))
        .collect();
        let cache = PayloadCache::default();
        // xorshift64: a fixed, reproducible sequence.
        let mut state = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let mut slot: Slot = 10;
        for step in 0..3000 {
            let draw = next();
            if draw % 16 == 0 {
                slot += 1;
            }
            let target = slot - (draw >> 8) % 3;
            let verified = (draw >> 16) % 2 == 0;
            let payload = payloads[((draw >> 24) % payloads.len() as u64) as usize].clone();
            let root = H256::repeat_byte(((draw >> 32) % 24) as u8);

            let (highest_before, verified_before) = {
                let entries = cache.entries.lock().unwrap();
                let verified: Vec<(Slot, H256)> = entries
                    .by_key
                    .iter()
                    .filter(|(_, entry)| entry.verified)
                    .map(|(key, _)| *key)
                    .collect();
                (entries.highest_slot, verified)
            };
            let held_now = cache.insert(target, root, payload.clone(), verified);

            let highest = highest_before.max(target);
            let live = target + 1 >= highest;
            let (entries, bytes) = held(&cache);
            assert!(entries <= MAX_CACHED_PAYLOADS, "{step}");
            assert!(bytes <= MAX_CACHED_PAYLOAD_BYTES, "{step}");
            for held_slot in held_slots(&cache) {
                assert!(held_slot + 1 >= highest, "{step}: {held_slot} is stale");
            }
            if verified && live && payload.size() <= MAX_CACHED_PAYLOAD_BYTES {
                assert!(held_now, "{step}: a verified production is held");
            }
            if !live || payload.size() > MAX_CACHED_PAYLOAD_BYTES {
                assert!(!held_now, "{step}");
            }
            if held_now {
                let read = cache.get(target, root).expect("held");
                assert!(Arc::ptr_eq(&read, &payload), "{step}");
            }
            if !verified {
                for (held_slot, held_root) in verified_before {
                    if held_slot + 1 >= highest {
                        let kept = held_verified(&cache, held_slot, held_root);
                        assert_eq!(kept, Some(true), "{step}");
                    }
                }
            }
        }
    }

    /// A node with a gloas head at slot 32 and an execution client, its clock
    /// at slot 34, serving `produceBlockV4` and the envelope `GET` from one
    /// payload cache the test can read.
    struct ProducingNode {
        app: Router,
        cache: PayloadCache,
        head: BeaconState,
    }

    async fn producing_node() -> ProducingNode {
        use crate::test_utils::{beacon_store_with_head_block, gloas_beacon_block};
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::parent_state;

        let head = parent_state();
        let block = gloas_beacon_block(
            head.slot(),
            Default::default(),
            Default::default(),
            Bytes32::repeat_byte(1),
        );
        // The root a block built on the head names as its parent: the head's
        // latest header, with the state root the slot transition fills in.
        let mut header = head.latest_block_header().clone();
        header.state_root = head.hash_tree_root();
        let head_root = header.hash_tree_root();
        let clock_slot = head.slot() + 2;
        let store =
            beacon_store_with_head_block(head.clone(), config(), block, head_root, clock_slot);
        let engine = crate::beacon::validator_client_tests::fake_execution_client(0).await;
        // `routes()` layers a cache of its own, which a test cannot read.
        let cache = PayloadCache::default();
        let app = Router::new()
            .route("/eth/v4/validator/blocks/{slot}", post(post_produce_block))
            .route(
                "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
                get(get_envelope),
            )
            .layer(Extension(cache.clone()))
            .with_state(store);
        let app = with_node_extensions(app, Some(engine), SyncStatus::Synced);
        ProducingNode { app, cache, head }
    }

    impl ProducingNode {
        /// The verified RANDAO reveal of `slot`'s proposer.
        fn reveal(&self, slot: Slot) -> BlsSignature {
            use ethlambda_state_transition::beacon::{
                block_production::advance_to_slot,
                gloas_block_production::test_support::randao_reveal,
            };
            randao_reveal(&advance_to_slot(&self.head, slot, &config()).unwrap())
        }

        /// `produceBlockV4` for `slot` with `reveal`, or with the point at
        /// infinity and `skip_randao_verification` for `None`, `graffiti`,
        /// which gives each production a block root of its own, and
        /// `include_payload`. The served block's root on a `200`, the status
        /// and body otherwise.
        async fn produce(
            &self,
            slot: Slot,
            reveal: Option<BlsSignature>,
            graffiti: usize,
            include_payload: bool,
        ) -> Result<H256, (StatusCode, serde_json::Value)> {
            let (reveal, flag) = match reveal {
                Some(reveal) => (hex::encode(reveal.0), ""),
                None => (
                    hex::encode(bls::G2_POINT_AT_INFINITY),
                    "&skip_randao_verification",
                ),
            };
            let request = Request::post(format!(
                "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{reveal}&include_payload={include_payload}&graffiti=0x{graffiti:064x}{flag}"
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(EMPTY_CONFIG))
            .unwrap();
            let (status, json) = respond(self.app.clone(), request).await;
            if status != StatusCode::OK {
                return Err((status, json));
            }
            assert_eq!(json["execution_payload_included"], include_payload);
            let block: gloas::BeaconBlock = if include_payload {
                let contents: GloasBlockContents =
                    serde_json::from_value(json["data"].clone()).expect("the block contents");
                contents.block
            } else {
                serde_json::from_value(json["data"].clone()).expect("the block")
            };
            Ok(block.hash_tree_root())
        }

        /// [`MAX_CACHED_PAYLOADS`] `skip_randao_verification` productions
        /// for `slot`, with graffiti from `graffiti` on, each answered `200`.
        async fn flood(&self, slot: Slot, graffiti: usize) {
            for graffiti in graffiti..graffiti + MAX_CACHED_PAYLOADS {
                let produced = self.produce(slot, None, graffiti, true).await;
                produced.expect("unverified productions rotate");
                assert!(held(&self.cache).0 <= MAX_CACHED_PAYLOADS);
            }
        }

        /// Whether the envelope `GET` serves `(slot, root)`'s envelope.
        async fn serves_envelope(&self, slot: Slot, root: H256) -> bool {
            let uri = format!(
                "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
                hex::encode(root.0)
            );
            let request = Request::get(uri).body(Body::empty()).unwrap();
            respond(self.app.clone(), request).await.0 == StatusCode::OK
        }
    }

    /// The envelope's wait for its block wakes on the `block` event the
    /// import publishes, not on its next poll. With a poll an hour apart and
    /// a minute's deadline, a block and post-state stored with their event
    /// are found long before either; stored without it, they are found by
    /// the next poll and not before; and with a short poll they are found
    /// without the event.
    #[tokio::test]
    async fn the_wait_for_a_block_wakes_on_its_import_event() {
        use crate::test_utils::{beacon_store_at, phase0_beacon_block};
        use ethlambda_blockchain::ChainEvent;
        const RARELY: Duration = Duration::from_secs(3_600);
        const LONG: Duration = Duration::from_secs(60);
        const SHORT: Duration = Duration::from_millis(300);
        let state = with_signing_validators_at(ForkName::Fulu, 8);
        let slot = state.slot();
        let admission = RpcAdmission::default();
        // `(emit the event, poll interval, deadline)`.
        let cases = [
            (true, RARELY, LONG),
            (false, SHORT, LONG),
            (false, Duration::from_millis(5), LONG),
        ];
        for (emit, poll, timeout) in cases {
            let (mut store, anchor) = beacon_store_at(state.clone());
            let block = phase0_beacon_block(slot + 1, anchor);
            let root = block.message_hash_tree_root();
            let bus = EventBus::new(8);
            let (ready, wait_started) = tokio::sync::oneshot::channel();
            let started = Instant::now();
            let waiting = {
                let (store, admission, bus) = (store.clone(), admission.clone(), bus.clone());
                tokio::spawn(async move {
                    let looking =
                        wait_for_block_polling(&store, &admission, Some(&bus), root, timeout, poll);
                    tokio::pin!(looking);
                    // The first look finds nothing; the wait has subscribed.
                    let first = futures_util::poll!(looking.as_mut());
                    assert!(first.is_pending(), "nothing is stored yet");
                    ready.send(()).unwrap();
                    looking.await
                })
            };
            wait_started.await.unwrap();
            store.insert_signed_block(root, block).unwrap();
            store.insert_state(root, state.clone()).unwrap();
            if emit {
                bus.emit(ChainEvent::Block {
                    slot: slot + 1,
                    block: root,
                });
            }
            let answer = waiting.await.unwrap().unwrap();
            let waited = started.elapsed();
            assert!(answer.is_some(), "emit {emit}, poll {poll:?}");
            if poll == RARELY && emit {
                assert!(waited < LONG / 2, "woken by the event: {waited:?}");
            } else if poll == SHORT {
                assert!(waited >= SHORT, "found only by the next poll: {waited:?}");
            }
        }
    }

    /// A store, and a block on its anchor with the post-state it is stored
    /// with, both put in the store only when `stored`.
    fn stored_block(stored: bool) -> (Store, H256, containers::SignedBeaconBlock, BeaconState) {
        use crate::test_utils::{beacon_store_at, phase0_beacon_block};
        let state = with_signing_validators_at(ForkName::Fulu, 8);
        let slot = state.slot();
        let (mut store, anchor) = beacon_store_at(state.clone());
        let block = phase0_beacon_block(slot + 1, anchor);
        let root = block.message_hash_tree_root();
        if stored {
            store.insert_signed_block(root, block.clone()).unwrap();
            store.insert_state(root, state.clone()).unwrap();
        }
        (store, root, block, state)
    }

    /// The load's deadline bounds its admission too: with the publish gate's
    /// one permit held elsewhere and the gate's own queue bound a minute off,
    /// a block already stored is answered with the gate's `503` at the load's
    /// deadline, the later of the wait's own deadline and the grace after the
    /// look that found it, rather than held for that minute: the grace when
    /// the block is found near the wait's end, the wait's deadline when it is
    /// found early in a longer wait. With the permit free again, the block is
    /// found.
    #[tokio::test]
    async fn the_wait_for_a_block_queues_for_its_load_no_later_than_the_load_deadline() {
        use crate::beacon::admission::Gate;
        // `(the wait's timeout, the load's grace)`.
        let cases = [
            (Duration::from_millis(100), Duration::from_millis(300)),
            (Duration::from_millis(300), Duration::from_millis(50)),
        ];
        for (timeout, grace) in cases {
            let (store, root, _, _) = stored_block(true);
            let admission = RpcAdmission {
                publish_jobs: Gate::new("publish_jobs", 1, 4, Duration::from_secs(60)),
                ..RpcAdmission::default()
            };
            let bounds = WaitBounds {
                timeout,
                poll: BLOCK_POLL_INTERVAL,
                load_grace: grace,
            };

            let held_elsewhere = admission.publish_jobs.try_enter().unwrap();
            let started = Instant::now();
            let answer = wait_for_block_loading(
                &store,
                &admission,
                None,
                root,
                bounds,
                load_block_and_state,
            )
            .await;
            let waited = started.elapsed();
            match answer {
                Err(ApiError::ServiceUnavailable(_)) => {}
                Err(other) => panic!("expected the gate's 503, got {other:?}"),
                Ok(found) => panic!("expected the gate's 503, got a load: {}", found.is_some()),
            }
            let load_deadline = timeout.max(grace);
            assert!(
                waited >= load_deadline / 2 && waited < Duration::from_secs(10),
                "refused at the load's deadline ({load_deadline:?}), not the gate's: {waited:?}"
            );
            assert_eq!(admission.publish_jobs.waiting(), 0, "left the queue");

            drop(held_elsewhere);
            let found = wait_for_block(&store, &admission, None, root, Duration::from_secs(10))
                .await
                .unwrap();
            assert!(found.is_some(), "a freed gate admits the load");
        }
    }

    /// A block stored while the wait sleeps toward its deadline is found only
    /// by the look at that deadline, past which the wait itself would have
    /// no time left: the load still gets `BLOCK_LOAD_GRACE`, so the block is
    /// answered rather than refused with a `503`, within the grace.
    #[tokio::test]
    async fn a_block_found_by_the_last_look_still_loads_within_the_grace() {
        const DEADLINE: Duration = Duration::from_millis(200);
        let (mut store, root, block, state) = stored_block(false);
        let admission = RpcAdmission::default();
        let (ready, wait_started) = tokio::sync::oneshot::channel();
        let started = Instant::now();
        let waiting = {
            let (store, admission) = (store.clone(), admission.clone());
            tokio::spawn(async move {
                // No bus and a poll an hour apart: after the first look, the
                // next is the one at the deadline.
                let looking = wait_for_block_polling(
                    &store,
                    &admission,
                    None,
                    root,
                    DEADLINE,
                    Duration::from_secs(3_600),
                );
                tokio::pin!(looking);
                let first = futures_util::poll!(looking.as_mut());
                assert!(first.is_pending(), "nothing is stored yet");
                ready.send(()).unwrap();
                looking.await
            })
        };
        wait_started.await.unwrap();
        store.insert_signed_block(root, block).unwrap();
        store.insert_state(root, state).unwrap();

        let answer = waiting.await.unwrap();
        let waited = started.elapsed();
        let found = answer.expect("loaded within the grace, not refused at the deadline");
        assert!(found.is_some(), "the block is answered");
        assert!(
            waited >= DEADLINE && waited < DEADLINE + BLOCK_LOAD_GRACE,
            "found by the last look and loaded within the grace: {waited:?}"
        );
        assert_eq!(admission.publish_jobs.available(), 2, "the permit returned");
    }

    /// A load that outlasts its grace is the gate's `503` at the load's
    /// deadline, and its task runs on to the end holding its permit, which
    /// is released only once the load returns.
    #[tokio::test]
    async fn a_load_past_its_grace_is_a_503_and_keeps_its_permit_until_it_ends() {
        use crate::beacon::admission::Gate;
        use std::sync::atomic::{AtomicBool, Ordering};
        const GRACE: Duration = Duration::from_millis(100);
        const SLOW_LOAD: Duration = Duration::from_millis(800);
        let (store, root, _, _) = stored_block(true);
        let admission = RpcAdmission {
            publish_jobs: Gate::new("publish_jobs", 1, 4, Duration::from_secs(60)),
            ..RpcAdmission::default()
        };
        let bounds = WaitBounds {
            timeout: Duration::from_millis(10),
            poll: BLOCK_POLL_INTERVAL,
            load_grace: GRACE,
        };
        let finished = Arc::new(AtomicBool::new(false));
        let slow_load = {
            let finished = Arc::clone(&finished);
            move |store: &Store, root: H256| {
                std::thread::sleep(SLOW_LOAD);
                let found = load_block_and_state(store, root);
                finished.store(true, Ordering::SeqCst);
                found
            }
        };

        let started = Instant::now();
        let answer =
            wait_for_block_loading(&store, &admission, None, root, bounds, slow_load).await;
        let waited = started.elapsed();
        match answer {
            Err(ApiError::ServiceUnavailable(_)) => {}
            Err(other) => panic!("expected the gate's 503, got {other:?}"),
            Ok(found) => panic!("expected the gate's 503, got a load: {}", found.is_some()),
        }
        assert!(
            waited >= GRACE && waited < SLOW_LOAD,
            "refused at the load's deadline, not the load's end: {waited:?}"
        );
        assert!(!finished.load(Ordering::SeqCst), "the load still runs");
        assert_eq!(
            admission.publish_jobs.available(),
            0,
            "and keeps its permit"
        );

        let ended = Instant::now() + Duration::from_secs(10);
        while admission.publish_jobs.available() == 0 {
            assert!(Instant::now() < ended, "the permit was never released");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            finished.load(Ordering::SeqCst),
            "released once the load ended"
        );
    }

    /// `produceBlockV4` and the envelope read run under the proposal gate and
    /// no other: with it full each is a `503`, while with the duty gate full
    /// (a flood of duty or `liveness` requests) or `jobs` full each answers.
    /// Both bodies are the values the `json!` bodies they replaced wrote: the
    /// production's five fields and its contents, the envelope's version and
    /// the envelope.
    #[tokio::test]
    async fn production_and_the_envelope_read_are_admitted_through_the_proposal_gate() {
        use crate::beacon::admission::Gate;
        let node = producing_node().await;
        let slot = node.head.slot() + 1;
        let full = || Gate::new("full", 1, 0, Duration::ZERO);
        let proposals_full = RpcAdmission {
            proposal_jobs: full(),
            ..RpcAdmission::default()
        };
        let duties_full = RpcAdmission {
            duty_jobs: full(),
            ..RpcAdmission::default()
        };
        let jobs_full = RpcAdmission {
            jobs: full(),
            ..RpcAdmission::default()
        };
        let _proposal = proposals_full.proposal_jobs.try_enter().unwrap();
        let _duty = duties_full.duty_jobs.try_enter().unwrap();
        let _job = jobs_full.jobs.try_enter().unwrap();
        let produce = || {
            Request::post(format!(
                "/eth/v4/validator/blocks/{slot}?randao_reveal=0x{}&include_payload=true&skip_randao_verification",
                hex::encode(bls::G2_POINT_AT_INFINITY)
            ))
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(EMPTY_CONFIG))
            .unwrap()
        };
        let with = |admission: &RpcAdmission| node.app.clone().layer(Extension(admission.clone()));

        let (status, _) = respond(with(&proposals_full), produce()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, json) = respond(with(&duties_full), produce()).await;
        assert_eq!(status, StatusCode::OK, "a full duty gate: {json}");
        let (status, json) = respond(with(&jobs_full), produce()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        let contents: GloasBlockContents =
            serde_json::from_value(json["data"].clone()).expect("the block contents");
        assert_eq!(
            json,
            serde_json::json!({
                "version": "gloas",
                "consensus_block_value": "0",
                "execution_payload_value": json["execution_payload_value"],
                "execution_payload_included": true,
                "data": contents,
            })
        );

        let envelope = || {
            Request::get(format!(
                "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
                hex::encode(contents.block.hash_tree_root().0)
            ))
            .body(Body::empty())
            .unwrap()
        };
        let (status, _) = respond(with(&proposals_full), envelope()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        let (status, json) = respond(with(&duties_full), envelope()).await;
        assert_eq!(status, StatusCode::OK, "a full duty gate: {json}");
        let (status, json) = respond(with(&jobs_full), envelope()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json,
            serde_json::json!({
                "version": "gloas",
                "data": contents.execution_payload_envelope,
            })
        );
    }

    /// Over HTTP: [`MAX_CACHED_PAYLOADS`] productions made with a slot's
    /// verified reveal before its proposer asks (anyone can replay it once
    /// the proposer's first block of the epoch is gossiped) keep the proposer
    /// out neither with `include_payload=true` nor with `false`: each of its
    /// productions is a `200` and is cached, evicting the oldest replay, and
    /// the cache stays within its bounds. In the next slot too, whose replays
    /// evict the earlier slot's productions first. A `skip_randao_verification`
    /// production finds no room among the replays and is still a `200`, only
    /// not cached.
    #[tokio::test]
    async fn replayed_reveals_filling_the_cache_cannot_keep_a_proposer_out() {
        let node = producing_node().await;
        for slot in [node.head.slot() + 1, node.head.slot() + 2] {
            let reveal = node.reveal(slot);
            let mut replays = Vec::new();
            for graffiti in 0..MAX_CACHED_PAYLOADS {
                let root = node.produce(slot, Some(reveal), graffiti, true).await;
                replays.push(root.expect("a replay is served too"));
                assert!(held(&node.cache).0 <= MAX_CACHED_PAYLOADS);
            }
            assert_eq!(held_slots(&node.cache), vec![slot]);
            // An unverified production finds no room among them: still a
            // `200`, with its payload or without, only not cached, and it
            // evicts nothing.
            let before = held(&node.cache);
            for (i, include_payload) in [true, false].into_iter().enumerate() {
                let skipped = node.produce(slot, None, 500 + i, include_payload).await;
                let skipped = skipped.expect("served though not cached");
                assert!(!node.serves_envelope(slot, skipped).await, "not cached");
                assert_eq!(held(&node.cache), before);
            }
            for replay in &replays {
                assert!(node.serves_envelope(slot, *replay).await);
            }
            for (oldest, include_payload) in [true, false].into_iter().enumerate() {
                let graffiti = 1000 + oldest;
                let proposal = node
                    .produce(slot, Some(reveal), graffiti, include_payload)
                    .await
                    .expect("the proposer is served");
                assert!(
                    node.serves_envelope(slot, proposal).await,
                    "its payload is cached, include_payload={include_payload}"
                );
                assert_eq!(held_verified(&node.cache, slot, proposal), Some(true));
                assert!(
                    !node.serves_envelope(slot, replays[oldest]).await,
                    "the oldest replay made room"
                );
                assert!(node.serves_envelope(slot, replays[oldest + 1]).await);
                let (entries, bytes) = held(&node.cache);
                assert_eq!(entries, MAX_CACHED_PAYLOADS);
                assert!(bytes <= MAX_CACHED_PAYLOAD_BYTES);
            }
        }
    }

    /// Over HTTP: [`MAX_CACHED_PAYLOADS`] `skip_randao_verification`
    /// productions, which anyone can ask for, keep a verified proposal out
    /// neither in their slot nor in the next, and evict or downgrade neither,
    /// whether they come before or after it.
    #[tokio::test]
    async fn skipped_reveals_cannot_block_evict_or_downgrade_a_verified_proposal() {
        let node = producing_node().await;
        let slot = node.head.slot() + 1;
        let next = slot + 1;
        node.flood(slot, 0).await;
        let proposal = node.produce(slot, Some(node.reveal(slot)), 0, true).await;
        let proposal = proposal.expect("room is made for a verified proposal");
        node.flood(slot, MAX_CACHED_PAYLOADS).await;
        assert!(node.serves_envelope(slot, proposal).await);

        node.flood(next, 2 * MAX_CACHED_PAYLOADS).await;
        let next_proposal = node.produce(next, Some(node.reveal(next)), 0, false).await;
        let next_proposal = next_proposal.expect("room is made in the next slot too");
        node.flood(next, 3 * MAX_CACHED_PAYLOADS).await;
        assert!(node.serves_envelope(slot, proposal).await);
        assert!(node.serves_envelope(next, next_proposal).await);
        assert_eq!(held_verified(&node.cache, slot, proposal), Some(true));
        assert_eq!(held_verified(&node.cache, next, next_proposal), Some(true));
        assert_eq!(held(&node.cache).0, MAX_CACHED_PAYLOADS);
    }

    /// A publication claims to originate only a block whose root this node
    /// built, and only the envelope of the payload it built that block on;
    /// anything else is an API submission of unknown provenance.
    #[test]
    fn only_what_this_node_built_is_published_as_its_own() {
        let built = BuiltBlocks::default();
        let (ours, on_bid, theirs) = (
            H256::repeat_byte(1),
            H256::repeat_byte(2),
            H256::repeat_byte(3),
        );
        let (payload, other_payload) = (H256::repeat_byte(0xaa), H256::repeat_byte(0xee));

        assert_eq!(built.block_role(11, ours, 4), Role::ApiSubmission);
        built.record(11, ours, Some(payload));
        built.record(11, on_bid, None);
        assert_eq!(built.block_role(11, ours, 4), Role::built_for(11, 4));
        assert_eq!(built.block_role(11, on_bid, 4), Role::built_for(11, 4));
        assert_eq!(built.block_role(11, theirs, 4), Role::ApiSubmission);
        assert_eq!(built.block_role(12, ours, 4), Role::ApiSubmission);
        assert_eq!(
            Role::built_for(11, 4),
            Role::Originator {
                reference: "proposer_duty/11/4".into()
            }
        );

        // Only the envelope of this node's own payload for that block.
        assert_eq!(
            built.envelope_role(11, ours, payload, 4),
            Role::built_for(11, 4)
        );
        assert_eq!(
            built.envelope_role(11, ours, other_payload, 4),
            Role::ApiSubmission
        );
        assert_eq!(
            built.envelope_role(11, on_bid, payload, 4),
            Role::ApiSubmission
        );
        assert_eq!(
            built.envelope_role(11, theirs, payload, 4),
            Role::ApiSubmission
        );

        // The current and previous slot, as the payload cache keeps them.
        built.record(12, theirs, None);
        assert_eq!(built.block_role(11, ours, 4), Role::built_for(11, 4));
        built.record(13, theirs, None);
        assert_eq!(built.block_role(11, ours, 4), Role::ApiSubmission);
        built.record(11, ours, Some(payload));
        assert_eq!(
            built.block_role(11, ours, 4),
            Role::ApiSubmission,
            "too old to note"
        );

        // Bounded however many productions one slot sees.
        for byte in 0..=u8::MAX {
            built.record(13, H256::repeat_byte(byte), None);
        }
        assert_eq!(built.0.lock().unwrap().len(), MAX_BUILT_BLOCKS);
    }

    /// A store holding the built block and its post-state (the way the chain
    /// actor stores an import), with the gloas schedule.
    fn store_with_block(
        state: &BeaconState,
        produced: &GloasProduced,
        signature: BlsSignature,
    ) -> (Store, H256, BeaconState) {
        let (mut store, _anchor) = beacon_store_with_config(state.clone(), config());
        let root = produced.block.hash_tree_root();
        let post = post_state(state, &produced.block);
        store
            .insert_signed_block(
                root,
                containers::SignedBeaconBlock::Gloas(containers::gloas::SignedBeaconBlock {
                    message: produced.block.clone(),
                    signature,
                }),
            )
            .unwrap();
        store.insert_state(root, post.clone()).unwrap();
        (store, root, post)
    }

    fn envelope_request(included: Option<&str>, body: Vec<u8>) -> (HeaderMap, Vec<u8>) {
        let mut headers = HeaderMap::new();
        headers.insert("eth-consensus-version", HeaderValue::from_static("gloas"));
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static(crate::SSZ_CONTENT_TYPE),
        );
        if let Some(included) = included {
            headers.insert(
                "eth-blob-data-included",
                HeaderValue::from_str(included).unwrap(),
            );
        }
        (headers, body)
    }

    /// The same as [`envelope_request`] with a JSON body, the Beacon API's
    /// default encoding for a submission.
    fn json_envelope_request(included: Option<&str>, body: Vec<u8>) -> (HeaderMap, Vec<u8>) {
        let (mut headers, body) = envelope_request(included, body);
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        (headers, body)
    }

    #[tokio::test]
    async fn an_envelope_is_accepted_as_json_exactly_as_it_is_as_ssz() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);

        let mut published = Vec::new();
        for json in [false, true] {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let (headers, body) = if json {
                json_envelope_request(Some("false"), serde_json::to_vec(&signed).unwrap())
            } else {
                envelope_request(Some("false"), signed.to_ssz())
            };
            let response = post_envelope_waiting(
                &store,
                &p2p,
                &PayloadCache::default(),
                &headers,
                &body,
                wait,
            )
            .await;
            assert_eq!(response.status(), StatusCode::ACCEPTED, "json: {json}");
            published.push(network.envelopes.lock().unwrap().clone());
        }
        assert_eq!(published[0].len(), 1);
        assert_eq!(published[0], published[1]);

        // The same refusals: a forged signature, and a body that is not an envelope.
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let mut forged = signed.clone();
        forged.signature =
            sign_envelope(&post, produced.block.proposer_index + 1, &produced.envelope);
        let (headers, body) =
            json_envelope_request(Some("false"), serde_json::to_vec(&forged).unwrap());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let (headers, body) = json_envelope_request(Some("false"), b"{\"message\": 1}".to_vec());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    /// A produced block with no blobs, so the envelope needs no columns.
    fn produced_without_blobs(state: &BeaconState) -> GloasProduced {
        produced_without_blobs_on(state, |_| {})
    }

    /// [`produced_without_blobs`] with `edit` applied to the payload the
    /// execution client built before the block's bid commits to it.
    fn produced_without_blobs_on(
        state: &BeaconState,
        edit: impl FnOnce(&mut gloas::ExecutionPayload),
    ) -> GloasProduced {
        use ethlambda_state_transition::beacon::gloas_block_production::{
            GloasBlockInputs, assemble_gloas_block, gloas_payload_inputs,
            test_support::{payload_for, randao_reveal},
        };
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let mut execution_payload = payload_for(&inputs);
        edit(&mut execution_payload);
        let produced = assemble_gloas_block(
            state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate:
                    ethlambda_state_transition::beacon::block_production::empty_sync_aggregate(),
                randao_reveal: randao_reveal(state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload,
                blob_kzg_commitments: Vec::new(),
                execution_requests: ExecutionRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions::default(),
        )
        .unwrap();
        gloas_only(produced)
    }

    /// The status and the `message` of an error response.
    async fn refusal(response: Response) -> (StatusCode, String) {
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
        (
            status,
            json["message"].as_str().unwrap_or_default().to_string(),
        )
    }

    /// A sync aggregate of committee `positions` signing `root` under the
    /// state's own domain for slot `state.slot - 1`, the check
    /// `process_sync_aggregate` holds a block's aggregate to.
    fn sync_aggregate_over(state: &BeaconState, root: H256, positions: &[usize]) -> SyncAggregate {
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        let previous_slot = state.slot() - 1;
        let domain = get_domain(
            state,
            constants::DOMAIN_SYNC_COMMITTEE,
            Some(compute_epoch_at_slot(previous_slot)),
        );
        let signing_root = compute_signing_root(root, domain);
        let (committee, _) = state.sync_committees().unwrap();
        let mut aggregate = empty_sync_aggregate();
        let mut signatures = Vec::new();
        for &position in positions {
            let pubkey = committee.pubkeys[position];
            let index = (0..64)
                .find(|&index| state.validator(index).unwrap().pubkey == pubkey)
                .expect("the committee is drawn from the registry");
            signatures.push(sign_for(index as usize, signing_root));
            aggregate.sync_committee_bits.set(position, true).unwrap();
        }
        aggregate.sync_committee_signature = bls::aggregate(&signatures).unwrap();
        aggregate
    }

    /// `assemble` over the fixture's build state with `candidate` pooled.
    fn assembled_with(state: &BeaconState, candidate: Option<SyncAggregate>) -> GloasProduced {
        assembled_from(
            state,
            Candidates {
                attestations: Vec::new(),
                operations: Operations::default(),
                payload_attestations: Vec::new(),
                sync_aggregate: candidate,
            },
        )
    }

    /// `assemble` over the fixture's build state with `candidates` pooled.
    fn assembled_from(state: &BeaconState, candidates: Candidates) -> GloasProduced {
        use ethlambda_state_transition::beacon::gloas_block_production::test_support::{
            payload_for, randao_reveal,
        };
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let built = BuiltGloasPayload {
            execution_payload: payload_for(&inputs),
            block_value: Default::default(),
            blobs_bundle: Default::default(),
            execution_requests: Vec::new(),
            should_override_builder: false,
        };
        let prepared = Prepared {
            state: state.clone(),
            inputs,
            proposer: get_beacon_proposer_index(state).unwrap(),
            head_root: H256::repeat_byte(5),
            head_slot: state.slot() - 1,
            parent_requests: requests.clone(),
            preferences: None,
            parent_payload_gas_limit: ParentPayloadGasLimit::Absent,
            options: BlockProcessingOptions::default(),
            pubkey_indices: Default::default(),
            active_balances: Default::default(),
        };
        let produced = assemble(
            &config(),
            &prepared,
            &built,
            requests,
            BodyCandidates::Gloas {
                candidates,
                randao_reveal: randao_reveal(state),
            },
            Bytes32::ZERO,
        )
        .unwrap();
        gloas_only(produced)
    }

    #[test]
    fn a_pooled_proposer_slashing_is_packed_into_the_gloas_body() {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::state_to_build_on, helpers::test_state::sign_for,
        };
        use ethlambda_types::beacon::containers::shared::{
            BeaconBlockHeader, ProposerSlashing, SignedBeaconBlockHeader,
        };
        let state = state_to_build_on();
        // Not the block's own proposer, which the slashing would leave slashed.
        let proposer = get_beacon_proposer_index(&state).unwrap();
        let offender = (proposer + 1) % state.validator_count() as u64;
        let slot = state.slot() - 1;
        let domain = get_domain(
            &state,
            constants::DOMAIN_BEACON_PROPOSER,
            Some(compute_epoch_at_slot(slot)),
        );
        let signed = |body_byte: u8| {
            let message = BeaconBlockHeader {
                slot,
                proposer_index: offender,
                body_root: H256::repeat_byte(body_byte),
                ..Default::default()
            };
            let signing_root = compute_signing_root(message.hash_tree_root(), domain);
            SignedBeaconBlockHeader {
                message,
                signature: sign_for(offender as usize, signing_root),
            }
        };
        let slashing = ProposerSlashing {
            signed_header_1: signed(1),
            signed_header_2: signed(2),
        };
        // A second, forged copy for another validator: packing drops it.
        let mut forged = slashing.clone();
        forged.signed_header_1.message.proposer_index = (offender + 1) % 64;
        forged.signed_header_2.message.proposer_index = (offender + 1) % 64;
        let produced = assembled_from(
            &state,
            Candidates {
                attestations: Vec::new(),
                operations: Operations {
                    proposer_slashings: vec![slashing.clone(), forged],
                    ..Operations::default()
                },
                payload_attestations: Vec::new(),
                sync_aggregate: None,
            },
        );
        assert_eq!(
            produced.block.body.proposer_slashings.to_vec(),
            vec![slashing]
        );
    }

    /// Gloas applies the parent payload's execution requests before the
    /// block's operations, so a pooled exit for a validator the parent's
    /// full-exit request has already exited would fail the block. Packing
    /// leaves it out, and packs it when the parent carries no such request.
    #[test]
    fn an_exit_the_parent_payload_already_started_is_not_packed() {
        use ethlambda_state_transition::beacon::helpers::test_state::sign_for;
        use ethlambda_types::beacon::containers::{
            electra::WithdrawalRequest,
            shared::{SignedVoluntaryExit, VoluntaryExit},
        };
        use ethlambda_types::beacon::signing::compute_domain;

        // Every validator of the fixture is active since epoch 0; with no
        // `SHARD_COMMITTEE_PERIOD` any of them may exit at the state's epoch.
        let mut config = config();
        config.shard_committee_period = 0;
        let mut state = state_to_build_on();
        let exiting = 3u64;
        let address = ExecutionAddress::repeat_byte(0x42);
        {
            let validator = state.validator_mut(exiting).unwrap();
            let mut credentials = [0u8; 32];
            credentials[0] = constants::ETH1_ADDRESS_WITHDRAWAL_PREFIX;
            credentials[12..].copy_from_slice(&address.0);
            validator.withdrawal_credentials = H256(credentials);
        }
        state.apply_pending_mutations();

        let message = VoluntaryExit {
            epoch: 0,
            validator_index: exiting,
        };
        let domain = compute_domain(
            constants::DOMAIN_VOLUNTARY_EXIT,
            config.capella_fork_version,
            state.genesis_validators_root(),
        );
        let exit = SignedVoluntaryExit {
            message,
            signature: sign_for(
                exiting as usize,
                compute_signing_root(message.hash_tree_root(), domain),
            ),
        };
        let full_exit = WithdrawalRequest {
            source_address: address,
            validator_pubkey: state.validator(exiting).unwrap().pubkey,
            amount: constants::FULL_EXIT_REQUEST_AMOUNT,
        };
        let requests = ExecutionRequests {
            withdrawals: vec![full_exit].try_into().unwrap(),
            ..Default::default()
        };

        // The request does exit the validator once applied.
        let mut applied = state.clone();
        apply_parent_execution_payload(
            &mut applied,
            &requests,
            &config,
            &ActiveBalanceCache::default(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        assert_ne!(
            applied.validator(exiting).unwrap().exit_epoch,
            constants::FAR_FUTURE_EPOCH
        );

        let packed_exits = |parent_requests: ExecutionRequests| {
            // Packing reads no payload input.
            let inputs = gloas_payload_inputs(
                &state,
                true,
                &ExecutionRequests::default(),
                &config,
                &PubkeyIndexCache::default(),
            )
            .unwrap();
            let prepared = Prepared {
                state: state.clone(),
                inputs,
                proposer: get_beacon_proposer_index(&state).unwrap(),
                head_root: H256::repeat_byte(5),
                head_slot: state.slot() - 1,
                parent_requests,
                preferences: None,
                parent_payload_gas_limit: ParentPayloadGasLimit::Absent,
                options: BlockProcessingOptions::default(),
                pubkey_indices: Default::default(),
                active_balances: Default::default(),
            };
            let candidates = Candidates {
                attestations: Vec::new(),
                operations: Operations {
                    voluntary_exits: vec![exit.clone()],
                    ..Operations::default()
                },
                payload_attestations: Vec::new(),
                sync_aggregate: None,
            };
            pack(&config, &prepared, candidates)
                .operations
                .voluntary_exits
        };
        assert_eq!(
            packed_exits(ExecutionRequests::default()),
            vec![exit.clone()]
        );
        assert!(packed_exits(requests).is_empty());
    }

    #[test]
    fn a_pooled_sync_aggregate_is_included_and_a_wrong_one_becomes_the_empty_aggregate() {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::state_to_build_on,
            helpers::accessors::get_block_root_at_slot,
        };
        let state = state_to_build_on();
        let parent_root = get_block_root_at_slot(&state, state.slot() - 1).unwrap();

        let good = sync_aggregate_over(&state, parent_root, &[0, 1, 2]);
        let produced = assembled_with(&state, Some(good.clone()));
        assert_eq!(produced.block.body.sync_aggregate, good);

        let wrong = sync_aggregate_over(&state, H256::repeat_byte(1), &[0, 1, 2]);
        let produced = assembled_with(&state, Some(wrong));
        assert_eq!(produced.block.body.sync_aggregate, empty_sync_aggregate());

        let produced = assembled_with(&state, None);
        assert_eq!(produced.block.body.sync_aggregate, empty_sync_aggregate());
    }

    fn signed_envelope(
        post: &BeaconState,
        produced: &GloasProduced,
    ) -> SignedExecutionPayloadEnvelope {
        SignedExecutionPayloadEnvelope {
            message: produced.envelope.clone(),
            signature: sign_envelope(post, produced.block.proposer_index, &produced.envelope),
        }
    }

    #[tokio::test]
    async fn a_signed_envelope_for_a_held_block_is_gossiped() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_millis(100),
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let published = network.envelopes.lock().unwrap();
        assert_eq!(published.len(), 1);
        assert_eq!(published[0].0, signed);
        assert!(published[0].1.is_empty());
    }

    #[test]
    fn broadcast_validation_names_three_levels_and_defaults_to_gossip() {
        assert_eq!(
            EnvelopeValidation::parse(None).unwrap(),
            EnvelopeValidation::Gossip
        );
        for (name, level) in [
            ("gossip", EnvelopeValidation::Gossip),
            ("consensus", EnvelopeValidation::Consensus),
            (
                "consensus_and_equivocation",
                EnvelopeValidation::ConsensusAndEquivocation,
            ),
        ] {
            assert_eq!(EnvelopeValidation::parse(Some(name)).unwrap(), level);
        }
        assert!(EnvelopeValidation::parse(Some("full")).is_err());
    }

    /// `signed` posted at `level` to a node holding `store`: the status, the
    /// refusal's message (empty for none), and how many envelopes went to the
    /// network.
    async fn post_envelope_at(
        store: &Store,
        signed: &SignedExecutionPayloadEnvelope,
        level: EnvelopeValidation,
    ) -> (StatusCode, String, usize) {
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_emitting(
            store,
            &p2p,
            &PayloadCache::default(),
            None,
            &RpcAdmission::default(),
            &headers,
            Bytes::from(body),
            Duration::from_millis(100),
            level,
        )
        .await;
        let (status, message) = refusal(response).await;
        let published = network.envelopes.lock().unwrap().len();
        (status, message, published)
    }

    /// An envelope for a block built on `state` with `edit` applied to its
    /// message, and nothing else wrong with it: the block's bid commits to the
    /// hash of the edited payload (so it hashes to its block hash), and the
    /// bid's builder signed it. Returns the store holding the block and the
    /// envelope.
    fn committed_envelope(
        state: &BeaconState,
        edit: impl Fn(&mut containers::gloas::ExecutionPayloadEnvelope),
    ) -> (Store, SignedExecutionPayloadEnvelope) {
        let hash_of = |message: &containers::gloas::ExecutionPayloadEnvelope| {
            compute_execution_block_hash(
                &message.payload,
                message.parent_beacon_block_root,
                &get_execution_requests_list(&message.execution_requests),
            )
        };
        let mut edited = produced_without_blobs(state).envelope;
        edit(&mut edited);
        let committed_hash = hash_of(&edited);
        let committing =
            produced_without_blobs_on(state, |payload| payload.block_hash = committed_hash);
        let signature = sign_block(state, &committing.block);
        let (store, root, post) = store_with_block(state, &committing, signature);
        let mut message = committing.envelope.clone();
        edit(&mut message);
        assert_eq!(message.beacon_block_root, root);
        assert_eq!(
            hash_of(&message),
            message.payload.block_hash,
            "the payload hashes to the block hash the bid commits to"
        );
        let signed = SignedExecutionPayloadEnvelope {
            signature: sign_envelope(&post, committing.block.proposer_index, &message),
            message,
        };
        (store, signed)
    }

    const EVERY_LEVEL: [EnvelopeValidation; 3] = [
        EnvelopeValidation::Gossip,
        EnvelopeValidation::Consensus,
        EnvelopeValidation::ConsensusAndEquivocation,
    ];

    /// A valid envelope passes every level, its block's bid committing to its
    /// payload's hash as [`committed_envelope`]'s do.
    #[tokio::test]
    async fn a_valid_envelope_passes_every_level() {
        let state = state_to_build_on();
        let (store, signed) = committed_envelope(&state, |_| {});
        for level in EVERY_LEVEL {
            let (status, message, published) = post_envelope_at(&store, &signed, level).await;
            assert_eq!(
                (status, published),
                (StatusCode::ACCEPTED, 1),
                "{level:?}: {message}"
            );
        }
    }

    /// Gossip's `[REJECT]` rules on an envelope against its block, its
    /// block's post-state and its own lists (consensus-specs #5821, the
    /// envelope topic of gloas `p2p-interface.md`) hold at every level,
    /// `gossip` included: peers reject an envelope that breaks one and
    /// penalize the node that sent it. Each envelope here breaks one and
    /// nothing else ([`committed_envelope`]), and is refused, unpublished,
    /// naming the rule.
    #[tokio::test]
    async fn an_envelope_breaking_a_gossip_rule_is_refused_unpublished_at_every_level() {
        type Edit = fn(&mut containers::gloas::ExecutionPayloadEnvelope);
        let cases: [(&str, Edit); 8] = [
            ("slot_mismatch", |message| message.payload.slot_number += 1),
            ("parent_beacon_block_root_mismatch", |message| {
                message.parent_beacon_block_root = H256::repeat_byte(3)
            }),
            ("prev_randao", |message| {
                message.payload.prev_randao = Bytes32::repeat_byte(9)
            }),
            ("execution_requests_root_mismatch", |message| {
                message.execution_requests.deposits = vec![containers::electra::DepositRequest {
                    pubkey: Default::default(),
                    withdrawal_credentials: Bytes32::ZERO,
                    amount: 32_000_000_000,
                    signature: Default::default(),
                    index: 0,
                }]
                .into()
            }),
            ("parent_hash_mismatch", |message| {
                message.payload.parent_hash = H256::repeat_byte(7)
            }),
            ("payload_timestamp", |message| {
                message.payload.timestamp += 1
            }),
            ("withdrawals_mismatch", |message| {
                message.payload.withdrawals = vec![containers::capella::Withdrawal {
                    index: 0,
                    validator_index: 0,
                    address: Default::default(),
                    amount: 1,
                }]
                .try_into()
                .expect("within limit")
            }),
            ("empty_transaction", |message| {
                message.payload.transactions = vec![Vec::<u8>::new().into()]
                    .try_into()
                    .expect("within limit")
            }),
        ];
        let state = state_to_build_on();
        for (rule, edit) in cases {
            let (store, signed) = committed_envelope(&state, edit);
            for level in EVERY_LEVEL {
                let (status, message, published) = post_envelope_at(&store, &signed, level).await;
                assert_eq!(
                    (status, published),
                    (StatusCode::BAD_REQUEST, 0),
                    "{rule} at {level:?}: {message}"
                );
                assert_eq!(
                    message,
                    format!("the envelope fails gossip validation: reject: {rule}"),
                    "{level:?}"
                );
            }
        }
    }

    /// An envelope signed by the bid's builder and naming the bid's gas limit
    /// and block hash, whose payload does not hash to that block hash (a field
    /// the hash covers changed, here one no consensus rule reads), is refused
    /// at every level, `gossip` included (gossip's own `[REJECT]`), and is
    /// never handed to the network. p2p records the payload of an envelope
    /// this node publishes in the builder market under its block hash
    /// (`publish_execution_payload_envelope`), so a payload that only claims
    /// the hash would stand there for the one the bid committed to. The same
    /// envelope with the payload untouched passes every level.
    #[tokio::test]
    async fn an_envelope_whose_payload_does_not_hash_to_its_block_hash_is_refused_unpublished_at_every_level()
     {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let valid = signed_envelope(&post, &produced);
        let mut message = produced.envelope.clone();
        message.payload.state_root = Bytes32::repeat_byte(0x5e);
        let bid = &produced.block.body.signed_execution_payload_bid.message;
        assert_eq!(message.builder_index, bid.builder_index);
        assert_eq!(message.payload.gas_limit, bid.gas_limit);
        assert_eq!(message.payload.block_hash, bid.block_hash);
        let misnamed = SignedExecutionPayloadEnvelope {
            signature: sign_envelope(&post, produced.block.proposer_index, &message),
            message,
        };

        for level in [
            EnvelopeValidation::Gossip,
            EnvelopeValidation::Consensus,
            EnvelopeValidation::ConsensusAndEquivocation,
        ] {
            for (signed, accepted) in [(&misnamed, false), (&valid, true)] {
                let network = Arc::new(RecordingNetwork::default());
                let p2p: RpcToP2PRef = network.clone();
                let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
                let response = post_envelope_emitting(
                    &store,
                    &p2p,
                    &PayloadCache::default(),
                    None,
                    &RpcAdmission::default(),
                    &headers,
                    Bytes::from(body),
                    Duration::from_millis(100),
                    level,
                )
                .await;
                let published = network.envelopes.lock().unwrap().len();
                if accepted {
                    assert_eq!(response.status(), StatusCode::ACCEPTED, "{level:?}");
                    assert_eq!(published, 1, "{level:?}");
                } else {
                    assert_eq!(
                        refusal(response).await,
                        (
                            StatusCode::BAD_REQUEST,
                            "the envelope's payload does not hash to its block_hash".to_string()
                        ),
                        "{level:?}"
                    );
                    assert_eq!(published, 0, "{level:?}");
                }
            }
        }
    }

    /// The signature is checked before the payload's block hash is computed:
    /// an envelope whose payload does not hash to its block hash and whose
    /// signature is not over it (the valid envelope's, its payload's
    /// `state_root` changed after signing) is refused for its signature at
    /// every level, so an envelope nobody authorized never gets to the block
    /// hash's work. It is never handed to the network.
    #[tokio::test]
    async fn an_unsigned_envelope_is_refused_on_its_signature_before_its_payload_is_hashed() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let mut unsigned = signed_envelope(&post, &produced);
        unsigned.message.payload.state_root = Bytes32::repeat_byte(0x5e);

        for level in [
            EnvelopeValidation::Gossip,
            EnvelopeValidation::Consensus,
            EnvelopeValidation::ConsensusAndEquivocation,
        ] {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let (headers, body) = envelope_request(Some("false"), unsigned.to_ssz());
            let response = post_envelope_emitting(
                &store,
                &p2p,
                &PayloadCache::default(),
                None,
                &RpcAdmission::default(),
                &headers,
                Bytes::from(body),
                Duration::from_millis(100),
                level,
            )
            .await;
            assert_eq!(
                refusal(response).await,
                (
                    StatusCode::BAD_REQUEST,
                    "invalid envelope signature".to_string()
                ),
                "{level:?}"
            );
            assert!(network.envelopes.lock().unwrap().is_empty(), "{level:?}");
        }
    }

    /// An envelope whose gas limit is not its bid's is refused at every level,
    /// `gossip` included (gossip's own `[REJECT]`), however well it is signed,
    /// and is never handed to the network. That is what keeps it out of the
    /// builder market: p2p records the payload of an envelope this node
    /// publishes under its block hash (`publish_execution_payload_envelope`),
    /// gossip judges bids' gas limits against that record, and
    /// `produceBlockV4` falls back to it when the chain does not hold the
    /// parent payload.
    #[tokio::test]
    async fn an_envelope_off_its_bids_gas_limit_is_refused_unpublished_at_every_level() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let mut message = produced.envelope.clone();
        message.payload.gas_limit += 1;
        let off_gas = SignedExecutionPayloadEnvelope {
            signature: sign_envelope(&post, produced.block.proposer_index, &message),
            message,
        };

        for level in [
            EnvelopeValidation::Gossip,
            EnvelopeValidation::Consensus,
            EnvelopeValidation::ConsensusAndEquivocation,
        ] {
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let (headers, body) = envelope_request(Some("false"), off_gas.to_ssz());
            let response = post_envelope_emitting(
                &store,
                &p2p,
                &PayloadCache::default(),
                None,
                &RpcAdmission::default(),
                &headers,
                Bytes::from(body),
                Duration::from_millis(100),
                level,
            )
            .await;
            assert_eq!(
                refusal(response).await,
                (
                    StatusCode::BAD_REQUEST,
                    "the envelope does not fulfill the block's bid".to_string()
                ),
                "{level:?}"
            );
            assert!(network.envelopes.lock().unwrap().is_empty(), "{level:?}");
        }
    }

    #[tokio::test]
    async fn an_envelope_for_a_block_that_arrives_late_waits_for_it() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        // The block is imported only after the request is already waiting:
        // an empty store to start with, filled in by a second task.
        let (empty_store, _anchor) = beacon_store_with_config(state.clone(), config());
        let mut late_store = empty_store.clone();
        let block = store.get_signed_block(&root).unwrap().unwrap();
        let importer = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(200)).await;
            late_store.insert_signed_block(root, block).unwrap();
            late_store.insert_state(root, post).unwrap();
        });

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &empty_store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_secs(5),
        )
        .await;
        importer.await.unwrap();
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(network.envelopes.lock().unwrap().len(), 1);
    }

    #[tokio::test]
    async fn an_envelope_for_an_unknown_block_is_a_400_after_the_wait() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let post = post_state(&state, &produced.block);
        let signed = signed_envelope(&post, &produced);
        let (store, _anchor) = beacon_store_with_config(state, config());

        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let started = Instant::now();
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            Duration::from_millis(150),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(started.elapsed() >= Duration::from_millis(150));
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn a_bad_signature_a_wrong_bid_and_a_wrong_media_type_are_refused() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let cache = PayloadCache::default();
        let wait = Duration::from_millis(100);

        // Signed by someone else.
        let mut forged = signed_envelope(&post, &produced);
        forged.signature =
            sign_envelope(&post, produced.block.proposer_index + 1, &produced.envelope);
        let (headers, body) = envelope_request(Some("false"), forged.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // A payload other than the one the bid commits to.
        let mut other = signed_envelope(&post, &produced);
        other.message.payload.block_hash = H256::repeat_byte(0x77);
        let (headers, body) = envelope_request(Some("false"), other.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Any other content type is a 415 (JSON is accepted, see
        // `an_envelope_is_accepted_as_json_exactly_as_it_is_as_ssz`), and SSZ
        // bytes labelled JSON are not a JSON envelope.
        let signed = signed_envelope(&post, &produced);
        let (mut headers, body) = envelope_request(Some("false"), signed.to_ssz());
        headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/plain"));
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::UNSUPPORTED_MEDIA_TYPE);
        let (mut headers, body) = envelope_request(Some("false"), signed.to_ssz());
        headers.insert(
            header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // The blob-data header is required.
        let (headers, body) = envelope_request(None, signed.to_ssz());
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(network.envelopes.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_cached_envelope_is_served_for_its_slot_and_root_only() {
        let state = state_to_build_on();
        let produced = produced_without_blobs(&state);
        let root = produced.block.hash_tree_root();
        let slot = produced.block.slot;
        let (store, _anchor) = beacon_store_with_config(state, config());
        let app = routes().with_state(store);
        // The route layer's own cache cannot be reached from here, so the
        // handler is exercised directly through a router with a seeded one.
        let cache = PayloadCache::default();
        assert!(
            cache.insert(
                slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone().into(),
                    blobs: Vec::new(),
                    cell_proofs: Vec::new(),
                }),
                true,
            ),
            "room in the cache"
        );
        let seeded = Router::new()
            .route(
                "/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}",
                get(get_envelope),
            )
            .layer(Extension(cache));
        let uri = format!(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
            hex::encode(root.0)
        );
        let (status, json) = respond(
            seeded.clone(),
            Request::get(&uri).body(Body::empty()).unwrap(),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["version"], "gloas");
        assert_eq!(
            json["data"]["builder_index"],
            constants::BUILDER_INDEX_SELF_BUILD.to_string()
        );

        let ssz_request = Request::get(&uri)
            .header(header::ACCEPT, "application/octet-stream")
            .body(Body::empty())
            .unwrap();
        let response = seeded.clone().oneshot(ssz_request).await.unwrap();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(bytes.as_ref(), produced.envelope.to_ssz().as_slice());

        let other = format!(
            "/eth/v1/validator/execution_payload_envelopes/{slot}/0x{}",
            "11".repeat(32)
        );
        let (status, _) = respond(seeded, Request::get(other).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        // The unseeded production router answers 404 too.
        let (status, _) = respond(app, Request::get(&uri).body(Body::empty()).unwrap()).await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }

    /// A block carrying one real blob, its signed envelope, and the body the
    /// stateless form of the publish endpoint takes.
    struct WithBlob {
        state: BeaconState,
        produced: GloasProduced,
        blob: Vec<u8>,
        proofs: Vec<KzgProof>,
    }

    fn with_blob() -> WithBlob {
        use ethlambda_state_transition::beacon::{
            gloas_block_production::test_support::{payload_for, randao_reveal},
            kzg::{blob_to_kzg_commitment, compute_cells_and_kzg_proofs},
        };
        let state = state_to_build_on();
        let mut blob = vec![0u8; ethlambda_types::beacon::preset::BYTES_PER_BLOB];
        for (i, element) in blob.chunks_mut(32).enumerate() {
            element[31] = (i % 100) as u8;
        }
        let commitment = blob_to_kzg_commitment(&blob).unwrap();
        let (_, proofs) = compute_cells_and_kzg_proofs(&blob).unwrap();
        let requests = ExecutionRequests::default();
        let inputs = gloas_payload_inputs(
            &state,
            true,
            &requests,
            &config(),
            &PubkeyIndexCache::default(),
        )
        .unwrap();
        let produced = assemble_gloas_block(
            &state,
            GloasBlockInputs {
                operations: Default::default(),
                sync_aggregate:
                    ethlambda_state_transition::beacon::block_production::empty_sync_aggregate(),
                randao_reveal: randao_reveal(&state),
                graffiti: Bytes32::ZERO,
                attestations: Vec::new(),
                payload_attestations: Vec::new(),
                parent_execution_requests: requests,
                execution_payload: payload_for(&inputs),
                blob_kzg_commitments: vec![commitment],
                execution_requests: ExecutionRequests::default(),
            },
            &config(),
            &PubkeyIndexCache::default(),
            ethlambda_state_transition::beacon::stf::block::BlockProcessingOptions::default(),
        )
        .unwrap();
        WithBlob {
            state,
            produced: gloas_only(produced),
            blob,
            proofs: proofs.to_vec(),
        }
    }

    #[tokio::test]
    async fn json_envelope_contents_carry_the_blobs_and_are_checked_like_ssz() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);
        let contents = |blob: &[u8]| GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.to_vec()]).unwrap(),
        };
        let send = |network: Arc<RecordingNetwork>, contents: GloasSignedEnvelopeContents| {
            let store = store.clone();
            async move {
                let p2p: RpcToP2PRef = network;
                let (headers, body) =
                    json_envelope_request(Some("true"), serde_json::to_vec(&contents).unwrap());
                post_envelope_waiting(
                    &store,
                    &p2p,
                    &PayloadCache::default(),
                    &headers,
                    &body,
                    wait,
                )
                .await
            }
        };

        let network = Arc::new(RecordingNetwork::default());
        let response = send(network.clone(), contents(&blob)).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(
            network.envelopes.lock().unwrap()[0].1.len(),
            ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
        );

        let mut tampered = blob.clone();
        tampered[63] ^= 1;
        let rejected = Arc::new(RecordingNetwork::default());
        let response = send(rejected.clone(), contents(&tampered)).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert!(rejected.envelopes.lock().unwrap().is_empty());
    }

    #[test]
    fn the_block_and_envelope_contents_round_trip_through_json() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (_store, _root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let contents = GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed,
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.clone()]).unwrap(),
        };
        let back: GloasSignedEnvelopeContents =
            serde_json::from_slice(&serde_json::to_vec(&contents).unwrap()).unwrap();
        assert_eq!(back, contents);

        let block_contents = GloasBlockContents {
            block: produced.block.clone(),
            execution_payload_envelope: produced.envelope.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs).unwrap(),
            blobs: blobs_list(vec![blob]).unwrap(),
        };
        let back: GloasBlockContents =
            serde_json::from_slice(&serde_json::to_vec(&block_contents).unwrap()).unwrap();
        assert_eq!(back, block_contents);
    }

    #[tokio::test]
    async fn an_envelope_with_blobs_gossips_every_column_and_verifies_only_blobs_in_the_body() {
        let WithBlob {
            state,
            produced,
            blob,
            proofs,
        } = with_blob();
        let signature = sign_block(&state, &produced.block);
        let (store, root, post) = store_with_block(&state, &produced, signature);
        let signed = signed_envelope(&post, &produced);
        let wait = Duration::from_millis(100);
        let contents = |blob: &[u8]| GloasSignedEnvelopeContents {
            signed_execution_payload_envelope: signed.clone(),
            kzg_proofs: CellKzgProofs::try_from(proofs.clone()).unwrap(),
            blobs: blobs_list(vec![blob.to_vec()]).unwrap(),
        };

        // Stateless: the blobs travel with the envelope.
        let network = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let (headers, body) = envelope_request(Some("true"), contents(&blob).to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        {
            let published = network.envelopes.lock().unwrap();
            assert_eq!(published.len(), 1);
            assert_eq!(
                published[0].1.len(),
                ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
            );
        }

        // A different blob under the same proofs does not verify.
        let mut tampered = blob.clone();
        tampered[63] ^= 1;
        let rejected = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = rejected.clone();
        let (headers, body) = envelope_request(Some("true"), contents(&tampered).to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        // Stateful: nothing cached means a 400, and the cached blobs are used when present.
        let (headers, body) = envelope_request(Some("false"), signed.to_ssz());
        let response = post_envelope_waiting(
            &store,
            &p2p,
            &PayloadCache::default(),
            &headers,
            &body,
            wait,
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let cache = PayloadCache::default();
        assert!(
            cache.insert(
                produced.block.slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone().into(),
                    blobs: vec![blob],
                    cell_proofs: proofs.clone(),
                }),
                true,
            ),
            "room in the cache"
        );
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        assert_eq!(rejected.envelopes.lock().unwrap().len(), 1);

        // A cached blob is this node's execution client's: its proofs are not
        // verified again, so even the tampered one is gossiped as built.
        let trusted = Arc::new(RecordingNetwork::default());
        let p2p: RpcToP2PRef = trusted.clone();
        let cache = PayloadCache::default();
        assert!(
            cache.insert(
                produced.block.slot,
                root,
                Arc::new(CachedPayload {
                    envelope: produced.envelope.clone().into(),
                    blobs: vec![tampered],
                    cell_proofs: proofs,
                }),
                true,
            ),
            "room in the cache"
        );
        let response = post_envelope_waiting(&store, &p2p, &cache, &headers, &body, wait).await;
        assert_eq!(response.status(), StatusCode::ACCEPTED);
        let published = trusted.envelopes.lock().unwrap();
        assert_eq!(
            published[0].1.len(),
            ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS
        );
    }

    /// A held gloas block with one blob, its signed envelope, and the blob
    /// with its cell proofs: what the tests of blobs a body sends back
    /// against the cached ones start from.
    struct SentBack {
        store: Store,
        root: H256,
        slot: Slot,
        signed: SignedExecutionPayloadEnvelope,
        envelope: gloas::ExecutionPayloadEnvelope,
        blob: Vec<u8>,
        proofs: Vec<KzgProof>,
    }

    impl SentBack {
        fn new() -> Self {
            let WithBlob {
                state,
                produced,
                blob,
                proofs,
            } = with_blob();
            let signature = sign_block(&state, &produced.block);
            let (store, root, post) = store_with_block(&state, &produced, signature);
            let signed = signed_envelope(&post, &produced);
            Self {
                store,
                root,
                slot: produced.block.slot,
                signed,
                envelope: produced.envelope,
                blob,
                proofs,
            }
        }

        /// The blob with one byte changed, which its proofs do not fit.
        fn tampered(&self) -> Vec<u8> {
            let mut tampered = self.blob.clone();
            tampered[63] ^= 1;
            tampered
        }

        /// A cache holding `blobs` and `proofs` under each of `keys`, as this
        /// node's own production of a block would have cached them.
        fn cache(
            &self,
            keys: &[(Slot, H256)],
            blobs: &[Vec<u8>],
            proofs: &[KzgProof],
        ) -> PayloadCache {
            let cache = PayloadCache::default();
            for &(slot, root) in keys {
                let payload = CachedPayload {
                    envelope: self.envelope.clone().into(),
                    blobs: blobs.to_vec(),
                    cell_proofs: proofs.to_vec(),
                };
                let held = cache.insert(slot, root, Arc::new(payload), true);
                assert!(held, "room in the cache");
            }
            cache
        }

        /// Posts the envelope with `blobs` and `proofs` in its body
        /// (`Eth-Blob-Data-Included: true`) against `cache`, on a network of
        /// its own: the answer's status, and how many columns went out with
        /// each envelope published.
        async fn post(
            &self,
            cache: &PayloadCache,
            blobs: &[Vec<u8>],
            proofs: &[KzgProof],
        ) -> (StatusCode, Vec<usize>) {
            let contents = GloasSignedEnvelopeContents {
                signed_execution_payload_envelope: self.signed.clone(),
                kzg_proofs: CellKzgProofs::try_from(proofs.to_vec()).unwrap(),
                blobs: blobs_list(blobs.to_vec()).unwrap(),
            };
            let network = Arc::new(RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let (headers, body) = envelope_request(Some("true"), contents.to_ssz());
            let wait = Duration::from_millis(100);
            let response =
                post_envelope_waiting(&self.store, &p2p, cache, &headers, &body, wait).await;
            let published = network
                .envelopes
                .lock()
                .unwrap()
                .iter()
                .map(|(_, columns)| columns.len())
                .collect();
            (response.status(), published)
        }
    }

    /// Blobs sent back as this node's own production cached them are taken
    /// from the cache, their proofs not verified again; blobs that differ
    /// from the cached ones are the caller's, and are verified.
    #[tokio::test]
    async fn blobs_sent_back_as_cached_are_not_verified_again_and_others_are() {
        let sent = SentBack::new();
        let own = [(sent.slot, sent.root)];
        let tampered = vec![sent.tampered()];

        // The cache holds a blob its proofs do not fit, and the body sends
        // that same blob and those same proofs back: accepted, every column
        // published, so its proofs were not verified.
        let cache = sent.cache(&own, &tampered, &sent.proofs);
        let (status, published) = sent.post(&cache, &tampered, &sent.proofs).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            published,
            [ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS]
        );

        // The cache holds the real blob and the body an altered one under the
        // same proofs: the body's blob is the caller's, verified, and
        // refused, with nothing published.
        let cache = sent.cache(&own, std::slice::from_ref(&sent.blob), &sent.proofs);
        let (status, published) = sent.post(&cache, &tampered, &sent.proofs).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(published.is_empty());
    }

    /// The cached blob sent back under other proofs is not what the cache
    /// holds: the proofs are compared with the cached ones as well as the
    /// blobs, so these are the caller's, verified, and refused.
    #[tokio::test]
    async fn cell_proofs_unlike_the_cached_ones_are_verified_even_with_the_cached_blob() {
        let sent = SentBack::new();
        // As many proofs as the cached ones, each a valid point, two of them
        // in each other's place: only the KZG check tells them apart.
        let mut swapped = sent.proofs.clone();
        swapped.swap(0, 1);
        assert_ne!(swapped, sent.proofs);
        let blobs = [sent.blob.clone()];
        let cache = sent.cache(&[(sent.slot, sent.root)], &blobs, &sent.proofs);
        let (status, published) = sent.post(&cache, &blobs, &swapped).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(published.is_empty());
    }

    /// The cache is read for the envelope's own slot and block root only: the
    /// same blob and proofs held under another slot or another block are no
    /// production of this block, so the body's are verified, and refused.
    #[tokio::test]
    async fn cached_blobs_are_taken_only_for_their_own_slot_and_block_root() {
        let sent = SentBack::new();
        let tampered = vec![sent.tampered()];
        let other_root = H256::repeat_byte(0xab);
        assert_ne!(other_root, sent.root);

        // Under the block's own key they are taken, proofs unverified.
        let cache = sent.cache(&[(sent.slot, sent.root)], &tampered, &sent.proofs);
        let (status, published) = sent.post(&cache, &tampered, &sent.proofs).await;
        assert_eq!(status, StatusCode::ACCEPTED);
        assert_eq!(
            published,
            [ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS]
        );

        for key in [(sent.slot + 1, sent.root), (sent.slot, other_root)] {
            let cache = sent.cache(&[key], &tampered, &sent.proofs);
            let (status, published) = sent.post(&cache, &tampered, &sent.proofs).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "cached under {key:?}");
            assert!(published.is_empty(), "cached under {key:?}");
        }
    }

    /// Lists one blob or one proof longer or shorter than the cached ones are
    /// not the cached ones, whatever they share with them: the cache is taken
    /// only for blobs and proofs equal in full, and a body one off is refused
    /// with nothing published.
    #[tokio::test]
    async fn blobs_or_proofs_more_or_fewer_than_the_cached_ones_are_refused() {
        let sent = SentBack::new();
        let blob = sent.blob.clone();
        let proofs = sent.proofs.clone();
        let cache = sent.cache(
            &[(sent.slot, sent.root)],
            std::slice::from_ref(&blob),
            &proofs,
        );
        let cases = [
            ("no blob", Vec::new(), Vec::new()),
            (
                "a blob more",
                vec![blob.clone(), blob.clone()],
                [proofs.clone(), proofs.clone()].concat(),
            ),
            (
                "a proof fewer",
                vec![blob.clone()],
                proofs[..proofs.len() - 1].to_vec(),
            ),
            (
                "a proof more",
                vec![blob.clone()],
                [proofs.clone(), vec![proofs[0]]].concat(),
            ),
        ];
        for (case, blobs, body_proofs) in cases {
            let (status, published) = sent.post(&cache, &blobs, &body_proofs).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{case}");
            assert!(published.is_empty(), "{case}");
        }
    }
}

#[cfg(test)]
#[path = "builder_market_tests.rs"]
pub(crate) mod builder_market_tests;
