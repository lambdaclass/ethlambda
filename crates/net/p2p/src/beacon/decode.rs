//! Fork-aware decode of every subscribed gossip topic.
//!
//! SSZ carries no type tag, so the fork has to come from context. On gossip
//! that context is the topic: `p2p-interface.md` types every topic by the fork
//! its digest names, so the gossip handler resolves the digest once
//! ([`parse_topic`], then the fork schedule) and decodes every fork-dependent
//! topic in that fork's container ([`decode_block_for_fork`],
//! [`decode_aggregate_for_fork`], [`decode_attester_slashing`],
//! [`decode_attestation`], [`decode_data_column_sidecar`]). The other topics
//! carry containers whose shape has not changed since the fork that introduced
//! them, so they decode with no fork lookup at all.
//!
//! Outside gossip there is no topic. A block or an aggregate read from storage
//! or a req/resp chunk decodes at the fork its own slot names, which sits at a
//! position fixed by the container's layout ([`decode_block`],
//! [`decode_aggregate_and_proof`], and [`decode_gossip`] for both).
//!
//! | Topic | Fork-dependent |
//! |---|---|
//! | `beacon_block` | Yes, every fork |
//! | `beacon_aggregate_and_proof` | Yes, at electra |
//! | `attester_slashing` | Yes, at electra |
//! | `beacon_attestation_{subnet_id}` | Yes, at electra |
//! | `voluntary_exit` | No |
//! | `proposer_slashing` | Yes, at PQ |
//! | `bls_to_execution_change` | No, capella onward |
//! | `sync_committee_contribution_and_proof` | No, altair onward |
//! | `data_column_sidecar_{subnet_id}` | Yes, at gloas |
//! | `execution_payload` | Yes, at heze and PQ |
//! | `payload_attestation_message` | Yes, at PQ |
//! | `execution_payload_bid`, `proposer_preferences` | Yes, at PQ |
//!
//! PQ signs with leanXMSS (EIP-8530), so every container that carries a
//! validator's or a builder's signature is its own there.

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants::SYNC_COMMITTEE_SUBNET_COUNT;
use ethlambda_types::beacon::containers::{
    DataColumnSidecar, PayloadAttestationMessage, SignedBeaconBlock, SignedExecutionPayloadBid,
    SignedExecutionPayloadEnvelope, SignedProposerPreferences, altair, capella, electra, gloas,
    phase0, pq, shared,
};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset;
use ethlambda_types::beacon::primitives::{ForkDigest, Slot};
use libssz::SszDecode as _;

use super::topics;

/// A kind of beacon gossip topic this node subscribes to, read from the kind
/// segment of a topic's name by [`TopicKind::parse`], the one place that says
/// which names are kinds and which subnets a network has.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TopicKind {
    /// A topic of one name, out of [`topics::SUBSCRIBED_TOPIC_KINDS`] and
    /// [`topics::GLOAS_TOPIC_KINDS`].
    Global(&'static str),
    /// `beacon_attestation_{subnet_id}`.
    Attestation { subnet_id: u64 },
    /// `sync_committee_{subnet_id}`.
    SyncCommittee { subnet_id: u64 },
    /// `data_column_sidecar_{subnet_id}`.
    DataColumn { subnet_id: u64 },
}

impl TopicKind {
    /// The kind `kind` spells, if it spells one canonically: a global kind, or
    /// a subnet family's prefix followed by a subnet id in canonical decimal
    /// below that family's subnet count. The counts are `config`'s, which a
    /// network may set, but for the sync committee's, a protocol constant.
    pub fn parse(kind: &str, config: &Config) -> Option<Self> {
        if let Some(&global) = topics::SUBSCRIBED_TOPIC_KINDS
            .iter()
            .chain(&topics::GLOAS_TOPIC_KINDS)
            .find(|&&global| global == kind)
        {
            return Some(Self::Global(global));
        }
        let subnet = |prefix: &str, count: u64| {
            kind.strip_prefix(prefix)
                .and_then(canonical_decimal)
                .filter(|&subnet_id| subnet_id < count)
        };
        let attestation = subnet(
            topics::BEACON_ATTESTATION_PREFIX,
            config.attestation_subnet_count,
        )
        .map(|subnet_id| Self::Attestation { subnet_id });
        let sync_committee = || {
            subnet(
                topics::SYNC_COMMITTEE_PREFIX,
                SYNC_COMMITTEE_SUBNET_COUNT as u64,
            )
            .map(|subnet_id| Self::SyncCommittee { subnet_id })
        };
        let data_column = || {
            subnet(
                topics::DATA_COLUMN_SIDECAR_PREFIX,
                config.data_column_sidecar_subnet_count,
            )
            .map(|subnet_id| Self::DataColumn { subnet_id })
        };
        attestation.or_else(sync_committee).or_else(data_column)
    }
}

/// A beacon gossip topic's fork digest and kind, read from its name, if the
/// name is spelled exactly as `p2p-interface.md` spells it:
/// `/eth2/{fork_digest}/{kind}/ssz_snappy`, the digest as eight lowercase hex
/// digits, and `kind` one [`TopicKind::parse`] reads under `config`.
///
/// Every topic this node joins is built by [`topics::topic_name`] in exactly
/// this spelling, so any other spelling names a topic no peer of this node
/// publishes on. The kind's fork is not checked here: that needs the fork the
/// digest is scheduled for ([`super::size_bounds::gossip_payload_bound`]).
pub fn parse_topic(topic: &str, config: &Config) -> Option<(ForkDigest, TopicKind)> {
    let mut parts = topic.split('/');
    let (Some(""), Some("eth2"), Some(digest), Some(kind), Some("ssz_snappy"), None) = (
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
        parts.next(),
    ) else {
        return None;
    };
    let lowercase_hex = |byte: &u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte);
    if digest.len() != 8 || !digest.as_bytes().iter().all(lowercase_hex) {
        return None;
    }
    let digest: ForkDigest = hex::decode(digest).ok()?.try_into().ok()?;
    Some((digest, TopicKind::parse(kind, config)?))
}

/// `digits` as a `u64`, if it is one spelled canonically: ASCII digits only,
/// and no leading zero unless the number is zero itself.
fn canonical_decimal(digits: &str) -> Option<u64> {
    let canonical = !digits.is_empty()
        && digits.bytes().all(|byte| byte.is_ascii_digit())
        && (digits == "0" || !digits.starts_with('0'));
    if canonical { digits.parse().ok() } else { None }
}

/// An aggregate attestation with its selection proof, in whichever shape the
/// slot's fork gives it.
///
/// Re-exported rather than declared here, where it used to live. The gossip
/// path no longer ends at this decode: an aggregate now travels over
/// `ethlambda-network-api` to the chain actor and into fork choice, so the type
/// has to sit where every one of those layers can name it. The accessors this
/// module's own logging uses came with it.
pub use ethlambda_types::beacon::containers::SignedAggregateAndProof;

/// Slashing evidence, in whichever shape the topic's fork gives it. Electra
/// widened `IndexedAttestation`'s committee bound; gloas made it progressive.
#[derive(Debug, Clone, PartialEq)]
pub enum AttesterSlashing {
    Phase0(phase0::AttesterSlashing),
    Electra(electra::AttesterSlashing),
    Gloas(gloas::AttesterSlashing),
    /// PQ's: one leanXMSS signature per attester (EIP-8558).
    Pq(pq::AttesterSlashing),
}

/// A decoded gossip payload, one variant per subscribed topic.
#[derive(Debug, Clone, PartialEq)]
pub enum BeaconGossip {
    Block(Box<SignedBeaconBlock>),
    AggregateAndProof(Box<SignedAggregateAndProof>),
    AttesterSlashing(Box<AttesterSlashing>),
    VoluntaryExit(shared::SignedVoluntaryExit),
    /// Boxed for the same reason the fork-dependent variants are: two signed
    /// block headers make this the widest payload of the seven, and an unboxed
    /// one sets the size of every `BeaconGossip` the handler moves.
    ProposerSlashing(Box<shared::ProposerSlashing>),
    BlsToExecutionChange(capella::SignedBLSToExecutionChange),
    SyncCommitteeContribution(Box<altair::SignedContributionAndProof>),
}

impl BeaconGossip {
    /// The topic kind this payload came from, for logs and metrics.
    pub fn topic_kind(&self) -> &'static str {
        match self {
            BeaconGossip::Block(_) => topics::BEACON_BLOCK,
            BeaconGossip::AggregateAndProof(_) => topics::BEACON_AGGREGATE_AND_PROOF,
            BeaconGossip::AttesterSlashing(_) => topics::ATTESTER_SLASHING,
            BeaconGossip::VoluntaryExit(_) => topics::VOLUNTARY_EXIT,
            BeaconGossip::ProposerSlashing(_) => topics::PROPOSER_SLASHING,
            BeaconGossip::BlsToExecutionChange(_) => topics::BLS_TO_EXECUTION_CHANGE,
            BeaconGossip::SyncCommitteeContribution(_) => {
                topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeError {
    /// A topic this node never subscribed to.
    UnknownTopic,
    /// The payload is shorter than the offsets it claims to carry.
    Truncated,
    /// SSZ rejected the payload for the fork the slot selected.
    Ssz,
    /// The message's own fork (gloas, today) has no container modeled here
    /// yet. Distinct from [`Self::Ssz`] on purpose: an honest peer on a fork
    /// this build cannot decode is not sending malformed bytes, so a caller
    /// mapping this to a gossipsub verdict must not score it as `Reject` the
    /// way [`Self::Ssz`] is; see `gossipsub::handler`'s callers.
    UnsupportedFork,
}

impl std::fmt::Display for DecodeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnknownTopic => write!(f, "unsubscribed topic"),
            Self::Truncated => write!(f, "payload truncated before the slot"),
            Self::Ssz => write!(f, "ssz decode failed"),
            Self::UnsupportedFork => write!(f, "message's fork has no container modeled yet"),
        }
    }
}

/// The four-byte little-endian SSZ offset at `at`.
fn read_offset(bytes: &[u8], at: usize) -> Result<usize, DecodeError> {
    let raw: [u8; 4] = bytes
        .get(at..at + 4)
        .ok_or(DecodeError::Truncated)?
        .try_into()
        .expect("the slice is exactly four bytes");
    Ok(u32::from_le_bytes(raw) as usize)
}

/// The eight-byte little-endian `uint64` at `at`.
fn read_u64(bytes: &[u8], at: usize) -> Result<u64, DecodeError> {
    let raw: [u8; 8] = bytes
        .get(at..at + 8)
        .ok_or(DecodeError::Truncated)?
        .try_into()
        .expect("the slice is exactly eight bytes");
    Ok(u64::from_le_bytes(raw))
}

/// The `slot` of a `SignedBeaconBlock`.
///
/// The container's fixed part is the offset to `message` followed by
/// `signature`, so the first variable element starts at the offset the first
/// four bytes carry, and `BeaconBlock`'s own first field is `slot`. Reading the
/// offset rather than assuming its value keeps this correct even if a future
/// fork adds a fixed field ahead of `message`.
pub fn block_slot(bytes: &[u8]) -> Result<Slot, DecodeError> {
    read_u64(bytes, read_offset(bytes, 0)?)
}

/// The `slot` of a `SignedAggregateAndProof`.
///
/// `message` is the first variable element of the outer container.
/// `AggregateAndProof`'s fixed part is `aggregator_index`, then the offset to
/// `aggregate`, then `selection_proof`, so the aggregate's offset sits eight
/// bytes into the message. `Attestation`'s fixed part opens with the offset to
/// `aggregation_bits` and is followed immediately by `data`, whose first field
/// is `slot`, at every fork.
pub fn aggregate_slot(bytes: &[u8]) -> Result<Slot, DecodeError> {
    let message = read_offset(bytes, 0)?;
    let aggregate = message
        .checked_add(read_offset(
            bytes,
            message.checked_add(8).ok_or(DecodeError::Truncated)?,
        )?)
        .ok_or(DecodeError::Truncated)?;
    read_u64(
        bytes,
        aggregate.checked_add(4).ok_or(DecodeError::Truncated)?,
    )
}

/// The `slot` of an `AttesterSlashing`, taken from its first attestation.
///
/// The container is two offsets. `IndexedAttestation`'s fixed part opens with
/// the offset to `attesting_indices` and is followed immediately by `data`.
pub fn attester_slashing_slot(bytes: &[u8]) -> Result<Slot, DecodeError> {
    let attestation_1 = read_offset(bytes, 0)?;
    read_u64(
        bytes,
        attestation_1.checked_add(4).ok_or(DecodeError::Truncated)?,
    )
}

/// Decode an `attester_slashing` payload in `fork`'s container.
///
/// The gossip handler passes the fork of the topic's digest, which is what
/// sets a gossip payload's type: evidence about an old vote is still the
/// current fork's container. The three shapes share a byte layout and differ
/// in their index bound (and, at gloas, merkle root), so reading the slot's
/// fork instead would decode a slashing over a pre-electra vote as phase0's,
/// which nothing consumes. [`decode_gossip`], which has no topic to read,
/// falls back to the fork of the first attestation's slot.
pub fn decode_attester_slashing(
    fork: ForkName,
    bytes: &[u8],
) -> Result<AttesterSlashing, DecodeError> {
    let decoded = match fork {
        ForkName::Electra | ForkName::Fulu => {
            electra::AttesterSlashing::from_ssz_bytes(bytes).map(AttesterSlashing::Electra)
        }
        // Heze keeps gloas's container.
        ForkName::Gloas | ForkName::Heze => {
            gloas::AttesterSlashing::from_ssz_bytes(bytes).map(AttesterSlashing::Gloas)
        }
        ForkName::Pq => pq::AttesterSlashing::from_ssz_bytes(bytes).map(AttesterSlashing::Pq),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => {
            phase0::AttesterSlashing::from_ssz_bytes(bytes).map(AttesterSlashing::Phase0)
        }
        ForkName::Lean => {
            unreachable!(
                "no beacon topic digest or slot maps to Lean: it is absent from ForkName::ALL"
            )
        }
    };
    decoded.map_err(|_| DecodeError::Ssz)
}

/// The fork whose rules apply to `slot`.
pub fn fork_at_slot(config: &Config, slot: Slot) -> ForkName {
    config.fork_at_epoch(slot / preset::slots_per_epoch())
}

/// Decode a `beacon_block` payload, at the fork its own slot names: a block
/// out of storage or a req/resp chunk, where no topic names one. Gossip
/// decodes by its topic's fork instead ([`decode_block_for_fork`]).
///
/// Separate from [`decode_gossip`] because the two topics worth logging in
/// detail are dispatched by name, and a handler that already knows it is
/// holding a block should not have to unwrap a [`BeaconGossip`] to find one.
///
/// A block whose slot is at a fork this node does not follow
/// ([`ForkName::is_followed`]) is `UnsupportedFork`, not decoded: past this function every gossip rule, the chain actor and
/// block-by-range take the block's fork as one they judge. Bytes too short to
/// name a slot, and a block at a followed fork that does not decode, stay
/// `Truncated` or `Ssz`.
pub fn decode_block(config: &Config, bytes: &[u8]) -> Result<SignedBeaconBlock, DecodeError> {
    decode_block_for_fork(fork_at_slot(config, block_slot(bytes)?), bytes)
}

/// Decode a `beacon_block` payload in `fork`'s container: on gossip, the fork
/// the topic's digest is scheduled for, which `p2p-interface.md` makes the
/// payload's type whatever slot the bytes carry. Electra's and fulu's blocks
/// share a layout, so one decodes as the other; the gossip handler then checks
/// the block's slot against the topic's digest.
///
/// Fails as [`decode_block`] does: `UnsupportedFork` for a fork this node does
/// not follow (none of the beacon forks today, and lean, which is no beacon
/// fork), `Ssz` otherwise.
pub fn decode_block_for_fork(
    fork: ForkName,
    bytes: &[u8],
) -> Result<SignedBeaconBlock, DecodeError> {
    if fork == ForkName::Lean {
        return Err(DecodeError::UnsupportedFork);
    }
    refuse_unfollowed(fork)?;
    SignedBeaconBlock::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// `UnsupportedFork` for a beacon fork this node does not follow, before its
/// bytes are read. A fork from context can be [`ForkName::Lean`], which is no
/// beacon fork and which [`ForkName::is_followed`] does not answer for: it
/// passes here, and the container decode below refuses it as it refuses any
/// fork without the container.
fn refuse_unfollowed(fork: ForkName) -> Result<(), DecodeError> {
    if fork != ForkName::Lean && !fork.is_followed() {
        return Err(DecodeError::UnsupportedFork);
    }
    Ok(())
}

/// Decode a data column sidecar at `fork`.
///
/// Fulu and gloas define different containers under this name (gloas drops the
/// header and inclusion proof for a `slot` and a block root; see
/// `containers::gloas::DataColumnSidecar`'s doc), and the bytes alone do not say
/// which one they are. The fork therefore comes from context: a gossip topic's
/// digest, or a req/resp chunk's context bytes. A fork with no data columns
/// fails like a malformed payload.
///
/// A fork this node does not follow is `UnsupportedFork`, as for a block: the
/// sidecar would be checked against a block the node never imports.
pub fn decode_data_column_sidecar(
    fork: ForkName,
    bytes: &[u8],
) -> Result<DataColumnSidecar, DecodeError> {
    refuse_unfollowed(fork)?;
    DataColumnSidecar::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode an `execution_payload` payload at `fork`.
///
/// Gloas and heze define different containers under this name (heze's
/// execution requests carry two more lists), and the bytes alone do not say
/// which one they are, so the fork comes from the topic's digest, like a data
/// column sidecar's. A fork with no envelopes fails like a malformed payload;
/// the topic only exists under a gloas-or-later digest.
///
/// A fork this node does not follow is `UnsupportedFork`, as for a block.
pub fn decode_execution_payload_envelope(
    fork: ForkName,
    bytes: &[u8],
) -> Result<SignedExecutionPayloadEnvelope, DecodeError> {
    refuse_unfollowed(fork)?;
    SignedExecutionPayloadEnvelope::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a `payload_attestation_message` payload at `fork`, the topic
/// digest's: PQ's carries a leanXMSS signature. Gloas on, like
/// [`decode_execution_payload_envelope`].
pub fn decode_payload_attestation_message(
    fork: ForkName,
    bytes: &[u8],
) -> Result<PayloadAttestationMessage, DecodeError> {
    PayloadAttestationMessage::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode an `execution_payload_bid` payload at `fork`, like
/// [`decode_payload_attestation_message`].
pub fn decode_execution_payload_bid(
    fork: ForkName,
    bytes: &[u8],
) -> Result<SignedExecutionPayloadBid, DecodeError> {
    SignedExecutionPayloadBid::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a `proposer_preferences` payload at `fork`, like
/// [`decode_payload_attestation_message`].
pub fn decode_proposer_preferences(
    fork: ForkName,
    bytes: &[u8],
) -> Result<SignedProposerPreferences, DecodeError> {
    SignedProposerPreferences::from_ssz(fork, bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a PQ `proposer_slashing` payload. Every earlier fork's is one
/// container, which [`decode_gossip`] decodes.
pub fn decode_pq_proposer_slashing(bytes: &[u8]) -> Result<pq::ProposerSlashing, DecodeError> {
    pq::ProposerSlashing::from_ssz_bytes(bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a `sync_committee_{subnet_id}` payload. Altair on and the same
/// container at every fork, so no fork lookup is needed.
pub fn decode_sync_committee_message(
    bytes: &[u8],
) -> Result<altair::SyncCommitteeMessage, DecodeError> {
    altair::SyncCommitteeMessage::from_ssz_bytes(bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a `sync_committee_contribution_and_proof` payload. Fork-invariant,
/// like [`decode_sync_committee_message`].
pub fn decode_sync_committee_contribution(
    bytes: &[u8],
) -> Result<altair::SignedContributionAndProof, DecodeError> {
    altair::SignedContributionAndProof::from_ssz_bytes(bytes).map_err(|_| DecodeError::Ssz)
}

/// Decode a `beacon_aggregate_and_proof` payload, at the fork its slot names,
/// where no topic names one. Gossip decodes by its topic's fork instead
/// ([`decode_aggregate_for_fork`]).
pub fn decode_aggregate_and_proof(
    config: &Config,
    bytes: &[u8],
) -> Result<SignedAggregateAndProof, DecodeError> {
    decode_aggregate_for_fork(fork_at_slot(config, aggregate_slot(bytes)?), bytes)
}

/// Decode a `beacon_aggregate_and_proof` payload in `fork`'s container: on
/// gossip, the fork the topic's digest is scheduled for. Electra's, fulu's and
/// gloas's aggregates share a layout, so the gossip handler checks the
/// aggregate's slot against the topic's digest after this.
///
/// `UnsupportedFork` under lean, which is no beacon fork.
pub fn decode_aggregate_for_fork(
    fork: ForkName,
    bytes: &[u8],
) -> Result<SignedAggregateAndProof, DecodeError> {
    match fork {
        ForkName::Electra | ForkName::Fulu => {
            electra::SignedAggregateAndProof::from_ssz_bytes(bytes)
                .map(SignedAggregateAndProof::Electra)
        }
        // Electra's bytes, but a progressive `Attestation` (EIP-7688), so the
        // root the aggregator signs differs; `data.index` is the payload flag.
        // Heze keeps gloas's container.
        ForkName::Gloas | ForkName::Heze => gloas::SignedAggregateAndProof::from_ssz_bytes(bytes)
            .map(SignedAggregateAndProof::Gloas),
        // PQ has no aggregates (EIP-8558).
        ForkName::Pq => return Err(DecodeError::UnsupportedFork),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => phase0::SignedAggregateAndProof::from_ssz_bytes(bytes)
            .map(SignedAggregateAndProof::Phase0),
        ForkName::Lean => return Err(DecodeError::UnsupportedFork),
    }
    .map_err(|_| DecodeError::Ssz)
}

/// An unaggregated attestation, in whichever shape the topic's fork gives it.
///
/// Electra split this topic differently from [`SignedAggregateAndProof`]'s. An
/// aggregate kept its container and widened it, but a subnet vote changed
/// container altogether: once EIP-7549 made `aggregation_bits` span every
/// committee in the slot, a lone attester's bit no longer said which committee
/// it sat in, so [`electra::SingleAttestation`] names `committee_index` and
/// `attester_index` outright.
#[derive(Debug, Clone, PartialEq)]
pub enum Attestation {
    Phase0(phase0::Attestation),
    Electra(electra::SingleAttestation),
    /// PQ's, signed with leanXMSS. Boxed for its inline signature.
    Pq(Box<pq::SingleAttestation>),
}

impl Attestation {
    /// The fork-invariant half of the attestation.
    pub fn data(&self) -> ethlambda_types::beacon::containers::AttestationData {
        match self {
            Self::Phase0(attestation) => attestation.data,
            Self::Electra(attestation) => attestation.data,
            Self::Pq(attestation) => attestation.data,
        }
    }
}

/// Decode a `beacon_attestation_{subnet_id}` payload, in the shape `fork`
/// gives it.
///
/// The one fork-dependent topic whose fork cannot come from its own slot: the
/// two shapes put `slot` at different offsets, four bytes in for phase0's
/// `Attestation` and sixteen for `SingleAttestation`, so choosing the offset is
/// the question the slot was supposed to answer. The topic answers it instead.
/// `p2p-interface.md` types each topic by the fork its digest names, and
/// lighthouse decodes this one on that digest too. `fork` is the fork the
/// subscribed digest was computed at.
pub fn decode_attestation(fork: ForkName, bytes: &[u8]) -> Result<Attestation, DecodeError> {
    match fork {
        // Gloas's `SingleAttestation` has electra's bytes; its `data.index`
        // carries the payload flag, which the gossip rules read. Heze's is
        // gloas's.
        ForkName::Electra | ForkName::Fulu | ForkName::Gloas | ForkName::Heze => {
            electra::SingleAttestation::from_ssz_bytes(bytes).map(Attestation::Electra)
        }
        ForkName::Pq => pq::SingleAttestation::from_ssz_bytes(bytes)
            .map(|attestation| Attestation::Pq(Box::new(attestation))),
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb => phase0::Attestation::from_ssz_bytes(bytes).map(Attestation::Phase0),
        ForkName::Lean => {
            unreachable!("a beacon topic's fork is never Lean: it is absent from ForkName::ALL")
        }
    }
    .map_err(|_| DecodeError::Ssz)
}

/// Decode a decompressed gossip payload according to its topic kind.
///
/// The caller has already snappy-decompressed and already matched the topic
/// against the subscribed set, so an `UnknownTopic` here means the gossipsub
/// subscription set and this function have drifted apart.
pub fn decode_gossip(
    config: &Config,
    topic_kind: &str,
    bytes: &[u8],
) -> Result<BeaconGossip, DecodeError> {
    match topic_kind {
        topics::BEACON_BLOCK => {
            decode_block(config, bytes).map(|block| BeaconGossip::Block(Box::new(block)))
        }
        topics::BEACON_AGGREGATE_AND_PROOF => decode_aggregate_and_proof(config, bytes)
            .map(|value| BeaconGossip::AggregateAndProof(Box::new(value))),
        topics::ATTESTER_SLASHING => {
            let fork = fork_at_slot(config, attester_slashing_slot(bytes)?);
            decode_attester_slashing(fork, bytes)
                .map(|value| BeaconGossip::AttesterSlashing(Box::new(value)))
        }
        topics::VOLUNTARY_EXIT => shared::SignedVoluntaryExit::from_ssz_bytes(bytes)
            .map(BeaconGossip::VoluntaryExit)
            .map_err(|_| DecodeError::Ssz),
        topics::PROPOSER_SLASHING => shared::ProposerSlashing::from_ssz_bytes(bytes)
            .map(|value| BeaconGossip::ProposerSlashing(Box::new(value)))
            .map_err(|_| DecodeError::Ssz),
        topics::BLS_TO_EXECUTION_CHANGE => {
            capella::SignedBLSToExecutionChange::from_ssz_bytes(bytes)
                .map(BeaconGossip::BlsToExecutionChange)
                .map_err(|_| DecodeError::Ssz)
        }
        topics::SYNC_COMMITTEE_CONTRIBUTION_AND_PROOF => {
            altair::SignedContributionAndProof::from_ssz_bytes(bytes)
                .map(|value| BeaconGossip::SyncCommitteeContribution(Box::new(value)))
                .map_err(|_| DecodeError::Ssz)
        }
        _ => Err(DecodeError::UnknownTopic),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::containers::fulu;
    use ethlambda_types::beacon::primitives::{BlsSignature, Bytes32, Root};
    use libssz::SszEncode as _;

    /// The first slot of `epoch`.
    fn slot_of(epoch: u64) -> Slot {
        epoch * preset::slots_per_epoch()
    }

    fn phase0_block(slot: Slot) -> phase0::SignedBeaconBlock {
        phase0::SignedBeaconBlock {
            message: phase0::BeaconBlock {
                slot,
                proposer_index: 7,
                parent_root: Root::repeat_byte(1),
                state_root: Root::repeat_byte(2),
                body: phase0::BeaconBlockBody {
                    randao_reveal: BlsSignature::default(),
                    eth1_data: shared::Eth1Data::default(),
                    graffiti: Bytes32::ZERO,
                    proposer_slashings: Default::default(),
                    attester_slashings: Default::default(),
                    attestations: Default::default(),
                    deposits: Default::default(),
                    voluntary_exits: Default::default(),
                },
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn the_preset_is_mainnet() {
        // Every epoch computed in these tests divides by this, and they are
        // written against mainnet's width. Nothing in this test binary selects
        // a preset, so if `preset-minimal` ever leaks into ethlambda-p2p's
        // feature resolution, the default would silently become eight slots
        // wide and these tests would check the wrong fork boundaries.
        assert_eq!(preset::slots_per_epoch(), 32);
    }

    #[test]
    fn block_slot_is_read_from_the_encoding() {
        let slot = slot_of(1_000);
        let bytes = phase0_block(slot).to_ssz();
        assert_eq!(block_slot(&bytes), Ok(slot));
    }

    #[test]
    fn fork_selection_follows_the_mainnet_schedule() {
        let config = Config::mainnet();
        let boundaries = [
            (0u64, ForkName::Phase0),
            (74_240, ForkName::Altair),
            (144_896, ForkName::Bellatrix),
            (194_048, ForkName::Capella),
            (269_568, ForkName::Deneb),
            (364_032, ForkName::Electra),
            (411_392, ForkName::Fulu),
        ];
        for (epoch, fork) in boundaries {
            assert_eq!(fork_at_slot(&config, slot_of(epoch)), fork, "epoch {epoch}");
            if epoch > 0 {
                assert_ne!(
                    fork_at_slot(&config, slot_of(epoch) - 1),
                    fork,
                    "the slot before epoch {epoch} must still be the previous fork"
                );
            }
        }
    }

    #[test]
    fn a_phase0_block_round_trips_through_decode_gossip() {
        let config = Config::mainnet();
        let block = phase0_block(slot_of(10));
        let decoded =
            decode_gossip(&config, topics::BEACON_BLOCK, &block.to_ssz()).expect("decodes");
        assert_eq!(
            decoded,
            BeaconGossip::Block(Box::new(SignedBeaconBlock::Phase0(block)))
        );
        assert_eq!(decoded.topic_kind(), topics::BEACON_BLOCK);
    }

    /// A network scheduling every fork from genesis up to PQ at epoch 2.
    fn pq_config() -> Config {
        Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, 0)
            .with_fork_epoch(ForkName::Heze, 1)
            .with_fork_epoch(ForkName::Pq, 2)
    }

    /// Every object PQ signs is its own container, decoded by the fork its
    /// topic's digest (or a block's slot) names. The same bytes under heze's
    /// are a malformed message, and an aggregate at a PQ slot is of a kind the
    /// fork does not have.
    #[test]
    fn pq_objects_decode_as_pqs_containers() {
        use ethlambda_types::beacon::primitives::XmssSignature;

        let config = pq_config();
        let (heze, pq_fork) = (ForkName::Heze, ForkName::Pq);
        assert_eq!(fork_at_slot(&config, slot_of(2)), pq_fork);
        let block_at = |slot| {
            let mut block = pq::SignedBeaconBlock::default();
            block.message.slot = slot;
            block
        };
        let block = block_at(slot_of(2));
        assert_eq!(
            decode_block(&config, &block.to_ssz()),
            Ok(SignedBeaconBlock::Pq(Box::new(block)))
        );
        assert_eq!(
            decode_block(&config, &block_at(slot_of(1)).to_ssz()),
            Err(DecodeError::Ssz)
        );

        let vote = pq::SingleAttestation {
            committee_index: 1,
            attester_index: 9,
            data: Default::default(),
            signature: XmssSignature::default(),
        };
        let bytes = vote.to_ssz();
        assert_eq!(
            decode_attestation(pq_fork, &bytes),
            Ok(Attestation::Pq(Box::new(vote)))
        );
        assert_eq!(decode_attestation(heze, &bytes), Err(DecodeError::Ssz));

        let message = pq::PayloadAttestationMessage {
            validator_index: 3,
            data: Default::default(),
            signature: XmssSignature::default(),
        };
        let bytes = message.to_ssz();
        assert_eq!(
            decode_payload_attestation_message(pq_fork, &bytes),
            Ok(message.into())
        );
        assert!(decode_payload_attestation_message(heze, &bytes).is_err());

        let slashing = pq::ProposerSlashing::default();
        let bytes = slashing.to_ssz();
        assert_eq!(decode_pq_proposer_slashing(&bytes), Ok(slashing));
        assert!(shared::ProposerSlashing::from_ssz_bytes(&bytes).is_err());

        // The bytes an aggregate's slot is read from: the two offsets that
        // lead to it, then the slot.
        let mut aggregate = vec![0u8; 320];
        aggregate[..4].copy_from_slice(&100u32.to_le_bytes());
        aggregate[108..112].copy_from_slice(&108u32.to_le_bytes());
        aggregate[212..220].copy_from_slice(&slot_of(2).to_le_bytes());
        assert_eq!(aggregate_slot(&aggregate), Ok(slot_of(2)));
        assert_eq!(
            decode_aggregate_and_proof(&config, &aggregate),
            Err(DecodeError::UnsupportedFork)
        );
    }

    #[test]
    fn a_lean_fork_from_context_is_refused_not_asked_whether_followed() {
        assert_eq!(
            decode_data_column_sidecar(ForkName::Lean, &[]),
            Err(DecodeError::Ssz)
        );
        assert_eq!(
            decode_execution_payload_envelope(ForkName::Lean, &[]),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn an_undecodable_block_is_an_ssz_failure_at_gloas_as_at_any_followed_fork() {
        let mut config = Config::mainnet();
        config.gloas_fork_epoch = config.fulu_fork_epoch + 1;
        // Phase0-shaped bytes are not a valid block at either fork.
        let at_fulu = phase0_block(slot_of(config.fulu_fork_epoch)).to_ssz();
        let at_gloas = phase0_block(slot_of(config.gloas_fork_epoch)).to_ssz();
        assert_eq!(decode_block(&config, &at_fulu), Err(DecodeError::Ssz));
        assert_eq!(decode_block(&config, &at_gloas), Err(DecodeError::Ssz));
        assert_eq!(
            decode_block(&config, &[0xff; 3]),
            Err(DecodeError::Truncated)
        );
    }

    #[test]
    fn the_slot_actually_drives_which_shape_is_decoded() {
        // A phase0-shaped payload whose slot lands in fulu must be refused, not
        // decoded as phase0. Without this, `decode_gossip` could ignore the
        // slot entirely and every test above would still pass.
        let config = Config::mainnet();
        let bytes = phase0_block(slot_of(config.fulu_fork_epoch)).to_ssz();
        assert_eq!(
            decode_gossip(&config, topics::BEACON_BLOCK, &bytes),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn a_voluntary_exit_needs_no_fork_lookup() {
        let config = Config::mainnet();
        let exit = shared::SignedVoluntaryExit::default();
        let decoded =
            decode_gossip(&config, topics::VOLUNTARY_EXIT, &exit.to_ssz()).expect("decodes");
        assert_eq!(decoded, BeaconGossip::VoluntaryExit(exit));
    }

    #[test]
    fn a_proposer_slashing_needs_no_fork_lookup() {
        let config = Config::mainnet();
        let slashing = shared::ProposerSlashing::default();
        let decoded =
            decode_gossip(&config, topics::PROPOSER_SLASHING, &slashing.to_ssz()).expect("decodes");
        assert_eq!(decoded, BeaconGossip::ProposerSlashing(Box::new(slashing)));
    }

    #[test]
    fn a_sidecar_decodes_and_a_truncated_one_does_not() {
        let sidecar = fulu::DataColumnSidecar {
            index: 3,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: Default::default(),
            // `SszVector` has no blanket `Default`, unlike the `SszList`
            // fields above: a vector's whole point is a length fixed at the
            // type level, so there is no length-zero default to fall back on.
            kzg_commitments_inclusion_proof: vec![
                Root::default();
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        };
        let bytes = sidecar.to_ssz();
        assert_eq!(
            decode_data_column_sidecar(ForkName::Fulu, &bytes)
                .unwrap()
                .index(),
            3
        );
        assert!(decode_data_column_sidecar(ForkName::Fulu, &bytes[..bytes.len() - 1]).is_err());
    }

    #[test]
    fn a_gloas_sidecar_decodes_by_the_topics_fork_and_not_as_fulu() {
        let sidecar = ethlambda_types::beacon::containers::gloas::DataColumnSidecar {
            index: 5,
            slot: 77,
            ..Default::default()
        };
        let bytes = sidecar.to_ssz();
        let decoded = decode_data_column_sidecar(ForkName::Gloas, &bytes).unwrap();
        assert_eq!((decoded.index(), decoded.slot()), (5, 77));
        assert_eq!(decoded, DataColumnSidecar::Gloas(sidecar));
        assert!(decode_data_column_sidecar(ForkName::Fulu, &bytes).is_err());
        assert!(decode_data_column_sidecar(ForkName::Electra, &bytes).is_err());
    }

    /// One attester's vote at `slot`, in the shape electra puts on a subnet.
    fn single_attestation(slot: Slot) -> electra::SingleAttestation {
        electra::SingleAttestation {
            committee_index: 5,
            attester_index: 123_456,
            data: shared::AttestationData {
                slot,
                beacon_block_root: Root::repeat_byte(1),
                ..Default::default()
            },
            signature: BlsSignature::default(),
        }
    }

    /// One attester's vote at `slot`, in the shape phase0 puts on a subnet: a
    /// whole `Attestation` with a single bit set.
    fn phase0_attestation(slot: Slot) -> phase0::Attestation {
        let mut aggregation_bits = phase0::AggregationBits::with_length(8).unwrap();
        aggregation_bits.set(3, true).unwrap();
        phase0::Attestation {
            aggregation_bits,
            data: shared::AttestationData {
                slot,
                beacon_block_root: Root::repeat_byte(1),
                ..Default::default()
            },
            signature: BlsSignature::default(),
        }
    }

    #[test]
    fn a_subnet_attestation_from_electra_on_is_a_single_attestation() {
        let config = Config::mainnet();
        let single = single_attestation(slot_of(config.fulu_fork_epoch));
        let decoded = decode_attestation(ForkName::Fulu, &single.to_ssz()).expect("decodes");
        assert_eq!(decoded, Attestation::Electra(single));
    }

    #[test]
    fn a_subnet_attestation_before_electra_is_a_whole_attestation() {
        let attestation = phase0_attestation(slot_of(10));
        let decoded = decode_attestation(ForkName::Deneb, &attestation.to_ssz()).expect("decodes");
        assert_eq!(decoded, Attestation::Phase0(attestation));
    }

    #[test]
    fn the_topic_fork_rather_than_the_payload_picks_the_attestation_shape() {
        // Each shape offered under the other's fork is refused rather than
        // misread. Without this, `decode_attestation` could ignore `fork` and
        // the two tests above would still pass.
        let single = single_attestation(slot_of(10)).to_ssz();
        assert_eq!(
            decode_attestation(ForkName::Deneb, &single),
            Err(DecodeError::Ssz)
        );
        let phase0 = phase0_attestation(slot_of(10)).to_ssz();
        assert_eq!(
            decode_attestation(ForkName::Electra, &phase0),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn a_subnet_attestation_at_gloas_decodes_as_electras_shape() {
        // Gloas keeps electra's bytes and reads `data.index` as the payload
        // flag; the gossip rules, not the decoder, interpret it.
        let single = single_attestation(slot_of(10));
        assert_eq!(
            decode_attestation(ForkName::Gloas, &single.to_ssz()),
            Ok(Attestation::Electra(single))
        );
    }

    #[test]
    fn a_truncated_subnet_attestation_is_refused() {
        let bytes = single_attestation(slot_of(10)).to_ssz();
        for length in 0..bytes.len() {
            assert!(decode_attestation(ForkName::Fulu, &bytes[..length]).is_err());
        }
    }

    #[test]
    fn a_payload_attestation_message_round_trips() {
        let message = gloas::PayloadAttestationMessage {
            validator_index: 17,
            data: gloas::PayloadAttestationData {
                beacon_block_root: Root::repeat_byte(3),
                slot: slot_of(10),
                payload_present: true,
                blob_data_available: false,
            },
            signature: Default::default(),
        };
        let bytes = message.to_ssz();
        assert_eq!(
            decode_payload_attestation_message(ForkName::Gloas, &bytes),
            Ok(message.into())
        );
        for length in 0..bytes.len() {
            assert!(decode_payload_attestation_message(ForkName::Gloas, &bytes[..length]).is_err());
        }
    }

    #[test]
    fn an_execution_payload_bid_round_trips() {
        let mut bid = gloas::SignedExecutionPayloadBid::default();
        bid.message.slot = slot_of(10);
        bid.message.builder_index = 4;
        bid.message.value = 99;
        bid.message.parent_block_root = Root::repeat_byte(7);
        let bytes = bid.to_ssz();
        assert_eq!(
            decode_execution_payload_bid(ForkName::Gloas, &bytes),
            Ok(bid.into())
        );
        assert!(decode_execution_payload_bid(ForkName::Gloas, &bytes[..bytes.len() - 1]).is_err());
        assert_eq!(
            decode_execution_payload_bid(ForkName::Gloas, &[0xff; 3]),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn proposer_preferences_round_trip() {
        let mut preferences = gloas::SignedProposerPreferences::default();
        preferences.message.proposal_slot = slot_of(10);
        preferences.message.validator_index = 9;
        preferences.message.dependent_root = Root::repeat_byte(2);
        let bytes = preferences.to_ssz();
        assert_eq!(
            decode_proposer_preferences(ForkName::Gloas, &bytes),
            Ok(preferences.into())
        );
        for length in 0..bytes.len() {
            assert!(decode_proposer_preferences(ForkName::Gloas, &bytes[..length]).is_err());
        }
        let mut longer = bytes;
        longer.push(0);
        assert!(decode_proposer_preferences(ForkName::Gloas, &longer).is_err());
        assert_eq!(
            decode_proposer_preferences(ForkName::Gloas, &[0xff; 3]),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn an_execution_payload_envelope_round_trips() {
        let envelope = crate::test_support::envelope(5, 9);
        let bytes = envelope.to_ssz();
        let gloas = ForkName::Gloas;
        assert_eq!(
            decode_execution_payload_envelope(gloas, &bytes),
            Ok(envelope)
        );
        assert!(decode_execution_payload_envelope(gloas, &bytes[..bytes.len() - 1]).is_err());
        assert!(decode_execution_payload_envelope(gloas, &[0xff; 3]).is_err());
        // The topic exists from gloas on: an earlier fork has no container.
        assert!(decode_execution_payload_envelope(ForkName::Fulu, &bytes).is_err());
    }

    #[test]
    fn a_sync_committee_message_round_trips() {
        let message = altair::SyncCommitteeMessage {
            slot: slot_of(10),
            beacon_block_root: Root::repeat_byte(4),
            validator_index: 321,
            signature: Default::default(),
        };
        let bytes = message.to_ssz();
        assert_eq!(decode_sync_committee_message(&bytes), Ok(message));
        for length in 0..bytes.len() {
            assert_eq!(
                decode_sync_committee_message(&bytes[..length]),
                Err(DecodeError::Ssz)
            );
        }
        assert_eq!(
            decode_sync_committee_message(&[0xff; 3]),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn a_sync_committee_contribution_round_trips() {
        let signed = altair::SignedContributionAndProof {
            message: altair::ContributionAndProof {
                aggregator_index: 7,
                contribution: altair::SyncCommitteeContribution {
                    slot: slot_of(10),
                    beacon_block_root: Root::repeat_byte(5),
                    subcommittee_index: 2,
                    aggregation_bits: Default::default(),
                    signature: Default::default(),
                },
                selection_proof: Default::default(),
            },
            signature: Default::default(),
        };
        let bytes = signed.to_ssz();
        assert_eq!(decode_sync_committee_contribution(&bytes), Ok(signed));
        assert_eq!(
            decode_sync_committee_contribution(&bytes[..bytes.len() - 1]),
            Err(DecodeError::Ssz)
        );
        assert_eq!(
            decode_sync_committee_contribution(&[0xff; 3]),
            Err(DecodeError::Ssz)
        );
    }

    #[test]
    fn an_unsubscribed_topic_is_refused() {
        let config = Config::mainnet();
        assert_eq!(
            decode_gossip(&config, "beacon_attestation_3", &[0u8; 8]),
            Err(DecodeError::UnknownTopic)
        );
    }

    const DIGEST: ForkDigest = [0x0a, 0xbc, 0xde, 0xf0];

    #[test]
    fn a_topic_spelled_as_this_node_spells_it_parses() {
        let config = Config::mainnet();
        for kind in topics::SUBSCRIBED_TOPIC_KINDS
            .into_iter()
            .chain(topics::GLOAS_TOPIC_KINDS)
        {
            assert_eq!(
                parse_topic(&topics::topic_name(DIGEST, kind), &config),
                Some((DIGEST, TopicKind::Global(kind)))
            );
        }
        for (name, kind) in [
            (
                topics::attestation_topic_name(DIGEST, 0),
                TopicKind::Attestation { subnet_id: 0 },
            ),
            (
                topics::attestation_topic_name(DIGEST, 63),
                TopicKind::Attestation { subnet_id: 63 },
            ),
            (
                topics::data_column_topic_name(DIGEST, 127),
                TopicKind::DataColumn { subnet_id: 127 },
            ),
            (
                topics::sync_committee_topic_name(DIGEST, 3),
                TopicKind::SyncCommittee { subnet_id: 3 },
            ),
        ] {
            assert_eq!(parse_topic(&name, &config), Some((DIGEST, kind)), "{name}");
        }
    }

    /// The attestation and column subnets a name may spell are the network's,
    /// fewer or more than mainnet's: the last one parses and the one after it
    /// does not. The sync committee's are the protocol's, whatever the
    /// network.
    #[test]
    fn a_topics_subnet_is_held_to_the_networks_own_count() {
        for (attestations, columns) in [(32, 64), (100, 256), (1, 1)] {
            let mut config = Config::mainnet();
            config.attestation_subnet_count = attestations;
            config.data_column_sidecar_subnet_count = columns;
            let parsed = |name: String| parse_topic(&name, &config).map(|(_, kind)| kind);

            let attestation = |id| parsed(topics::attestation_topic_name(DIGEST, id));
            let subnet_id = attestations - 1;
            assert_eq!(
                attestation(subnet_id),
                Some(TopicKind::Attestation { subnet_id })
            );
            assert_eq!(attestation(attestations), None);

            let column = |id| parsed(topics::data_column_topic_name(DIGEST, id));
            let subnet_id = columns - 1;
            assert_eq!(column(subnet_id), Some(TopicKind::DataColumn { subnet_id }));
            assert_eq!(column(columns), None);

            let sync_committee = |id| parsed(topics::sync_committee_topic_name(DIGEST, id));
            assert_eq!(
                sync_committee(3),
                Some(TopicKind::SyncCommittee { subnet_id: 3 })
            );
            assert_eq!(sync_committee(4), None);
        }
    }

    #[test]
    fn a_topic_spelled_any_other_way_does_not_parse() {
        let config = Config::mainnet();
        for name in [
            // The digest in uppercase, short, long, or not hex.
            "/eth2/0ABCDEF0/beacon_block/ssz_snappy",
            "/eth2/0abcde/beacon_block/ssz_snappy",
            "/eth2/0abcdef000/beacon_block/ssz_snappy",
            "/eth2/0abcdefg/beacon_block/ssz_snappy",
            "/eth2/0x0abcde/beacon_block/ssz_snappy",
            // A subnet id with a leading zero, a sign, or past its family.
            "/eth2/0abcdef0/beacon_attestation_01/ssz_snappy",
            "/eth2/0abcdef0/beacon_attestation_+1/ssz_snappy",
            "/eth2/0abcdef0/beacon_attestation_64/ssz_snappy",
            "/eth2/0abcdef0/data_column_sidecar_00/ssz_snappy",
            "/eth2/0abcdef0/data_column_sidecar_128/ssz_snappy",
            "/eth2/0abcdef0/sync_committee_4/ssz_snappy",
            "/eth2/0abcdef0/sync_committee_/ssz_snappy",
            "/eth2/0abcdef0/beacon_attestation_18446744073709551616/ssz_snappy",
            // A kind this node never subscribes to.
            "/eth2/0abcdef0/blob_sidecar_0/ssz_snappy",
            "/eth2/0abcdef0/Beacon_Block/ssz_snappy",
            // Another protocol, another encoding, or more segments.
            "/leanconsensus/0abcdef0/beacon_block/ssz_snappy",
            "/eth2/0abcdef0/beacon_block/ssz",
            "/eth2/0abcdef0/beacon_block/ssz_snappy/",
            "eth2/0abcdef0/beacon_block/ssz_snappy",
            "",
        ] {
            assert_eq!(parse_topic(name, &config), None, "{name}");
        }
        assert_eq!(
            parse_topic("/eth2/0abcdef0/beacon_attestation_0/ssz_snappy", &config),
            Some((DIGEST, TopicKind::Attestation { subnet_id: 0 }))
        );
    }

    fn electra_block(slot: Slot) -> electra::SignedBeaconBlock {
        electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::ZERO,
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: BlsSignature::default(),
        }
    }

    /// The topic's fork, not the block's slot, sets the container: electra's
    /// and fulu's blocks share a layout, so each decodes as the other's fork,
    /// and bytes of another layout are refused.
    #[test]
    fn a_block_decodes_in_the_container_of_the_fork_it_is_asked_for() {
        let config = Config::mainnet();
        let block = electra_block(slot_of(config.electra_fork_epoch));
        let bytes = block.to_ssz();
        assert_eq!(
            decode_block_for_fork(ForkName::Fulu, &bytes),
            Ok(SignedBeaconBlock::Fulu(block.clone()))
        );
        assert_eq!(
            decode_block_for_fork(ForkName::Electra, &bytes),
            Ok(SignedBeaconBlock::Electra(block.clone()))
        );
        assert_eq!(
            decode_block_for_fork(ForkName::Gloas, &bytes),
            Err(DecodeError::Ssz)
        );
        assert_eq!(
            decode_block_for_fork(ForkName::Lean, &bytes),
            Err(DecodeError::UnsupportedFork)
        );
        // Without a topic, the slot still picks the fork.
        assert_eq!(
            decode_block(&config, &bytes),
            Ok(SignedBeaconBlock::Electra(block))
        );
    }

    #[test]
    fn an_aggregate_decodes_in_the_container_of_the_fork_it_is_asked_for() {
        let config = Config::mainnet();
        let aggregate = electra::SignedAggregateAndProof {
            message: electra::AggregateAndProof {
                aggregator_index: 3,
                aggregate: electra::Attestation {
                    aggregation_bits: Default::default(),
                    data: shared::AttestationData {
                        slot: slot_of(config.fulu_fork_epoch),
                        ..Default::default()
                    },
                    signature: BlsSignature::default(),
                    committee_bits: Default::default(),
                },
                selection_proof: BlsSignature::default(),
            },
            signature: BlsSignature::default(),
        };
        let bytes = aggregate.to_ssz();
        assert_eq!(
            decode_aggregate_for_fork(ForkName::Electra, &bytes),
            Ok(SignedAggregateAndProof::Electra(aggregate.clone()))
        );
        assert!(matches!(
            decode_aggregate_for_fork(ForkName::Gloas, &bytes),
            Ok(SignedAggregateAndProof::Gloas(_))
        ));
        assert_eq!(
            decode_aggregate_for_fork(ForkName::Deneb, &bytes),
            Err(DecodeError::Ssz)
        );
        assert_eq!(
            decode_aggregate_for_fork(ForkName::Lean, &bytes),
            Err(DecodeError::UnsupportedFork)
        );
        assert_eq!(
            decode_aggregate_and_proof(&config, &bytes),
            Ok(SignedAggregateAndProof::Electra(aggregate))
        );
    }

    #[test]
    fn a_truncated_payload_is_refused_rather_than_panicking() {
        // Every slot read indexes into attacker-supplied bytes, so this is the
        // property that stops a two-byte gossip message from taking the node
        // down.
        let config = Config::mainnet();
        for length in 0..16 {
            let bytes = vec![0xffu8; length];
            for kind in topics::SUBSCRIBED_TOPIC_KINDS {
                let result = decode_gossip(&config, kind, &bytes);
                assert!(result.is_err(), "{kind} accepted {length} junk bytes");
            }
        }
    }
}
