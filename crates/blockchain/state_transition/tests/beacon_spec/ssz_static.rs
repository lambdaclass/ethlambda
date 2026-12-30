//! The `ssz_static` runner.
//!
//! For each case: decode `serialized.ssz_snappy`, check its `hash_tree_root`
//! against `roots.yaml`, and check that re-encoding reproduces the fixture's
//! bytes exactly. That covers all three of the things a container has to get
//! right, and the round trip catches a field that decodes but encodes back
//! differently, which a root check alone can miss.
//!
//! The `ssz_limit` suite (consensus-specs #5979) exercises the limits of
//! progressive lists (#5642). Each of its cases carries a `meta.yaml` with
//! `valid`: a valid case (a list at its limit) is checked as above, and an
//! invalid one (one element past it) ships no `roots.yaml` and must fail to
//! decode.
//!
//! The case's `value.yaml` is deliberately unused. Reading it would mean a serde
//! implementation for every container, and it tests nothing the other two files
//! do not already pin down. The light client containers are the exception: they
//! all deserialize, so [`check_light_client`] reads it too, which is what checks
//! their JSON field names against the specification's.
//!
//! Containers this crate has not defined yet fail their own case instead of
//! being passed over quietly, so the output never implies more coverage than
//! there is.

use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::containers::{
    altair, bellatrix, capella, deneb, electra, fulu, gloas, heze, phase0, pq, shared,
};
use ethlambda_state_transition::beacon::light_client;
use ethlambda_state_transition::beacon::primitives::{HashTreeRoot, Root};
use libssz::{SszDecode, SszEncode};
use libtest_mimic::Trial;

use super::{Case, collect_all_handlers, preset};

/// Decodes a case, then checks its root and its re-encoding; or, for a case
/// its `meta.yaml` marks invalid, that it does not decode.
fn check<T>(case: &Case) -> Result<(), String>
where
    T: SszDecode + SszEncode + HashTreeRoot,
{
    let bytes = case.ssz_bytes("serialized");

    let valid = case
        .yaml_opt::<MetaFile>("meta")
        .is_none_or(|meta| meta.valid);
    if !valid {
        return match T::from_ssz_bytes(&bytes) {
            Ok(_) => Err("decoded, but the case is invalid, so it must not".to_string()),
            Err(_) => Ok(()),
        };
    }

    let value = T::from_ssz_bytes(&bytes).map_err(|err| format!("decode failed: {err:?}"))?;

    // Disambiguated because the generic bound brings both this crate's
    // convenience trait and libssz's underlying one into scope.
    compare(
        case,
        &bytes,
        HashTreeRoot::hash_tree_root(&value),
        value.to_ssz(),
    )
}

/// Checks a decoded value's root against `roots.yaml`, and its re-encoding
/// against the bytes it was decoded from.
fn compare(case: &Case, bytes: &[u8], actual: Root, reencoded: Vec<u8>) -> Result<(), String> {
    let expected: RootFile = case.yaml("roots");
    let expected_root: Root = parse_root(&expected.root);
    if actual != expected_root {
        return Err(format!(
            "hash_tree_root 0x{} != expected {}",
            hex::encode(actual.0),
            expected.root
        ));
    }

    if reencoded != bytes {
        return Err(format!(
            "re-encoding produced {} bytes, fixture has {}",
            reencoded.len(),
            bytes.len()
        ));
    }

    Ok(())
}

/// [`check`] for a light client container, through the enum that picks the
/// case's fork, plus the same value read back from `value.yaml`.
macro_rules! check_light_client {
    ($name:ident, $case:expr) => {{
        let case: &Case = $case;
        let bytes = case.ssz_bytes("serialized");
        let value = light_client::$name::from_ssz(case.fork, &bytes)
            .map_err(|err| format!("decode failed: {err:?}"))?;
        compare(case, &bytes, value.hash_tree_root(), value.to_ssz())?;

        let path = case.path.join("value.yaml");
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("reading {}: {err}", path.display()))?;
        let from_yaml = light_client::$name::deserialize_for_fork(
            case.fork,
            serde_yaml_ng::Deserializer::from_str(&text),
        )
        .map_err(|err| format!("value.yaml does not deserialize: {err}"))?;
        if from_yaml != value {
            return Err("value.yaml deserialized to a different value".to_string());
        }
        Ok(())
    }};
}

#[derive(serde::Deserialize)]
struct Meta {
    valid: bool,
}

#[derive(serde::Deserialize)]
struct RootFile {
    root: String,
}

/// An `ssz_limit` case's `meta.yaml`. No other suite ships one.
#[derive(serde::Deserialize)]
struct MetaFile {
    valid: bool,
}

fn parse_root(hex_root: &str) -> Root {
    let stripped = hex_root.strip_prefix("0x").unwrap_or(hex_root);
    let bytes = hex::decode(stripped).expect("roots.yaml holds a hex string");
    Root::from_slice(&bytes)
}

/// The containers PQ (Izar) gives a shape of its own: every signed one (EIP-8530),
/// the registry records, the attesting sets (EIP-8558) and the execution-layer
/// exit and sweep-threshold requests. `None` is a container PQ keeps from an
/// earlier fork, which the arms in [`trials`] map.
fn check_pq(handler: &str, case: &Case) -> Option<Result<(), String>> {
    Some(match handler {
        "Validator" => check::<pq::Validator>(case),
        "Attestation" => check::<pq::Attestation>(case),
        "Attestations" => check::<pq::Attestations>(case),
        "IndexedAttestation" => check::<pq::IndexedAttestation>(case),
        "AttesterSlashing" => check::<pq::AttesterSlashing>(case),
        "AttesterSlashings" => check::<pq::AttesterSlashings>(case),
        "SignedBeaconBlockHeader" => check::<pq::SignedBeaconBlockHeader>(case),
        "ProposerSlashing" => check::<pq::ProposerSlashing>(case),
        "ProposerSlashings" => check::<pq::ProposerSlashings>(case),
        "SingleAttestation" => check::<pq::SingleAttestation>(case),
        "PayloadAttestationMessage" => check::<pq::PayloadAttestationMessage>(case),
        "AttestingSet" => check::<pq::AttestingSet>(case),
        "AttestingSetIndices" => check::<pq::AttestingSetIndices>(case),
        "BeaconState" => check::<pq::BeaconState>(case),
        "BeaconBlock" => check::<pq::BeaconBlock>(case),
        "BeaconBlockBody" => check::<pq::BeaconBlockBody>(case),
        "SignedBeaconBlock" => check::<pq::SignedBeaconBlock>(case),
        "ExecutionRequests" => check::<pq::ExecutionRequests>(case),
        "BuilderDepositRequest" => check::<pq::BuilderDepositRequest>(case),
        "LegacyBuilderDepositRequest" => check::<pq::LegacyBuilderDepositRequest>(case),
        "ValidatorDepositRequest" => check::<pq::ValidatorDepositRequest>(case),
        "PendingValidatorDeposit" => check::<pq::PendingValidatorDeposit>(case),
        "BuilderDepositRequests" => check::<pq::BuilderDepositRequests>(case),
        "LegacyBuilderDepositRequests" => check::<pq::LegacyBuilderDepositRequests>(case),
        "ValidatorDepositRequests" => check::<pq::ValidatorDepositRequests>(case),
        "NewPayloadRequest" => check::<pq::NewPayloadRequest>(case),
        "ExecutionPayloadEnvelope" => check::<pq::ExecutionPayloadEnvelope>(case),
        "SignedExecutionPayloadEnvelope" => check::<pq::SignedExecutionPayloadEnvelope>(case),
        "SignedExecutionPayloadBid" => check::<pq::SignedExecutionPayloadBid>(case),
        "SignedProposerPreferences" => check::<pq::SignedProposerPreferences>(case),
        "Builder" => check::<pq::BuilderRecord>(case),
        _ => return None,
    })
}

/// The mainnet `ssz_limit` cases, by handler and name, that want one index past
/// v1.7.4's `ATTESTING_SET_LIMIT` of 16,384 refused. The core size sweep
/// (consensus-specs `orbit-measurements-v1.7.4`) doubles the limit, so here
/// they decode. `at_limit` still runs, and `preset.rs` pins the raised limit.
const SWEPT_LIMITS: &[(&str, &str)] = &[
    ("AttestingSet", "core_over_limit"),
    ("AttestingSet", "orbit_over_limit"),
    ("AttestingSetIndices", "over_limit"),
];

/// The containers whose PQ shape is not v1.7.4's, so the release's cases of
/// them do not apply: see [`super::izar_cases_are_stale`].
const RESHAPED_AFTER_RELEASE: &[&str] = &[
    // Only its limit changed: electra's again, not 64.
    "AttesterSlashings",
    "BeaconBlock",
    "BeaconBlockBody",
    "BeaconState",
    "BuilderDepositRequest",
    "BuilderDepositRequests",
    "ExecutionPayloadEnvelope",
    "ExecutionRequests",
    "NewPayloadRequest",
    "SignedBeaconBlock",
    "SignedExecutionPayloadEnvelope",
];

pub fn trials() -> Vec<Trial> {
    let cases = collect_all_handlers(preset(), "ssz_static");
    let mut trials = vec![super::discovery_trial("ssz_static", cases.len())];

    for (handler, case) in cases {
        let swept =
            preset() == "mainnet" && SWEPT_LIMITS.contains(&(handler.as_str(), case.name.as_str()));
        let reshaped = case.fork == ForkName::Pq
            && super::izar_cases_are_stale()
            && RESHAPED_AFTER_RELEASE.contains(&handler.as_str());
        let trial = super::case_trial("ssz_static", case, move |case| {
            let fork = case.fork;
            if fork == ForkName::Pq
                && let Some(outcome) = check_pq(&handler, case)
            {
                return outcome;
            }

            // The fork-invariant containers are checked against every fork's cases,
            // since a container that does not change shape should decode identically
            // under all of them. That is coverage for free, and it would catch a
            // container wrongly believed to be fork-invariant.
            match handler.as_str() {
                "Fork" => check::<shared::Fork>(case),
                "ForkData" => check::<shared::ForkData>(case),
                "Checkpoint" => check::<shared::Checkpoint>(case),
                "Validator" => check::<shared::Validator>(case),
                "AttestationData" => check::<shared::AttestationData>(case),
                "Eth1Data" => check::<shared::Eth1Data>(case),
                "Eth1Block" => check::<shared::Eth1Block>(case),
                "DepositMessage" => check::<shared::DepositMessage>(case),
                "DepositData" => check::<shared::DepositData>(case),
                "Deposit" => check::<shared::Deposit>(case),
                "SigningData" => check::<shared::SigningData>(case),
                "HistoricalBatch" => check::<shared::HistoricalBatch>(case),
                "HistoricalSummary" => check::<shared::HistoricalSummary>(case),
                "BeaconBlockHeader" => check::<shared::BeaconBlockHeader>(case),
                "SignedBeaconBlockHeader" => check::<shared::SignedBeaconBlockHeader>(case),
                "ProposerSlashing" => check::<shared::ProposerSlashing>(case),
                "VoluntaryExit" => check::<shared::VoluntaryExit>(case),
                "SignedVoluntaryExit" => check::<shared::SignedVoluntaryExit>(case),

                // Gloas (EIP-7688) reshapes the attestation containers again,
                // from electra's lists to progressive ones, and heze keeps
                // them, so these arms have to come before the `>= Electra`
                // arms below, which would otherwise catch a gloas or heze case
                // first and check it against electra's shape.
                "Attestation" if fork >= ForkName::Gloas => check::<gloas::Attestation>(case),
                "IndexedAttestation" if fork >= ForkName::Gloas => {
                    check::<gloas::IndexedAttestation>(case)
                }
                "AttesterSlashing" if fork >= ForkName::Gloas => {
                    check::<gloas::AttesterSlashing>(case)
                }
                "AggregateAndProof" if fork >= ForkName::Gloas => {
                    check::<gloas::AggregateAndProof>(case)
                }
                "SignedAggregateAndProof" if fork >= ForkName::Gloas => {
                    check::<gloas::SignedAggregateAndProof>(case)
                }

                // Electra reshapes the attestation containers, widening the
                // aggregation bits and attesting indices from one committee to a
                // whole slot's worth, so phase0's definitions hold only through
                // deneb, and electra's take over from electra on. Fulu makes no
                // further change here, so electra's types cover it too.
                "Attestation" if fork <= ForkName::Deneb => check::<phase0::Attestation>(case),
                "Attestation" if fork >= ForkName::Electra => check::<electra::Attestation>(case),
                "IndexedAttestation" if fork <= ForkName::Deneb => {
                    check::<phase0::IndexedAttestation>(case)
                }
                "IndexedAttestation" if fork >= ForkName::Electra => {
                    check::<electra::IndexedAttestation>(case)
                }
                "AttesterSlashing" if fork <= ForkName::Deneb => {
                    check::<phase0::AttesterSlashing>(case)
                }
                "AttesterSlashing" if fork >= ForkName::Electra => {
                    check::<electra::AttesterSlashing>(case)
                }
                "AggregateAndProof" if fork <= ForkName::Deneb => {
                    check::<phase0::AggregateAndProof>(case)
                }
                "AggregateAndProof" if fork >= ForkName::Electra => {
                    check::<electra::AggregateAndProof>(case)
                }
                "SignedAggregateAndProof" if fork <= ForkName::Deneb => {
                    check::<phase0::SignedAggregateAndProof>(case)
                }
                "SignedAggregateAndProof" if fork >= ForkName::Electra => {
                    check::<electra::SignedAggregateAndProof>(case)
                }
                // Pre-electra, a lone attester's unaggregated vote reused
                // Attestation itself with one bit set, since aggregation_bits was
                // already scoped to a single committee. Electra's
                // aggregation_bits spans a whole slot, so a lone bit no longer
                // says which committee it belongs to, and SingleAttestation
                // exists to carry that index explicitly instead.
                "SingleAttestation" if fork >= ForkName::Electra => {
                    check::<electra::SingleAttestation>(case)
                }
                // The fixtures ship this for every fork even though no state
                // after phase0 holds one; that is upstream's choice, and checking
                // it costs nothing.
                "PendingAttestation" => check::<phase0::PendingAttestation>(case),

                // The state changes shape in almost every fork, so it gets one
                // arm per fork rather than a range, unlike the block family
                // below.
                "BeaconState" if fork == ForkName::Phase0 => check::<phase0::BeaconState>(case),
                "BeaconState" if fork == ForkName::Altair => check::<altair::BeaconState>(case),
                "BeaconState" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::BeaconState>(case)
                }
                "BeaconState" if fork == ForkName::Capella => check::<capella::BeaconState>(case),
                "BeaconState" if fork == ForkName::Deneb => check::<deneb::BeaconState>(case),
                "BeaconState" if fork == ForkName::Electra => check::<electra::BeaconState>(case),
                // Fulu appends proposer_lookahead to electra's state, so unlike
                // the block family below it needs its own type here.
                "BeaconState" if fork == ForkName::Fulu => check::<fulu::BeaconState>(case),
                // Gloas (EIP-7732/EIP-7688) reshapes the state again: the
                // registry and several other lists become progressive, and
                // the builder registry and payload-timeliness bookkeeping are
                // new fields, so it needs its own type too.
                "BeaconState" if fork == ForkName::Gloas => check::<gloas::BeaconState>(case),
                // Heze (EIP-8015, EIP-8483) drops the eth1 bridge's fields
                // and adds the PQ registrations.
                "BeaconState" if fork == ForkName::Heze => check::<heze::BeaconState>(case),

                "BeaconBlock" if fork == ForkName::Phase0 => check::<phase0::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Phase0 => {
                    check::<phase0::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Phase0 => {
                    check::<phase0::SignedBeaconBlock>(case)
                }

                "BeaconBlock" if fork == ForkName::Altair => check::<altair::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Altair => {
                    check::<altair::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Altair => {
                    check::<altair::SignedBeaconBlock>(case)
                }

                "BeaconBlock" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::BeaconBlock>(case)
                }
                "BeaconBlockBody" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::SignedBeaconBlock>(case)
                }

                "BeaconBlock" if fork == ForkName::Capella => check::<capella::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Capella => {
                    check::<capella::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Capella => {
                    check::<capella::SignedBeaconBlock>(case)
                }

                "BeaconBlock" if fork == ForkName::Deneb => check::<deneb::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Deneb => {
                    check::<deneb::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Deneb => {
                    check::<deneb::SignedBeaconBlock>(case)
                }

                // Gloas (EIP-7732) moves the execution payload out of the body
                // into a separate envelope and adds the bid and payload
                // attestations instead, so it needs its own block family
                // rather than electra's. Ahead of the `>= Electra` arms below,
                // which would otherwise catch a gloas case first.
                "BeaconBlock" if fork == ForkName::Gloas => check::<gloas::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Gloas => {
                    check::<gloas::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork == ForkName::Gloas => {
                    check::<gloas::SignedBeaconBlock>(case)
                }
                // Heze's body drops `eth1_data` and `deposits` (EIP-8015) and
                // carries heze's wider parent execution requests (EIP-8483).
                "BeaconBlock" if fork == ForkName::Heze => check::<heze::BeaconBlock>(case),
                "BeaconBlockBody" if fork == ForkName::Heze => check::<heze::BeaconBlockBody>(case),
                "SignedBeaconBlock" if fork == ForkName::Heze => {
                    check::<heze::SignedBeaconBlock>(case)
                }

                // Fulu does not change the block's shape: its body still carries
                // exactly the execution_payload and execution_requests electra's
                // does, so there is no fulu::BeaconBlock, fulu::BeaconBlockBody,
                // or fulu::SignedBeaconBlock to define. Electra's types are
                // checked against both forks' cases instead of being duplicated,
                // which is the same reasoning that lets the sync committee
                // containers below use one type across many forks.
                "BeaconBlock" if fork >= ForkName::Electra => check::<electra::BeaconBlock>(case),
                "BeaconBlockBody" if fork >= ForkName::Electra => {
                    check::<electra::BeaconBlockBody>(case)
                }
                "SignedBeaconBlock" if fork >= ForkName::Electra => {
                    check::<electra::SignedBeaconBlock>(case)
                }

                // The sync committee containers arrive in altair and, unlike the
                // state, do not change shape again, so they are checked against every
                // fork from altair on.
                "SyncCommittee" if fork >= ForkName::Altair => check::<altair::SyncCommittee>(case),
                "SyncAggregate" if fork >= ForkName::Altair => check::<altair::SyncAggregate>(case),
                "SyncCommitteeMessage" if fork >= ForkName::Altair => {
                    check::<altair::SyncCommitteeMessage>(case)
                }
                "SyncCommitteeContribution" if fork >= ForkName::Altair => {
                    check::<altair::SyncCommitteeContribution>(case)
                }
                "ContributionAndProof" if fork >= ForkName::Altair => {
                    check::<altair::ContributionAndProof>(case)
                }
                "SignedContributionAndProof" if fork >= ForkName::Altair => {
                    check::<altair::SignedContributionAndProof>(case)
                }
                "SyncAggregatorSelectionData" if fork >= ForkName::Altair => {
                    check::<altair::SyncAggregatorSelectionData>(case)
                }

                // The execution payload pair changes shape at bellatrix, capella,
                // and deneb, then holds steady: neither electra nor fulu touches
                // it, since their own changes land elsewhere (the attestation and
                // pending-queue containers above, and fulu's proposer lookahead),
                // so deneb's definitions cover deneb, electra, and fulu alike.
                "ExecutionPayload" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::ExecutionPayload>(case)
                }
                "ExecutionPayloadHeader" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::ExecutionPayloadHeader>(case)
                }
                "ExecutionPayload" if fork == ForkName::Capella => {
                    check::<capella::ExecutionPayload>(case)
                }
                "ExecutionPayloadHeader" if fork == ForkName::Capella => {
                    check::<capella::ExecutionPayloadHeader>(case)
                }
                // Gloas (EIP-7732) moves the payload out of the block into a
                // signed envelope, so there is no header left to commit to in
                // its place; only `ExecutionPayload` itself still exists, now
                // progressive (EIP-7688) and carrying `block_access_list`
                // (EIP-7928) and `slot_number` (EIP-8061), which heze keeps.
                // Ahead of the `>= Deneb` arm below, which would otherwise
                // catch a gloas or heze case first.
                "ExecutionPayload" if fork >= ForkName::Gloas => {
                    check::<gloas::ExecutionPayload>(case)
                }
                "ExecutionPayload" if fork >= ForkName::Deneb => {
                    check::<deneb::ExecutionPayload>(case)
                }
                "ExecutionPayloadHeader" if fork >= ForkName::Deneb => {
                    check::<deneb::ExecutionPayloadHeader>(case)
                }

                // What `process_execution_payload` hands the execution engine
                // to validate a proposed payload. Each fork whose own
                // ExecutionPayload differs in shape needs its own type here,
                // same as the ExecutionPayload arms above; fulu's payload is
                // unchanged from electra's, so electra's request type covers
                // both forks' cases.
                "NewPayloadRequest" if fork == ForkName::Bellatrix => {
                    check::<bellatrix::NewPayloadRequest>(case)
                }
                "NewPayloadRequest" if fork == ForkName::Capella => {
                    check::<capella::NewPayloadRequest>(case)
                }
                "NewPayloadRequest" if fork == ForkName::Deneb => {
                    check::<deneb::NewPayloadRequest>(case)
                }
                // Gloas's own execution_payload and execution_requests are
                // progressive, so the request built from them needs its own
                // type too. Ahead of the `>= Electra` arm below, which would
                // otherwise catch a gloas case first.
                "NewPayloadRequest" if fork == ForkName::Gloas => {
                    check::<gloas::NewPayloadRequest>(case)
                }
                // Heze's carries its own, wider `ExecutionRequests`.
                "NewPayloadRequest" if fork == ForkName::Heze => {
                    check::<heze::NewPayloadRequest>(case)
                }
                "NewPayloadRequest" if fork >= ForkName::Electra => {
                    check::<electra::NewPayloadRequest>(case)
                }

                // Transcribed from fork-choice.md rather than beacon-chain.md, and
                // unchanged since the merge introduced it, so one type covers
                // every fork that carries it.
                "PowBlock" if fork >= ForkName::Bellatrix => check::<bellatrix::PowBlock>(case),

                // The withdrawal machinery arrives in capella and does not change
                // shape again through fulu.
                "Withdrawal" if fork >= ForkName::Capella => check::<capella::Withdrawal>(case),
                "BLSToExecutionChange" if fork >= ForkName::Capella => {
                    check::<capella::BLSToExecutionChange>(case)
                }
                "SignedBLSToExecutionChange" if fork >= ForkName::Capella => {
                    check::<capella::SignedBLSToExecutionChange>(case)
                }

                // Blob wire types arrive in deneb and are unchanged by fulu's data
                // column sampling: sampling changes how the data behind a blob's
                // commitment travels over the network, not the blob sidecar or
                // identifier themselves, so both keep deneb's shape through fulu.
                "BlobIdentifier" if fork >= ForkName::Deneb => check::<deneb::BlobIdentifier>(case),
                "BlobSidecar" if fork >= ForkName::Deneb => check::<deneb::BlobSidecar>(case),

                // Electra's balance-churn queues and execution-layer-triggered
                // requests are unchanged by fulu, so one set of types covers both.
                "DepositRequest" if fork >= ForkName::Electra => {
                    check::<electra::DepositRequest>(case)
                }
                "WithdrawalRequest" if fork >= ForkName::Electra => {
                    check::<electra::WithdrawalRequest>(case)
                }
                "ConsolidationRequest" if fork >= ForkName::Electra => {
                    check::<electra::ConsolidationRequest>(case)
                }
                // Gloas (EIP-8282) adds builder deposit and exit requests
                // alongside electra's three, and the whole container is
                // progressive (EIP-7688), so it needs its own type. Ahead of
                // the `>= Electra` arm below, which would otherwise catch a
                // gloas case first.
                "ExecutionRequests" if fork == ForkName::Gloas => {
                    check::<gloas::ExecutionRequests>(case)
                }
                // Heze (EIP-8483) appends the two PQ registration lists.
                "ExecutionRequests" if fork == ForkName::Heze => {
                    check::<heze::ExecutionRequests>(case)
                }
                "ExecutionRequests" if fork >= ForkName::Electra => {
                    check::<electra::ExecutionRequests>(case)
                }
                "PendingDeposit" if fork >= ForkName::Electra => {
                    check::<electra::PendingDeposit>(case)
                }
                "PendingPartialWithdrawal" if fork >= ForkName::Electra => {
                    check::<electra::PendingPartialWithdrawal>(case)
                }
                "PendingConsolidation" if fork >= ForkName::Electra => {
                    check::<electra::PendingConsolidation>(case)
                }

                // Data availability sampling is fulu-only: no earlier fork has
                // these containers at all. Gloas drops the sidecar's header
                // and inclusion proof (its commitments are read from the
                // block's bid instead, see `gloas::DataColumnSidecar`'s own
                // doc), so it needs its own type there, but `MatrixEntry` and
                // `DataColumnsByRootIdentifier` are untouched by that change
                // and gloas's `beacon-chain.md`/`p2p-interface.md` do not
                // redefine either, so fulu's types cover both forks' cases.
                "DataColumnSidecar" if fork == ForkName::Fulu => {
                    check::<fulu::DataColumnSidecar>(case)
                }
                // Heze changes nothing about the columns.
                "DataColumnSidecar" if fork >= ForkName::Gloas => {
                    check::<gloas::DataColumnSidecar>(case)
                }
                "MatrixEntry" if fork >= ForkName::Fulu => check::<fulu::MatrixEntry>(case),
                "DataColumnsByRootIdentifier" if fork >= ForkName::Fulu => {
                    check::<fulu::DataColumnsByRootIdentifier>(case)
                }

                // Partial columns (gossipsub's Partial Message Extension) are
                // fulu-only or later, transcribed from the same
                // `partial-columns/p2p-interface.md` rather than
                // `beacon-chain.md`. Gloas's own `partial-columns/p2p-interface.md`
                // modifies fulu's: `CellsBitList` becomes progressive (so
                // every container holding one gets a different merkleization
                // even where its field list looks unchanged),
                // `PartialDataColumnSidecar` drops `header` entirely, and
                // `PartialDataColumnGroupID` gains `slot`; there is no
                // `PartialDataColumnHeader` left to define for gloas at all.
                // See the gloas module's own doc for the detail.
                "PartialDataColumnSidecar" if fork == ForkName::Fulu => {
                    check::<fulu::PartialDataColumnSidecar>(case)
                }
                "PartialDataColumnSidecar" if fork >= ForkName::Gloas => {
                    check::<gloas::PartialDataColumnSidecar>(case)
                }
                "PartialDataColumnPartsMetadata" if fork == ForkName::Fulu => {
                    check::<fulu::PartialDataColumnPartsMetadata>(case)
                }
                "PartialDataColumnPartsMetadata" if fork >= ForkName::Gloas => {
                    check::<gloas::PartialDataColumnPartsMetadata>(case)
                }
                "PartialDataColumnHeader" if fork == ForkName::Fulu => {
                    check::<fulu::PartialDataColumnHeader>(case)
                }
                "PartialDataColumnGroupID" if fork == ForkName::Fulu => {
                    check::<fulu::PartialDataColumnGroupID>(case)
                }
                "PartialDataColumnGroupID" if fork >= ForkName::Gloas => {
                    check::<gloas::PartialDataColumnGroupID>(case)
                }

                // New in gloas (EIP-7732/EIP-8282): the builder registry and
                // its payment/withdrawal queues, the payload timeliness
                // committee's attestations, the builder's bid and its
                // envelope reveal, and the proposer's advance broadcast of
                // its fee recipient and gas limit preference. None of these
                // has an earlier-fork shape to fall back to, so each gets an
                // unconditional arm rather than a fork guard.
                "Builder" => check::<gloas::Builder>(case),
                "BuilderPendingPayment" => check::<gloas::BuilderPendingPayment>(case),
                "BuilderPendingWithdrawal" => check::<gloas::BuilderPendingWithdrawal>(case),
                "BuilderDepositRequest" => check::<gloas::BuilderDepositRequest>(case),
                "BuilderExitRequest" => check::<gloas::BuilderExitRequest>(case),
                "PayloadAttestationData" => check::<gloas::PayloadAttestationData>(case),
                "PayloadAttestation" => check::<gloas::PayloadAttestation>(case),
                "PayloadAttestationMessage" => check::<gloas::PayloadAttestationMessage>(case),
                "IndexedPayloadAttestation" => check::<gloas::IndexedPayloadAttestation>(case),
                "ExecutionPayloadBid" => check::<gloas::ExecutionPayloadBid>(case),
                "SignedExecutionPayloadBid" => check::<gloas::SignedExecutionPayloadBid>(case),
                // Heze's envelope carries its wider `ExecutionRequests`.
                "ExecutionPayloadEnvelope" if fork == ForkName::Heze => {
                    check::<heze::ExecutionPayloadEnvelope>(case)
                }
                "SignedExecutionPayloadEnvelope" if fork == ForkName::Heze => {
                    check::<heze::SignedExecutionPayloadEnvelope>(case)
                }
                "ExecutionPayloadEnvelope" => check::<gloas::ExecutionPayloadEnvelope>(case),
                "SignedExecutionPayloadEnvelope" => {
                    check::<gloas::SignedExecutionPayloadEnvelope>(case)
                }
                "ProposerPreferences" => check::<gloas::ProposerPreferences>(case),
                "SignedProposerPreferences" => check::<gloas::SignedProposerPreferences>(case),

                // New in heze (EIP-8483): the post-quantum registrations.
                "ValidatorPQRegistrationRequest" => {
                    check::<heze::ValidatorPqRegistrationRequest>(case)
                }
                "ValidatorPQRegistration" => check::<heze::ValidatorPqRegistration>(case),
                "BuilderPQRegistrationRequest" => check::<heze::BuilderPqRegistrationRequest>(case),
                "BuilderPQRegistration" => check::<heze::BuilderPqRegistration>(case),

                // The progressive list and bitlist types themselves, which
                // the fixtures ship from gloas on, for their `ssz_limit`
                // cases (consensus-specs #5979). Heze keeps gloas's.
                "AggregationBits" if fork >= ForkName::Gloas => {
                    check::<gloas::AggregationBits>(case)
                }
                "Attestations" if fork >= ForkName::Gloas => check::<gloas::Attestations>(case),
                "AttesterSlashings" if fork >= ForkName::Gloas => {
                    check::<gloas::AttesterSlashings>(case)
                }
                "AttestingIndices" if fork >= ForkName::Gloas => {
                    check::<gloas::AttestingIndices>(case)
                }
                "BLSToExecutionChanges" if fork >= ForkName::Gloas => {
                    check::<gloas::BlsToExecutionChanges>(case)
                }
                "BlobKZGCommitments" if fork >= ForkName::Gloas => {
                    check::<gloas::BlobKzgCommitments>(case)
                }
                "BuilderDepositRequests" if fork >= ForkName::Gloas => {
                    check::<gloas::BuilderDepositRequests>(case)
                }
                "BuilderExitRequests" if fork >= ForkName::Gloas => {
                    check::<gloas::BuilderExitRequests>(case)
                }
                "CellsBitList" if fork >= ForkName::Gloas => check::<gloas::CellsBitList>(case),
                "ConsolidationRequests" if fork >= ForkName::Gloas => {
                    check::<gloas::ConsolidationRequests>(case)
                }
                "DataColumn" if fork >= ForkName::Gloas => check::<gloas::DataColumn>(case),
                "Deposits" if fork >= ForkName::Gloas => check::<gloas::Deposits>(case),
                "KZGProofs" if fork >= ForkName::Gloas => check::<gloas::KzgProofs>(case),
                "PayloadAttestations" if fork >= ForkName::Gloas => {
                    check::<gloas::PayloadAttestations>(case)
                }
                "ProposerSlashings" if fork >= ForkName::Gloas => {
                    check::<gloas::ProposerSlashings>(case)
                }
                "Transactions" if fork >= ForkName::Gloas => check::<gloas::Transactions>(case),
                "VoluntaryExits" if fork >= ForkName::Gloas => check::<gloas::VoluntaryExits>(case),
                "WithdrawalRequests" if fork >= ForkName::Gloas => {
                    check::<gloas::WithdrawalRequests>(case)
                }
                "Withdrawals" if fork >= ForkName::Gloas => check::<gloas::Withdrawals>(case),
                "ValidatorPQRegistrationRequests" => {
                    check::<heze::ValidatorPqRegistrationRequests>(case)
                }
                "BuilderPQRegistrationRequests" => {
                    check::<heze::BuilderPqRegistrationRequests>(case)
                }

                "LightClientHeader" => check_light_client!(LightClientHeader, case),
                "LightClientBootstrap" => check_light_client!(LightClientBootstrap, case),
                "LightClientUpdate" => check_light_client!(LightClientUpdate, case),
                "LightClientFinalityUpdate" => check_light_client!(LightClientFinalityUpdate, case),
                "LightClientOptimisticUpdate" => {
                    check_light_client!(LightClientOptimisticUpdate, case)
                }

                // No arm matched, so this crate has no container for this
                // handler/fork pair: a handler this crate should cover has gone
                // unmapped, so the case fails loudly instead of being silently
                // skipped.
                _ => Err(format!("no container is mapped for {fork}/{handler}")),
            }
        });
        trials.push(if swept || reshaped {
            trial.with_ignored_flag(true)
        } else {
            trial
        });
    }

    trials
}
