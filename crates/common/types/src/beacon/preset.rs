//! Preset values: the half of the specification's tunables that shapes its
//! containers, selected once per process at runtime.
//!
//! The specification splits its numeric parameters into two kinds. *Configuration*
//! values (genesis time, fork-activation epochs, network-specific limits) can
//! differ between two networks running the same client binary, so they belong in
//! [`crate::beacon::config`] as runtime data. *Preset* values instead fix the shape of the
//! SSZ containers the state transition operates on: how many slots a historical
//! roots vector holds, how many attestations fit in a block, how many field
//! elements make up a blob. Two networks that disagree on a preset value are
//! running different, mutually unintelligible protocols, because every hash tree
//! root over a preset-bounded list or vector depends on that bound.
//!
//! The specification defines exactly two presets, `mainnet` and `minimal`
//! (`minimal` exists to keep spec test fixtures and local devnets fast). This
//! crate mirrors that: [`mainnet`] and [`minimal`] each define every preset
//! constant the specification uses from phase0 through gloas.
//!
//! # One binary, either preset
//!
//! A process runs one preset, chosen at startup ([`Preset::select`]) from the
//! network's `PRESET_BASE` and frozen by its first read, the way Lighthouse
//! and Teku pick theirs. What downstream code reads from here depends on
//! whether the two presets agree:
//!
//! - A value both presets share (`MAX_ATTESTATIONS`, `VALIDATOR_REGISTRY_LIMIT`,
//!   ...) is a constant of this module, `preset::MAX_ATTESTATIONS`, usable as a
//!   const-generic bound. The build asserts each one equal in both presets.
//! - A value they disagree on is a function returning it under
//!   [`Preset::active`]: `preset::slots_per_epoch()` is `SLOTS_PER_EPOCH`.
//!   There are 29 of these, every one listed in `per_preset!` below.
//! - A container bounded by such a value cannot carry the bound as a const
//!   generic, since it is not known when the crate is compiled. It takes a
//!   [`Length`] marker instead (`preset::SyncCommitteeSize`), through the
//!   collections in [`crate::beacon::preset_sized`] and `ethlambda_ssz_tree`'s
//!   `ListOf`/`VectorOf`.
//!
//! Downstream code should read through here (`preset::slots_per_epoch()`, not
//! `preset::mainnet::SLOTS_PER_EPOCH`), so that it follows whichever preset the
//! process runs.
//!
//! # Why some constants are `usize` and others are `u64`
//!
//! A constant that bounds an SSZ collection (`List`, `Vector`, `Bitlist`,
//! `Bitvector`) in some container, in any fork from phase0 through gloas, is typed
//! `usize` here, because it gets threaded through this crate as a const-generic
//! parameter on that collection's Rust representation, and const generics require
//! `usize` (a bound the presets disagree on goes through [`Length::get`], which
//! returns `usize` for the same reason). Every other preset constant (reward/penalty divisors, Gwei amounts,
//! epoch/slot durations that never size a container by themselves) is typed `u64`,
//! matching the `uint64` the specification gives it. A few constants are factors
//! of a container bound without being one themselves (`SLOTS_PER_EPOCH` is the
//! textbook case: it never bounds anything alone, only in products like
//! `SLOTS_PER_EPOCH * EPOCHS_PER_ETH1_VOTING_PERIOD`), so they stay `u64` and the
//! product gets its own `usize` constant instead.
//!
//! # Derived constants
//!
//! Some values a container needs are not literal preset entries at all: the
//! specification writes them as an inline formula over other presets, directly in
//! a container's field-type annotation rather than in the preset YAML. This module
//! gives each of those formulas a name (`MAX_PENDING_ATTESTATIONS`,
//! `SLOTS_PER_ETH1_VOTING_PERIOD`, `BYTES_PER_BLOB`, `BYTES_PER_CELL`,
//! `PROPOSER_LOOKAHEAD_LENGTH`, `MAX_VALIDATORS_PER_SLOT`) and computes it from the
//! constants it depends on, so the relationship is checked by the compiler instead
//! of copied by hand into two places.
//!
//! Constants that the specification instead lists as fixed, preset-independent
//! `Constant`s (for example `JUSTIFICATION_BITS_LENGTH`, `BYTES_PER_FIELD_ELEMENT`,
//! `DEPOSIT_CONTRACT_TREE_DEPTH`) do not appear here even when they bound a
//! container or feed one of the formulas above; they belong to this crate's
//! `constants` module instead, since they cannot vary between `mainnet` and
//! `minimal` in the first place.

use core::sync::atomic::{AtomicU8, Ordering};

/// The mainnet preset: the values that secure the real Ethereum network.
///
/// Sourced from `presets/mainnet/{phase0,altair,bellatrix,capella,deneb,electra,
/// fulu}.yaml` in the specification, plus the derived constants documented at the
/// module level.
pub mod mainnet {
    // ================================================================
    // Phase0
    // ================================================================

    // --- Misc ---

    /// How many committees a single slot's active validators are split into.
    /// Also bounds `Attestation.committee_bits` from electra onward
    /// (`Bitvector<MAX_COMMITTEES_PER_SLOT>`), and is a factor of
    /// `MAX_VALIDATORS_PER_SLOT`.
    pub const MAX_COMMITTEES_PER_SLOT: usize = 64;

    /// The committee size `get_committee_count_per_slot` aims for when splitting a
    /// slot's active validators into committees. Not itself a container bound.
    pub const TARGET_COMMITTEE_SIZE: u64 = 128;

    /// Bounds `Attestation.aggregation_bits` (a `Bitlist`) and, pre-electra,
    /// `IndexedAttestation.attesting_indices` (a `List<ValidatorIndex, _>`). From
    /// electra onward it is instead a factor of `MAX_VALIDATORS_PER_SLOT`, which
    /// bounds those same fields.
    pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;

    /// Number of swap-or-not shuffle rounds `compute_shuffled_index` performs when
    /// deriving committee membership from a seed.
    pub const SHUFFLE_ROUND_COUNT: u64 = 90;

    /// Denominator of the balance band, centered on a multiple of
    /// `EFFECTIVE_BALANCE_INCREMENT`, that a validator's effective balance must
    /// leave before `process_effective_balance_updates` moves it.
    pub const HYSTERESIS_QUOTIENT: u64 = 4;

    /// Numerator narrowing the downward half of the hysteresis band relative to
    /// `HYSTERESIS_QUOTIENT`, so effective balance falls faster than it rises.
    pub const HYSTERESIS_DOWNWARD_MULTIPLIER: u64 = 1;

    /// Numerator widening the upward half of the hysteresis band relative to
    /// `HYSTERESIS_QUOTIENT`, damping effective balance increases.
    pub const HYSTERESIS_UPWARD_MULTIPLIER: u64 = 5;

    // --- Gwei values ---

    /// Smallest deposit amount `process_deposit` accepts onto the validator
    /// registry (deposits below this are recorded but never activate a
    /// validator).
    pub const MIN_DEPOSIT_AMOUNT: u64 = 1_000_000_000;

    /// Ceiling that reward, penalty, and churn-limit math clamps a validator's
    /// effective balance to, pre-electra (electra validators with a compounding
    /// withdrawal credential instead use `MAX_EFFECTIVE_BALANCE_ELECTRA`).
    pub const MAX_EFFECTIVE_BALANCE: u64 = 32_000_000_000;

    /// Rounding granularity effective balance is truncated to, and the unit that
    /// base-reward math scales by.
    pub const EFFECTIVE_BALANCE_INCREMENT: u64 = 1_000_000_000;

    // --- Time parameters ---

    /// Minimum number of slots `process_attestation` requires between an
    /// attestation's slot and the slot it is included in.
    pub const MIN_ATTESTATION_INCLUSION_DELAY: u64 = 1;

    /// Slots per epoch. Never bounds a container by itself; it is a factor of
    /// several derived bounds below (`SLOTS_PER_ETH1_VOTING_PERIOD`,
    /// `MAX_PENDING_ATTESTATIONS`, `PROPOSER_LOOKAHEAD_LENGTH`).
    pub const SLOTS_PER_EPOCH: u64 = 32;

    /// Epochs the RANDAO mix used to seed a shuffling lags behind the epoch it
    /// shuffles, so the seed is unpredictable before that epoch starts. Also a
    /// factor of `PROPOSER_LOOKAHEAD_LENGTH`.
    pub const MIN_SEED_LOOKAHEAD: u64 = 1;

    /// Epochs an exiting validator's withdrawable epoch is delayed past its exit
    /// epoch, bounding how far in advance the exit queue can be gamed.
    pub const MAX_SEED_LOOKAHEAD: u64 = 4;

    /// Epochs a single ETH1 voting period spans. A factor of
    /// `SLOTS_PER_ETH1_VOTING_PERIOD`; not itself a container bound.
    pub const EPOCHS_PER_ETH1_VOTING_PERIOD: u64 = 64;

    /// `EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH`, the specification's
    /// formula for the bound on `BeaconState.eth1_data_votes`
    /// (`List<Eth1Data, SLOTS_PER_ETH1_VOTING_PERIOD>`), the votes collected
    /// during one ETH1 voting period.
    pub const SLOTS_PER_ETH1_VOTING_PERIOD: usize =
        EPOCHS_PER_ETH1_VOTING_PERIOD as usize * SLOTS_PER_EPOCH as usize;

    /// Bounds `BeaconState.block_roots` and `state_roots`, both
    /// `Vector<Root, SLOTS_PER_HISTORICAL_ROOT>`.
    pub const SLOTS_PER_HISTORICAL_ROOT: usize = 8192;

    /// Epochs since the last finality advance before
    /// `process_inactivity_updates`-adjacent penalty logic starts leaking an
    /// inactive validator's balance.
    pub const MIN_EPOCHS_TO_INACTIVITY_PENALTY: u64 = 4;

    // --- State list lengths ---

    /// Bounds `BeaconState.randao_mixes` (`Vector<Bytes32,
    /// EPOCHS_PER_HISTORICAL_VECTOR>`), the ring buffer of past RANDAO mixes
    /// shufflings are seeded from.
    pub const EPOCHS_PER_HISTORICAL_VECTOR: usize = 65536;

    /// Bounds `BeaconState.slashings` (`Vector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>`),
    /// the ring buffer `process_slashings` sums to scale the correlated slashing
    /// penalty.
    pub const EPOCHS_PER_SLASHINGS_VECTOR: usize = 8192;

    /// Bounds `BeaconState.historical_roots`, and from capella onward
    /// `historical_summaries` (both `List<_, HISTORICAL_ROOTS_LIMIT>`).
    pub const HISTORICAL_ROOTS_LIMIT: usize = 16_777_216;

    /// Bounds every validator-indexed list in `BeaconState`: `validators`,
    /// `balances`, and, from altair, `previous_epoch_participation`,
    /// `current_epoch_participation`, and `inactivity_scores`.
    pub const VALIDATOR_REGISTRY_LIMIT: usize = 1_099_511_627_776;

    // --- Rewards and penalties ---

    /// Numerator of the base reward per increment of effective balance, before
    /// dividing by the integer square root of total active balance.
    pub const BASE_REWARD_FACTOR: u64 = 64;

    /// Divisor of a slashed validator's effective balance that sets the combined
    /// whistleblower/proposer reward `slash_validator` pays out.
    pub const WHISTLEBLOWER_REWARD_QUOTIENT: u64 = 512;

    /// Divisor of the whistleblower reward that the block proposer's share is set
    /// to; the remainder goes to whoever reported the slashable offense.
    pub const PROPOSER_REWARD_QUOTIENT: u64 = 8;

    /// Divisor controlling how fast effective balance leaks during non-finality,
    /// pre-altair (altair replaces this with
    /// `INACTIVITY_PENALTY_QUOTIENT_ALTAIR`).
    pub const INACTIVITY_PENALTY_QUOTIENT: u64 = 67_108_864;

    /// Divisor of effective balance burned immediately on slashing, pre-altair.
    pub const MIN_SLASHING_PENALTY_QUOTIENT: u64 = 128;

    /// Multiplier scaling the slashing penalty by the proportion of validators
    /// slashed in the same slashings-vector window, pre-altair.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER: u64 = 1;

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.proposer_slashings`
    /// (`List<ProposerSlashing, MAX_PROPOSER_SLASHINGS>`).
    pub const MAX_PROPOSER_SLASHINGS: usize = 16;

    /// Bounds `BeaconBlockBody.attester_slashings`, pre-electra
    /// (`List<AttesterSlashing, MAX_ATTESTER_SLASHINGS>`; electra replaces it with
    /// `MAX_ATTESTER_SLASHINGS_ELECTRA`).
    pub const MAX_ATTESTER_SLASHINGS: usize = 2;

    /// Bounds `BeaconBlockBody.attestations`, pre-electra
    /// (`List<Attestation, MAX_ATTESTATIONS>`; electra replaces it with
    /// `MAX_ATTESTATIONS_ELECTRA`). Also a factor of `MAX_PENDING_ATTESTATIONS`.
    pub const MAX_ATTESTATIONS: usize = 128;

    /// `MAX_ATTESTATIONS * SLOTS_PER_EPOCH`, the specification's formula for the
    /// bound on `BeaconState.previous_epoch_attestations` and
    /// `current_epoch_attestations` (`List<PendingAttestation, _>`), the phase0
    /// per-epoch attestation backlog that altair replaces with participation
    /// flags.
    pub const MAX_PENDING_ATTESTATIONS: usize = MAX_ATTESTATIONS * SLOTS_PER_EPOCH as usize;

    /// Bounds `BeaconBlockBody.deposits` (`List<Deposit, MAX_DEPOSITS>`).
    pub const MAX_DEPOSITS: usize = 16;

    /// Bounds `BeaconBlockBody.voluntary_exits`
    /// (`List<SignedVoluntaryExit, MAX_VOLUNTARY_EXITS>`).
    pub const MAX_VOLUNTARY_EXITS: usize = 16;

    // ================================================================
    // Altair
    // ================================================================

    // --- Rewards and penalties ---

    /// Altair's replacement for `INACTIVITY_PENALTY_QUOTIENT`, retuned for the
    /// participation-flag accounting altair introduces.
    pub const INACTIVITY_PENALTY_QUOTIENT_ALTAIR: u64 = 50_331_648;

    /// Altair's replacement for `MIN_SLASHING_PENALTY_QUOTIENT`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR: u64 = 64;

    /// Altair's replacement for `PROPORTIONAL_SLASHING_MULTIPLIER`.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR: u64 = 2;

    // --- Sync committee ---

    /// Bounds `SyncCommittee.pubkeys` (`Vector<BLSPubkey, SYNC_COMMITTEE_SIZE>`)
    /// and a sync aggregate's `sync_committee_bits`
    /// (`Bitvector<SYNC_COMMITTEE_SIZE>`).
    pub const SYNC_COMMITTEE_SIZE: usize = 512;

    /// Epochs a sync committee serves before the next one rotates in. A factor of
    /// `UPDATE_TIMEOUT`; not itself a container bound.
    pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 256;

    // --- Sync protocol ---

    /// Minimum signer count a sync aggregate must have for light-client update
    /// validity checks to accept it.
    pub const MIN_SYNC_COMMITTEE_PARTICIPANTS: u64 = 1;

    /// Slots since the light client store's finalized header before
    /// `process_light_client_store_force_update` force-applies the best pending
    /// update. Equal to `SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_COMMITTEE_PERIOD`.
    pub const UPDATE_TIMEOUT: u64 = 8192;

    // ================================================================
    // Bellatrix
    // ================================================================

    // --- Rewards and penalties ---

    /// Bellatrix's replacement for `INACTIVITY_PENALTY_QUOTIENT_ALTAIR`.
    pub const INACTIVITY_PENALTY_QUOTIENT_BELLATRIX: u64 = 16_777_216;

    /// Bellatrix's replacement for `MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX: u64 = 32;

    /// Bellatrix's replacement for `PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR`.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX: u64 = 3;

    // --- Execution ---

    /// Bounds the `Transaction` type itself (`ByteList<MAX_BYTES_PER_TRANSACTION>`
    /// is `Transaction`'s SSZ definition).
    pub const MAX_BYTES_PER_TRANSACTION: usize = 1_073_741_824;

    /// Bounds `ExecutionPayload.transactions`
    /// (`List<Transaction, MAX_TRANSACTIONS_PER_PAYLOAD>`).
    pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1_048_576;

    /// Bounds `ExecutionPayload(Header).logs_bloom`
    /// (`ByteVector<BYTES_PER_LOGS_BLOOM>`).
    pub const BYTES_PER_LOGS_BLOOM: usize = 256;

    /// Bounds `ExecutionPayload(Header).extra_data`
    /// (`ByteList<MAX_EXTRA_DATA_BYTES>`).
    pub const MAX_EXTRA_DATA_BYTES: usize = 32;

    // ================================================================
    // Capella
    // ================================================================

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.bls_to_execution_changes`
    /// (`List<SignedBLSToExecutionChange, MAX_BLS_TO_EXECUTION_CHANGES>`).
    pub const MAX_BLS_TO_EXECUTION_CHANGES: usize = 16;

    // --- Execution ---

    /// Bounds `ExecutionPayload(Header).withdrawals`
    /// (`List<Withdrawal, MAX_WITHDRAWALS_PER_PAYLOAD>`).
    pub const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 16;

    // --- Withdrawals processing ---

    /// Cap on how many validators `get_expected_withdrawals` scans per slot while
    /// sweeping the registry for withdrawable balances. A loop bound the
    /// withdrawal-sweep algorithm uses, not a container length, so it stays
    /// `u64`.
    pub const MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64 = 16384;

    // ================================================================
    // Deneb
    // ================================================================

    // --- Execution ---

    /// Bounds `BeaconBlockBody.blob_kzg_commitments`
    /// (`List<KZGCommitment, MAX_BLOB_COMMITMENTS_PER_BLOCK>`) and, from fulu,
    /// `DataColumnSidecar.column` / `kzg_commitments`.
    pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;

    // --- Networking ---

    /// Bounds `BlobSidecar.kzg_commitment_inclusion_proof`
    /// (`Vector<Bytes32, KZG_COMMITMENT_INCLUSION_PROOF_DEPTH>`), the merkle proof
    /// that a commitment sits at its claimed index in `blob_kzg_commitments`.
    pub const KZG_COMMITMENT_INCLUSION_PROOF_DEPTH: usize = 17;

    // --- Blob ---

    /// Bounds a blob's polynomial representation
    /// (`Vector<BLSFieldElement, FIELD_ELEMENTS_PER_BLOB>`), and is a factor of
    /// `BYTES_PER_BLOB` and (doubled) fulu's `FIELD_ELEMENTS_PER_EXT_BLOB`.
    pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;

    /// `BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB`, the specification's
    /// formula for the bound on the `Blob` type
    /// (`ByteVector<BYTES_PER_BLOB>`), carried in `BlobSidecar.blob`.
    ///
    /// Derived rather than transcribed, so the two cannot drift apart.
    /// `BYTES_PER_FIELD_ELEMENT` is a fixed spec constant rather than a preset
    /// value, so it comes from [`crate::beacon::constants`].
    pub const BYTES_PER_BLOB: usize =
        crate::beacon::constants::BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB;

    // ================================================================
    // Electra
    // ================================================================

    // --- Gwei values ---

    /// Minimum balance a validator must reach before it can activate. Electra's
    /// deposit-flow counterpart to `MIN_DEPOSIT_AMOUNT`.
    pub const MIN_ACTIVATION_BALANCE: u64 = 32_000_000_000;

    /// Electra's raised ceiling on effective balance for validators with a
    /// compounding (0x02) withdrawal credential; validators without one still use
    /// `MAX_EFFECTIVE_BALANCE`.
    pub const MAX_EFFECTIVE_BALANCE_ELECTRA: u64 = 2_048_000_000_000;

    // --- Rewards and penalties ---

    /// Electra's replacement for `MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR`, tightened
    /// alongside the higher `MAX_EFFECTIVE_BALANCE_ELECTRA`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA: u64 = 4096;

    /// Electra's replacement for `WHISTLEBLOWER_REWARD_QUOTIENT`.
    pub const WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA: u64 = 4096;

    // --- State list lengths ---

    /// Bounds `BeaconState.pending_deposits`
    /// (`List<PendingDeposit, PENDING_DEPOSITS_LIMIT>`), electra's queue of
    /// deposits not yet processed into the registry.
    pub const PENDING_DEPOSITS_LIMIT: usize = 134_217_728;

    /// Bounds `BeaconState.pending_partial_withdrawals`
    /// (`List<PendingPartialWithdrawal, PENDING_PARTIAL_WITHDRAWALS_LIMIT>`).
    pub const PENDING_PARTIAL_WITHDRAWALS_LIMIT: usize = 134_217_728;

    /// Bounds `BeaconState.pending_consolidations`
    /// (`List<PendingConsolidation, PENDING_CONSOLIDATIONS_LIMIT>`).
    pub const PENDING_CONSOLIDATIONS_LIMIT: usize = 262_144;

    // --- Max operations per block ---

    /// Electra's replacement for `MAX_ATTESTER_SLASHINGS`, bounding
    /// `BeaconBlockBody.attester_slashings` now that committee bits move
    /// attesting indices out of the slashing itself.
    pub const MAX_ATTESTER_SLASHINGS_ELECTRA: usize = 1;

    /// Electra's replacement for `MAX_ATTESTATIONS`, lowered because one electra
    /// `Attestation` now covers every committee in a slot instead of one.
    pub const MAX_ATTESTATIONS_ELECTRA: usize = 8;

    /// `MAX_COMMITTEES_PER_SLOT * MAX_VALIDATORS_PER_COMMITTEE`, the
    /// specification's formula for the bound on `Attestation.aggregation_bits`
    /// (`Bitlist<MAX_VALIDATORS_PER_SLOT>`) and
    /// `IndexedAttestation.attesting_indices`
    /// (`List<ValidatorIndex, MAX_VALIDATORS_PER_SLOT>`) from electra onward,
    /// since one attestation's bitfield now spans every committee in the slot
    /// rather than one.
    pub const MAX_VALIDATORS_PER_SLOT: usize =
        MAX_COMMITTEES_PER_SLOT * MAX_VALIDATORS_PER_COMMITTEE;

    // --- Execution ---

    /// Bounds `ExecutionRequests.deposits`
    /// (`List<DepositRequest, MAX_DEPOSIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 8192;

    /// Bounds `ExecutionRequests.withdrawals`
    /// (`List<WithdrawalRequest, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;

    /// Bounds `ExecutionRequests.consolidations`
    /// (`List<ConsolidationRequest, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;

    // --- Withdrawals processing ---

    /// Cap on pending partial withdrawals `get_expected_withdrawals` drains per
    /// slot. A loop bound, not a container length, so it stays `u64`.
    pub const MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: u64 = 8;

    // --- Pending deposits processing ---

    /// Cap on pending deposits `process_pending_deposits` processes per epoch. A
    /// loop bound, not a container length, so it stays `u64`.
    pub const MAX_PENDING_DEPOSITS_PER_EPOCH: u64 = 16;

    // ================================================================
    // Fulu
    // ================================================================

    // --- Networking ---

    /// Bounds `DataColumnSidecar.kzg_commitments_inclusion_proof`
    /// (`Vector<Bytes32, KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH>`). Shallower than
    /// deneb's `KZG_COMMITMENT_INCLUSION_PROOF_DEPTH` because it proves the root
    /// of the whole `blob_kzg_commitments` list rather than one leaf.
    pub const KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH: usize = 4;

    // --- Blob ---

    /// Bounds a `Cell`'s field-element view
    /// (`Vector<BLSFieldElement, FIELD_ELEMENTS_PER_CELL>`), and is a factor of
    /// `BYTES_PER_CELL`.
    pub const FIELD_ELEMENTS_PER_CELL: usize = 64;

    /// Bounds the Reed-Solomon-extended blob polynomial (`PolynomialCoeff`, a
    /// `List<BLSFieldElement, FIELD_ELEMENTS_PER_EXT_BLOB>`); twice
    /// `FIELD_ELEMENTS_PER_BLOB` since the extension doubles the evaluation
    /// domain.
    pub const FIELD_ELEMENTS_PER_EXT_BLOB: usize = 8192;

    /// Bounds the per-blob cell and proof arrays `compute_cells_and_kzg_proofs`
    /// returns (`Vector<Cell, CELLS_PER_EXT_BLOB>` and
    /// `Vector<KZGProof, CELLS_PER_EXT_BLOB>`).
    pub const CELLS_PER_EXT_BLOB: usize = 128;

    /// Bounds `DataColumnsByRootIdentifier.columns`
    /// (`List<ColumnIndex, NUMBER_OF_COLUMNS>`). One data column corresponds to
    /// one index across the extended matrix, so this equals `CELLS_PER_EXT_BLOB`.
    pub const NUMBER_OF_COLUMNS: usize = 128;

    /// `FIELD_ELEMENTS_PER_CELL * BYTES_PER_FIELD_ELEMENT`, the specification's
    /// formula for the bound on the `Cell` type (`ByteVector<BYTES_PER_CELL>`).
    ///
    /// Derived rather than transcribed, from the same [`crate::beacon::constants`] value
    /// `BYTES_PER_BLOB` uses.
    pub const BYTES_PER_CELL: usize =
        FIELD_ELEMENTS_PER_CELL * crate::beacon::constants::BYTES_PER_FIELD_ELEMENT;

    // --- State list lengths ---

    /// `(MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`, the specification's formula
    /// for the length of `BeaconState.proposer_lookahead`
    /// (`Vector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>`), the vector of
    /// precomputed proposer indices fulu adds to the state.
    pub const PROPOSER_LOOKAHEAD_LENGTH: usize =
        (MIN_SEED_LOOKAHEAD as usize + 1) * SLOTS_PER_EPOCH as usize;

    // ================================================================
    // Gloas
    // ================================================================

    // --- Misc ---

    /// Members of a slot's payload timeliness committee. Bounds
    /// `PayloadTimelinessCommittee` (`Vector<ValidatorIndex, PTC_SIZE>`),
    /// `PayloadAttestation.aggregation_bits`/`IndexedPayloadAttestation.attesting_indices`,
    /// and each row of `BeaconState.ptc_window`.
    pub const PTC_SIZE: usize = 512;

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.payload_attestations`
    /// (`List<PayloadAttestation, MAX_PAYLOAD_ATTESTATIONS>`).
    pub const MAX_PAYLOAD_ATTESTATIONS: u64 = 4;

    // --- Execution ---

    /// Bounds `ExecutionRequests.builder_deposits`
    /// (`List<BuilderDepositRequest, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: u64 = 64;

    /// Bounds `ExecutionRequests.builder_exits`
    /// (`List<BuilderExitRequest, MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// Heze (EIP-8483): how many validator PQ registration requests one
    /// execution payload may carry. The list itself is progressive, so this
    /// is checked where the requests are read, not by the type.
    pub const MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 1_024;

    /// Heze (EIP-8483): the builder counterpart of
    /// [`MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`].
    pub const MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 1_024;

    // --- Withdrawals processing ---

    /// Cap on how many builders the withdrawal sweep scans per slot. A loop
    /// bound, not a container length, so it stays `u64`, the same convention
    /// as `MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP`.
    pub const MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: u64 = 16_384;

    // --- State list lengths ---

    /// `(MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH`, the specification's
    /// formula for the length of `BeaconState.ptc_window`
    /// (`Vector<PayloadTimelinessCommittee, PTC_WINDOW_LENGTH>`): the cached
    /// committees for the previous, current, and lookahead epochs.
    pub const PTC_WINDOW_LENGTH: usize =
        (MIN_SEED_LOOKAHEAD as usize + 2) * SLOTS_PER_EPOCH as usize;

    /// `2 * SLOTS_PER_EPOCH`, the specification's formula for the length of
    /// `BeaconState.builder_pending_payments`
    /// (`Vector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>`):
    /// builder payments owed for the previous and current epoch.
    pub const BUILDER_PENDING_PAYMENTS_LENGTH: usize = 2 * SLOTS_PER_EPOCH as usize;

    // --- Type-specific SSZ bounds (EIP-7688, `gloas/p2p-interface.md`) ---
    //
    // A progressive list has no limit, so from gloas these three wire
    // messages bound their uncompressed size here instead of through their
    // type. Each equals the largest encoding of the bounded electra (or, for
    // the bid, fulu-sized) type it replaces.

    /// The most bytes a gloas `SignedAggregateAndProof` may encode to.
    pub const MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE: usize = 16_829;

    /// The most bytes a gloas `AttesterSlashing` may encode to.
    pub const MAX_ATTESTER_SLASHING_SIZE: usize = 2_097_616;

    /// The most bytes a `SignedExecutionPayloadBid` may encode to.
    pub const MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE: usize = 196_932;

    // ================================================================
    // PQ (EIP-8205, EIP-8530, EIP-8531, EIP-8558)
    // ================================================================

    // --- Misc ---

    /// Members of a slot's payload timeliness committee from PQ on, where
    /// every member's vote carries its own leanXMSS signature. Bounds the PQ
    /// `PayloadTimelinessCommittee` (`Vector<ValidatorIndex, PTC_SIZE_IZAR>`)
    /// and each row of the PQ `BeaconState.ptc_window`.
    pub const PTC_SIZE_IZAR: usize = 32;

    /// Epochs whose attesting sets the state holds: the previous, current and
    /// next. The length of `BeaconState.attesting_sets`
    /// (`Vector<AttestingSet, ATTESTING_SET_EPOCHS>`).
    pub const ATTESTING_SET_EPOCHS: usize = 3;

    /// Bounds a core's and an orbit's validator indices
    /// (`AttestingSetIndices`, `ProgressiveList[ValidatorIndex]` with this
    /// `LIMIT`). `CORE_SIZE + ORBIT_SIZE` must not exceed it.
    pub const ATTESTING_SET_LIMIT: usize = 16_384;

    // --- Max operations per block ---

    /// Bounds the PQ `BeaconBlockBody.attestations` (`Attestations`, with this
    /// `LIMIT`).
    pub const MAX_ATTESTATIONS_PQ: usize = 16;

    /// The most attestation signatures a block carries, in its attestations
    /// and its attester slashings together (`has_valid_signature_counts`).
    pub const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 1_024;

    /// The most of [`MAX_ATTESTATION_SIGNATURES_PER_BLOCK`] a block's attester
    /// slashings take.
    pub const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: u64 = 128;

    /// The most signatures of orbit validators a block's attestations carry,
    /// so that after missed slots the rest is left to the core.
    pub const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 128;

    /// Bounds the PQ `BeaconBlockBody.attester_slashings`
    /// (`AttesterSlashings`, with this `LIMIT`): enough attester slashings of
    /// one validator each, two signatures apiece, to fill
    /// [`MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`].
    pub const MAX_ATTESTER_SLASHINGS_PQ: usize = 64;

    // --- Execution ---

    /// Bounds `ExecutionRequests.validator_preregistrations`
    /// (`ValidatorPreregistrationRequests`, with this `LIMIT`).
    pub const MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 64;

    /// Bounds `ExecutionRequests.builder_preregistrations`
    /// (`BuilderPreregistrationRequests`, with this `LIMIT`).
    pub const MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 4;

    /// The most validator, and separately builder, preregistrations the state
    /// holds: a request past it is ignored. Not a type bound, since the
    /// state's preregistration lists have `LIMIT = None`.
    pub const PREREGISTRATIONS_LIMIT: u64 = 524_288;

    /// Epochs a preregistration lives before `process_preregistration_expiry`
    /// removes it.
    pub const PREREGISTRATION_EXPIRY_EPOCHS: u64 = 8_192;

    /// Bounds `ExecutionRequests.voluntary_exits` (`VoluntaryExitRequests`,
    /// with this `LIMIT`).
    pub const MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// Bounds `ExecutionRequests.sweep_thresholds` (`SweepThresholdRequests`,
    /// with this `LIMIT`; Izar, EIP-8148).
    pub const MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// The most a validator's effective balance, and its sweep threshold, may
    /// reach from Izar on (EIP-8561): 8,192 ETH.
    pub const MAX_EFFECTIVE_BALANCE_IZAR: u64 = 8_192_000_000_000;
}

/// The minimal preset: the same shape as [`mainnet`], scaled down so spec test
/// fixtures and local devnets run fast.
///
/// Sourced from `presets/minimal/{phase0,altair,bellatrix,capella,deneb,electra,
/// fulu}.yaml` in the specification. Several values equal their mainnet
/// counterpart (the specification only "customizes" the ones that matter for
/// making a small network self-consistent); each is still spelled out here rather
/// than reused from [`mainnet`], so the two modules stay independent sources of
/// truth that happen to agree, rather than one silently defining the other.
pub mod minimal {
    // ================================================================
    // Phase0
    // ================================================================

    // --- Misc ---

    /// How many committees a single slot's active validators are split into.
    /// Also bounds `Attestation.committee_bits` from electra onward
    /// (`Bitvector<MAX_COMMITTEES_PER_SLOT>`), and is a factor of
    /// `MAX_VALIDATORS_PER_SLOT`.
    pub const MAX_COMMITTEES_PER_SLOT: usize = 4;

    /// The committee size `get_committee_count_per_slot` aims for when splitting a
    /// slot's active validators into committees. Not itself a container bound.
    pub const TARGET_COMMITTEE_SIZE: u64 = 4;

    /// Bounds `Attestation.aggregation_bits` (a `Bitlist`) and, pre-electra,
    /// `IndexedAttestation.attesting_indices` (a `List<ValidatorIndex, _>`). From
    /// electra onward it is instead a factor of `MAX_VALIDATORS_PER_SLOT`, which
    /// bounds those same fields.
    pub const MAX_VALIDATORS_PER_COMMITTEE: usize = 2048;

    /// Number of swap-or-not shuffle rounds `compute_shuffled_index` performs when
    /// deriving committee membership from a seed.
    pub const SHUFFLE_ROUND_COUNT: u64 = 10;

    /// Denominator of the balance band, centered on a multiple of
    /// `EFFECTIVE_BALANCE_INCREMENT`, that a validator's effective balance must
    /// leave before `process_effective_balance_updates` moves it.
    pub const HYSTERESIS_QUOTIENT: u64 = 4;

    /// Numerator narrowing the downward half of the hysteresis band relative to
    /// `HYSTERESIS_QUOTIENT`, so effective balance falls faster than it rises.
    pub const HYSTERESIS_DOWNWARD_MULTIPLIER: u64 = 1;

    /// Numerator widening the upward half of the hysteresis band relative to
    /// `HYSTERESIS_QUOTIENT`, damping effective balance increases.
    pub const HYSTERESIS_UPWARD_MULTIPLIER: u64 = 5;

    // --- Gwei values ---

    /// Smallest deposit amount `process_deposit` accepts onto the validator
    /// registry (deposits below this are recorded but never activate a
    /// validator).
    pub const MIN_DEPOSIT_AMOUNT: u64 = 1_000_000_000;

    /// Ceiling that reward, penalty, and churn-limit math clamps a validator's
    /// effective balance to, pre-electra (electra validators with a compounding
    /// withdrawal credential instead use `MAX_EFFECTIVE_BALANCE_ELECTRA`).
    pub const MAX_EFFECTIVE_BALANCE: u64 = 32_000_000_000;

    /// Rounding granularity effective balance is truncated to, and the unit that
    /// base-reward math scales by.
    pub const EFFECTIVE_BALANCE_INCREMENT: u64 = 1_000_000_000;

    // --- Time parameters ---

    /// Minimum number of slots `process_attestation` requires between an
    /// attestation's slot and the slot it is included in.
    pub const MIN_ATTESTATION_INCLUSION_DELAY: u64 = 1;

    /// Slots per epoch. Never bounds a container by itself; it is a factor of
    /// several derived bounds below (`SLOTS_PER_ETH1_VOTING_PERIOD`,
    /// `MAX_PENDING_ATTESTATIONS`, `PROPOSER_LOOKAHEAD_LENGTH`).
    pub const SLOTS_PER_EPOCH: u64 = 8;

    /// Epochs the RANDAO mix used to seed a shuffling lags behind the epoch it
    /// shuffles, so the seed is unpredictable before that epoch starts. Also a
    /// factor of `PROPOSER_LOOKAHEAD_LENGTH`.
    pub const MIN_SEED_LOOKAHEAD: u64 = 1;

    /// Epochs an exiting validator's withdrawable epoch is delayed past its exit
    /// epoch, bounding how far in advance the exit queue can be gamed.
    pub const MAX_SEED_LOOKAHEAD: u64 = 4;

    /// Epochs a single ETH1 voting period spans. A factor of
    /// `SLOTS_PER_ETH1_VOTING_PERIOD`; not itself a container bound.
    pub const EPOCHS_PER_ETH1_VOTING_PERIOD: u64 = 4;

    /// `EPOCHS_PER_ETH1_VOTING_PERIOD * SLOTS_PER_EPOCH`, the specification's
    /// formula for the bound on `BeaconState.eth1_data_votes`
    /// (`List<Eth1Data, SLOTS_PER_ETH1_VOTING_PERIOD>`), the votes collected
    /// during one ETH1 voting period.
    pub const SLOTS_PER_ETH1_VOTING_PERIOD: usize =
        EPOCHS_PER_ETH1_VOTING_PERIOD as usize * SLOTS_PER_EPOCH as usize;

    /// Bounds `BeaconState.block_roots` and `state_roots`, both
    /// `Vector<Root, SLOTS_PER_HISTORICAL_ROOT>`.
    pub const SLOTS_PER_HISTORICAL_ROOT: usize = 64;

    /// Epochs since the last finality advance before
    /// `process_inactivity_updates`-adjacent penalty logic starts leaking an
    /// inactive validator's balance.
    pub const MIN_EPOCHS_TO_INACTIVITY_PENALTY: u64 = 4;

    // --- State list lengths ---

    /// Bounds `BeaconState.randao_mixes` (`Vector<Bytes32,
    /// EPOCHS_PER_HISTORICAL_VECTOR>`), the ring buffer of past RANDAO mixes
    /// shufflings are seeded from.
    pub const EPOCHS_PER_HISTORICAL_VECTOR: usize = 64;

    /// Bounds `BeaconState.slashings` (`Vector<Gwei, EPOCHS_PER_SLASHINGS_VECTOR>`),
    /// the ring buffer `process_slashings` sums to scale the correlated slashing
    /// penalty.
    pub const EPOCHS_PER_SLASHINGS_VECTOR: usize = 64;

    /// Bounds `BeaconState.historical_roots`, and from capella onward
    /// `historical_summaries` (both `List<_, HISTORICAL_ROOTS_LIMIT>`).
    pub const HISTORICAL_ROOTS_LIMIT: usize = 16_777_216;

    /// Bounds every validator-indexed list in `BeaconState`: `validators`,
    /// `balances`, and, from altair, `previous_epoch_participation`,
    /// `current_epoch_participation`, and `inactivity_scores`.
    pub const VALIDATOR_REGISTRY_LIMIT: usize = 1_099_511_627_776;

    // --- Rewards and penalties ---

    /// Numerator of the base reward per increment of effective balance, before
    /// dividing by the integer square root of total active balance.
    pub const BASE_REWARD_FACTOR: u64 = 64;

    /// Divisor of a slashed validator's effective balance that sets the combined
    /// whistleblower/proposer reward `slash_validator` pays out.
    pub const WHISTLEBLOWER_REWARD_QUOTIENT: u64 = 512;

    /// Divisor of the whistleblower reward that the block proposer's share is set
    /// to; the remainder goes to whoever reported the slashable offense.
    pub const PROPOSER_REWARD_QUOTIENT: u64 = 8;

    /// Divisor controlling how fast effective balance leaks during non-finality,
    /// pre-altair (altair replaces this with
    /// `INACTIVITY_PENALTY_QUOTIENT_ALTAIR`).
    pub const INACTIVITY_PENALTY_QUOTIENT: u64 = 33_554_432;

    /// Divisor of effective balance burned immediately on slashing, pre-altair.
    pub const MIN_SLASHING_PENALTY_QUOTIENT: u64 = 64;

    /// Multiplier scaling the slashing penalty by the proportion of validators
    /// slashed in the same slashings-vector window, pre-altair. Set lower than
    /// mainnet's for a gentler test-network safety margin.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER: u64 = 2;

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.proposer_slashings`
    /// (`List<ProposerSlashing, MAX_PROPOSER_SLASHINGS>`).
    pub const MAX_PROPOSER_SLASHINGS: usize = 16;

    /// Bounds `BeaconBlockBody.attester_slashings`, pre-electra
    /// (`List<AttesterSlashing, MAX_ATTESTER_SLASHINGS>`; electra replaces it with
    /// `MAX_ATTESTER_SLASHINGS_ELECTRA`).
    pub const MAX_ATTESTER_SLASHINGS: usize = 2;

    /// Bounds `BeaconBlockBody.attestations`, pre-electra
    /// (`List<Attestation, MAX_ATTESTATIONS>`; electra replaces it with
    /// `MAX_ATTESTATIONS_ELECTRA`). Also a factor of `MAX_PENDING_ATTESTATIONS`.
    pub const MAX_ATTESTATIONS: usize = 128;

    /// `MAX_ATTESTATIONS * SLOTS_PER_EPOCH`, the specification's formula for the
    /// bound on `BeaconState.previous_epoch_attestations` and
    /// `current_epoch_attestations` (`List<PendingAttestation, _>`), the phase0
    /// per-epoch attestation backlog that altair replaces with participation
    /// flags.
    pub const MAX_PENDING_ATTESTATIONS: usize = MAX_ATTESTATIONS * SLOTS_PER_EPOCH as usize;

    /// Bounds `BeaconBlockBody.deposits` (`List<Deposit, MAX_DEPOSITS>`).
    pub const MAX_DEPOSITS: usize = 16;

    /// Bounds `BeaconBlockBody.voluntary_exits`
    /// (`List<SignedVoluntaryExit, MAX_VOLUNTARY_EXITS>`).
    pub const MAX_VOLUNTARY_EXITS: usize = 16;

    // ================================================================
    // Altair
    // ================================================================

    // --- Rewards and penalties ---

    /// Altair's replacement for `INACTIVITY_PENALTY_QUOTIENT`, retuned for the
    /// participation-flag accounting altair introduces.
    pub const INACTIVITY_PENALTY_QUOTIENT_ALTAIR: u64 = 50_331_648;

    /// Altair's replacement for `MIN_SLASHING_PENALTY_QUOTIENT`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR: u64 = 64;

    /// Altair's replacement for `PROPORTIONAL_SLASHING_MULTIPLIER`.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR: u64 = 2;

    // --- Sync committee ---

    /// Bounds `SyncCommittee.pubkeys` (`Vector<BLSPubkey, SYNC_COMMITTEE_SIZE>`)
    /// and a sync aggregate's `sync_committee_bits`
    /// (`Bitvector<SYNC_COMMITTEE_SIZE>`).
    pub const SYNC_COMMITTEE_SIZE: usize = 32;

    /// Epochs a sync committee serves before the next one rotates in. A factor of
    /// `UPDATE_TIMEOUT`; not itself a container bound.
    pub const EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64 = 8;

    // --- Sync protocol ---

    /// Minimum signer count a sync aggregate must have for light-client update
    /// validity checks to accept it.
    pub const MIN_SYNC_COMMITTEE_PARTICIPANTS: u64 = 1;

    /// Slots since the light client store's finalized header before
    /// `process_light_client_store_force_update` force-applies the best pending
    /// update. Equal to `SLOTS_PER_EPOCH * EPOCHS_PER_SYNC_COMMITTEE_PERIOD`.
    pub const UPDATE_TIMEOUT: u64 = 64;

    // ================================================================
    // Bellatrix
    // ================================================================

    // --- Rewards and penalties ---

    /// Bellatrix's replacement for `INACTIVITY_PENALTY_QUOTIENT_ALTAIR`.
    pub const INACTIVITY_PENALTY_QUOTIENT_BELLATRIX: u64 = 16_777_216;

    /// Bellatrix's replacement for `MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX: u64 = 32;

    /// Bellatrix's replacement for `PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR`.
    pub const PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX: u64 = 3;

    // --- Execution ---

    /// Bounds the `Transaction` type itself (`ByteList<MAX_BYTES_PER_TRANSACTION>`
    /// is `Transaction`'s SSZ definition).
    pub const MAX_BYTES_PER_TRANSACTION: usize = 1_073_741_824;

    /// Bounds `ExecutionPayload.transactions`
    /// (`List<Transaction, MAX_TRANSACTIONS_PER_PAYLOAD>`).
    pub const MAX_TRANSACTIONS_PER_PAYLOAD: usize = 1_048_576;

    /// Bounds `ExecutionPayload(Header).logs_bloom`
    /// (`ByteVector<BYTES_PER_LOGS_BLOOM>`).
    pub const BYTES_PER_LOGS_BLOOM: usize = 256;

    /// Bounds `ExecutionPayload(Header).extra_data`
    /// (`ByteList<MAX_EXTRA_DATA_BYTES>`).
    pub const MAX_EXTRA_DATA_BYTES: usize = 32;

    // ================================================================
    // Capella
    // ================================================================

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.bls_to_execution_changes`
    /// (`List<SignedBLSToExecutionChange, MAX_BLS_TO_EXECUTION_CHANGES>`).
    pub const MAX_BLS_TO_EXECUTION_CHANGES: usize = 16;

    // --- Execution ---

    /// Bounds `ExecutionPayload(Header).withdrawals`
    /// (`List<Withdrawal, MAX_WITHDRAWALS_PER_PAYLOAD>`).
    pub const MAX_WITHDRAWALS_PER_PAYLOAD: usize = 4;

    // --- Withdrawals processing ---

    /// Cap on how many validators `get_expected_withdrawals` scans per slot while
    /// sweeping the registry for withdrawable balances. A loop bound the
    /// withdrawal-sweep algorithm uses, not a container length, so it stays
    /// `u64`.
    pub const MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64 = 16;

    // ================================================================
    // Deneb
    // ================================================================

    // --- Execution ---

    /// Bounds `BeaconBlockBody.blob_kzg_commitments`
    /// (`List<KZGCommitment, MAX_BLOB_COMMITMENTS_PER_BLOCK>`) and, from fulu,
    /// `DataColumnSidecar.column` / `kzg_commitments`.
    pub const MAX_BLOB_COMMITMENTS_PER_BLOCK: usize = 4096;

    // --- Networking ---

    /// Bounds `BlobSidecar.kzg_commitment_inclusion_proof`
    /// (`Vector<Bytes32, KZG_COMMITMENT_INCLUSION_PROOF_DEPTH>`), the merkle proof
    /// that a commitment sits at its claimed index in `blob_kzg_commitments`.
    pub const KZG_COMMITMENT_INCLUSION_PROOF_DEPTH: usize = 17;

    // --- Blob ---

    /// Bounds a blob's polynomial representation
    /// (`Vector<BLSFieldElement, FIELD_ELEMENTS_PER_BLOB>`), and is a factor of
    /// `BYTES_PER_BLOB` and (doubled) fulu's `FIELD_ELEMENTS_PER_EXT_BLOB`. Not
    /// customized for minimal: a smaller blob would need a different trusted
    /// setup, so this preset keeps mainnet's value.
    pub const FIELD_ELEMENTS_PER_BLOB: usize = 4096;

    /// `BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB`, the specification's
    /// formula for the bound on the `Blob` type
    /// (`ByteVector<BYTES_PER_BLOB>`), carried in `BlobSidecar.blob`.
    ///
    /// Derived rather than transcribed, so the two cannot drift apart.
    /// `BYTES_PER_FIELD_ELEMENT` is a fixed spec constant rather than a preset
    /// value, so it comes from [`crate::beacon::constants`].
    pub const BYTES_PER_BLOB: usize =
        crate::beacon::constants::BYTES_PER_FIELD_ELEMENT * FIELD_ELEMENTS_PER_BLOB;

    // ================================================================
    // Electra
    // ================================================================

    // --- Gwei values ---

    /// Minimum balance a validator must reach before it can activate. Electra's
    /// deposit-flow counterpart to `MIN_DEPOSIT_AMOUNT`.
    pub const MIN_ACTIVATION_BALANCE: u64 = 32_000_000_000;

    /// Electra's raised ceiling on effective balance for validators with a
    /// compounding (0x02) withdrawal credential; validators without one still use
    /// `MAX_EFFECTIVE_BALANCE`.
    pub const MAX_EFFECTIVE_BALANCE_ELECTRA: u64 = 2_048_000_000_000;

    // --- Rewards and penalties ---

    /// Electra's replacement for `MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR`, tightened
    /// alongside the higher `MAX_EFFECTIVE_BALANCE_ELECTRA`.
    pub const MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA: u64 = 4096;

    /// Electra's replacement for `WHISTLEBLOWER_REWARD_QUOTIENT`.
    pub const WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA: u64 = 4096;

    // --- State list lengths ---

    /// Bounds `BeaconState.pending_deposits`
    /// (`List<PendingDeposit, PENDING_DEPOSITS_LIMIT>`), electra's queue of
    /// deposits not yet processed into the registry.
    pub const PENDING_DEPOSITS_LIMIT: usize = 134_217_728;

    /// Bounds `BeaconState.pending_partial_withdrawals`
    /// (`List<PendingPartialWithdrawal, PENDING_PARTIAL_WITHDRAWALS_LIMIT>`).
    pub const PENDING_PARTIAL_WITHDRAWALS_LIMIT: usize = 64;

    /// Bounds `BeaconState.pending_consolidations`
    /// (`List<PendingConsolidation, PENDING_CONSOLIDATIONS_LIMIT>`).
    pub const PENDING_CONSOLIDATIONS_LIMIT: usize = 64;

    // --- Max operations per block ---

    /// Electra's replacement for `MAX_ATTESTER_SLASHINGS`, bounding
    /// `BeaconBlockBody.attester_slashings` now that committee bits move
    /// attesting indices out of the slashing itself.
    pub const MAX_ATTESTER_SLASHINGS_ELECTRA: usize = 1;

    /// Electra's replacement for `MAX_ATTESTATIONS`, lowered because one electra
    /// `Attestation` now covers every committee in a slot instead of one.
    pub const MAX_ATTESTATIONS_ELECTRA: usize = 8;

    /// `MAX_COMMITTEES_PER_SLOT * MAX_VALIDATORS_PER_COMMITTEE`, the
    /// specification's formula for the bound on `Attestation.aggregation_bits`
    /// (`Bitlist<MAX_VALIDATORS_PER_SLOT>`) and
    /// `IndexedAttestation.attesting_indices`
    /// (`List<ValidatorIndex, MAX_VALIDATORS_PER_SLOT>`) from electra onward,
    /// since one attestation's bitfield now spans every committee in the slot
    /// rather than one.
    pub const MAX_VALIDATORS_PER_SLOT: usize =
        MAX_COMMITTEES_PER_SLOT * MAX_VALIDATORS_PER_COMMITTEE;

    // --- Execution ---

    /// Bounds `ExecutionRequests.deposits`
    /// (`List<DepositRequest, MAX_DEPOSIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_DEPOSIT_REQUESTS_PER_PAYLOAD: usize = 8192;

    /// Bounds `ExecutionRequests.withdrawals`
    /// (`List<WithdrawalRequest, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize = 16;

    /// Bounds `ExecutionRequests.consolidations`
    /// (`List<ConsolidationRequest, MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize = 2;

    // --- Withdrawals processing ---

    /// Cap on pending partial withdrawals `get_expected_withdrawals` drains per
    /// slot. A loop bound, not a container length, so it stays `u64`.
    pub const MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: u64 = 2;

    // --- Pending deposits processing ---

    /// Cap on pending deposits `process_pending_deposits` processes per epoch. A
    /// loop bound, not a container length, so it stays `u64`.
    pub const MAX_PENDING_DEPOSITS_PER_EPOCH: u64 = 16;

    // ================================================================
    // Fulu
    // ================================================================

    // --- Networking ---

    /// Bounds `DataColumnSidecar.kzg_commitments_inclusion_proof`
    /// (`Vector<Bytes32, KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH>`). Shallower than
    /// deneb's `KZG_COMMITMENT_INCLUSION_PROOF_DEPTH` because it proves the root
    /// of the whole `blob_kzg_commitments` list rather than one leaf.
    pub const KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH: usize = 4;

    // --- Blob ---

    /// Bounds a `Cell`'s field-element view
    /// (`Vector<BLSFieldElement, FIELD_ELEMENTS_PER_CELL>`), and is a factor of
    /// `BYTES_PER_CELL`.
    pub const FIELD_ELEMENTS_PER_CELL: usize = 64;

    /// Bounds the Reed-Solomon-extended blob polynomial (`PolynomialCoeff`, a
    /// `List<BLSFieldElement, FIELD_ELEMENTS_PER_EXT_BLOB>`); twice
    /// `FIELD_ELEMENTS_PER_BLOB` since the extension doubles the evaluation
    /// domain.
    pub const FIELD_ELEMENTS_PER_EXT_BLOB: usize = 8192;

    /// Bounds the per-blob cell and proof arrays `compute_cells_and_kzg_proofs`
    /// returns (`Vector<Cell, CELLS_PER_EXT_BLOB>` and
    /// `Vector<KZGProof, CELLS_PER_EXT_BLOB>`).
    pub const CELLS_PER_EXT_BLOB: usize = 128;

    /// Bounds `DataColumnsByRootIdentifier.columns`
    /// (`List<ColumnIndex, NUMBER_OF_COLUMNS>`). One data column corresponds to
    /// one index across the extended matrix, so this equals `CELLS_PER_EXT_BLOB`.
    pub const NUMBER_OF_COLUMNS: usize = 128;

    /// `FIELD_ELEMENTS_PER_CELL * BYTES_PER_FIELD_ELEMENT`, the specification's
    /// formula for the bound on the `Cell` type (`ByteVector<BYTES_PER_CELL>`).
    ///
    /// Derived rather than transcribed, from the same [`crate::beacon::constants`] value
    /// `BYTES_PER_BLOB` uses.
    pub const BYTES_PER_CELL: usize =
        FIELD_ELEMENTS_PER_CELL * crate::beacon::constants::BYTES_PER_FIELD_ELEMENT;

    // --- State list lengths ---

    /// `(MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`, the specification's formula
    /// for the length of `BeaconState.proposer_lookahead`
    /// (`Vector<ValidatorIndex, PROPOSER_LOOKAHEAD_LENGTH>`), the vector of
    /// precomputed proposer indices fulu adds to the state.
    pub const PROPOSER_LOOKAHEAD_LENGTH: usize =
        (MIN_SEED_LOOKAHEAD as usize + 1) * SLOTS_PER_EPOCH as usize;

    // ================================================================
    // Gloas
    // ================================================================

    // --- Misc ---

    /// Members of a slot's payload timeliness committee. `[customized]`: a
    /// small network needs far fewer members to keep the committee
    /// meaningful at minimal's validator counts.
    pub const PTC_SIZE: usize = 16;

    // --- Max operations per block ---

    /// Bounds `BeaconBlockBody.payload_attestations`
    /// (`List<PayloadAttestation, MAX_PAYLOAD_ATTESTATIONS>`).
    pub const MAX_PAYLOAD_ATTESTATIONS: u64 = 4;

    // --- Execution ---

    /// Bounds `ExecutionRequests.builder_deposits`
    /// (`List<BuilderDepositRequest, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: u64 = 64;

    /// Bounds `ExecutionRequests.builder_exits`
    /// (`List<BuilderExitRequest, MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD>`).
    pub const MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// Heze (EIP-8483): how many validator PQ registration requests one
    /// execution payload may carry. The list itself is progressive, so this
    /// is checked where the requests are read, not by the type.
    pub const MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 1_024;

    /// Heze (EIP-8483): the builder counterpart of
    /// [`MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD`].
    pub const MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 1_024;

    // --- Withdrawals processing ---

    /// Cap on how many builders the withdrawal sweep scans per slot.
    /// `[customized]`, the same way `MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP` is.
    pub const MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: u64 = 16;

    // --- State list lengths ---

    /// `(MIN_SEED_LOOKAHEAD + 2) * SLOTS_PER_EPOCH`, the specification's
    /// formula for the length of `BeaconState.ptc_window`
    /// (`Vector<PayloadTimelinessCommittee, PTC_WINDOW_LENGTH>`): the cached
    /// committees for the previous, current, and lookahead epochs.
    pub const PTC_WINDOW_LENGTH: usize =
        (MIN_SEED_LOOKAHEAD as usize + 2) * SLOTS_PER_EPOCH as usize;

    /// `2 * SLOTS_PER_EPOCH`, the specification's formula for the length of
    /// `BeaconState.builder_pending_payments`
    /// (`Vector<BuilderPendingPayment, BUILDER_PENDING_PAYMENTS_LENGTH>`):
    /// builder payments owed for the previous and current epoch.
    pub const BUILDER_PENDING_PAYMENTS_LENGTH: usize = 2 * SLOTS_PER_EPOCH as usize;

    // --- Type-specific SSZ bounds (EIP-7688, `gloas/p2p-interface.md`) ---

    /// The most bytes a gloas `SignedAggregateAndProof` may encode to.
    /// Smaller than mainnet's because `MAX_COMMITTEES_PER_SLOT` is.
    pub const MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE: usize = 1_462;

    /// The most bytes a gloas `AttesterSlashing` may encode to. Smaller than
    /// mainnet's because `MAX_VALIDATORS_PER_SLOT` is.
    pub const MAX_ATTESTER_SLASHING_SIZE: usize = 131_536;

    /// The most bytes a `SignedExecutionPayloadBid` may encode to.
    pub const MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE: usize = 196_932;

    // ================================================================
    // PQ (EIP-8205, EIP-8530, EIP-8531, EIP-8558)
    // ================================================================

    // --- Misc ---

    /// Members of a slot's payload timeliness committee from PQ on, where
    /// every member's vote carries its own leanXMSS signature. Bounds the PQ
    /// `PayloadTimelinessCommittee` (`Vector<ValidatorIndex, PTC_SIZE_IZAR>`)
    /// and each row of the PQ `BeaconState.ptc_window`. `[customized]`.
    pub const PTC_SIZE_IZAR: usize = 8;

    /// Epochs whose attesting sets the state holds: the previous, current and
    /// next. The length of `BeaconState.attesting_sets`
    /// (`Vector<AttestingSet, ATTESTING_SET_EPOCHS>`).
    pub const ATTESTING_SET_EPOCHS: usize = 3;

    /// Bounds a core's and an orbit's validator indices
    /// (`AttestingSetIndices`, `ProgressiveList[ValidatorIndex]` with this
    /// `LIMIT`). `CORE_SIZE + ORBIT_SIZE` must not exceed it.
    pub const ATTESTING_SET_LIMIT: usize = 16_384;

    // --- Max operations per block ---

    /// Bounds the PQ `BeaconBlockBody.attestations` (`Attestations`, with this
    /// `LIMIT`).
    pub const MAX_ATTESTATIONS_PQ: usize = 16;

    /// The most attestation signatures a block carries, in its attestations
    /// and its attester slashings together (`has_valid_signature_counts`). `[customized]`.
    pub const MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 128;

    /// The most of [`MAX_ATTESTATION_SIGNATURES_PER_BLOCK`] a block's attester
    /// slashings take. `[customized]`.
    pub const MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: u64 = 64;

    /// The most signatures of orbit validators a block's attestations carry,
    /// so that after missed slots the rest is left to the core. `[customized]`.
    pub const MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: u64 = 16;

    /// Bounds the PQ `BeaconBlockBody.attester_slashings`
    /// (`AttesterSlashings`, with this `LIMIT`): enough attester slashings of
    /// one validator each, two signatures apiece, to fill
    /// [`MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK`]. `[customized]`.
    pub const MAX_ATTESTER_SLASHINGS_PQ: usize = 32;

    // --- Execution ---

    /// Bounds `ExecutionRequests.validator_preregistrations`
    /// (`ValidatorPreregistrationRequests`, with this `LIMIT`).
    pub const MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 64;

    /// Bounds `ExecutionRequests.builder_preregistrations`
    /// (`BuilderPreregistrationRequests`, with this `LIMIT`).
    pub const MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64 = 4;

    /// The most validator, and separately builder, preregistrations the state
    /// holds: a request past it is ignored. Not a type bound, since the
    /// state's preregistration lists have `LIMIT = None`. `[customized]`.
    pub const PREREGISTRATIONS_LIMIT: u64 = 64;

    /// Epochs a preregistration lives before `process_preregistration_expiry`
    /// removes it. `[customized]`.
    pub const PREREGISTRATION_EXPIRY_EPOCHS: u64 = 8;

    /// Bounds `ExecutionRequests.voluntary_exits` (`VoluntaryExitRequests`,
    /// with this `LIMIT`).
    pub const MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// Bounds `ExecutionRequests.sweep_thresholds` (`SweepThresholdRequests`,
    /// with this `LIMIT`; Izar, EIP-8148).
    pub const MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD: u64 = 16;

    /// The most a validator's effective balance, and its sweep threshold, may
    /// reach from Izar on (EIP-8561): 8,192 ETH.
    pub const MAX_EFFECTIVE_BALANCE_IZAR: u64 = 8_192_000_000_000;
}

// ================================================================
// The active preset
// ================================================================

/// Which of the two presets this process runs.
///
/// Chosen once per process, at runtime: `ethlambda beacon` selects the preset
/// its network's `config.yaml` names in `PRESET_BASE`, and the validator
/// client the one its beacon node reports. One binary therefore follows
/// mainnet and a minimal-preset devnet alike.
///
/// The choice cannot change once anything has read it. Every SSZ container
/// bounded by a preset value checks lengths, decodes and merkleizes against
/// [`Preset::active`] (see [`Length`]), so a state built under one preset and
/// hashed under the other would give a root neither recognizes. The first
/// read therefore freezes the choice: [`Preset::select`] after it succeeds
/// only when it names the preset already in force, and an entry point that
/// reads a preset value before selecting fails loudly at the select instead
/// of running with mixed shapes.
///
/// A persisted artifact records which preset wrote it: a data directory
/// stores [`Preset::selector`], and a resume compares it with
/// [`Preset::active`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Preset {
    Mainnet,
    Minimal,
}

/// The active preset, and how it came to be: 0 while nothing has selected or
/// read one, `selector() + 1` once [`Preset::select`] chose it, and
/// `selector() + 1 + READ_OFFSET` when a read froze [`Preset::DEFAULT`] before
/// anything selected.
///
/// `Relaxed` throughout: the byte is the whole of the published data, and no
/// other memory is read on the strength of having seen it.
static ACTIVE: AtomicU8 = AtomicU8::new(0);

/// What [`ACTIVE`] adds to a preset that was frozen by a read rather than
/// selected. See [`Preset::require_unread`].
const READ_OFFSET: u8 = 2;

impl Preset {
    /// The preset a process runs when nothing selects one before its first
    /// read: mainnet, or minimal with this crate's `preset-minimal` feature.
    ///
    /// The feature exists for test targets, which have no network to read a
    /// preset from: it is how the minimal-preset unit tests run. The binary
    /// never enables it, and every entry point that touches a beacon
    /// container selects explicitly, so the default never decides what a
    /// node runs.
    pub const DEFAULT: Preset = if cfg!(feature = "preset-minimal") {
        Preset::Minimal
    } else {
        Preset::Mainnet
    };

    /// The preset this process runs. The first call freezes
    /// [`Preset::DEFAULT`] when nothing selected one before it.
    #[inline]
    pub fn active() -> Preset {
        match ACTIVE.load(Ordering::Relaxed) {
            0 => Self::freeze_default(),
            stored => Self::from_stored(stored),
        }
    }

    #[cold]
    fn freeze_default() -> Preset {
        let default = Self::DEFAULT;
        let frozen = default.stored() + READ_OFFSET;
        match ACTIVE.compare_exchange(0, frozen, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => default,
            Err(stored) => Self::from_stored(stored),
        }
    }

    /// Make `preset` the one this process runs.
    ///
    /// Succeeds when nothing has selected or read a preset yet, and when
    /// `preset` is already the active one, so an entry point may select what a
    /// shared helper already selected. Fails when a different preset is in
    /// force, whether selected or frozen by an earlier read.
    pub fn select(preset: Preset) -> Result<(), PresetAlreadyActive> {
        match ACTIVE.compare_exchange(0, preset.stored(), Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => Ok(()),
            Err(stored) if Self::from_stored(stored) == preset => Ok(()),
            Err(stored) => Err(PresetAlreadyActive {
                active: Self::from_stored(stored),
                requested: preset,
            }),
        }
    }

    /// Fails when a read froze [`Preset::DEFAULT`] before anything selected a
    /// preset.
    ///
    /// [`Preset::select`] accepts the preset already in force, so on a
    /// mainnet network a preset value read ahead of the select goes
    /// unnoticed: the read froze mainnet and the select then names mainnet.
    /// The same startup on a minimal network fails. An entry point calls this
    /// right before it selects, so the ordering bug fails on every network,
    /// mainnet's tests included, and not only on the first minimal devnet.
    ///
    /// Only for an entry point that owns its process. A test binary shares
    /// one process between tests, any of which may read first.
    pub fn require_unread() -> Result<(), PresetReadBeforeSelect> {
        match ACTIVE.load(Ordering::Relaxed) {
            stored if stored > READ_OFFSET => Err(PresetReadBeforeSelect {
                frozen: Self::from_stored(stored),
            }),
            _ => Ok(()),
        }
    }

    const fn stored(self) -> u8 {
        self.selector() + 1
    }

    fn from_stored(stored: u8) -> Preset {
        Self::from_selector((stored - 1) % READ_OFFSET)
            .expect("ACTIVE only ever holds a stored preset")
    }

    /// The byte this preset is stored under. Spelled out rather than derived
    /// from the variant order, because it is a storage format and not a
    /// discriminant: reordering the variants must not reinterpret a directory.
    pub const fn selector(self) -> u8 {
        match self {
            Preset::Mainnet => 0,
            Preset::Minimal => 1,
        }
    }

    /// The inverse of [`Preset::selector`].
    pub const fn from_selector(byte: u8) -> Option<Preset> {
        match byte {
            0 => Some(Preset::Mainnet),
            1 => Some(Preset::Minimal),
            _ => None,
        }
    }

    /// The specification's own name for this preset, as it appears in a
    /// configuration's `PRESET_BASE` or a fixture tree.
    pub const fn name(self) -> &'static str {
        match self {
            Preset::Mainnet => "mainnet",
            Preset::Minimal => "minimal",
        }
    }
}

/// The inverse of [`Preset::name`]. Fails for any other `PRESET_BASE`, such as
/// `gnosis`, whose values this crate does not carry.
impl core::str::FromStr for Preset {
    type Err = UnknownPreset;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        [Preset::Mainnet, Preset::Minimal]
            .into_iter()
            .find(|preset| preset.name() == name)
            .ok_or(UnknownPreset)
    }
}

/// A name that is neither `mainnet` nor `minimal`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("not a preset this crate has values for: it carries mainnet and minimal")]
pub struct UnknownPreset;

impl core::fmt::Display for Preset {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(self.name())
    }
}

/// [`Preset::select`] named a preset other than the one already in force.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "cannot run the {requested} preset: this process already runs {active}, \
     selected or read before {requested} was asked for"
)]
pub struct PresetAlreadyActive {
    pub active: Preset,
    pub requested: Preset,
}

/// [`Preset::require_unread`] found the preset frozen by a read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "a preset value was read before this process selected its preset, which froze {frozen}; \
     this is a startup ordering bug, not a configuration error"
)]
pub struct PresetReadBeforeSelect {
    pub frozen: Preset,
}

// ================================================================
// Values the two presets agree on: compile-time constants
// ================================================================

/// Re-exports each name from [`mainnet`] as a constant of this module, and
/// fails the build if [`minimal`] gives it a different value.
///
/// A value both presets agree on cannot depend on which one is active, so it
/// stays a constant: usable in a const context and as a const-generic bound.
/// The assertion is what keeps that true. Should a later specification
/// release move one of these in either preset, the build breaks here and the
/// name has to move to `per_preset!` below.
macro_rules! shared {
    ($($name:ident: $ty:ty),+ $(,)?) => {
        $(
            #[doc = concat!(
                "[`mainnet::", stringify!($name), "`], which both presets agree on."
            )]
            pub const $name: $ty = mainnet::$name;
            const _: () = assert!(
                mainnet::$name == minimal::$name,
                concat!(
                    stringify!($name),
                    " differs between the presets: read it through `per_preset!`"
                ),
            );
        )+
    };
}

shared! {
    MAX_VALIDATORS_PER_COMMITTEE: usize,
    HYSTERESIS_QUOTIENT: u64,
    HYSTERESIS_DOWNWARD_MULTIPLIER: u64,
    HYSTERESIS_UPWARD_MULTIPLIER: u64,
    MIN_DEPOSIT_AMOUNT: u64,
    MAX_EFFECTIVE_BALANCE: u64,
    EFFECTIVE_BALANCE_INCREMENT: u64,
    MIN_ATTESTATION_INCLUSION_DELAY: u64,
    MIN_SEED_LOOKAHEAD: u64,
    MAX_SEED_LOOKAHEAD: u64,
    MIN_EPOCHS_TO_INACTIVITY_PENALTY: u64,
    HISTORICAL_ROOTS_LIMIT: usize,
    VALIDATOR_REGISTRY_LIMIT: usize,
    BASE_REWARD_FACTOR: u64,
    WHISTLEBLOWER_REWARD_QUOTIENT: u64,
    PROPOSER_REWARD_QUOTIENT: u64,
    MAX_PROPOSER_SLASHINGS: usize,
    MAX_ATTESTER_SLASHINGS: usize,
    MAX_ATTESTATIONS: usize,
    MAX_DEPOSITS: usize,
    MAX_VOLUNTARY_EXITS: usize,
    INACTIVITY_PENALTY_QUOTIENT_ALTAIR: u64,
    MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR: u64,
    PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR: u64,
    MIN_SYNC_COMMITTEE_PARTICIPANTS: u64,
    INACTIVITY_PENALTY_QUOTIENT_BELLATRIX: u64,
    MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX: u64,
    PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX: u64,
    MAX_BYTES_PER_TRANSACTION: usize,
    MAX_TRANSACTIONS_PER_PAYLOAD: usize,
    BYTES_PER_LOGS_BLOOM: usize,
    MAX_EXTRA_DATA_BYTES: usize,
    MAX_BLS_TO_EXECUTION_CHANGES: usize,
    MAX_BLOB_COMMITMENTS_PER_BLOCK: usize,
    KZG_COMMITMENT_INCLUSION_PROOF_DEPTH: usize,
    FIELD_ELEMENTS_PER_BLOB: usize,
    BYTES_PER_BLOB: usize,
    MIN_ACTIVATION_BALANCE: u64,
    MAX_EFFECTIVE_BALANCE_ELECTRA: u64,
    MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA: u64,
    WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA: u64,
    PENDING_DEPOSITS_LIMIT: usize,
    MAX_ATTESTER_SLASHINGS_ELECTRA: usize,
    MAX_ATTESTATIONS_ELECTRA: usize,
    MAX_DEPOSIT_REQUESTS_PER_PAYLOAD: usize,
    MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD: usize,
    MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD: usize,
    MAX_PENDING_DEPOSITS_PER_EPOCH: u64,
    KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH: usize,
    FIELD_ELEMENTS_PER_CELL: usize,
    FIELD_ELEMENTS_PER_EXT_BLOB: usize,
    CELLS_PER_EXT_BLOB: usize,
    NUMBER_OF_COLUMNS: usize,
    BYTES_PER_CELL: usize,
    MAX_PAYLOAD_ATTESTATIONS: u64,
    MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD: u64,
    MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD: u64,
    MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE: usize,
    MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64,
    MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD: u64,
    ATTESTING_SET_EPOCHS: usize,
    ATTESTING_SET_LIMIT: usize,
    MAX_ATTESTATIONS_PQ: usize,
    MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64,
    MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD: u64,
    MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD: u64,
    MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD: u64,
    MAX_EFFECTIVE_BALANCE_IZAR: u64,
}

// ================================================================
// Values the presets disagree on: read from the active preset
// ================================================================

/// Defines, for each name, a function returning that value under
/// [`Preset::active`].
///
/// These are functions and not constants because their value is not known
/// until the process selects a preset. The names follow the specification's
/// own, lowercased: `slots_per_epoch()` is `SLOTS_PER_EPOCH`. The values
/// themselves stay in [`mainnet`] and [`minimal`], for code (such as
/// `Config::mainnet`) that wants one preset's value regardless of which is
/// running.
macro_rules! per_preset {
    ($($accessor:ident => $name:ident: $ty:ty),+ $(,)?) => {
        $(
            #[doc = concat!(
                "`", stringify!($name), "` under [`Preset::active`]: [`mainnet::",
                stringify!($name), "`] or [`minimal::", stringify!($name), "`]."
            )]
            #[inline]
            pub fn $accessor() -> $ty {
                match Preset::active() {
                    Preset::Mainnet => mainnet::$name,
                    Preset::Minimal => minimal::$name,
                }
            }
        )+
    };
}

per_preset! {
    max_committees_per_slot => MAX_COMMITTEES_PER_SLOT: usize,
    target_committee_size => TARGET_COMMITTEE_SIZE: u64,
    shuffle_round_count => SHUFFLE_ROUND_COUNT: u64,
    slots_per_epoch => SLOTS_PER_EPOCH: u64,
    epochs_per_eth1_voting_period => EPOCHS_PER_ETH1_VOTING_PERIOD: u64,
    slots_per_eth1_voting_period => SLOTS_PER_ETH1_VOTING_PERIOD: usize,
    slots_per_historical_root => SLOTS_PER_HISTORICAL_ROOT: usize,
    epochs_per_historical_vector => EPOCHS_PER_HISTORICAL_VECTOR: usize,
    epochs_per_slashings_vector => EPOCHS_PER_SLASHINGS_VECTOR: usize,
    inactivity_penalty_quotient => INACTIVITY_PENALTY_QUOTIENT: u64,
    min_slashing_penalty_quotient => MIN_SLASHING_PENALTY_QUOTIENT: u64,
    proportional_slashing_multiplier => PROPORTIONAL_SLASHING_MULTIPLIER: u64,
    max_pending_attestations => MAX_PENDING_ATTESTATIONS: usize,
    sync_committee_size => SYNC_COMMITTEE_SIZE: usize,
    epochs_per_sync_committee_period => EPOCHS_PER_SYNC_COMMITTEE_PERIOD: u64,
    update_timeout => UPDATE_TIMEOUT: u64,
    max_withdrawals_per_payload => MAX_WITHDRAWALS_PER_PAYLOAD: usize,
    max_validators_per_withdrawals_sweep => MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP: u64,
    pending_partial_withdrawals_limit => PENDING_PARTIAL_WITHDRAWALS_LIMIT: usize,
    pending_consolidations_limit => PENDING_CONSOLIDATIONS_LIMIT: usize,
    max_validators_per_slot => MAX_VALIDATORS_PER_SLOT: usize,
    max_pending_partials_per_withdrawals_sweep => MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP: u64,
    proposer_lookahead_length => PROPOSER_LOOKAHEAD_LENGTH: usize,
    ptc_size => PTC_SIZE: usize,
    max_builders_per_withdrawals_sweep => MAX_BUILDERS_PER_WITHDRAWALS_SWEEP: u64,
    ptc_window_length => PTC_WINDOW_LENGTH: usize,
    builder_pending_payments_length => BUILDER_PENDING_PAYMENTS_LENGTH: usize,
    max_signed_aggregate_and_proof_size => MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE: usize,
    max_attester_slashing_size => MAX_ATTESTER_SLASHING_SIZE: usize,
    ptc_size_izar => PTC_SIZE_IZAR: usize,
    max_attestation_signatures_per_block => MAX_ATTESTATION_SIGNATURES_PER_BLOCK: u64,
    max_attester_slashing_signatures_per_block => MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK: u64,
    max_orbit_attestation_signatures_per_block => MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK: u64,
    max_attester_slashings_pq => MAX_ATTESTER_SLASHINGS_PQ: usize,
    preregistrations_limit => PREREGISTRATIONS_LIMIT: u64,
    preregistration_expiry_epochs => PREREGISTRATION_EXPIRY_EPOCHS: u64,
}

// ================================================================
// Container bounds the presets disagree on
// ================================================================

pub use ethlambda_ssz_tree::{Const, Length};

/// Defines, for each accessor, a marker type whose [`Length`] is that
/// accessor's value, for use as the bound of a preset-sized SSZ collection
/// (`PresetVector<Root, SlotsPerHistoricalRoot>` is the specification's
/// `Vector[Root, SLOTS_PER_HISTORICAL_ROOT]`).
macro_rules! length_markers {
    ($($marker:ident => $accessor:path),+ $(,)?) => {
        $(
            #[doc = concat!("The [`Length`] [`", stringify!($accessor), "`] returns.")]
            #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
            pub struct $marker;

            impl Length for $marker {
                #[inline]
                fn get() -> usize {
                    $accessor()
                }
            }
        )+
    };
}

length_markers! {
    MaxCommitteesPerSlot => max_committees_per_slot,
    MaxValidatorsPerSlot => max_validators_per_slot,
    SlotsPerEth1VotingPeriod => slots_per_eth1_voting_period,
    SlotsPerHistoricalRoot => slots_per_historical_root,
    EpochsPerHistoricalVector => epochs_per_historical_vector,
    EpochsPerSlashingsVector => epochs_per_slashings_vector,
    MaxPendingAttestations => max_pending_attestations,
    SyncCommitteeSize => sync_committee_size,
    MaxWithdrawalsPerPayload => max_withdrawals_per_payload,
    PendingPartialWithdrawalsLimit => pending_partial_withdrawals_limit,
    PendingConsolidationsLimit => pending_consolidations_limit,
    ProposerLookaheadLength => proposer_lookahead_length,
    PtcSize => ptc_size,
    PtcWindowLength => ptc_window_length,
    BuilderPendingPaymentsLength => builder_pending_payments_length,
    PtcSizeIzar => ptc_size_izar,
    MaxAttesterSlashingsPq => max_attester_slashings_pq,
}

/// Preset values that a later fork retunes without changing any container's
/// shape.
///
/// The specification expresses these as a fresh constant per fork
/// (`MIN_SLASHING_PENALTY_QUOTIENT`, then `..._ALTAIR`, then `..._BELLATRIX`)
/// and redefines the function that reads it, so that each fork's copy of the
/// function reads its own constant. Reproducing that here would mean one copy
/// of `slash_validator` per fork, differing in a single identifier (and,
/// through deneb, one copy of `process_slashings` the same way). Selecting
/// the value by fork instead keeps one copy of each function, and puts the
/// whole fork-to-value mapping in one place where it can be read against the
/// specification's own tables.
///
/// Electra breaks that pattern for `process_slashings` specifically
/// (EIP-7251): its own copy restructures the division around the constant
/// rather than only swapping the constant in, so from electra on a value
/// selected here is no longer enough on its own to keep one shared copy of
/// that function correct. The beacon STF's
/// `stf::epoch::electra::process_slashings` is a separate function for exactly
/// that reason; see its own doc for the
/// arithmetic. `slash_validator` never breaks the pattern this module
/// describes, so it keeps reading [`retuned::min_slashing_penalty_quotient`]
/// and [`retuned::whistleblower_reward_quotient`] from here through every fork this crate
/// implements.
///
/// This is the one place in the crate where a preset value is chosen at runtime.
/// It is sound because none of these bound a container: they are divisors and
/// multipliers in balance arithmetic, so nothing about them has to be known at
/// compile time.
///
/// # The two presets do not agree on the direction of these changes
///
/// The minimal preset overrides only the *phase0* values and inherits every
/// later fork's from mainnet unchanged. So a value can move one way across a
/// fork boundary under mainnet and the other way under minimal:
/// `INACTIVITY_PENALTY_QUOTIENT` falls from phase0 to altair under mainnet and
/// rises under minimal, and `MIN_SLASHING_PENALTY_QUOTIENT` falls under mainnet
/// but is unchanged under minimal.
///
/// That is worth knowing before writing anything that assumes these get
/// uniformly harsher over time. They do under mainnet; the tests below therefore
/// pin the fork-to-constant mapping, which holds under both presets, rather than
/// any numeric relationship, which does not.
pub mod retuned {
    use crate::beacon::fork::ForkName;
    use crate::beacon::lean_fork_unreachable;

    /// How much the summed slashings are scaled by before being capped at the
    /// total active balance.
    ///
    /// Raised at altair and again at bellatrix, so slashing together with a
    /// larger fraction of the validator set costs proportionally more than it
    /// used to.
    pub fn proportional_slashing_multiplier(fork: ForkName) -> u64 {
        match fork {
            ForkName::Phase0 => super::proportional_slashing_multiplier(),
            ForkName::Altair => super::PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR,
            ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Pq => super::PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
            ForkName::Lean => lean_fork_unreachable("proportional_slashing_multiplier"),
        }
    }

    /// The divisor setting the immediate penalty a slashed validator pays, before
    /// the epoch boundary's proportional penalty.
    ///
    /// Lowered through altair and bellatrix, so the immediate penalty grows, and
    /// then raised steeply at electra. That reversal is not a relaxation: electra
    /// raises the ceiling on a validator's effective balance, so leaving the
    /// divisor where bellatrix put it would have made the immediate penalty on a
    /// maximally consolidated validator far larger in absolute terms than the
    /// penalty bellatrix intended. The divisor grows roughly in step with the
    /// balance ceiling.
    pub fn min_slashing_penalty_quotient(fork: ForkName) -> u64 {
        match fork {
            ForkName::Phase0 => super::min_slashing_penalty_quotient(),
            ForkName::Altair => super::MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR,
            ForkName::Bellatrix | ForkName::Capella | ForkName::Deneb => {
                super::MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX
            }
            ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Pq => super::MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
            ForkName::Lean => lean_fork_unreachable("min_slashing_penalty_quotient"),
        }
    }

    /// The divisor setting the reporter's cut of a slashed validator's effective
    /// balance.
    ///
    /// Electra raises the divisor, which lowers the reward, because the same
    /// fork raises the maximum effective balance: leaving the divisor alone would
    /// have made reporting a large validator far more lucrative than reporting a
    /// small one.
    pub fn whistleblower_reward_quotient(fork: ForkName) -> u64 {
        match fork {
            ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Pq => super::WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb => super::WHISTLEBLOWER_REWARD_QUOTIENT,
            ForkName::Lean => lean_fork_unreachable("whistleblower_reward_quotient"),
        }
    }

    /// The divisor setting how fast an inactive validator's balance leaks while
    /// the chain is failing to finalize.
    ///
    /// Altair and later scale the leak by a validator's own `inactivity_scores`
    /// entry rather than reading this directly, so in practice only phase0's
    /// inactivity penalty consults it. The later arms exist so that a caller
    /// asking for a fork's value gets the right answer rather than phase0's.
    pub fn inactivity_penalty_quotient(fork: ForkName) -> u64 {
        match fork {
            ForkName::Phase0 => super::inactivity_penalty_quotient(),
            ForkName::Altair => super::INACTIVITY_PENALTY_QUOTIENT_ALTAIR,
            ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Gloas
            | ForkName::Heze
            | ForkName::Pq => super::INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
            ForkName::Lean => lean_fork_unreachable("inactivity_penalty_quotient"),
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        use super::super::{
            INACTIVITY_PENALTY_QUOTIENT_ALTAIR, INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
            MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR, MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX,
            MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA, PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR,
            PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX, WHISTLEBLOWER_REWARD_QUOTIENT,
            WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
        };

        // Phase0's values differ between the presets, so they are accessors of
        // the outer module, which share their names with the selectors here.
        use super::super::{
            inactivity_penalty_quotient as phase0_inactivity_penalty_quotient,
            min_slashing_penalty_quotient as phase0_min_slashing_penalty_quotient,
            proportional_slashing_multiplier as phase0_proportional_slashing_multiplier,
        };

        /// Pins which constant each fork selects.
        ///
        /// The failure this guards against is a swapped or misplaced match arm, so
        /// the assertions name the constants rather than comparing numbers. An
        /// earlier version of this test compared values instead, asserting that
        /// slashing gets uniformly harsher across the forks. That holds under
        /// mainnet and is false under minimal, which overrides only phase0's
        /// values and inherits the rest, so phase0 to altair moves the other way
        /// there. Naming the constants is the only formulation that is both
        /// preset-independent and able to catch a swapped arm.
        #[test]
        fn every_fork_selects_its_own_constant() {
            let bellatrix_onward = [
                ForkName::Bellatrix,
                ForkName::Capella,
                ForkName::Deneb,
                ForkName::Electra,
                ForkName::Fulu,
                ForkName::Gloas,
            ];

            assert_eq!(
                proportional_slashing_multiplier(ForkName::Phase0),
                phase0_proportional_slashing_multiplier()
            );
            assert_eq!(
                proportional_slashing_multiplier(ForkName::Altair),
                PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR
            );
            for fork in bellatrix_onward {
                assert_eq!(
                    proportional_slashing_multiplier(fork),
                    PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
                    "{fork} must use bellatrix's slashing multiplier",
                );
            }

            assert_eq!(
                inactivity_penalty_quotient(ForkName::Phase0),
                phase0_inactivity_penalty_quotient()
            );
            assert_eq!(
                inactivity_penalty_quotient(ForkName::Altair),
                INACTIVITY_PENALTY_QUOTIENT_ALTAIR
            );
            for fork in bellatrix_onward {
                assert_eq!(
                    inactivity_penalty_quotient(fork),
                    INACTIVITY_PENALTY_QUOTIENT_BELLATRIX,
                    "{fork} must use bellatrix's inactivity penalty quotient",
                );
            }

            assert_eq!(
                min_slashing_penalty_quotient(ForkName::Phase0),
                phase0_min_slashing_penalty_quotient()
            );
            assert_eq!(
                min_slashing_penalty_quotient(ForkName::Altair),
                MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR
            );
            for fork in [ForkName::Bellatrix, ForkName::Capella, ForkName::Deneb] {
                assert_eq!(
                    min_slashing_penalty_quotient(fork),
                    MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX,
                    "{fork} must use bellatrix's penalty divisor",
                );
            }
            for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
                assert_eq!(
                    min_slashing_penalty_quotient(fork),
                    MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA,
                    "{fork} must use electra's penalty divisor",
                );
            }

            for fork in [
                ForkName::Phase0,
                ForkName::Altair,
                ForkName::Bellatrix,
                ForkName::Capella,
                ForkName::Deneb,
            ] {
                assert_eq!(
                    whistleblower_reward_quotient(fork),
                    WHISTLEBLOWER_REWARD_QUOTIENT,
                    "{fork} predates electra's whistleblower reward change",
                );
            }
            for fork in [ForkName::Electra, ForkName::Fulu, ForkName::Gloas] {
                assert_eq!(
                    whistleblower_reward_quotient(fork),
                    WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
                    "{fork} must use electra's whistleblower reward quotient",
                );
            }
        }

        /// Every fork must get an answer from every selector. A `match` makes this
        /// true by construction today, but the selectors are the kind of code a
        /// later edit turns into a lookup with a fallible default.
        #[test]
        fn no_fork_is_left_without_a_value() {
            for fork in ForkName::ALL {
                assert_ne!(proportional_slashing_multiplier(fork), 0);
                assert_ne!(min_slashing_penalty_quotient(fork), 0);
                assert_ne!(whistleblower_reward_quotient(fork), 0);
                assert_ne!(inactivity_penalty_quotient(fork), 0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Preset, mainnet, minimal};

    #[test]
    fn selectors_are_pinned_to_their_on_disk_values() {
        // These bytes are a storage format: changing one makes every existing
        // data directory claim to have been written by the other preset.
        assert_eq!(Preset::Mainnet.selector(), 0);
        assert_eq!(Preset::Minimal.selector(), 1);

        for preset in [Preset::Mainnet, Preset::Minimal] {
            assert_eq!(Preset::from_selector(preset.selector()), Some(preset));
        }
        assert_eq!(Preset::from_selector(2), None);
    }

    #[test]
    fn the_accessors_and_markers_read_the_active_preset() {
        let (slots_per_epoch, sync_committee_size) = match Preset::active() {
            Preset::Mainnet => (mainnet::SLOTS_PER_EPOCH, mainnet::SYNC_COMMITTEE_SIZE),
            Preset::Minimal => (minimal::SLOTS_PER_EPOCH, minimal::SYNC_COMMITTEE_SIZE),
        };
        assert_eq!(super::slots_per_epoch(), slots_per_epoch);
        assert_eq!(super::sync_committee_size(), sync_committee_size);
        assert_eq!(
            <super::SyncCommitteeSize as super::Length>::get(),
            sync_committee_size
        );
    }

    /// Whatever froze the preset first in this process (another test's read,
    /// or the read below), the rule is the same: selecting the preset in
    /// force succeeds, selecting the other one fails and changes nothing.
    #[test]
    fn a_preset_cannot_change_once_read() {
        let active = Preset::active();
        let other = match active {
            Preset::Mainnet => Preset::Minimal,
            Preset::Minimal => Preset::Mainnet,
        };
        assert_eq!(Preset::select(active), Ok(()));
        assert_eq!(
            Preset::select(other),
            Err(super::PresetAlreadyActive {
                active,
                requested: other,
            })
        );
        assert_eq!(Preset::active(), active);
    }

    #[test]
    fn names_round_trip() {
        for preset in [Preset::Mainnet, Preset::Minimal] {
            assert_eq!(preset.name().parse(), Ok(preset));
        }
        assert_eq!("gnosis".parse::<Preset>(), Err(super::UnknownPreset));
    }

    /// Values pinned directly from the specification, so a typo or an accidental
    /// edit shows up as a failing test rather than a silent divergence from
    /// `presets/{mainnet,minimal}/*.yaml`.
    #[test]
    fn pinned_values() {
        assert_eq!(mainnet::SLOTS_PER_EPOCH, 32);
        assert_eq!(minimal::SLOTS_PER_EPOCH, 8);

        assert_eq!(mainnet::SYNC_COMMITTEE_SIZE, 512);
        assert_eq!(minimal::SYNC_COMMITTEE_SIZE, 32);

        assert_eq!(mainnet::MAX_COMMITTEES_PER_SLOT, 64);
        assert_eq!(minimal::MAX_COMMITTEES_PER_SLOT, 4);

        assert_eq!(mainnet::SLOTS_PER_HISTORICAL_ROOT, 8192);
        assert_eq!(minimal::SLOTS_PER_HISTORICAL_ROOT, 64);

        assert_eq!(mainnet::FIELD_ELEMENTS_PER_BLOB, 4096);
        assert_eq!(minimal::FIELD_ELEMENTS_PER_BLOB, 4096);

        assert_eq!(mainnet::MAX_VALIDATORS_PER_SLOT, 131_072);
        assert_eq!(minimal::MAX_VALIDATORS_PER_SLOT, 8192);

        assert_eq!(mainnet::PTC_SIZE, 512);
        assert_eq!(minimal::PTC_SIZE, 16);

        assert_eq!(mainnet::MAX_BUILDERS_PER_WITHDRAWALS_SWEEP, 16_384);
        assert_eq!(minimal::MAX_BUILDERS_PER_WITHDRAWALS_SWEEP, 16);
    }

    /// Every derived constant computed from more than one preset value, checked
    /// against the specification's formula spelled out arithmetically rather than
    /// copied as a literal.
    #[test]
    fn derived_values() {
        assert_eq!(
            mainnet::MAX_PENDING_ATTESTATIONS,
            mainnet::MAX_ATTESTATIONS * mainnet::SLOTS_PER_EPOCH as usize
        );
        assert_eq!(
            minimal::MAX_PENDING_ATTESTATIONS,
            minimal::MAX_ATTESTATIONS * minimal::SLOTS_PER_EPOCH as usize
        );

        assert_eq!(
            mainnet::SLOTS_PER_ETH1_VOTING_PERIOD,
            mainnet::EPOCHS_PER_ETH1_VOTING_PERIOD as usize * mainnet::SLOTS_PER_EPOCH as usize
        );
        assert_eq!(
            minimal::SLOTS_PER_ETH1_VOTING_PERIOD,
            minimal::EPOCHS_PER_ETH1_VOTING_PERIOD as usize * minimal::SLOTS_PER_EPOCH as usize
        );

        assert_eq!(
            mainnet::BYTES_PER_BLOB,
            32 * mainnet::FIELD_ELEMENTS_PER_BLOB
        );
        assert_eq!(
            minimal::BYTES_PER_BLOB,
            32 * minimal::FIELD_ELEMENTS_PER_BLOB
        );

        assert_eq!(
            mainnet::BYTES_PER_CELL,
            mainnet::FIELD_ELEMENTS_PER_CELL * crate::beacon::constants::BYTES_PER_FIELD_ELEMENT
        );
        assert_eq!(
            minimal::BYTES_PER_CELL,
            minimal::FIELD_ELEMENTS_PER_CELL * crate::beacon::constants::BYTES_PER_FIELD_ELEMENT
        );

        assert_eq!(
            mainnet::PROPOSER_LOOKAHEAD_LENGTH,
            (mainnet::MIN_SEED_LOOKAHEAD as usize + 1) * mainnet::SLOTS_PER_EPOCH as usize
        );
        assert_eq!(
            minimal::PROPOSER_LOOKAHEAD_LENGTH,
            (minimal::MIN_SEED_LOOKAHEAD as usize + 1) * minimal::SLOTS_PER_EPOCH as usize
        );

        assert_eq!(
            mainnet::MAX_VALIDATORS_PER_SLOT,
            mainnet::MAX_COMMITTEES_PER_SLOT * mainnet::MAX_VALIDATORS_PER_COMMITTEE
        );
        assert_eq!(
            minimal::MAX_VALIDATORS_PER_SLOT,
            minimal::MAX_COMMITTEES_PER_SLOT * minimal::MAX_VALIDATORS_PER_COMMITTEE
        );

        assert_eq!(
            mainnet::PTC_WINDOW_LENGTH,
            (mainnet::MIN_SEED_LOOKAHEAD as usize + 2) * mainnet::SLOTS_PER_EPOCH as usize
        );
        assert_eq!(
            minimal::PTC_WINDOW_LENGTH,
            (minimal::MIN_SEED_LOOKAHEAD as usize + 2) * minimal::SLOTS_PER_EPOCH as usize
        );

        assert_eq!(
            mainnet::BUILDER_PENDING_PAYMENTS_LENGTH,
            2 * mainnet::SLOTS_PER_EPOCH as usize
        );
        assert_eq!(
            minimal::BUILDER_PENDING_PAYMENTS_LENGTH,
            2 * minimal::SLOTS_PER_EPOCH as usize
        );
    }

    /// Every name this module defines must resolve, at the same type, through
    /// both `mainnet::` and `minimal::`. Referencing every constant through both
    /// paths turns a name present in one preset but missing (or misspelled) in
    /// the other into a compile error here, rather than a runtime surprise for
    /// whichever fork first needs the missing side.
    #[test]
    fn same_names_in_both_presets() {
        /// Names one constant at its type through both presets. The pairing is
        /// the point, so the macro takes the name once and writes both paths.
        macro_rules! in_both {
            ($ty:ty: $($name:ident),+ $(,)?) => {
                $(
                    let _: $ty = mainnet::$name;
                    let _: $ty = minimal::$name;
                )+
            };
        }

        in_both!(usize: MAX_COMMITTEES_PER_SLOT);
        in_both!(u64: TARGET_COMMITTEE_SIZE);
        in_both!(usize: MAX_VALIDATORS_PER_COMMITTEE);
        in_both!(u64:
            SHUFFLE_ROUND_COUNT, HYSTERESIS_QUOTIENT, HYSTERESIS_DOWNWARD_MULTIPLIER,
            HYSTERESIS_UPWARD_MULTIPLIER,
        );

        in_both!(u64: MIN_DEPOSIT_AMOUNT, MAX_EFFECTIVE_BALANCE, EFFECTIVE_BALANCE_INCREMENT);

        in_both!(u64:
            MIN_ATTESTATION_INCLUSION_DELAY, SLOTS_PER_EPOCH, MIN_SEED_LOOKAHEAD,
            MAX_SEED_LOOKAHEAD, EPOCHS_PER_ETH1_VOTING_PERIOD,
        );
        in_both!(usize: SLOTS_PER_ETH1_VOTING_PERIOD, SLOTS_PER_HISTORICAL_ROOT);
        in_both!(u64: MIN_EPOCHS_TO_INACTIVITY_PENALTY);

        in_both!(usize:
            EPOCHS_PER_HISTORICAL_VECTOR, EPOCHS_PER_SLASHINGS_VECTOR, HISTORICAL_ROOTS_LIMIT,
            VALIDATOR_REGISTRY_LIMIT,
        );

        in_both!(u64:
            BASE_REWARD_FACTOR, WHISTLEBLOWER_REWARD_QUOTIENT, PROPOSER_REWARD_QUOTIENT,
            INACTIVITY_PENALTY_QUOTIENT, MIN_SLASHING_PENALTY_QUOTIENT,
            PROPORTIONAL_SLASHING_MULTIPLIER,
        );

        in_both!(usize:
            MAX_PROPOSER_SLASHINGS, MAX_ATTESTER_SLASHINGS, MAX_ATTESTATIONS,
            MAX_PENDING_ATTESTATIONS, MAX_DEPOSITS, MAX_VOLUNTARY_EXITS,
        );

        in_both!(u64:
            INACTIVITY_PENALTY_QUOTIENT_ALTAIR, MIN_SLASHING_PENALTY_QUOTIENT_ALTAIR,
            PROPORTIONAL_SLASHING_MULTIPLIER_ALTAIR,
        );
        in_both!(usize: SYNC_COMMITTEE_SIZE);
        in_both!(u64:
            EPOCHS_PER_SYNC_COMMITTEE_PERIOD, MIN_SYNC_COMMITTEE_PARTICIPANTS, UPDATE_TIMEOUT,
        );

        in_both!(u64:
            INACTIVITY_PENALTY_QUOTIENT_BELLATRIX, MIN_SLASHING_PENALTY_QUOTIENT_BELLATRIX,
            PROPORTIONAL_SLASHING_MULTIPLIER_BELLATRIX,
        );
        in_both!(usize:
            MAX_BYTES_PER_TRANSACTION, MAX_TRANSACTIONS_PER_PAYLOAD, BYTES_PER_LOGS_BLOOM,
            MAX_EXTRA_DATA_BYTES,
        );

        in_both!(usize: MAX_BLS_TO_EXECUTION_CHANGES, MAX_WITHDRAWALS_PER_PAYLOAD);
        in_both!(u64: MAX_VALIDATORS_PER_WITHDRAWALS_SWEEP);

        in_both!(usize:
            MAX_BLOB_COMMITMENTS_PER_BLOCK, KZG_COMMITMENT_INCLUSION_PROOF_DEPTH,
            FIELD_ELEMENTS_PER_BLOB, BYTES_PER_BLOB,
        );

        in_both!(u64:
            MIN_ACTIVATION_BALANCE, MAX_EFFECTIVE_BALANCE_ELECTRA,
            MIN_SLASHING_PENALTY_QUOTIENT_ELECTRA, WHISTLEBLOWER_REWARD_QUOTIENT_ELECTRA,
        );
        in_both!(usize:
            PENDING_DEPOSITS_LIMIT, PENDING_PARTIAL_WITHDRAWALS_LIMIT, PENDING_CONSOLIDATIONS_LIMIT,
            MAX_ATTESTER_SLASHINGS_ELECTRA, MAX_ATTESTATIONS_ELECTRA, MAX_VALIDATORS_PER_SLOT,
            MAX_DEPOSIT_REQUESTS_PER_PAYLOAD, MAX_WITHDRAWAL_REQUESTS_PER_PAYLOAD,
            MAX_CONSOLIDATION_REQUESTS_PER_PAYLOAD,
        );
        in_both!(u64: MAX_PENDING_PARTIALS_PER_WITHDRAWALS_SWEEP, MAX_PENDING_DEPOSITS_PER_EPOCH);

        in_both!(usize:
            KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH, FIELD_ELEMENTS_PER_CELL,
            FIELD_ELEMENTS_PER_EXT_BLOB, CELLS_PER_EXT_BLOB, NUMBER_OF_COLUMNS, BYTES_PER_CELL,
            PROPOSER_LOOKAHEAD_LENGTH,
        );

        in_both!(usize:
            PTC_SIZE, PTC_WINDOW_LENGTH, BUILDER_PENDING_PAYMENTS_LENGTH,
            MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE, MAX_ATTESTER_SLASHING_SIZE,
            MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE,
        );
        in_both!(u64:
            MAX_PAYLOAD_ATTESTATIONS, MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD,
            MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD, MAX_BUILDERS_PER_WITHDRAWALS_SWEEP,
        );
        in_both!(u64:
            MAX_VALIDATOR_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
            MAX_BUILDER_PQ_REGISTRATION_REQUESTS_PER_PAYLOAD,
        );
        in_both!(usize:
            PTC_SIZE_IZAR, ATTESTING_SET_EPOCHS, ATTESTING_SET_LIMIT, MAX_ATTESTATIONS_PQ,
            MAX_ATTESTER_SLASHINGS_PQ,
        );
        in_both!(u64:
            MAX_ATTESTATION_SIGNATURES_PER_BLOCK, MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
            MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
            MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
            MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD, PREREGISTRATIONS_LIMIT,
            PREREGISTRATION_EXPIRY_EPOCHS, MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD,
            MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD, MAX_EFFECTIVE_BALANCE_IZAR,
        );
    }

    /// The PQ preset files' values, `presets/{mainnet,minimal}/pq.yaml` at
    /// consensus-specs `eda0e51e`, key for key.
    #[test]
    fn pq_values_match_the_specifications_preset_files() {
        assert_eq!((mainnet::PTC_SIZE_IZAR, minimal::PTC_SIZE_IZAR), (32, 8));
        assert_eq!(mainnet::ATTESTING_SET_EPOCHS, 3);
        assert_eq!(mainnet::ATTESTING_SET_LIMIT, 16_384);
        assert_eq!(mainnet::MAX_ATTESTATIONS_PQ, 16);
        assert_eq!(
            (
                mainnet::MAX_ATTESTATION_SIGNATURES_PER_BLOCK,
                minimal::MAX_ATTESTATION_SIGNATURES_PER_BLOCK
            ),
            (1_024, 128)
        );
        assert_eq!(
            (
                mainnet::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK,
                minimal::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
            ),
            (128, 64)
        );
        assert_eq!(
            (
                mainnet::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK,
                minimal::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK
            ),
            (128, 16)
        );
        assert_eq!(
            (
                mainnet::MAX_ATTESTER_SLASHINGS_PQ,
                minimal::MAX_ATTESTER_SLASHINGS_PQ
            ),
            (64, 32)
        );
        assert_eq!(
            mainnet::MAX_VALIDATOR_PREREGISTRATION_REQUESTS_PER_PAYLOAD,
            64
        );
        assert_eq!(mainnet::MAX_BUILDER_PREREGISTRATION_REQUESTS_PER_PAYLOAD, 4);
        assert_eq!(
            (
                mainnet::PREREGISTRATIONS_LIMIT,
                minimal::PREREGISTRATIONS_LIMIT
            ),
            (524_288, 64)
        );
        assert_eq!(
            (
                mainnet::PREREGISTRATION_EXPIRY_EPOCHS,
                minimal::PREREGISTRATION_EXPIRY_EPOCHS
            ),
            (8_192, 8)
        );
        assert_eq!(mainnet::MAX_VOLUNTARY_EXIT_REQUESTS_PER_PAYLOAD, 16);
    }

    /// The Izar preset files' values, `presets/{mainnet,minimal}/izar.yaml` at
    /// consensus-specs `da18cb1f` (the `pq-orbit` branch), which took over the
    /// execution limits and the PTC size the PQ files used to hold.
    #[test]
    fn izar_values_match_the_specifications_preset_files() {
        assert_eq!(
            (
                mainnet::MAX_EFFECTIVE_BALANCE_IZAR,
                minimal::MAX_EFFECTIVE_BALANCE_IZAR
            ),
            (8_192_000_000_000, 8_192_000_000_000)
        );
        assert_eq!(
            (
                mainnet::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD,
                minimal::MAX_SET_SWEEP_THRESHOLD_REQUESTS_PER_PAYLOAD
            ),
            (16, 16)
        );
        // 2**13 ETH, four times electra's.
        assert_eq!(
            mainnet::MAX_EFFECTIVE_BALANCE_IZAR,
            4 * mainnet::MAX_EFFECTIVE_BALANCE_ELECTRA
        );
    }

    /// The constraints the PQ specification states between its values: a PTC
    /// redrawn at the upgrade keeps the first `PTC_SIZE_IZAR` members of
    /// gloas's (both presets); and, for mainnet with the shipped configs'
    /// `CORE_SIZE` and `ORBIT_SIZE`, the attester slashing share leaves room
    /// for two slots of attestations, and the orbit's share is the same
    /// multiple of its per-slot signatures as the whole budget is. The
    /// minimal preset's budgets are sized for the smaller attesting sets a
    /// minimal network configures, not the shipped 7168 and 1024.
    #[test]
    fn pq_values_keep_the_specifications_constraints() {
        const {
            assert!(mainnet::PTC_SIZE_IZAR <= mainnet::PTC_SIZE);
            assert!(minimal::PTC_SIZE_IZAR <= minimal::PTC_SIZE);
        }

        let (core, orbit) = (7_168u64, 1_024u64);
        assert!(core + orbit <= mainnet::ATTESTING_SET_LIMIT as u64);
        let slots = mainnet::SLOTS_PER_EPOCH;
        let all = mainnet::MAX_ATTESTATION_SIGNATURES_PER_BLOCK;
        let slashing = mainnet::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK;
        assert!(all >= slashing + 2 * (core + orbit) / slots);
        assert_eq!(
            all / ((core + orbit) / slots),
            mainnet::MAX_ORBIT_ATTESTATION_SIGNATURES_PER_BLOCK / (orbit / slots)
        );
        assert_eq!(2 * mainnet::MAX_ATTESTER_SLASHINGS_PQ as u64, slashing);
        assert_eq!(
            2 * minimal::MAX_ATTESTER_SLASHINGS_PQ as u64,
            minimal::MAX_ATTESTER_SLASHING_SIGNATURES_PER_BLOCK
        );
    }
}
