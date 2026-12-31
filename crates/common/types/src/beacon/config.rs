//! Runtime chain configuration: the values `configs/mainnet.yaml` and
//! `configs/minimal.yaml` set per network, as opposed to constants (fixed by
//! the specification, see [`crate::beacon::constants`]) or preset values (container
//! bounds, one preset per process, see [`crate::beacon::preset`]).
//!
//! Fork *scheduling* lives here rather than at compile time specifically
//! because the `transition` fixture suite needs to move a fork's activation
//! epoch per test case; there is no other reason a fork version or epoch
//! could not have been a preset. Everything else in [`Config`] is here simply
//! because the specification itself calls it configuration.
//!
//! # What is left out
//!
//! - **Forks this build cannot process.** The feature forks upstream keeps
//!   under `specs/_features`, each with a schedule of its own
//!   (`EIP7805_FORK_VERSION`/`EIP7805_FORK_EPOCH`,
//!   `EIP8321_FORK_VERSION`/`EIP8321_FORK_EPOCH`), stay out for the same
//!   reason `GLOAS_*`, `HEZE_*` and `PQ_*` used to: a fork version stored here would
//!   give [`Config::fork_at_epoch`] a fork
//!   [`crate::beacon::fork::ForkName`] has no variant for, so each is
//!   reported as an unknown key instead. The rest are data keys with no
//!   reader in this build at all:
//!   `INCLUSION_LIST_DUE_BPS`, `MAX_REQUEST_INCLUSION_LIST`,
//!   `MIN_SLOTS_FOR_INCLUSION_LISTS_REQUESTS`, and
//!   `MAX_TRANSACTIONS_BYTES_PER_INCLUSION_LIST` (EIP-7805's fork-choice-enforced
//!   inclusion lists, which heze carried until consensus-specs #5927 moved
//!   them back to a feature fork), and `CONFIRMATION_BYZANTINE_THRESHOLD`
//!   (the Fast Confirmation Rule).
//!
//! `PRESET_BASE` and `CONFIG_NAME` used to be left out as well, because they
//! are strings and this struct is SSZ-encoded into the database. They are here
//! now, as bounded [`ConfigName`]s, so that `/eth/v1/config/spec` reads every
//! value it reports from the one `Config` the store holds, rather than having
//! the name threaded to it separately from startup.
//!
//! `GAS_LIMIT_SCHEDULE` (gloas, EIP-8261) is a field for the same reason, but
//! one stored in a `Metadata` row of its own rather than in this struct's
//! encoding: see [`GasLimitSchedule`]. It is advisory, a validator client's
//! default gas limit, so nothing a node checks depends on it.
//!
//! Networking values and the deposit contract identity used to be left out too,
//! on the grounds that the state transition never reads them. They are here now
//! because they have a second reader: `/eth/v1/config/spec` must echo every key
//! a `config.yaml` carries, and a key with no typed home would be reported as
//! unknown on every startup of every valid configuration, which would bury a
//! real typo among forty legitimate warnings.
//!
//! The genesis-section values are all included. `GENESIS_FORK_VERSION` is fork
//! scheduling rather than genesis construction, since [`Config::fork_version`]
//! reads it on every phase0-era signature. The other three
//! (`MIN_GENESIS_ACTIVE_VALIDATOR_COUNT`, `MIN_GENESIS_TIME`, `GENESIS_DELAY`)
//! are read only while building a genesis state from Eth1 deposit history, and
//! never again once that state exists, but the beacon STF's `genesis` module
//! needs them and the `genesis` fixture suite checks them.

use libssz_derive::{SszDecode, SszEncode};
use libssz_types::SszList;

use crate::beacon::constants;
use crate::beacon::fork::ForkName;
use crate::beacon::lean_fork_unreachable;
use crate::beacon::preset::{Preset, slots_per_epoch};
use crate::beacon::primitives::{Epoch, ExecutionBlockHash, Gwei, U256, Uint256, Version};
use crate::chain_config::ChainConfig;
use crate::constants::INTERVALS_PER_SLOT;

/// One entry in fulu's blob schedule: from `epoch` onward (until a later
/// entry takes over), a block may carry up to `max_blobs_per_block` blobs.
///
/// Modeled as a plain struct rather than a `(Epoch, u64)` tuple so that
/// [`Config::max_blobs_per_block`]'s search reads as "find the entry", not
/// "find the pair".
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct BlobScheduleEntry {
    /// The first epoch this entry applies to.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub epoch: Epoch,
    /// The blob count limit from `epoch` onward.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_blobs_per_block: u64,
}

/// How many blob-schedule entries a persisted [`Config`] can carry.
///
/// A storage bound, not a consensus one: SSZ needs a bounded list and the real
/// schedule holds roughly one entry per fork, so this is generous. Raising it
/// changes the on-disk encoding, which is why the database carries a format
/// version.
pub const MAX_BLOB_SCHEDULE_ENTRIES: usize = 32;

/// How many gas-limit-schedule entries a [`GasLimitSchedule`] can carry.
///
/// A storage bound, not a consensus one, like [`MAX_BLOB_SCHEDULE_ENTRIES`]:
/// the schedule's own row is a bounded SSZ list. A beacon node refuses a
/// config file naming more ([`GasLimitSchedule::check`]); a validator client,
/// which stores nothing, takes any length.
pub const MAX_GAS_LIMIT_SCHEDULE_ENTRIES: usize = 32;

/// One entry in gloas's gas limit schedule (EIP-8261): from `epoch` onward,
/// until a later entry takes over, `gas_limit` is the network's default and
/// recommended maximum gas limit.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, SszEncode, SszDecode, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub struct GasLimitScheduleEntry {
    /// The first epoch this entry applies to.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub epoch: Epoch,
    /// The gas limit from `epoch` onward.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub gas_limit: u64,
}

/// `GAS_LIMIT_SCHEDULE`: the gas limit a validator targets by default, per
/// epoch (EIP-8261). Possibly empty.
///
/// Advisory: the specification says it introduces no validity rules, so no
/// block, bid or preference is judged against it. Its reader is a validator
/// client, which targets [`Self::gas_limit_at`] its proposal's epoch when its
/// operator named no gas limit.
///
/// Held ascending by epoch, whatever order the file lists it in: the
/// specification recommends that order, and `/eth/v1/config/spec` reports it
/// in it.
///
/// A beacon node holds at most [`MAX_GAS_LIMIT_SCHEDULE_ENTRIES`] entries,
/// since [`Self::check`] refuses more, so its schedule always fits the stored
/// row. Deserializing takes any length: a validator client reading a node's
/// schedule stores nothing.
///
/// # Stored in a row of its own
///
/// [`Config`] is persisted SSZ-encoded under `Metadata["config"]`, a positional
/// container: a new field there would leave every row written before it
/// undecodable, which is a `DB_VERSION` bump with no migration. So this field
/// takes zero bytes in that encoding (this type's `SszEncode`/`SszDecode` write
/// and read nothing, keeping the row byte for byte what it was), and the
/// storage crate keeps the schedule in a `Metadata` row of its own instead,
/// encoded by [`Self::to_row_ssz`]. A directory written before that row existed
/// simply has none: a beacon resume reports the key as missing and adds the
/// config file's, rather than failing.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(
    from = "Vec<GasLimitScheduleEntry>",
    into = "Vec<GasLimitScheduleEntry>"
)]
pub struct GasLimitSchedule(Vec<GasLimitScheduleEntry>);

/// The schedule's stored row: an SSZ list, ascending by epoch.
type GasLimitScheduleRow = SszList<GasLimitScheduleEntry, MAX_GAS_LIMIT_SCHEDULE_ENTRIES>;

impl GasLimitSchedule {
    /// The entries, ascending by epoch.
    pub fn entries(&self) -> &[GasLimitScheduleEntry] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// The gas limit scheduled for `epoch`: that of the latest entry at or
    /// before it, or `None` when every entry is later (or there is none).
    ///
    /// This is gloas's `get_scheduled_gas_limit`.
    pub fn gas_limit_at(&self, epoch: Epoch) -> Option<u64> {
        self.0
            .iter()
            .rev()
            .find(|entry| entry.epoch <= epoch)
            .map(|entry| entry.gas_limit)
    }

    /// Whether a beacon node can run on this schedule: it holds at most
    /// [`MAX_GAS_LIMIT_SCHEDULE_ENTRIES`] entries, which is what its stored
    /// row can hold, and it keeps [`Self::check_rules`].
    pub fn check(&self, gloas_fork_epoch: Epoch) -> Result<(), GasLimitScheduleError> {
        if self.0.len() > MAX_GAS_LIMIT_SCHEDULE_ENTRIES {
            return Err(GasLimitScheduleError::TooManyEntries {
                entries: self.0.len(),
            });
        }
        self.check_rules(gloas_fork_epoch)
    }

    /// Whether the schedule keeps the specification's two rules (no two
    /// entries share an epoch, and none is before `gloas_fork_epoch`), and
    /// names no zero gas limit, which no validator could target (`--gas-limit`
    /// and the keymanager refuse one too).
    ///
    /// Without [`Self::check`]'s bound on the entries: a validator client
    /// reading a node's schedule stores none of it, and checks it with this.
    pub fn check_rules(&self, gloas_fork_epoch: Epoch) -> Result<(), GasLimitScheduleError> {
        if let Some(entry) = self.0.iter().find(|entry| entry.epoch < gloas_fork_epoch) {
            return Err(GasLimitScheduleError::BeforeGloas {
                epoch: entry.epoch,
                gloas_fork_epoch,
            });
        }
        if let Some(pair) = self
            .0
            .windows(2)
            .find(|pair| pair[0].epoch == pair[1].epoch)
        {
            return Err(GasLimitScheduleError::DuplicateEpoch {
                epoch: pair[0].epoch,
            });
        }
        if let Some(entry) = self.0.iter().find(|entry| entry.gas_limit == 0) {
            return Err(GasLimitScheduleError::ZeroGasLimit { epoch: entry.epoch });
        }
        Ok(())
    }

    /// The schedule as its own `Metadata` row stores it: an SSZ
    /// `List[GasLimitScheduleEntry, MAX_GAS_LIMIT_SCHEDULE_ENTRIES]`.
    ///
    /// # Panics
    ///
    /// If the schedule holds more than [`MAX_GAS_LIMIT_SCHEDULE_ENTRIES`]
    /// entries. A beacon node's config file is refused before that
    /// ([`Self::check`]), so only a schedule built in code can.
    pub fn to_row_ssz(&self) -> Vec<u8> {
        let row = GasLimitScheduleRow::try_from(self.0.clone()).unwrap_or_else(|_| {
            panic!(
                "a gas limit schedule of {} entries is over the {MAX_GAS_LIMIT_SCHEDULE_ENTRIES} \
                 its row can hold",
                self.0.len()
            )
        });
        libssz::SszEncode::to_ssz(&row)
    }

    /// Decode the schedule's own `Metadata` row ([`Self::to_row_ssz`]).
    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        let row = <GasLimitScheduleRow as libssz::SszDecode>::from_ssz_bytes(bytes)?;
        Ok(Self::from(row.to_vec()))
    }
}

/// Sorted on the way in, stably, so entries the file lists out of order are
/// held in epoch order and two sharing an epoch keep the file's order.
impl From<Vec<GasLimitScheduleEntry>> for GasLimitSchedule {
    fn from(mut entries: Vec<GasLimitScheduleEntry>) -> Self {
        entries.sort_by_key(|entry| entry.epoch);
        Self(entries)
    }
}

impl From<GasLimitSchedule> for Vec<GasLimitScheduleEntry> {
    fn from(schedule: GasLimitSchedule) -> Self {
        schedule.0
    }
}

/// A `GAS_LIMIT_SCHEDULE` a beacon node refuses: one too long for it to store,
/// or one that breaks the specification's rules.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GasLimitScheduleError {
    #[error(
        "{entries} entries, more than the {MAX_GAS_LIMIT_SCHEDULE_ENTRIES} this node can store"
    )]
    TooManyEntries { entries: usize },
    #[error(
        "an entry at epoch {epoch} is before GLOAS_FORK_EPOCH ({gloas_fork_epoch}), \
         which the schedule must not start before"
    )]
    BeforeGloas {
        epoch: Epoch,
        gloas_fork_epoch: Epoch,
    },
    #[error("two entries share epoch {epoch}")]
    DuplicateEpoch { epoch: Epoch },
    #[error("the entry at epoch {epoch} names a gas limit of zero")]
    ZeroGasLimit { epoch: Epoch },
}

/// Zero bytes inside [`Config`]'s encoding: see "Stored in a row of its own"
/// on [`GasLimitSchedule`]. The row itself is [`GasLimitSchedule::to_row_ssz`].
impl libssz::SszEncode for GasLimitSchedule {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        0
    }

    fn ssz_append(&self, _buf: &mut Vec<u8>) {}
}

/// Zero bytes inside [`Config`]'s encoding, decoded as the empty schedule,
/// which the storage crate then fills from the schedule's own row: see
/// "Stored in a row of its own" on [`GasLimitSchedule`].
impl libssz::SszDecode for GasLimitSchedule {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        if !bytes.is_empty() {
            return Err(libssz::DecodeError::InvalidFixedLength {
                expected: 0,
                got: bytes.len(),
            });
        }
        Ok(Self::default())
    }
}

/// `MIN_TRANSACTION_GAS` (gloas p2p config, consensus-specs #5802): the gas
/// floor per transaction that bounds an envelope's transaction count on
/// gossip.
///
/// A newtype rather than a bare `u64` only for how it is stored. It was added
/// after `DB_VERSION` 7, so, like [`GasLimitSchedule`] ("Stored in a row of
/// its own" there), it takes zero bytes in `Metadata["config"]`'s encoding and
/// the storage crate keeps it in a `Metadata` row of its own
/// ([`Self::to_row_ssz`]). A directory written before that row existed has
/// none, and a beacon resume adds the config file's value.
///
/// [`Default`] is the specification's value, which is also what a `Config`
/// decoded from `Metadata["config"]` alone holds, and what `Config::lean`
/// carries: a lean resume never fills a missing row.
///
/// Serializes as the number it wraps (quoted, as the Beacon API writes
/// integers) and reads it quoted or bare.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct MinTransactionGas(
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")] pub u64,
);

impl MinTransactionGas {
    /// The stored row: the value as an SSZ `uint64`.
    pub fn to_row_ssz(self) -> Vec<u8> {
        libssz::SszEncode::to_ssz(&self.0)
    }

    /// Decode a stored row.
    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        <u64 as libssz::SszDecode>::from_ssz_bytes(bytes).map(Self)
    }
}

impl Default for MinTransactionGas {
    fn default() -> Self {
        Self(4_096)
    }
}

/// Prints the number alone, so a mismatch report reads like any other key's.
impl std::fmt::Debug for MinTransactionGas {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

impl PartialEq<u64> for MinTransactionGas {
    fn eq(&self, other: &u64) -> bool {
        self.0 == *other
    }
}

/// Zero bytes inside [`Config`]'s encoding: see [`MinTransactionGas`]. The
/// row itself is [`MinTransactionGas::to_row_ssz`].
impl libssz::SszEncode for MinTransactionGas {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        0
    }

    fn ssz_append(&self, _buf: &mut Vec<u8>) {}
}

/// Zero bytes inside [`Config`]'s encoding, decoded as the specification's
/// value, which the storage crate then replaces with the row's: see
/// [`MinTransactionGas`].
impl libssz::SszDecode for MinTransactionGas {
    fn is_fixed_size() -> bool {
        true
    }

    fn fixed_size() -> usize {
        0
    }

    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        if !bytes.is_empty() {
            return Err(libssz::DecodeError::InvalidFixedLength {
                expected: 0,
                got: bytes.len(),
            });
        }
        Ok(Self::default())
    }
}

/// Gives a [`Config`] key's type zero bytes inside `Metadata["config"]`'s
/// encoding, decoded as its [`Default`]: the encoding half of a key stored in
/// a row of its own. See "Stored in a row of its own" on [`GasLimitSchedule`].
macro_rules! zero_width_in_the_config_row {
    ($ty:ty) => {
        impl libssz::SszEncode for $ty {
            fn is_fixed_size() -> bool {
                true
            }

            fn fixed_size() -> usize {
                0
            }

            fn encoded_len(&self) -> usize {
                0
            }

            fn ssz_append(&self, _buf: &mut Vec<u8>) {}
        }

        impl libssz::SszDecode for $ty {
            fn is_fixed_size() -> bool {
                true
            }

            fn fixed_size() -> usize {
                0
            }

            fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
                if !bytes.is_empty() {
                    return Err(libssz::DecodeError::InvalidFixedLength {
                        expected: 0,
                        got: bytes.len(),
                    });
                }
                Ok(Self::default())
            }
        }
    };
}

/// `HEZE_FORK_EPOCH`: the epoch heze activates at, or
/// [`constants::FAR_FUTURE_EPOCH`] if it is not scheduled.
///
/// A newtype rather than a bare [`Epoch`] only for how it is stored. The key
/// was claimed after `DB_VERSION` 7, so, like [`GasLimitSchedule`] ("Stored in
/// a row of its own" there), it takes zero bytes in `Metadata["config"]`'s
/// encoding and the storage crate keeps it in a `Metadata` row of its own
/// ([`Self::to_row_ssz`]). A directory written before that row existed has
/// none, and a beacon resume adds the config file's value.
///
/// [`Default`] is "not scheduled", which is what a `Config` decoded from
/// `Metadata["config"]` alone holds, and what `Config::lean` carries: a lean
/// resume never fills a missing row. Every other fork's epoch is a bare
/// [`Epoch`] field; read this one through [`Config::fork_epoch`] like theirs.
///
/// Serializes as the number it wraps (quoted, as the Beacon API writes
/// integers) and reads it quoted or bare.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct HezeForkEpoch(#[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")] pub Epoch);

impl HezeForkEpoch {
    /// The stored row: the epoch as an SSZ `uint64`.
    pub fn to_row_ssz(self) -> Vec<u8> {
        libssz::SszEncode::to_ssz(&self.0)
    }

    /// Decode a stored row.
    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        <Epoch as libssz::SszDecode>::from_ssz_bytes(bytes).map(Self)
    }
}

impl Default for HezeForkEpoch {
    fn default() -> Self {
        Self(constants::FAR_FUTURE_EPOCH)
    }
}

/// Prints the number alone, so a mismatch report reads like any other key's.
impl std::fmt::Debug for HezeForkEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

zero_width_in_the_config_row!(HezeForkEpoch);

/// `HEZE_FORK_VERSION`: the `Fork.current_version` a heze block or
/// attestation signs under.
///
/// A newtype rather than a bare [`Version`] for the reason [`HezeForkEpoch`]
/// is one: the key has a `Metadata` row of its own ([`Self::to_row_ssz`]) and
/// takes zero bytes in `Metadata["config"]`'s encoding.
///
/// [`Default`] is the specification's mainnet value, which is what a `Config`
/// decoded from `Metadata["config"]` alone holds and what `Config::lean`
/// carries. With heze unscheduled, as [`HezeForkEpoch`]'s default leaves it,
/// nothing reads the version.
///
/// Serializes as `0x`-prefixed hex, like every other fork's version.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct HezeForkVersion(#[serde(with = "crate::beacon::serde_helpers::hex_array")] pub Version);

impl HezeForkVersion {
    /// The stored row: the version's four bytes.
    pub fn to_row_ssz(self) -> Vec<u8> {
        libssz::SszEncode::to_ssz(&self.0)
    }

    /// Decode a stored row.
    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        <Version as libssz::SszDecode>::from_ssz_bytes(bytes).map(Self)
    }
}

impl Default for HezeForkVersion {
    fn default() -> Self {
        Self([0x08, 0x00, 0x00, 0x00])
    }
}

/// Prints the bytes alone, so a mismatch report reads like any other key's.
impl std::fmt::Debug for HezeForkVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

zero_width_in_the_config_row!(HezeForkVersion);

/// Declares a `Config` key stored in a `Metadata` row of its own, the way
/// [`HezeForkEpoch`] and [`HezeForkVersion`] are: a newtype whose row is its
/// value's SSZ encoding ([`HezeForkEpoch::to_row_ssz`]), which takes zero
/// bytes in `Metadata["config"]`'s encoding, decodes there as its
/// [`Default`], serializes as the value it wraps and debug-prints it alone.
///
/// Every PQ key is one of these: they were claimed after `DB_VERSION` 7, so a
/// directory that predates them resumes, a beacon resume adding the config
/// file's values. Each default is the specification's mainnet value, the
/// value `Config::lean` holds and the zero-width decode gives.
macro_rules! own_row_key {
    (
        $(#[$doc:meta])*
        $name:ident($ty:ty) with $serde:literal = $default:expr;
    ) => {
        $(#[$doc])*
        #[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
        #[serde(transparent)]
        pub struct $name(#[serde(with = $serde)] pub $ty);

        impl $name {
            /// The stored row: the value's SSZ encoding.
            pub fn to_row_ssz(self) -> Vec<u8> {
                libssz::SszEncode::to_ssz(&self.0)
            }

            /// Decode a stored row.
            pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
                <$ty as libssz::SszDecode>::from_ssz_bytes(bytes).map(Self)
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self($default)
            }
        }

        /// Prints the value alone, so a mismatch report reads like any other
        /// key's.
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                self.0.fmt(f)
            }
        }

        zero_width_in_the_config_row!($name);
    };
}

own_row_key! {
    /// `PQ_FORK_VERSION`: the version of the separate PQ fork the
    /// specification had until consensus-specs #6044 merged it into Izar. Read
    /// only as the fallback for an absent `IZAR_FORK_VERSION`
    /// ([`Config::settle_pq_fork_keys`]), for a file written before that: the
    /// fork signs and computes its digest under [`IzarForkVersion`]. Its
    /// default is the mainnet value the specification gave it.
    PqForkVersion(Version) with "crate::beacon::serde_helpers::hex_array" = [0xef, 0x00, 0x00, 0x00];
}

own_row_key! {
    /// `PQ_FORK_EPOCH`: [`PqForkVersion`]'s epoch, a name as old. Read only as
    /// the fallback for an absent `IZAR_FORK_EPOCH`
    /// ([`Config::settle_pq_fork_keys`]), which then sets it to the epoch
    /// taken, so the two never disagree. Read the epoch through
    /// [`Config::fork_epoch`] like every other fork's.
    PqForkEpoch(Epoch) with "crate::beacon::serde_helpers::quoted_or_bare" = constants::FAR_FUTURE_EPOCH;
}

own_row_key! {
    /// `IZAR_FORK_VERSION`: the `Fork.current_version` of Izar, which
    /// [`Config::fork_version`] answers for [`ForkName::Pq`]. Its default is
    /// the mainnet value.
    IzarForkVersion(Version) with "crate::beacon::serde_helpers::hex_array" = [0x09, 0x00, 0x00, 0x00];
}

own_row_key! {
    /// `IZAR_FORK_EPOCH`: the epoch Izar activates at, or
    /// [`constants::FAR_FUTURE_EPOCH`] (its default) if it is not scheduled.
    /// [`Config::fork_epoch`] answers it for [`ForkName::Pq`].
    IzarForkEpoch(Epoch) with "crate::beacon::serde_helpers::quoted_or_bare" = constants::FAR_FUTURE_EPOCH;
}

own_row_key! {
    /// `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` (Izar, EIP-8530): how many
    /// epochs after the upgrade a validator with no registered PQ material,
    /// exited at the upgrade, becomes withdrawable at the latest.
    UnregisteredValidatorWithdrawabilityDelay(Epoch) with "crate::beacon::serde_helpers::quoted_or_bare" = 2_048;
}

own_row_key! {
    /// `CORE_SIZE` (Izar, EIP-8558): how many validators the core of an
    /// attesting set holds, ranked by effective balance. Only core target
    /// votes count toward justification.
    CoreSize(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 5_120;
}

own_row_key! {
    /// `CORE_SIZE_MAX` (consensus-specs `orbit-measurements-v1.7.5`): the core
    /// size at the end of the measurements cycle, which starts at `CORE_SIZE`.
    /// Unused while [`CoreSizeCycleEpochs`] is one.
    CoreSizeMax(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 5_120;
}

own_row_key! {
    /// `CORE_SIZE_CYCLE_EPOCHS` (consensus-specs `orbit-measurements-v1.7.5`):
    /// how many core sizes the measurements cycle goes through, each kept for
    /// [`CoreSizeHoldEpochs`]. One is the released specification's fixed-size
    /// core.
    ///
    /// The branch's `configs/mainnet.yaml` sets 16. The default here is one,
    /// so a network whose config does not name the key keeps a fixed core: the
    /// measurements devnet turns the cycle on from its own `config.yaml`.
    CoreSizeCycleEpochs(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 1;
}

own_row_key! {
    /// `CORE_SIZE_HOLD_EPOCHS` (consensus-specs `orbit-measurements-v1.7.5`):
    /// for how many epochs each size of the measurements cycle keeps one core.
    /// Unused while [`CoreSizeCycleEpochs`] is one.
    CoreSizeHoldEpochs(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 2;
}

own_row_key! {
    /// `ORBIT_SIZE` (Izar, EIP-8558): how many validators outside the core an
    /// attesting set draws each epoch.
    OrbitSize(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 1_024;
}

own_row_key! {
    /// `ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR` (Izar, EIP-8558): the share of the
    /// core's stake that may activate in an epoch.
    ActivationChurnLimitQuotientIzar(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 2_048;
}

own_row_key! {
    /// `CORE_ENTRY_CHURN_LIMIT_QUOTIENT` (Izar, EIP-8558): the share of the
    /// core's stake that may enter the core in an epoch, a displaced
    /// validator's counted twice.
    CoreEntryChurnLimitQuotient(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 32_768;
}

own_row_key! {
    /// `ATTESTATION_SUBNET_COUNT_IZAR` (Izar, EIP-8558): the attestation
    /// subnets from Izar on, one, which every node subscribes to. Named
    /// `ATTESTATION_SUBNET_COUNT_PQ` until consensus-specs #6044: a
    /// `config.yaml` may still carry that name, and the storage row keeps it.
    AttestationSubnetCountIzar(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 1;
}

own_row_key! {
    /// `SUBNETS_PER_NODE_IZAR` (Izar, EIP-8558): the attestation subnets a
    /// node subscribes to from Izar on. Named `SUBNETS_PER_NODE_PQ` before
    /// #6044, like [`AttestationSubnetCountIzar`].
    SubnetsPerNodeIzar(u64) with "crate::beacon::serde_helpers::quoted_or_bare" = 1;
}

/// `ATTESTER_SLASHINGS_DISABLED_EPOCH` (fulu, EIP-8560, consensus-specs
/// #6072): the epoch attester slashings are temporarily disabled from.
///
/// Stored as [`MinTransactionGas`] is, and for its reason: zero bytes in
/// `Metadata["config"]`, with a `Metadata` row of its own
/// ([`Self::to_row_ssz`]).
///
/// [`Default`] is [`constants::FAR_FUTURE_EPOCH`], which never comes. It is
/// what a `config.yaml` without the key means: a network that does not set it
/// never disables attester slashings, so the key is never filled in from
/// mainnet's value the way a missing one otherwise is.
#[derive(Clone, Copy, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
#[serde(transparent)]
pub struct AttesterSlashingsDisabledEpoch(
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")] pub Epoch,
);

impl AttesterSlashingsDisabledEpoch {
    /// The stored row: the value as an SSZ `uint64`.
    pub fn to_row_ssz(self) -> Vec<u8> {
        libssz::SszEncode::to_ssz(&self.0)
    }

    /// Decode a stored row.
    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        <u64 as libssz::SszDecode>::from_ssz_bytes(bytes).map(Self)
    }
}

impl Default for AttesterSlashingsDisabledEpoch {
    fn default() -> Self {
        Self(constants::FAR_FUTURE_EPOCH)
    }
}

/// Prints the number alone, so a mismatch report reads like any other key's.
impl std::fmt::Debug for AttesterSlashingsDisabledEpoch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.fmt(f)
    }
}

zero_width_in_the_config_row!(AttesterSlashingsDisabledEpoch);

/// How many bytes a [`ConfigName`] can hold.
///
/// A storage bound, not a consensus one, for the same reason as
/// [`MAX_BLOB_SCHEDULE_ENTRIES`]: the specification leaves both names
/// unbounded, and the ones in use (`mainnet`, `minimal`, `sepolia`, `hoodi`,
/// kurtosis's `testnet`) are a few bytes each.
pub const MAX_CONFIG_NAME_LENGTH: usize = 256;

/// A name a `config.yaml` carries: its `CONFIG_NAME` or `PRESET_BASE`.
///
/// Text of at most [`MAX_CONFIG_NAME_LENGTH`] bytes, which every constructor
/// checks. SSZ-encoded as a `List[uint8, MAX_CONFIG_NAME_LENGTH]`, since
/// [`Config`] is persisted to the database; (de)serialized as a plain string,
/// which is how both the file and `/eth/v1/config/spec` write it.
///
/// Held as a `String` rather than as the byte list it encodes to, so that
/// [`Self::as_str`] borrows instead of re-checking UTF-8 on every call. The SSZ
/// impls are written out for that reason: a derive would need the field to be
/// the list.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct ConfigName(String);

/// The quoted text: a resume that refuses a changed `PRESET_BASE`, or warns
/// about a changed `CONFIG_NAME`, prints both through `{:?}`.
impl std::fmt::Debug for ConfigName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}", self.0)
    }
}

/// A name longer than [`MAX_CONFIG_NAME_LENGTH`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{length} bytes is longer than the {MAX_CONFIG_NAME_LENGTH} a config name may hold")]
pub struct ConfigNameTooLong {
    pub length: usize,
}

impl ConfigName {
    /// A name known to fit, such as a built-in network's.
    ///
    /// # Panics
    ///
    /// If `name` is longer than [`MAX_CONFIG_NAME_LENGTH`].
    fn fixed(name: &str) -> Self {
        Self::try_from(name).expect("a built-in name fits the bound")
    }

    /// The name as text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<&str> for ConfigName {
    type Error = ConfigNameTooLong;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        if name.len() > MAX_CONFIG_NAME_LENGTH {
            return Err(ConfigNameTooLong { length: name.len() });
        }
        Ok(Self(name.to_owned()))
    }
}

impl std::fmt::Display for ConfigName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The name's bytes, which is how `SszList<u8, MAX_CONFIG_NAME_LENGTH>`
/// encodes them too: a list of a fixed-size basic type is its elements
/// concatenated, with no length prefix of its own.
impl libssz::SszEncode for ConfigName {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    fn encoded_len(&self) -> usize {
        self.0.len()
    }

    fn ssz_append(&self, buf: &mut Vec<u8>) {
        buf.extend_from_slice(self.0.as_bytes());
    }
}

impl libssz::SszDecode for ConfigName {
    fn is_fixed_size() -> bool {
        false
    }

    fn fixed_size() -> usize {
        0
    }

    /// Decoded through the list type, so an over-long name is refused with
    /// the list's own error.
    ///
    /// Lossy rather than fallible on bytes that are not UTF-8. Every
    /// constructor takes a `&str`, so only a corrupt database can hold such
    /// bytes, and `DecodeError` has no variant that describes them. A repaired
    /// `PRESET_BASE` still fails the resume comparison against the file's,
    /// and a repaired `CONFIG_NAME` shows up in the warning about it.
    fn from_ssz_bytes(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        let list = SszList::<u8, MAX_CONFIG_NAME_LENGTH>::from_ssz_bytes(bytes)?;
        Ok(Self(String::from_utf8_lossy(&list).into_owned()))
    }
}

impl serde::Serialize for ConfigName {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> serde::Deserialize<'de> for ConfigName {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = <String as serde::Deserialize>::deserialize(deserializer)?;
        Self::try_from(name.as_str()).map_err(serde::de::Error::custom)
    }
}

/// The runtime configuration for one network: fork scheduling plus every
/// other value the state transition and fork choice read at runtime rather
/// than at compile time.
///
/// Construct one with [`Config::mainnet`], [`Config::minimal`], or
/// [`Config::active`]; adjust a single fork's activation epoch with
/// [`Config::with_fork_epoch`] for fixture-driven tests that need one.
#[derive(
    Debug, Clone, PartialEq, Eq, SszEncode, SszDecode, serde::Deserialize, serde::Serialize,
)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE", default)]
pub struct Config {
    // -- Identity ---------------------------------------------------------
    /// `PRESET_BASE`: which preset the file was written for.
    ///
    /// Startup selects the preset this names before anything reads one, and
    /// refuses a name it has no values for, so on a running node this always
    /// names [`Preset::active`].
    ///
    /// Defaults to empty rather than to mainnet's value when the file omits
    /// it: the startup check has to fail on an absent key rather than guess.
    #[serde(default)]
    pub preset_base: ConfigName,
    /// `CONFIG_NAME`: the network's name, for logging and
    /// `/eth/v1/config/spec`. Empty when the file omits it.
    #[serde(default)]
    pub config_name: ConfigName,

    // -- Genesis construction ---------------------------------------------
    /// How many active validators the chain needs before it may start.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_genesis_active_validator_count: u64,
    /// The earliest wall-clock time the chain may start at, whatever the Eth1
    /// deposit history says.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_genesis_time: u64,
    /// How long after the Eth1 block that satisfies the genesis conditions the
    /// chain actually starts.
    ///
    /// The delay exists so that validators who deposited just before the
    /// threshold was crossed still have time to get their nodes running.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub genesis_delay: u64,
    /// The wall-clock second the chain's slot 0 began, which every slot
    /// boundary is computed from.
    ///
    /// Distinct from [`Self::min_genesis_time`], which is only the earliest
    /// time the deposit-driven genesis rules would have permitted: on mainnet
    /// that is 1606824000 against an actual genesis of 1606824023. Reusing
    /// that one for the clock would put every slot boundary 23 seconds off.
    ///
    /// On a beacon chain this is read off the anchor state at bootstrap. On a
    /// lean chain it comes from the genesis config file.
    #[serde(skip)]
    pub genesis_time: u64,

    // -- Fork scheduling --------------------------------------------------
    /// The `Fork.current_version` a phase0 block or attestation signs under,
    /// and the value every later fork's version is a successor to. Also
    /// mixed into `compute_fork_data_root` when computing the genesis
    /// validators root's domain, alongside the all-zero genesis validators
    /// root, at chain start.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub genesis_fork_version: Version,
    /// The `Fork.current_version` an altair block or attestation signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub altair_fork_version: Version,
    /// The epoch altair activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled on this network.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub altair_fork_epoch: Epoch,
    /// The `Fork.current_version` a bellatrix block or attestation signs
    /// under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub bellatrix_fork_version: Version,
    /// The epoch bellatrix (the Merge) activates at, or
    /// [`constants::FAR_FUTURE_EPOCH`] if it is not scheduled.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub bellatrix_fork_epoch: Epoch,
    /// The `Fork.current_version` a capella block or attestation signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub capella_fork_version: Version,
    /// The epoch capella activates at, or [`constants::FAR_FUTURE_EPOCH`] if
    /// it is not scheduled.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub capella_fork_epoch: Epoch,
    /// The `Fork.current_version` a deneb block or attestation signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub deneb_fork_version: Version,
    /// The epoch deneb activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub deneb_fork_epoch: Epoch,
    /// The `Fork.current_version` an electra block or attestation signs
    /// under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub electra_fork_version: Version,
    /// The epoch electra activates at, or [`constants::FAR_FUTURE_EPOCH`] if
    /// it is not scheduled.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub electra_fork_epoch: Epoch,
    /// The `Fork.current_version` a fulu block or attestation signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub fulu_fork_version: Version,
    /// The epoch fulu activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub fulu_fork_epoch: Epoch,
    /// The `Fork.current_version` a gloas block or attestation signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub gloas_fork_version: Version,
    /// The epoch gloas activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled.
    ///
    /// Unscheduled when the file omits it, not mainnet's epoch: a network
    /// that does not name gloas has not scheduled it, and inheriting
    /// mainnet's date would fork it there.
    #[serde(
        with = "crate::beacon::serde_helpers::quoted_or_bare",
        default = "unscheduled"
    )]
    pub gloas_fork_epoch: Epoch,
    /// The `Fork.current_version` a heze block or attestation signs under.
    /// Stored in a row of its own: see [`HezeForkVersion`].
    pub heze_fork_version: HezeForkVersion,
    /// The epoch heze activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled. Stored in a row of its own: see [`HezeForkEpoch`].
    pub heze_fork_epoch: HezeForkEpoch,
    /// `PQ_FORK_VERSION`, the fallback for an absent `IZAR_FORK_VERSION`
    /// and read nowhere else. Stored in a row of its own: see
    /// [`PqForkVersion`].
    pub pq_fork_version: PqForkVersion,
    /// `PQ_FORK_EPOCH`, always equal to [`Self::izar_fork_epoch`] once
    /// settled. Stored in a row of its own: see [`PqForkEpoch`].
    pub pq_fork_epoch: PqForkEpoch,
    /// The `Fork.current_version` a PQ block or attestation signs under.
    /// Stored in a row of its own: see [`IzarForkVersion`].
    pub izar_fork_version: IzarForkVersion,
    /// The epoch PQ activates at, or [`constants::FAR_FUTURE_EPOCH`] if it is
    /// not scheduled. Stored in a row of its own: see [`IzarForkEpoch`].
    pub izar_fork_epoch: IzarForkEpoch,

    // -- Time parameters ---------------------------------------------------
    /// Wall-clock seconds per slot. Deprecated in favor of
    /// [`Self::slot_duration_ms`] for anything needing sub-second precision,
    /// but still how `compute_time_at_slot` and the fork choice store's
    /// `genesis_time`-to-slot arithmetic convert between a slot number and a
    /// wall-clock time.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub seconds_per_slot: u64,
    /// Milliseconds per slot. What the fork choice store's timeliness
    /// checks (`get_attestation_due_ms` and friends) actually divide the
    /// `*_due_bps` fields below by; equal to `seconds_per_slot * 1000` on
    /// every network this crate ships a constructor for, but tracked
    /// separately because the specification does.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub slot_duration_ms: u64,
    /// The assumed seconds per execution-layer block, used to convert
    /// [`Self::eth1_follow_distance`] (a block count) into a voting-period
    /// safety margin.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub seconds_per_eth1_block: u64,
    /// Epochs a validator must wait after its exit is processed before its
    /// balance becomes withdrawable.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_validator_withdrawability_delay: Epoch,
    /// Epochs a validator must be active before it is eligible to propose,
    /// perform voluntary exits, or (from electra) initiate a consolidation.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub shard_committee_period: Epoch,
    /// Execution-layer blocks a state's Eth1 vote must lag the execution
    /// chain's head by, so that every node's view of "current" Eth1 data
    /// agrees despite network latency and minor reorgs.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub eth1_follow_distance: u64,
    /// Basis points of [`Self::slot_duration_ms`] by which an attestation is
    /// due; read by the fork choice store's `get_attestation_due_ms`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_due_bps: u64,
    /// Basis points of [`Self::slot_duration_ms`] by which an aggregate
    /// attestation is due; the specification's `get_aggregate_due_ms`. Nothing
    /// in the state transition's fork choice calls it: the reader is the
    /// validator's `SlotClock`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub aggregate_due_bps: u64,
    /// Basis points of [`Self::slot_duration_ms`] past which a proposer must
    /// no longer attempt a late-block reorg; read by
    /// `get_proposer_reorg_cutoff_ms`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub proposer_reorg_cutoff_bps: u64,
    /// Basis points of [`Self::slot_duration_ms`] by which a sync committee
    /// message is due (altair); read by `get_sync_message_due_ms`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub sync_message_due_bps: u64,
    /// Basis points of [`Self::slot_duration_ms`] by which a sync committee
    /// contribution is due (altair); read by `get_contribution_due_ms`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub contribution_due_bps: u64,
    /// Gloas: [`Self::attestation_due_bps`]'s replacement, now that ePBS
    /// (EIP-7732) moves the attestation deadline earlier in the slot to make
    /// room for the payload and payload-attestation windows below.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_due_bps_gloas: u64,
    /// Gloas: [`Self::aggregate_due_bps`]'s replacement, for the reason
    /// [`Self::attestation_due_bps_gloas`] gives.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub aggregate_due_bps_gloas: u64,
    /// Gloas: [`Self::sync_message_due_bps`]'s replacement, for the reason
    /// [`Self::attestation_due_bps_gloas`] gives.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub sync_message_due_bps_gloas: u64,
    /// Gloas: [`Self::contribution_due_bps`]'s replacement, for the reason
    /// [`Self::attestation_due_bps_gloas`] gives.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub contribution_due_bps_gloas: u64,
    /// Gloas (EIP-7732): basis points of [`Self::slot_duration_ms`] by which
    /// the builder's execution payload is due.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub payload_due_bps: u64,
    /// Gloas (EIP-7732): basis points of [`Self::slot_duration_ms`] by which
    /// a payload attestation is due.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub payload_attestation_due_bps: u64,
    /// Gloas: epochs a builder must wait after its exit is processed before
    /// its collateral becomes withdrawable, the builder-registry counterpart
    /// to [`Self::min_validator_withdrawability_delay`].
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_builder_withdrawability_delay: Epoch,

    // -- Validator cycle -----------------------------------------------------
    /// Score points added to a validator's inactivity score for each epoch it
    /// is offline (or the chain is leaking) without a timely target vote.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub inactivity_score_bias: u64,
    /// Score points subtracted from a validator's inactivity score for each
    /// epoch it casts a timely target vote while the chain is not leaking.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub inactivity_score_recovery_rate: u64,
    /// Effective balance floor below which a validator is force-exited at the
    /// next opportunity, regardless of its own wishes.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub ejection_balance: Gwei,
    /// The minimum validators allowed to enter the activation/exit queue in
    /// one epoch, regardless of the active validator set's size. Prevents the
    /// churn limit from collapsing to zero on a small validator set.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_per_epoch_churn_limit: u64,
    /// Active validators per unit of per-epoch activation/exit churn: the
    /// churn limit before electra is `active_validator_count /
    /// churn_limit_quotient`, floored at [`Self::min_per_epoch_churn_limit`].
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub churn_limit_quotient: u64,
    /// Deneb: an additional cap on the activation churn limit specifically
    /// (separate from the combined activation/exit limit above), so that
    /// activations cannot alone consume the whole per-epoch churn budget.
    /// Superseded by [`Self::max_per_epoch_activation_exit_churn_limit`] from
    /// electra onward, but the specification keeps both names rather than
    /// reusing one.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_per_epoch_activation_churn_limit: u64,
    /// Electra: the churn limit is now denominated in Gwei rather than a
    /// validator count (`get_balance_churn_limit`), and this is its floor,
    /// replacing [`Self::min_per_epoch_churn_limit`] from electra onward.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_per_epoch_churn_limit_electra: Gwei,
    /// Electra: the ceiling on the portion of the (Gwei-denominated) churn
    /// limit dedicated to activations and exits, as opposed to
    /// consolidations (`get_activation_exit_churn_limit`).
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_per_epoch_activation_exit_churn_limit: Gwei,
    /// Gloas (EIP-8061): the *validator* registry's own churn quotient for
    /// this fork, read by `get_activation_churn_limit`/`get_exit_churn_limit`.
    /// Not a builder-registry value, despite the name pattern this crate uses
    /// elsewhere for gloas-specific fields.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub churn_limit_quotient_gloas: u64,
    /// Gloas (EIP-8061): the ceiling on how much validator activation churn
    /// one epoch may admit, this fork's counterpart to
    /// [`Self::max_per_epoch_activation_churn_limit`] (deneb) and
    /// [`Self::max_per_epoch_activation_exit_churn_limit`] (electra). Not a
    /// builder-registry value; see [`Self::churn_limit_quotient_gloas`].
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_per_epoch_activation_churn_limit_gloas: Gwei,
    /// `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY` (PQ). Stored in a row of
    /// its own: see [`UnregisteredValidatorWithdrawabilityDelay`].
    pub unregistered_validator_withdrawability_delay: UnregisteredValidatorWithdrawabilityDelay,
    /// `CORE_SIZE` (PQ). Stored in a row of its own: see [`CoreSize`].
    pub core_size: CoreSize,
    /// `CORE_SIZE_MAX`. Stored in a row of its own: see [`CoreSizeMax`].
    pub core_size_max: CoreSizeMax,
    /// `CORE_SIZE_CYCLE_EPOCHS`. Stored in a row of its own: see
    /// [`CoreSizeCycleEpochs`].
    pub core_size_cycle_epochs: CoreSizeCycleEpochs,
    /// `CORE_SIZE_HOLD_EPOCHS`. Stored in a row of its own: see
    /// [`CoreSizeHoldEpochs`].
    pub core_size_hold_epochs: CoreSizeHoldEpochs,
    /// `ORBIT_SIZE` (PQ). Stored in a row of its own: see [`OrbitSize`].
    pub orbit_size: OrbitSize,
    /// `ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR`. Stored in a row of its own: see
    /// [`ActivationChurnLimitQuotientIzar`].
    pub activation_churn_limit_quotient_izar: ActivationChurnLimitQuotientIzar,
    /// `CORE_ENTRY_CHURN_LIMIT_QUOTIENT`. Stored in a row of its own: see
    /// [`CoreEntryChurnLimitQuotient`].
    pub core_entry_churn_limit_quotient: CoreEntryChurnLimitQuotient,

    // -- Fork choice ---------------------------------------------------------
    /// Percentage boost, relative to a single committee's weight, given to a
    /// block proposed on time when comparing it against competitors for head.
    /// Deters "balancing" attacks that rely on splitting the vote right at a
    /// slot boundary.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub proposer_score_boost: u64,
    /// Percentage of committee weight the current head must be below the
    /// parent's competing child by for a proposer to consider reorging it out.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub reorg_head_weight_threshold: u64,
    /// Percentage of committee weight the parent block must exceed for a
    /// proposer to consider reorging its late child out.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub reorg_parent_weight_threshold: u64,
    /// How many epochs finality is allowed to lag before a proposer refuses to
    /// attempt a reorg at all, regardless of the weight thresholds above.
    /// Reorgs are a liveness optimization; this bounds how much they may risk
    /// finality progress to pursue it.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub reorg_max_epochs_since_finalization: Epoch,

    // -- Transition (bellatrix) -----------------------------------------------
    /// The proof-of-work total difficulty at or above which a PoW block
    /// becomes a valid terminal block for the Merge transition.
    /// [`Uint256`]-sized because total difficulty accumulates over the
    /// entire PoW chain's history and long since overflowed 64 bits.
    #[serde(deserialize_with = "deserialize_terminal_total_difficulty")]
    pub terminal_total_difficulty: Uint256,
    /// A specific PoW block hash that overrides [`Self::terminal_total_difficulty`]
    /// as the terminal block, if set to anything other than the zero hash.
    /// Existed as an emergency override in case total-difficulty tracking
    /// disagreed across clients near the Merge; every shipped network left it
    /// unset.
    pub terminal_block_hash: ExecutionBlockHash,
    /// The epoch at or after which [`Self::terminal_block_hash`], if set, is
    /// honored. Guards against an old override value being replayed before
    /// the network is ready for it.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub terminal_block_hash_activation_epoch: Epoch,

    // -- Blob limits -----------------------------------------------------------
    /// Deneb's fixed cap on `blob_kzg_commitments` per block, in effect from
    /// deneb until electra raises it.
    #[serde(
        rename = "MAX_BLOBS_PER_BLOCK",
        with = "crate::beacon::serde_helpers::quoted_or_bare"
    )]
    pub max_blobs_per_block_deneb: u64,
    /// Electra's fixed cap on `blob_kzg_commitments` per block. Also the value
    /// [`Self::max_blobs_per_block`] falls back to for any epoch fulu's blob
    /// schedule does not (yet) cover, matching `get_blob_parameters`'s own
    /// fallback of `BlobParameters(ELECTRA_FORK_EPOCH,
    /// MAX_BLOBS_PER_BLOCK_ELECTRA)`.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_blobs_per_block_electra: u64,
    /// Fulu's blob schedule (EIP7892): a possibly-empty list of `(epoch,
    /// limit)` entries, kept sorted ascending by epoch, that lets the blob
    /// count limit change again after electra without a new hard fork per
    /// change. Read through [`Config::max_blobs_per_block`] rather than
    /// directly.
    #[serde(
        deserialize_with = "deserialize_blob_schedule",
        serialize_with = "crate::beacon::serde_helpers::seq::serialize"
    )]
    pub blob_schedule: SszList<BlobScheduleEntry, MAX_BLOB_SCHEDULE_ENTRIES>,

    // -- Networking --------------------------------------------------------
    // These describe the wire rather than the state transition, so nothing in
    // this crate reads them. They are here because a `config.yaml` carries
    // them, `/eth/v1/config/spec` has to echo them, and a field with no typed
    // home would otherwise be reported as an unknown key on every startup of
    // every valid configuration. Where the node runs on a compile-time
    // constant instead (here and in the PeerDAS custody group below), the
    // binary's `network::check_constants` refuses a network that sets another
    // value, so the endpoint never reports one the node does not use.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_propagation_slot_range: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_subnet_count: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_subnet_extra_bits: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub blob_sidecar_subnet_count: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub blob_sidecar_subnet_count_electra: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub data_column_sidecar_subnet_count: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub epochs_per_subnet_subscription: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_payload_size: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_blocks: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_blocks_deneb: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_payloads: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub maximum_gossip_clock_disparity: u64,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub message_domain_invalid_snappy: [u8; 4],
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub message_domain_valid_snappy: [u8; 4],
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_epochs_for_blob_sidecars_requests: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_epochs_for_data_column_sidecars_requests: u64,
    /// Gloas: the gas floor per transaction that bounds an envelope's
    /// transaction count on gossip (consensus-specs #5802). Zero bytes in
    /// `Metadata["config"]`, with a row of its own: see [`MinTransactionGas`].
    pub min_transaction_gas: MinTransactionGas,
    /// Fulu (EIP-8560): the epoch attester slashings are disabled from. Unlike
    /// every other key, one the file leaves out is not mainnet's value but
    /// "never": see [`AttesterSlashingsDisabledEpoch`].
    #[serde(default)]
    pub attester_slashings_disabled_epoch: AttesterSlashingsDisabledEpoch,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub subnets_per_node: u64,
    /// `ATTESTATION_SUBNET_COUNT_IZAR`. Stored in a row of its own: see
    /// [`AttestationSubnetCountIzar`].
    pub attestation_subnet_count_izar: AttestationSubnetCountIzar,
    /// `SUBNETS_PER_NODE_IZAR`. Stored in a row of its own: see
    /// [`SubnetsPerNodeIzar`].
    pub subnets_per_node_izar: SubnetsPerNodeIzar,

    // -- Deposit contract --------------------------------------------------
    // Which Eth1 chain and contract a validator client watches for deposits.
    // The state transition only processes deposits already in a block, so it
    // never looks the contract up; `/eth/v1/config/deposit_contract` serves
    // these.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub deposit_chain_id: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub deposit_network_id: u64,
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub deposit_contract_address: [u8; 20],

    // -- PeerDAS custody ---------------------------------------------------
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub balance_per_additional_custody_group: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub custody_requirement: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub number_of_custody_groups: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub samples_per_slot: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub validator_custody_requirement: u64,

    // -- Other runtime values ----------------------------------------------
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub consolidation_churn_limit_quotient: u64,

    // -- Networking (added after an incomplete initial key list) -----------
    // These five are additional keys mainnet's own published `config.yaml`
    // carries; missed initially because the key list this struct was
    // checked against came from a genesis generator's example rather than
    // the published file itself.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_subnet_prefix_bits: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_blob_sidecars: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_blob_sidecars_electra: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub max_request_data_column_sidecars: u64,
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub min_epochs_for_block_requests: u64,

    // -- Stored in rows of their own ----------------------------------------
    // Every key added after `DB_VERSION` 7 goes here: it takes zero bytes in
    // `Metadata["config"]`, and the storage crate keeps it in a `Metadata` row
    // of its own, so a directory that predates the key loads, and a resume
    // adds the config file's value instead of failing.
    /// Gloas (EIP-8261): the gas limit schedule, a validator client's default
    /// gas limit per epoch. See [`GasLimitSchedule`].
    ///
    /// Empty when the file omits it, not mainnet's schedule: mainnet's entry
    /// is at its own gloas epoch, and [`GasLimitSchedule::check`] refuses an
    /// entry before gloas, so a network with gloas later or unscheduled that
    /// inherited it would fail to start.
    #[serde(default)]
    pub gas_limit_schedule: GasLimitSchedule,
}

/// The `GLOAS_FORK_EPOCH` an absent key reads as: not scheduled.
fn unscheduled() -> Epoch {
    constants::FAR_FUTURE_EPOCH
}

/// Mainnet's values, which is what an absent key in a `config.yaml` falls back
/// to, except `GLOAS_FORK_EPOCH` and `GAS_LIMIT_SCHEDULE`, which fall back to
/// unscheduled and empty.
///
/// Deserialization is deliberately permissive: no client surveyed rejects a
/// configuration for a missing key, and a network that predates a field should
/// still load. Mainnet is the right fallback because every other network is
/// described as a deviation from it. The two exceptions are mainnet's own
/// fork date: a file that does not name gloas has not scheduled it.
impl Default for Config {
    fn default() -> Self {
        Self::mainnet()
    }
}

/// Deserializes `TERMINAL_TOTAL_DIFFICULTY`.
///
/// The one integer field [`crate::beacon::serde_helpers::quoted_or_bare`]
/// cannot cover: [`Uint256`] has no `FromStr` impl (only the inherent
/// [`Uint256::from_dec_str`], kept because nothing on the shipping path parses
/// one otherwise), so this reimplements `quoted_or_bare`'s "take the scalar as
/// a string either way" trick against that inherent parser instead.
fn deserialize_terminal_total_difficulty<'de, D>(deserializer: D) -> Result<Uint256, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let text = <String as serde::Deserialize>::deserialize(deserializer)?;
    Uint256::from_dec_str(text.trim()).map_err(serde::de::Error::custom)
}

/// Deserializes `BLOB_SCHEDULE`.
///
/// The YAML shape is a list of mappings (`{EPOCH, MAX_BLOBS_PER_BLOCK}`), not a
/// scalar, so neither [`crate::beacon::serde_helpers::quoted_or_bare`] nor
/// [`crate::beacon::serde_helpers::hex_array`] applies: this reads the list as
/// a plain `Vec<BlobScheduleEntry>` (each entry deserializing its own two
/// scalar fields through `quoted_or_bare`) and then converts it into the
/// bounded [`SszList`], erroring clearly if the file names more entries than
/// [`MAX_BLOB_SCHEDULE_ENTRIES`] allows.
fn deserialize_blob_schedule<'de, D>(
    deserializer: D,
) -> Result<SszList<BlobScheduleEntry, MAX_BLOB_SCHEDULE_ENTRIES>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let entries = <Vec<BlobScheduleEntry> as serde::Deserialize>::deserialize(deserializer)?;
    entries.try_into().map_err(|err| {
        serde::de::Error::custom(format!(
            "BLOB_SCHEDULE carries more than {MAX_BLOB_SCHEDULE_ENTRIES} entries: {err:?}"
        ))
    })
}

/// Mainnet's `TERMINAL_TOTAL_DIFFICULTY`.
///
/// A `const` rather than `Uint256::from_dec_str(..).expect(..)` inside
/// [`Config::mainnet`], so the digits are converted once at compile time instead
/// of on every construction, and a typo is a build failure rather than a panic.
const MAINNET_TERMINAL_TOTAL_DIFFICULTY: Uint256 =
    Uint256::from_u128(58_750_000_000_000_000_000_000);

/// Mainnet's `GLOAS_FORK_EPOCH`, January 26, 2027, 02:40:23pm UTC
/// (ethereum/consensus-specs#6010). Its `GAS_LIMIT_SCHEDULE` starts here too.
const MAINNET_GLOAS_FORK_EPOCH: Epoch = 505_600;

/// Minimal's `TERMINAL_TOTAL_DIFFICULTY`, 2^256 - 2^10.
///
/// Past 128 bits, so written as the little-endian bytes [`Uint256`] stores
/// rather than as decimal digits. Those bytes are unreadable by construction, so
/// a test below pins this and [`MAINNET_TERMINAL_TOTAL_DIFFICULTY`] against the
/// decimal strings the configuration files actually carry.
const MINIMAL_TERMINAL_TOTAL_DIFFICULTY: Uint256 = {
    let mut bytes = [0xff; 32];
    bytes[0] = 0x00;
    bytes[1] = 0xfc;
    U256(bytes)
};

impl Config {
    /// The configuration matching Ethereum mainnet, as of the pinned
    /// specification version's `configs/mainnet.yaml`, plus the gloas
    /// schedule ethereum/consensus-specs#6010 set after that release.
    pub fn mainnet() -> Self {
        Config {
            preset_base: ConfigName::fixed("mainnet"),
            config_name: ConfigName::fixed("mainnet"),
            min_genesis_active_validator_count: 16_384,
            min_genesis_time: 1_606_824_000,
            genesis_delay: 604_800,
            genesis_time: 1_606_824_023,
            genesis_fork_version: [0x00, 0x00, 0x00, 0x00],
            altair_fork_version: [0x01, 0x00, 0x00, 0x00],
            altair_fork_epoch: 74_240,
            bellatrix_fork_version: [0x02, 0x00, 0x00, 0x00],
            bellatrix_fork_epoch: 144_896,
            capella_fork_version: [0x03, 0x00, 0x00, 0x00],
            capella_fork_epoch: 194_048,
            deneb_fork_version: [0x04, 0x00, 0x00, 0x00],
            deneb_fork_epoch: 269_568,
            electra_fork_version: [0x05, 0x00, 0x00, 0x00],
            electra_fork_epoch: 364_032,
            fulu_fork_version: [0x06, 0x00, 0x00, 0x00],
            fulu_fork_epoch: 411_392,
            gloas_fork_version: [0x07, 0x00, 0x00, 0x00],
            // January 26, 2027, 02:40:23pm UTC (ethereum/consensus-specs#6010).
            gloas_fork_epoch: MAINNET_GLOAS_FORK_EPOCH,
            heze_fork_version: HezeForkVersion([0x08, 0x00, 0x00, 0x00]),
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),
            pq_fork_version: PqForkVersion([0xef, 0x00, 0x00, 0x00]),
            pq_fork_epoch: PqForkEpoch(constants::FAR_FUTURE_EPOCH),
            izar_fork_version: IzarForkVersion([0x09, 0x00, 0x00, 0x00]),
            izar_fork_epoch: IzarForkEpoch(constants::FAR_FUTURE_EPOCH),

            seconds_per_slot: 12,
            slot_duration_ms: 12_000,
            seconds_per_eth1_block: 14,
            min_validator_withdrawability_delay: 256,
            shard_committee_period: 256,
            eth1_follow_distance: 2_048,
            attestation_due_bps: 3_333,
            aggregate_due_bps: 6_667,
            proposer_reorg_cutoff_bps: 1_667,
            sync_message_due_bps: 3_333,
            contribution_due_bps: 6_667,
            attestation_due_bps_gloas: 2_500,
            aggregate_due_bps_gloas: 5_000,
            sync_message_due_bps_gloas: 2_500,
            contribution_due_bps_gloas: 5_000,
            payload_due_bps: 5_000,
            payload_attestation_due_bps: 7_500,
            min_builder_withdrawability_delay: 64,

            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            ejection_balance: 16_000_000_000,
            min_per_epoch_churn_limit: 4,
            churn_limit_quotient: 65_536,
            max_per_epoch_activation_churn_limit: 8,
            min_per_epoch_churn_limit_electra: 128_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 256_000_000_000,
            churn_limit_quotient_gloas: 32_768,
            max_per_epoch_activation_churn_limit_gloas: 256_000_000_000,
            unregistered_validator_withdrawability_delay: UnregisteredValidatorWithdrawabilityDelay(
                2_048,
            ),
            core_size: CoreSize(5_120),
            core_size_max: CoreSizeMax::default(),
            core_size_cycle_epochs: CoreSizeCycleEpochs::default(),
            core_size_hold_epochs: CoreSizeHoldEpochs::default(),
            orbit_size: OrbitSize(1_024),
            activation_churn_limit_quotient_izar: ActivationChurnLimitQuotientIzar(2_048),
            core_entry_churn_limit_quotient: CoreEntryChurnLimitQuotient(32_768),

            proposer_score_boost: 40,
            reorg_head_weight_threshold: 20,
            reorg_parent_weight_threshold: 160,
            reorg_max_epochs_since_finalization: 2,

            // Reached September 15, 2022 (the Merge); mainnet has been on
            // proof of stake ever since, so this and the two fields below
            // never trigger again in practice, but are still read by any
            // faithful implementation of `validate_merge_block`.
            terminal_total_difficulty: MAINNET_TERMINAL_TOTAL_DIFFICULTY,
            terminal_block_hash: ExecutionBlockHash::ZERO,
            terminal_block_hash_activation_epoch: constants::FAR_FUTURE_EPOCH,

            max_blobs_per_block_deneb: 6,
            max_blobs_per_block_electra: 9,
            blob_schedule: vec![
                BlobScheduleEntry {
                    epoch: 412_672,
                    max_blobs_per_block: 15,
                },
                BlobScheduleEntry {
                    epoch: 419_072,
                    max_blobs_per_block: 21,
                },
            ]
            .try_into()
            .expect("mainnet blob schedule within bound"),

            attestation_propagation_slot_range: 32,
            attestation_subnet_count: 64,
            attestation_subnet_extra_bits: 0,
            blob_sidecar_subnet_count: 6,
            blob_sidecar_subnet_count_electra: 9,
            data_column_sidecar_subnet_count: 128,
            epochs_per_subnet_subscription: 256,
            max_payload_size: 10_485_760,
            max_request_blocks: 1_024,
            max_request_blocks_deneb: 128,
            max_request_payloads: 128,
            maximum_gossip_clock_disparity: 500,
            message_domain_invalid_snappy: [0x00, 0x00, 0x00, 0x00],
            message_domain_valid_snappy: [0x01, 0x00, 0x00, 0x00],
            min_epochs_for_blob_sidecars_requests: 4_096,
            min_epochs_for_data_column_sidecars_requests: 4_096,
            min_transaction_gas: MinTransactionGas(4_096),
            // January 7, 2027, 06:27:35am UTC.
            attester_slashings_disabled_epoch: AttesterSlashingsDisabledEpoch(501_248),
            subnets_per_node: 2,
            attestation_subnet_count_izar: AttestationSubnetCountIzar(1),
            subnets_per_node_izar: SubnetsPerNodeIzar(1),

            deposit_chain_id: 1,
            deposit_network_id: 1,
            deposit_contract_address: [
                0x00, 0x00, 0x00, 0x00, 0x21, 0x9a, 0xb5, 0x40, 0x35, 0x6c, 0xbb, 0x83, 0x9c, 0xbe,
                0x05, 0x30, 0x3d, 0x77, 0x05, 0xfa,
            ],

            balance_per_additional_custody_group: 32_000_000_000,
            custody_requirement: 4,
            number_of_custody_groups: 128,
            samples_per_slot: 8,
            validator_custody_requirement: 8,

            consolidation_churn_limit_quotient: 65_536,

            attestation_subnet_prefix_bits: 6,
            max_request_blob_sidecars: 768,
            max_request_blob_sidecars_electra: 1_152,
            max_request_data_column_sidecars: 16_384,
            min_epochs_for_block_requests: 33_024,

            gas_limit_schedule: GasLimitSchedule::from(vec![GasLimitScheduleEntry {
                epoch: MAINNET_GLOAS_FORK_EPOCH,
                gas_limit: 200_000_000,
            }]),
        }
    }

    /// The configuration matching the specification's `minimal` preset, as of
    /// the pinned specification version's `configs/minimal.yaml`.
    ///
    /// Every fork after phase0 defaults to
    /// [`constants::FAR_FUTURE_EPOCH`] here: `minimal` is a base for spec
    /// fixtures, not a network of its own, and each fixture's `meta.yaml`
    /// picks which single fork boundary it wants to exercise via
    /// [`Config::with_fork_epoch`] rather than inheriting a fixed schedule.
    pub fn minimal() -> Self {
        Config {
            preset_base: ConfigName::fixed("minimal"),
            config_name: ConfigName::fixed("minimal"),
            min_genesis_active_validator_count: 64,
            min_genesis_time: 1_578_009_600,
            genesis_delay: 300,
            // `minimal` is a base for spec fixtures, not a network of its
            // own: no real chain ever started under it, so there is no real
            // wall-clock second to record here.
            genesis_time: 0,
            genesis_fork_version: [0x00, 0x00, 0x00, 0x01],
            altair_fork_version: [0x01, 0x00, 0x00, 0x01],
            altair_fork_epoch: constants::FAR_FUTURE_EPOCH,
            bellatrix_fork_version: [0x02, 0x00, 0x00, 0x01],
            bellatrix_fork_epoch: constants::FAR_FUTURE_EPOCH,
            capella_fork_version: [0x03, 0x00, 0x00, 0x01],
            capella_fork_epoch: constants::FAR_FUTURE_EPOCH,
            deneb_fork_version: [0x04, 0x00, 0x00, 0x01],
            deneb_fork_epoch: constants::FAR_FUTURE_EPOCH,
            electra_fork_version: [0x05, 0x00, 0x00, 0x01],
            electra_fork_epoch: constants::FAR_FUTURE_EPOCH,
            fulu_fork_version: [0x06, 0x00, 0x00, 0x01],
            fulu_fork_epoch: constants::FAR_FUTURE_EPOCH,
            gloas_fork_version: [0x07, 0x00, 0x00, 0x01],
            gloas_fork_epoch: constants::FAR_FUTURE_EPOCH,
            heze_fork_version: HezeForkVersion([0x08, 0x00, 0x00, 0x01]),
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),
            pq_fork_version: PqForkVersion([0xef, 0x00, 0x00, 0x01]),
            pq_fork_epoch: PqForkEpoch(constants::FAR_FUTURE_EPOCH),
            izar_fork_version: IzarForkVersion([0x09, 0x00, 0x00, 0x01]),
            izar_fork_epoch: IzarForkEpoch(constants::FAR_FUTURE_EPOCH),

            seconds_per_slot: 6,
            slot_duration_ms: 6_000,
            seconds_per_eth1_block: 14,
            min_validator_withdrawability_delay: 256,
            shard_committee_period: 64,
            eth1_follow_distance: 16,
            attestation_due_bps: 3_333,
            aggregate_due_bps: 6_667,
            proposer_reorg_cutoff_bps: 1_667,
            sync_message_due_bps: 3_333,
            contribution_due_bps: 6_667,
            attestation_due_bps_gloas: 2_500,
            aggregate_due_bps_gloas: 5_000,
            sync_message_due_bps_gloas: 2_500,
            contribution_due_bps_gloas: 5_000,
            payload_due_bps: 5_000,
            payload_attestation_due_bps: 7_500,
            min_builder_withdrawability_delay: 2,

            inactivity_score_bias: 4,
            inactivity_score_recovery_rate: 16,
            ejection_balance: 16_000_000_000,
            min_per_epoch_churn_limit: 2,
            churn_limit_quotient: 32,
            max_per_epoch_activation_churn_limit: 4,
            min_per_epoch_churn_limit_electra: 64_000_000_000,
            max_per_epoch_activation_exit_churn_limit: 128_000_000_000,
            churn_limit_quotient_gloas: 16,
            max_per_epoch_activation_churn_limit_gloas: 128_000_000_000,
            unregistered_validator_withdrawability_delay: UnregisteredValidatorWithdrawabilityDelay(
                2_048,
            ),
            core_size: CoreSize(224),
            core_size_max: CoreSizeMax::default(),
            core_size_cycle_epochs: CoreSizeCycleEpochs::default(),
            core_size_hold_epochs: CoreSizeHoldEpochs::default(),
            orbit_size: OrbitSize(32),
            activation_churn_limit_quotient_izar: ActivationChurnLimitQuotientIzar(8),
            core_entry_churn_limit_quotient: CoreEntryChurnLimitQuotient(16),

            proposer_score_boost: 40,
            reorg_head_weight_threshold: 20,
            reorg_parent_weight_threshold: 160,
            reorg_max_epochs_since_finalization: 2,

            // configs/minimal.yaml sets this to 2**256 - 2**10: large enough
            // that no spec test's simulated PoW chain reaches it.
            terminal_total_difficulty: MINIMAL_TERMINAL_TOTAL_DIFFICULTY,
            terminal_block_hash: ExecutionBlockHash::ZERO,
            terminal_block_hash_activation_epoch: constants::FAR_FUTURE_EPOCH,

            max_blobs_per_block_deneb: 6,
            max_blobs_per_block_electra: 9,
            blob_schedule: SszList::new(),

            attestation_propagation_slot_range: 32,
            attestation_subnet_count: 64,
            attestation_subnet_extra_bits: 0,
            blob_sidecar_subnet_count: 6,
            blob_sidecar_subnet_count_electra: 9,
            data_column_sidecar_subnet_count: 128,
            epochs_per_subnet_subscription: 256,
            max_payload_size: 10_485_760,
            max_request_blocks: 1_024,
            max_request_blocks_deneb: 128,
            max_request_payloads: 128,
            maximum_gossip_clock_disparity: 500,
            message_domain_invalid_snappy: [0x00, 0x00, 0x00, 0x00],
            message_domain_valid_snappy: [0x01, 0x00, 0x00, 0x00],
            min_epochs_for_blob_sidecars_requests: 4_096,
            min_epochs_for_data_column_sidecars_requests: 4_096,
            min_transaction_gas: MinTransactionGas(4_096),
            attester_slashings_disabled_epoch: AttesterSlashingsDisabledEpoch(
                constants::FAR_FUTURE_EPOCH,
            ),
            subnets_per_node: 2,
            attestation_subnet_count_izar: AttestationSubnetCountIzar(1),
            subnets_per_node_izar: SubnetsPerNodeIzar(1),

            // configs/minimal.yaml: Ethereum Goerli testnet's chain and
            // network id, not mainnet's; the contract address is not
            // Goerli's real one, just the file's own repeating placeholder.
            deposit_chain_id: 5,
            deposit_network_id: 5,
            deposit_contract_address: [
                0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78, 0x90, 0x12, 0x34, 0x56, 0x78,
                0x90, 0x12, 0x34, 0x56, 0x78, 0x90,
            ],

            balance_per_additional_custody_group: 32_000_000_000,
            custody_requirement: 4,
            number_of_custody_groups: 128,
            samples_per_slot: 8,
            validator_custody_requirement: 8,

            consolidation_churn_limit_quotient: 32,

            attestation_subnet_prefix_bits: 6,
            max_request_blob_sidecars: 768,
            max_request_blob_sidecars_electra: 1_152,
            max_request_data_column_sidecars: 16_384,
            min_epochs_for_block_requests: 33_024,

            gas_limit_schedule: GasLimitSchedule::default(),
        }
    }

    /// The configuration a lean chain runs on: a real `genesis_time`, the slot
    /// duration its network config file sets, and a placeholder for everything
    /// else.
    ///
    /// A lean chain has no beacon fork schedule, no Eth1 deposit contract and
    /// no execution layer, but it is stored through the same `Metadata["config"]`
    /// row as a beacon chain so that one accessor serves both. The placeholders
    /// are chosen so that a beacon-shaped gate reading this by mistake fails
    /// closed: every fork epoch is `FAR_FUTURE_EPOCH`, so no fork ever reads as
    /// activated, rather than epoch 0, which would read as "activated at
    /// genesis" for every one of them.
    pub fn lean(genesis_time: u64, slot_duration_ms: u64) -> Self {
        Self {
            // A lean `config.yaml` has no `PRESET_BASE` or `CONFIG_NAME` key,
            // and a lean chain has no beacon preset, so there is neither name
            // to carry.
            preset_base: ConfigName::default(),
            config_name: ConfigName::default(),
            genesis_time,
            slot_duration_ms,
            // Truncated on a cadence that is not a whole number of seconds.
            // Nothing on the lean path reads it: lean schedules every duty off
            // `slot_duration_ms`, and the second-resolution field exists for
            // the beacon spec's own `compute_time_at_slot`.
            seconds_per_slot: slot_duration_ms / 1_000,
            altair_fork_epoch: constants::FAR_FUTURE_EPOCH,
            bellatrix_fork_epoch: constants::FAR_FUTURE_EPOCH,
            capella_fork_epoch: constants::FAR_FUTURE_EPOCH,
            deneb_fork_epoch: constants::FAR_FUTURE_EPOCH,
            electra_fork_epoch: constants::FAR_FUTURE_EPOCH,
            fulu_fork_epoch: constants::FAR_FUTURE_EPOCH,
            gloas_fork_epoch: constants::FAR_FUTURE_EPOCH,
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),
            pq_fork_epoch: PqForkEpoch(constants::FAR_FUTURE_EPOCH),
            izar_fork_epoch: IzarForkEpoch(constants::FAR_FUTURE_EPOCH),
            // Mainnet's entry is at its gloas epoch, which this config never
            // reaches.
            gas_limit_schedule: GasLimitSchedule::default(),
            attester_slashings_disabled_epoch: AttesterSlashingsDisabledEpoch::default(),
            ..Config::mainnet()
        }
    }

    /// Genesis as a millisecond timestamp, the zero point every tick
    /// computation measures from.
    ///
    /// Saturates: a genesis time past `u64::MAX` milliseconds must not wrap
    /// into a small one. No beacon store is built over such a value, since
    /// `get_forkchoice_store` refuses the anchor that carries it.
    pub fn genesis_time_ms(&self) -> u64 {
        self.genesis_time.saturating_mul(1_000)
    }

    /// Interval duration in milliseconds.
    ///
    /// Exact on a lean chain: [`crate::genesis::GenesisConfig`] rejects a slot
    /// duration that is not a multiple of [`INTERVALS_PER_SLOT`].
    pub fn milliseconds_per_interval(&self) -> u64 {
        self.slot_duration_ms / INTERVALS_PER_SLOT
    }

    /// This configuration's time grid, the part a lean node schedules duties
    /// off.
    ///
    /// A [`ChainConfig`] rather than a borrow of `self`: it is two `u64`s and
    /// `Copy`, so a caller can hold it across the `&mut Store` the tick
    /// pipeline takes, and the metrics helpers can keep taking it by value.
    pub fn time_grid(&self) -> ChainConfig {
        ChainConfig::new(self.genesis_time, self.slot_duration_ms)
    }

    /// The specification's configuration for `preset`: [`Config::mainnet`] or
    /// [`Config::minimal`].
    pub fn for_preset(preset: Preset) -> Self {
        match preset {
            Preset::Mainnet => Self::mainnet(),
            Preset::Minimal => Self::minimal(),
        }
    }

    /// [`Config::for_preset`] of the preset this process runs
    /// ([`Preset::active`]).
    ///
    /// For code that has no network config of its own to read (unlike the
    /// `transition` fixture suite, which needs to pick a configuration, and
    /// possibly override a fork epoch, per test case).
    pub fn active() -> Self {
        Self::for_preset(Preset::active())
    }

    /// The fork active at `epoch`: the newest fork whose activation epoch is
    /// both scheduled (not [`constants::FAR_FUTURE_EPOCH`]) and at or before
    /// `epoch`.
    ///
    /// The "scheduled" check matters because an unscheduled fork's epoch
    /// field holds [`constants::FAR_FUTURE_EPOCH`], which is a real, huge
    /// `Epoch` value, not a `None`. Comparing epochs naively (newest fork
    /// whose epoch is `<= epoch`, full stop) would treat that sentinel as a
    /// legitimate activation epoch and could only ever be beaten by querying
    /// an even larger epoch, so an unscheduled fork would still eventually
    /// "activate" once the chain ran long enough. Filtering out
    /// [`constants::FAR_FUTURE_EPOCH`] first is what makes "not scheduled"
    /// mean "never", as intended.
    ///
    /// Phase0 is always scheduled (its epoch is
    /// [`crate::beacon::constants::GENESIS_EPOCH`], never the sentinel), so this
    /// always finds at least phase0 and never needs to fail.
    pub fn fork_at_epoch(&self, epoch: Epoch) -> ForkName {
        ForkName::ALL
            .into_iter()
            .rev()
            .find(|&fork| {
                let scheduled_at = self.fork_epoch(fork);
                scheduled_at != constants::FAR_FUTURE_EPOCH && scheduled_at <= epoch
            })
            .unwrap_or(ForkName::Phase0)
    }

    /// The `Fork.current_version` value blocks and attestations of `fork`
    /// sign under.
    pub fn fork_version(&self, fork: ForkName) -> Version {
        match fork {
            ForkName::Phase0 => self.genesis_fork_version,
            ForkName::Altair => self.altair_fork_version,
            ForkName::Bellatrix => self.bellatrix_fork_version,
            ForkName::Capella => self.capella_fork_version,
            ForkName::Deneb => self.deneb_fork_version,
            ForkName::Electra => self.electra_fork_version,
            ForkName::Fulu => self.fulu_fork_version,
            ForkName::Gloas => self.gloas_fork_version,
            ForkName::Heze => self.heze_fork_version.0,
            // Izar, by the name it has in this process: see `ForkName`.
            ForkName::Pq => self.izar_fork_version.0,
            ForkName::Lean => lean_fork_unreachable("Config::fork_version"),
        }
    }

    /// The epoch `fork` activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled on this configuration. Phase0 always returns
    /// [`constants::GENESIS_EPOCH`]: it is the chain's starting fork, not a
    /// configurable activation.
    pub fn fork_epoch(&self, fork: ForkName) -> Epoch {
        match fork {
            ForkName::Phase0 => constants::GENESIS_EPOCH,
            ForkName::Altair => self.altair_fork_epoch,
            ForkName::Bellatrix => self.bellatrix_fork_epoch,
            ForkName::Capella => self.capella_fork_epoch,
            ForkName::Deneb => self.deneb_fork_epoch,
            ForkName::Electra => self.electra_fork_epoch,
            ForkName::Fulu => self.fulu_fork_epoch,
            ForkName::Gloas => self.gloas_fork_epoch,
            ForkName::Heze => self.heze_fork_epoch.0,
            ForkName::Pq => self.izar_fork_epoch.0,
            ForkName::Lean => lean_fork_unreachable("Config::fork_epoch"),
        }
    }

    /// Whether the core is resized and ranked afresh every
    /// `CORE_SIZE_HOLD_EPOCHS` (the measurements cycle) instead of keeping
    /// `CORE_SIZE` members under the entry budget.
    pub fn core_size_cycles(&self) -> bool {
        self.core_size_cycle_epochs.0 != 1
    }

    /// `compute_core_size` (consensus-specs `orbit-measurements-v1.7.5`): the
    /// target core size of `epoch`'s attesting set. It grows from `CORE_SIZE`
    /// to `CORE_SIZE_MAX` over a cycle, in whole attesters per slot, holding
    /// each size for `CORE_SIZE_HOLD_EPOCHS`, then starts again; the cycle is
    /// counted from epoch zero, not from the fork.
    ///
    /// `None` where the specification's assertions fail: an empty cycle or
    /// hold, a peak below `CORE_SIZE`, or a size that is no multiple of
    /// `SLOTS_PER_EPOCH`.
    pub fn compute_core_size(&self, epoch: Epoch) -> Option<u64> {
        let (core_size, peak, cycle, hold) = (
            self.core_size.0,
            self.core_size_max.0,
            self.core_size_cycle_epochs.0,
            self.core_size_hold_epochs.0,
        );
        if hold == 0 {
            return None;
        }
        if !self.core_size_cycles() {
            return Some(core_size);
        }
        let slots = slots_per_epoch();
        if cycle == 0
            || peak < core_size
            || !core_size.is_multiple_of(slots)
            || !peak.is_multiple_of(slots)
        {
            return None;
        }
        let span_per_slot = (peak - core_size) / slots;
        // The product of two config values, so it is taken wide. The quotient
        // is at most `span_per_slot`: `phase <= cycle - 1`.
        let extra_per_slot =
            u128::from(span_per_slot) * u128::from(epoch / hold % cycle) / u128::from(cycle - 1);
        Some(core_size + extra_per_slot as u64 * slots)
    }

    /// The largest core [`Self::compute_core_size`] gives any epoch.
    pub fn peak_core_size(&self) -> u64 {
        if self.core_size_cycles() {
            self.core_size.0.max(self.core_size_max.0)
        } else {
            self.core_size.0
        }
    }

    /// Returns a copy of this configuration with `fork`'s activation epoch
    /// set to `epoch`, leaving every other fork's schedule untouched.
    ///
    /// For the `transition` fixture suite, which starts from
    /// [`Config::minimal`] (where every fork after phase0 defaults to
    /// unscheduled) and overrides exactly the one boundary each test case
    /// exercises.
    ///
    /// Phase0's activation is not stored as a field (it is always
    /// [`constants::GENESIS_EPOCH`], see [`Config::fork_epoch`]), so passing
    /// `ForkName::Phase0` here has no effect.
    ///
    /// Scheduling PQ sets both `IZAR_FORK_EPOCH` and `PQ_FORK_EPOCH`, its
    /// epoch's name and the older one (see [`PqForkEpoch`]).
    pub fn with_fork_epoch(mut self, fork: ForkName, epoch: Epoch) -> Self {
        match fork {
            ForkName::Phase0 => {}
            ForkName::Altair => self.altair_fork_epoch = epoch,
            ForkName::Bellatrix => self.bellatrix_fork_epoch = epoch,
            ForkName::Capella => self.capella_fork_epoch = epoch,
            ForkName::Deneb => self.deneb_fork_epoch = epoch,
            ForkName::Electra => self.electra_fork_epoch = epoch,
            ForkName::Fulu => self.fulu_fork_epoch = epoch,
            ForkName::Gloas => self.gloas_fork_epoch = epoch,
            ForkName::Heze => self.heze_fork_epoch = HezeForkEpoch(epoch),
            ForkName::Pq => {
                self.pq_fork_epoch = PqForkEpoch(epoch);
                self.izar_fork_epoch = IzarForkEpoch(epoch);
            }
            ForkName::Lean => lean_fork_unreachable("Config::with_fork_epoch"),
        }
        self
    }

    /// Settle the PQ fork's version and epoch from the keys a configuration
    /// named, `named(key)` answering whether it carried `key`.
    ///
    /// The specification names it `IZAR_FORK_*`. Before consensus-specs #6044
    /// it was two forks at one epoch, `IZAR_FORK_*` and `PQ_FORK_*`, and files
    /// from then name both (orb-devnet-1's) or `PQ_*` alone (ethpandaops'
    /// genesis generator before Izar). Izar's keys win, and each one absent
    /// falls back to its `PQ_*` twin, key by key, as Lodestar reads them;
    /// Prysm reads `IZAR_*` alone. `PQ_FORK_EPOCH` is then set to the epoch
    /// taken.
    ///
    /// Needed because [`Config`] deserializes with a container-level
    /// `default`, so a typed parse cannot tell an absent key from a default
    /// one: only the caller's key set can.
    ///
    /// Returns `Some((izar, pq))` when both epochs were named and differ:
    /// Izar's is taken, and the caller should say that `PQ_FORK_EPOCH` was
    /// set aside.
    pub fn settle_pq_fork_keys(&mut self, named: impl Fn(&str) -> bool) -> Option<(Epoch, Epoch)> {
        if !named("IZAR_FORK_VERSION") && named("PQ_FORK_VERSION") {
            self.izar_fork_version = IzarForkVersion(self.pq_fork_version.0);
        }
        let (izar, pq) = (self.izar_fork_epoch.0, self.pq_fork_epoch.0);
        let both_named = named("IZAR_FORK_EPOCH") && named("PQ_FORK_EPOCH");
        let set_aside = (both_named && izar != pq).then_some((izar, pq));
        if !named("IZAR_FORK_EPOCH") {
            self.izar_fork_epoch = IzarForkEpoch(pq);
        }
        self.pq_fork_epoch = PqForkEpoch(self.izar_fork_epoch.0);
        set_aside
    }

    /// Override the epoch EIP-8560 disables attester slashings from.
    pub fn with_attester_slashings_disabled_epoch(mut self, epoch: Epoch) -> Self {
        self.attester_slashings_disabled_epoch = AttesterSlashingsDisabledEpoch(epoch);
        self
    }

    /// Override one fork's version, for a network whose schedule differs from
    /// mainnet's. Phase0's version is `genesis_fork_version` and is set there.
    pub fn with_fork_version(mut self, fork: ForkName, version: Version) -> Self {
        match fork {
            ForkName::Phase0 => self.genesis_fork_version = version,
            ForkName::Altair => self.altair_fork_version = version,
            ForkName::Bellatrix => self.bellatrix_fork_version = version,
            ForkName::Capella => self.capella_fork_version = version,
            ForkName::Deneb => self.deneb_fork_version = version,
            ForkName::Electra => self.electra_fork_version = version,
            ForkName::Fulu => self.fulu_fork_version = version,
            ForkName::Gloas => self.gloas_fork_version = version,
            ForkName::Heze => self.heze_fork_version = HezeForkVersion(version),
            ForkName::Pq => self.izar_fork_version = IzarForkVersion(version),
            // Matches `fork_version`'s own arm: reaching this means a caller
            // dispatched on the wrong chain, which is a bug in the caller.
            ForkName::Lean => lean_fork_unreachable("Config::with_fork_version"),
        }
        self
    }

    /// The blob parameters in effect at `epoch`, as
    /// `(epoch, max_blobs_per_block)`, from fulu's [`Self::blob_schedule`].
    ///
    /// This is `get_blob_parameters`: the schedule is searched from its
    /// latest entry backward for the first one whose epoch is at or before
    /// `epoch`; if none matches (the schedule is empty, as in
    /// [`Config::minimal`]'s default, or every entry is still in the future),
    /// this falls back to electra's own activation and
    /// [`Self::max_blobs_per_block_electra`], exactly as the specification's
    /// own `get_blob_parameters` falls back to `MAX_BLOBS_PER_BLOCK_ELECTRA`.
    ///
    /// The pair's *epoch* matters as much as its limit, since
    /// [`crate::beacon::fork_digest::compute_fork_digest`] hashes both: that is
    /// why this returns the pair and [`Self::max_blobs_per_block`] is the thin
    /// half of it, rather than the search being written once per caller.
    pub fn blob_parameters(&self, epoch: Epoch) -> (Epoch, u64) {
        self.blob_schedule
            .iter()
            .rev()
            .find(|entry| entry.epoch <= epoch)
            .map(|entry| (entry.epoch, entry.max_blobs_per_block))
            .unwrap_or((self.electra_fork_epoch, self.max_blobs_per_block_electra))
    }

    /// The blob count limit for a block proposed in `epoch`. See
    /// [`Self::blob_parameters`].
    ///
    /// This is fulu's helper: a deneb- or electra-only block's blob count is
    /// bounded by [`Self::max_blobs_per_block_deneb`] or
    /// [`Self::max_blobs_per_block_electra`] directly instead, matching how
    /// the specification only introduces `get_blob_parameters` at fulu.
    pub fn max_blobs_per_block(&self, epoch: Epoch) -> u64 {
        self.blob_parameters(epoch).1
    }
}

#[cfg(test)]
mod tests {
    use libssz::{SszDecode as _, SszEncode as _};

    use super::*;

    #[test]
    fn the_terminal_total_difficulties_match_the_config_files() {
        assert_eq!(
            Config::mainnet().terminal_total_difficulty,
            Uint256::from_dec_str("58750000000000000000000").unwrap(),
        );
        assert_eq!(
            Config::minimal().terminal_total_difficulty,
            Uint256::from_dec_str(
                "115792089237316195423570985008687907853269984665640564039457584007913129638912",
            )
            .unwrap(),
        );
    }

    #[test]
    fn fork_at_epoch_matches_mainnet_boundaries() {
        let config = Config::mainnet();
        // At each boundary: the epoch just before it still reports the
        // previous fork, and the boundary epoch itself already reports the
        // new one.
        let boundaries = [
            (config.altair_fork_epoch, ForkName::Phase0, ForkName::Altair),
            (
                config.bellatrix_fork_epoch,
                ForkName::Altair,
                ForkName::Bellatrix,
            ),
            (
                config.capella_fork_epoch,
                ForkName::Bellatrix,
                ForkName::Capella,
            ),
            (config.deneb_fork_epoch, ForkName::Capella, ForkName::Deneb),
            (
                config.electra_fork_epoch,
                ForkName::Deneb,
                ForkName::Electra,
            ),
            (config.fulu_fork_epoch, ForkName::Electra, ForkName::Fulu),
        ];
        for (boundary, before, at_and_after) in boundaries {
            assert_eq!(config.fork_at_epoch(boundary - 1), before);
            assert_eq!(config.fork_at_epoch(boundary), at_and_after);
        }
    }

    #[test]
    fn unscheduled_forks_are_never_returned() {
        // Minimal's stock configuration leaves every fork after phase0 at
        // FAR_FUTURE_EPOCH. Querying any epoch, including the largest
        // possible one, must still resolve to phase0 rather than treating
        // the sentinel as a legitimate (if enormous) activation epoch.
        let config = Config::minimal();
        assert_eq!(config.fork_at_epoch(0), ForkName::Phase0);
        assert_eq!(config.fork_at_epoch(Epoch::MAX), ForkName::Phase0);
    }

    #[test]
    fn with_fork_epoch_shifts_a_single_boundary() {
        let config = Config::minimal().with_fork_epoch(ForkName::Altair, 10);
        assert_eq!(config.fork_at_epoch(9), ForkName::Phase0);
        assert_eq!(config.fork_at_epoch(10), ForkName::Altair);
        // Every later fork is still unscheduled, so a far-future epoch still
        // resolves to the one fork that was actually overridden.
        assert_eq!(config.fork_at_epoch(1_000_000), ForkName::Altair);
    }

    #[test]
    fn gloas_keys_are_claimed_and_parse() {
        let yaml = "GLOAS_FORK_VERSION: 0x07000000\nGLOAS_FORK_EPOCH: 12\n\
                    CHURN_LIMIT_QUOTIENT_GLOAS: 32768\nMIN_BUILDER_WITHDRAWABILITY_DELAY: 64\n\
                    PAYLOAD_DUE_BPS: 5000\nPAYLOAD_ATTESTATION_DUE_BPS: 7500\nMAX_REQUEST_PAYLOADS: 128\n";
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.gloas_fork_version, [0x07, 0, 0, 0]);
        assert_eq!(config.fork_epoch(ForkName::Gloas), 12);
        assert_eq!(config.fork_at_epoch(12), ForkName::Gloas);
        assert_eq!(config.max_request_payloads, 128);
    }

    #[test]
    fn heze_keys_are_claimed_and_parse() {
        let yaml = "GLOAS_FORK_EPOCH: 0\nHEZE_FORK_VERSION: 0x08000000\nHEZE_FORK_EPOCH: 1\n";
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.heze_fork_version, HezeForkVersion([0x08, 0, 0, 0]));
        assert_eq!(config.fork_version(ForkName::Heze), [0x08, 0, 0, 0]);
        assert_eq!(config.fork_epoch(ForkName::Heze), 1);
        assert_eq!(config.fork_at_epoch(0), ForkName::Gloas);
        assert_eq!(config.fork_at_epoch(1), ForkName::Heze);
    }

    #[test]
    fn heze_is_unscheduled_by_default() {
        for config in [Config::mainnet(), Config::minimal()] {
            assert_eq!(
                config.fork_epoch(ForkName::Heze),
                constants::FAR_FUTURE_EPOCH
            );
            assert_ne!(config.fork_at_epoch(Epoch::MAX - 1), ForkName::Heze);
        }
        assert_eq!(
            Config::mainnet().fork_version(ForkName::Heze),
            [0x08, 0, 0, 0]
        );
        assert_eq!(
            Config::minimal().fork_version(ForkName::Heze),
            [0x08, 0, 0, 1]
        );
    }

    /// Heze's two keys were claimed after `DB_VERSION` 7, so they take no
    /// bytes in the `config` row: a directory written before them still
    /// decodes, and decodes heze as unscheduled, which is what `Config::lean`
    /// holds too (a lean resume never fills a missing row).
    #[test]
    fn the_config_row_leaves_the_heze_schedule_to_its_own_rows() {
        let scheduled = Config::mainnet()
            .with_fork_epoch(ForkName::Heze, 7)
            .with_fork_version(ForkName::Heze, [0x90, 0, 0, 0]);
        assert_eq!(scheduled.to_ssz(), Config::mainnet().to_ssz());

        let decoded = Config::from_ssz_bytes(&scheduled.to_ssz()).expect("decodes");
        assert_eq!(decoded.heze_fork_epoch, HezeForkEpoch::default());
        assert_eq!(decoded.heze_fork_version, HezeForkVersion::default());
        assert_eq!(
            decoded.fork_epoch(ForkName::Heze),
            constants::FAR_FUTURE_EPOCH
        );
        let lean = Config::lean(0, 4_000);
        assert_eq!(lean.heze_fork_epoch, HezeForkEpoch::default());
        assert_eq!(lean.heze_fork_version, HezeForkVersion::default());

        assert_eq!(HezeForkEpoch::default().to_ssz(), Vec::<u8>::new());
        assert_eq!(HezeForkVersion::default().to_ssz(), Vec::<u8>::new());
        assert!(HezeForkEpoch::from_ssz_bytes(&[0]).is_err());
        assert!(HezeForkVersion::from_ssz_bytes(&[0]).is_err());
    }

    #[test]
    fn the_heze_schedule_rows_round_trip() {
        let epoch = HezeForkEpoch(1);
        assert_eq!(epoch.to_row_ssz(), 1u64.to_le_bytes());
        assert_eq!(HezeForkEpoch::from_row_ssz(&epoch.to_row_ssz()), Ok(epoch));
        assert!(HezeForkEpoch::from_row_ssz(&[0]).is_err());

        let version = HezeForkVersion([0x08, 0, 0, 1]);
        assert_eq!(version.to_row_ssz(), [0x08, 0, 0, 1]);
        assert_eq!(
            HezeForkVersion::from_row_ssz(&version.to_row_ssz()),
            Ok(version)
        );
        assert!(HezeForkVersion::from_row_ssz(&[0]).is_err());
    }

    /// As every other fork's keys are written: the version as `0x` hex, the
    /// epoch quoted.
    #[test]
    fn the_heze_schedule_serializes_like_every_other_forks() {
        let config = Config::mainnet().with_fork_epoch(ForkName::Heze, 1);
        let json = serde_json::to_value(&config).expect("serializes");
        assert_eq!(json["HEZE_FORK_VERSION"], serde_json::json!("0x08000000"));
        assert_eq!(json["HEZE_FORK_EPOCH"], serde_json::json!("1"));
        assert_eq!(json["GLOAS_FORK_VERSION"], serde_json::json!("0x07000000"));
        assert_eq!(format!("{:?}", HezeForkEpoch(1)), "1");
    }

    /// The Izar section of `configs/mainnet.yaml` at consensus-specs #6044
    /// (`448a5e30`), key for key as the file writes it. `configs/minimal.yaml`
    /// differs in the fork version and, since v1.7.4, the attesting set sizes.
    const IZAR_MAINNET_YAML: &str = "\
IZAR_FORK_VERSION: 0x09000000
IZAR_FORK_EPOCH: 18446744073709551615
UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 16384
CORE_SIZE: 7168
ORBIT_SIZE: 1024
ATTESTATION_SUBNET_COUNT_IZAR: 1
SUBNETS_PER_NODE_IZAR: 1
";

    #[test]
    fn izar_keys_are_claimed_and_parse() {
        let parsed: Config = serde_yaml_ng::from_str(IZAR_MAINNET_YAML).unwrap();
        let mainnet = Config::mainnet();
        assert_eq!(parsed.izar_fork_version, mainnet.izar_fork_version);
        assert_eq!(parsed.izar_fork_epoch, mainnet.izar_fork_epoch);
        assert_eq!(
            parsed.unregistered_validator_withdrawability_delay,
            UnregisteredValidatorWithdrawabilityDelay(16_384)
        );
        assert_eq!(parsed.core_size, CoreSize(7_168));
        assert_eq!(parsed.orbit_size, OrbitSize(1_024));
        // A file that names no cycle keeps the released specification's core.
        assert!(!parsed.core_size_cycles());
        assert_eq!(parsed.compute_core_size(9), Some(7_168));
        assert_eq!(
            parsed.attestation_subnet_count_izar,
            AttestationSubnetCountIzar(1)
        );
        assert_eq!(parsed.subnets_per_node_izar, SubnetsPerNodeIzar(1));

        let minimal_yaml = IZAR_MAINNET_YAML
            .replace("0x09000000", "0x09000001")
            .replace("7168", "224")
            .replace("1024", "32");
        let parsed: Config = serde_yaml_ng::from_str(&minimal_yaml).unwrap();
        assert_eq!(
            parsed.izar_fork_version,
            Config::minimal().izar_fork_version
        );
        assert_eq!(parsed.core_size, Config::minimal().core_size);
        assert_eq!(parsed.orbit_size, Config::minimal().orbit_size);
        for key in [
            "unregistered_validator_withdrawability_delay",
            "attestation_subnet_count_izar",
            "subnets_per_node_izar",
        ] {
            let mainnet = serde_json::to_value(Config::mainnet()).unwrap();
            let minimal = serde_json::to_value(Config::minimal()).unwrap();
            let key = key.to_uppercase();
            assert_eq!(mainnet[&key], minimal[&key], "{key}");
        }

        // A file from before Izar's keys: `PQ_*` stands in for them.
        let scheduled = "GLOAS_FORK_EPOCH: 0\nHEZE_FORK_EPOCH: 1\nPQ_FORK_EPOCH: 2\n";
        let (config, set_aside) = settled(scheduled);
        assert_eq!(set_aside, None);
        assert_eq!(config.fork_epoch(ForkName::Pq), 2);
        // No version named: Izar's default, which Prysm and Lodestar share.
        assert_eq!(config.fork_version(ForkName::Pq), [0x09, 0, 0, 0]);
        assert_eq!(config.fork_at_epoch(1), ForkName::Heze);
        assert_eq!(config.fork_at_epoch(2), ForkName::Pq);
        assert_eq!(config.fork_at_epoch(Epoch::MAX - 1), ForkName::Pq);
    }

    #[test]
    fn izar_is_unscheduled_by_default() {
        for config in [Config::mainnet(), Config::minimal(), Config::lean(0, 4_000)] {
            assert_eq!(config.fork_epoch(ForkName::Pq), constants::FAR_FUTURE_EPOCH);
            assert_ne!(config.fork_at_epoch(Epoch::MAX - 1), ForkName::Pq);
        }
        // The specification's versions, Prysm's and Lodestar's defaults too.
        assert_eq!(
            Config::mainnet().fork_version(ForkName::Pq),
            [0x09, 0, 0, 0]
        );
        assert_eq!(
            Config::minimal().fork_version(ForkName::Pq),
            [0x09, 0, 0, 1]
        );
        let config = Config::minimal()
            .with_fork_epoch(ForkName::Pq, 3)
            .with_fork_version(ForkName::Pq, [0xa0, 0, 0, 9]);
        assert_eq!(config.izar_fork_epoch, IzarForkEpoch(3));
        assert_eq!(config.pq_fork_epoch, PqForkEpoch(3));
        assert_eq!(config.izar_fork_version, IzarForkVersion([0xa0, 0, 0, 9]));
        // The older name is left as it was: nothing reads it.
        assert_eq!(config.pq_fork_version, Config::minimal().pq_fork_version);
    }

    /// `yaml` parsed and its PQ fork keys settled from the keys it names, as
    /// a network's `config.yaml` is.
    fn settled(yaml: &str) -> (Config, Option<(Epoch, Epoch)>) {
        let mut config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let document: serde_yaml_ng::Mapping = serde_yaml_ng::from_str(yaml).unwrap();
        let set_aside = config.settle_pq_fork_keys(|key| document.contains_key(key));
        (config, set_aside)
    }

    /// Izar's schedule keys: parsed, stored in rows of their own, and served
    /// under the file's names.
    #[test]
    fn izars_schedule_keys_round_trip() {
        let yaml = "IZAR_FORK_VERSION: 0x09000000\nIZAR_FORK_EPOCH: 18446744073709551615\n";
        let parsed: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(
            parsed.izar_fork_version,
            Config::mainnet().izar_fork_version
        );
        assert_eq!(parsed.izar_fork_epoch, IzarForkEpoch::default());
        assert_eq!(
            Config::minimal().izar_fork_version,
            IzarForkVersion([0x09, 0x00, 0x00, 0x01])
        );

        let scheduled = "IZAR_FORK_VERSION: 0x09000042\nIZAR_FORK_EPOCH: 5\nPQ_FORK_EPOCH: 5\n";
        let (config, set_aside) = settled(scheduled);
        assert_eq!(set_aside, None);
        assert_eq!(config.fork_version(ForkName::Pq), [0x09, 0, 0, 0x42]);
        assert_eq!(config.fork_at_epoch(4), ForkName::Phase0);
        assert_eq!(config.fork_at_epoch(5), ForkName::Pq);

        let json = serde_json::to_value(&config).unwrap();
        assert_eq!(json["IZAR_FORK_VERSION"], serde_json::json!("0x09000042"));
        assert_eq!(json["IZAR_FORK_EPOCH"], serde_json::json!("5"));

        let epoch = IzarForkEpoch(5);
        assert_eq!(IzarForkEpoch::from_row_ssz(&epoch.to_row_ssz()), Ok(epoch));
        // Zero bytes in the `config` row, like the PQ keys.
        let without: Config = serde_yaml_ng::from_str("PQ_FORK_EPOCH: 5\n").unwrap();
        assert_eq!(config.to_ssz(), without.to_ssz());
    }

    /// The PQ fork's keys, settled as orb-devnet-1's peers read them:
    /// `IZAR_FORK_*` first, each absent one falling back to its `PQ_FORK_*`
    /// twin. orb-devnet-1's config names both pairs, at one epoch and with
    /// different versions, and the fork is Izar's version.
    #[test]
    fn the_pq_fork_is_izars_version_and_epoch() {
        let izar = [0xa0, 0x00, 0x00, 0x38];
        let shared = "HEZE_FORK_VERSION: 0x90000038\nHEZE_FORK_EPOCH: 1\n\
                      IZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: 5\n\
                      PQ_FORK_VERSION: 0xef000038\nPQ_FORK_EPOCH: 5\n";
        let izar_only = "HEZE_FORK_VERSION: 0x90000038\nHEZE_FORK_EPOCH: 1\n\
                         IZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: 5\n";
        // Before Izar's keys: the older pair alone.
        let pq_only = "HEZE_FORK_VERSION: 0x90000038\nHEZE_FORK_EPOCH: 1\n\
                       PQ_FORK_VERSION: 0xa0000038\nPQ_FORK_EPOCH: 5\n";
        for (name, yaml) in [
            ("shared", shared),
            ("izar only", izar_only),
            ("pq only", pq_only),
        ] {
            let (config, set_aside) = settled(yaml);
            assert_eq!(set_aside, None, "{name}");
            assert_eq!(config.fork_version(ForkName::Pq), izar, "{name}");
            assert_eq!(config.fork_epoch(ForkName::Pq), 5, "{name}");
            assert_eq!(config.pq_fork_epoch, PqForkEpoch(5), "{name}");
            assert_eq!(config.fork_at_epoch(4), ForkName::Heze, "{name}");
            assert_eq!(config.fork_at_epoch(5), ForkName::Pq, "{name}");
        }

        // Key by key: Izar's epoch with only PQ's version.
        let mixed = "IZAR_FORK_EPOCH: 5\nPQ_FORK_VERSION: 0xa0000038\n";
        let (config, _) = settled(mixed);
        assert_eq!(config.fork_version(ForkName::Pq), izar);
        assert_eq!(config.fork_epoch(ForkName::Pq), 5);

        // Two epochs: Izar's is taken, and PQ's is reported set aside.
        let (config, set_aside) = settled("IZAR_FORK_EPOCH: 4\nPQ_FORK_EPOCH: 5\n");
        assert_eq!(set_aside, Some((4, 5)));
        assert_eq!(config.fork_epoch(ForkName::Pq), 4);
        assert_eq!(config.pq_fork_epoch, PqForkEpoch(4));

        // Neither: unscheduled.
        let (config, set_aside) = settled("HEZE_FORK_EPOCH: 1\n");
        assert_eq!(set_aside, None);
        assert_eq!(config.fork_epoch(ForkName::Pq), constants::FAR_FUTURE_EPOCH);

        let config = Config::minimal().with_fork_epoch(ForkName::Pq, 5);
        assert_eq!(config.izar_fork_epoch, IzarForkEpoch(5));
        assert_eq!(config.pq_fork_epoch, PqForkEpoch(5));
    }

    /// The PQ keys were claimed after `DB_VERSION` 7 too: zero bytes in the
    /// `config` row, each decoded as the default `Config::lean` holds.
    #[test]
    fn the_config_row_leaves_the_pq_keys_to_their_own_rows() {
        let mut changed = Config::mainnet()
            .with_fork_epoch(ForkName::Pq, 7)
            .with_fork_version(ForkName::Pq, [0x90, 0, 0, 0]);
        changed.unregistered_validator_withdrawability_delay =
            UnregisteredValidatorWithdrawabilityDelay(1);
        changed.core_size = CoreSize(2);
        changed.core_size_max = CoreSizeMax(6);
        changed.core_size_cycle_epochs = CoreSizeCycleEpochs(7);
        changed.core_size_hold_epochs = CoreSizeHoldEpochs(8);
        changed.orbit_size = OrbitSize(3);
        changed.activation_churn_limit_quotient_izar = ActivationChurnLimitQuotientIzar(9);
        changed.core_entry_churn_limit_quotient = CoreEntryChurnLimitQuotient(10);
        changed.attestation_subnet_count_izar = AttestationSubnetCountIzar(4);
        changed.subnets_per_node_izar = SubnetsPerNodeIzar(5);
        assert_eq!(changed.to_ssz(), Config::mainnet().to_ssz());

        let decoded = Config::from_ssz_bytes(&changed.to_ssz()).expect("decodes");
        let lean = Config::lean(0, 4_000);
        for config in [&decoded, &lean] {
            assert_eq!(config.pq_fork_epoch, PqForkEpoch::default());
            assert_eq!(config.pq_fork_version, PqForkVersion::default());
            assert_eq!(
                config.unregistered_validator_withdrawability_delay,
                UnregisteredValidatorWithdrawabilityDelay::default()
            );
            assert_eq!(config.core_size, CoreSize::default());
            assert_eq!(config.core_size_max, CoreSizeMax::default());
            assert_eq!(
                config.core_size_cycle_epochs,
                CoreSizeCycleEpochs::default()
            );
            assert_eq!(config.core_size_hold_epochs, CoreSizeHoldEpochs::default());
            assert_eq!(config.orbit_size, OrbitSize::default());
            assert_eq!(
                config.activation_churn_limit_quotient_izar,
                ActivationChurnLimitQuotientIzar::default()
            );
            assert_eq!(
                config.core_entry_churn_limit_quotient,
                CoreEntryChurnLimitQuotient::default()
            );
            assert_eq!(
                config.attestation_subnet_count_izar,
                AttestationSubnetCountIzar::default()
            );
            assert_eq!(config.subnets_per_node_izar, SubnetsPerNodeIzar::default());
        }
        // The defaults are the mainnet file's values.
        let mainnet = Config::mainnet();
        assert_eq!(mainnet.pq_fork_version, PqForkVersion::default());
        assert_eq!(mainnet.core_size, CoreSize::default());
        assert_eq!(mainnet.orbit_size, OrbitSize::default());
        assert!(PqForkEpoch::from_ssz_bytes(&[0]).is_err());
        assert!(CoreSize::from_ssz_bytes(&[0]).is_err());
    }

    /// The Izar section of `configs/mainnet.yaml` on consensus-specs
    /// `orbit-measurements-v1.7.5` (`3da78e0f`): 160 to 640 attesters a slot,
    /// the orbit's 32 included, in steps of 32, two epochs at each.
    #[test]
    fn the_measurements_config_cycles_the_core_size() {
        let config: Config = serde_yaml_ng::from_str(
            "CORE_SIZE: 4096\nCORE_SIZE_MAX: 19456\nCORE_SIZE_CYCLE_EPOCHS: 16\n\
             CORE_SIZE_HOLD_EPOCHS: 2\nORBIT_SIZE: 1024\n",
        )
        .unwrap();
        assert!(config.core_size_cycles());
        assert_eq!(config.peak_core_size(), 19_456);
        // The sizes are per slot, so they read the active preset's epoch.
        let slots = slots_per_epoch();
        let span = (19_456 - 4_096) / slots;
        for epoch in 0..70 {
            let expected = 4_096 + span * (epoch / 2 % 16) / 15 * slots;
            assert_eq!(config.compute_core_size(epoch), Some(expected), "{epoch}");
        }
        if slots == 32 {
            let per_slot = |epoch| (config.compute_core_size(epoch).unwrap() + 1_024) / 32;
            let steps: Vec<u64> = (0..33).map(per_slot).collect();
            let mut expected: Vec<u64> = (160..=640)
                .step_by(32)
                .flat_map(|size| [size, size])
                .collect();
            expected.push(160);
            assert_eq!(steps, expected);
        }

        let with = |core, peak, cycle| {
            let mut config = config.clone();
            config.core_size = CoreSize(core);
            config.core_size_max = CoreSizeMax(peak);
            config.core_size_cycle_epochs = CoreSizeCycleEpochs(cycle);
            config
        };
        // What the specification asserts against.
        assert_eq!(with(4_096, 19_456, 0).compute_core_size(0), None);
        assert_eq!(with(4_096, 4_064, 16).compute_core_size(0), None);
        assert_eq!(with(4_097, 19_456, 16).compute_core_size(0), None);
        assert_eq!(with(4_096, 19_457, 16).compute_core_size(0), None);
        let mut no_hold = config.clone();
        no_hold.core_size_hold_epochs = CoreSizeHoldEpochs(0);
        assert_eq!(no_hold.compute_core_size(0), None);
        // A fixed core asserts nothing of the peak, and its peak is itself.
        let fixed = with(4_097, 0, 1);
        assert_eq!(fixed.compute_core_size(3), Some(4_097));
        assert_eq!(fixed.peak_core_size(), 4_097);
    }

    #[test]
    fn the_pq_rows_round_trip_and_serialize_like_every_other_key() {
        let epoch = PqForkEpoch(9);
        assert_eq!(epoch.to_row_ssz(), 9u64.to_le_bytes());
        assert_eq!(PqForkEpoch::from_row_ssz(&epoch.to_row_ssz()), Ok(epoch));
        assert!(PqForkEpoch::from_row_ssz(&[0]).is_err());
        let version = PqForkVersion([0xef, 0, 0, 1]);
        assert_eq!(version.to_row_ssz(), [0xef, 0, 0, 1]);
        assert_eq!(
            PqForkVersion::from_row_ssz(&version.to_row_ssz()),
            Ok(version)
        );
        let core = CoreSize(7_168);
        assert_eq!(CoreSize::from_row_ssz(&core.to_row_ssz()), Ok(core));

        let config = Config::mainnet().with_fork_epoch(ForkName::Pq, 1);
        let json = serde_json::to_value(&config).expect("serializes");
        assert_eq!(json["PQ_FORK_VERSION"], serde_json::json!("0xef000000"));
        assert_eq!(json["PQ_FORK_EPOCH"], serde_json::json!("1"));
        assert_eq!(
            json["UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY"],
            serde_json::json!("2048")
        );
        assert_eq!(json["CORE_SIZE"], serde_json::json!("5120"));
        assert_eq!(json["CORE_SIZE_MAX"], serde_json::json!("5120"));
        assert_eq!(json["CORE_SIZE_CYCLE_EPOCHS"], serde_json::json!("1"));
        assert_eq!(json["CORE_SIZE_HOLD_EPOCHS"], serde_json::json!("2"));
        assert_eq!(json["ORBIT_SIZE"], serde_json::json!("1024"));
        assert_eq!(
            json["ACTIVATION_CHURN_LIMIT_QUOTIENT_IZAR"],
            serde_json::json!("2048")
        );
        assert_eq!(
            json["CORE_ENTRY_CHURN_LIMIT_QUOTIENT"],
            serde_json::json!("32768")
        );
        assert_eq!(
            json["ATTESTATION_SUBNET_COUNT_IZAR"],
            serde_json::json!("1")
        );
        assert_eq!(json["SUBNETS_PER_NODE_IZAR"], serde_json::json!("1"));
        assert_eq!(format!("{:?}", CoreSize(7)), "7");
    }

    #[test]
    fn max_blobs_per_block_selects_the_active_schedule_entry() {
        let config = Config::mainnet();
        let first = config.blob_schedule[0];
        let second = config.blob_schedule[1];

        assert_eq!(
            config.max_blobs_per_block(first.epoch - 1),
            config.max_blobs_per_block_electra
        );
        assert_eq!(
            config.max_blobs_per_block(first.epoch),
            first.max_blobs_per_block
        );
        assert_eq!(
            config.max_blobs_per_block(second.epoch - 1),
            first.max_blobs_per_block
        );
        assert_eq!(
            config.max_blobs_per_block(second.epoch),
            second.max_blobs_per_block
        );
        assert_eq!(
            config.max_blobs_per_block(second.epoch + 1_000),
            second.max_blobs_per_block
        );
    }

    #[test]
    fn minimal_has_no_blob_schedule_and_falls_back_to_electra() {
        let config = Config::minimal();
        assert!(config.blob_schedule.is_empty());
        assert_eq!(
            config.max_blobs_per_block(0),
            config.max_blobs_per_block_electra
        );
    }

    /// Mainnet as `Metadata["config"]`'s encoding carries it: everything but
    /// the gas limit schedule, which is stored in a row of its own.
    fn mainnet_as_its_config_row() -> Config {
        Config {
            gas_limit_schedule: GasLimitSchedule::default(),
            attester_slashings_disabled_epoch: AttesterSlashingsDisabledEpoch::default(),
            ..Config::mainnet()
        }
    }

    #[test]
    fn a_config_round_trips_through_ssz() {
        let config = mainnet_as_its_config_row();
        let bytes = config.to_ssz();
        assert_eq!(
            Config::from_ssz_bytes(&bytes).expect("valid config"),
            config
        );
        // Mainnet's own schedule is what the encoding leaves out.
        assert_eq!(bytes, Config::mainnet().to_ssz());
    }

    #[test]
    fn a_lean_config_carries_its_time_grid_and_nothing_else_meaningful() {
        let config = Config::lean(1_770_407_233, 4_000);
        assert_eq!(config.genesis_time, 1_770_407_233);
        assert_eq!(config.slot_duration_ms, 4_000);
        assert_eq!(config.seconds_per_slot, 4);

        // Every fork epoch is FAR_FUTURE_EPOCH: a lean chain has no beacon
        // fork schedule, and a placeholder that reads as "scheduled at epoch
        // 0" would make a beacon-shaped gate fire on a lean chain.
        assert_eq!(config.altair_fork_epoch, constants::FAR_FUTURE_EPOCH);
        assert_eq!(config.fulu_fork_epoch, constants::FAR_FUTURE_EPOCH);
    }

    #[test]
    fn a_lean_config_round_trips_through_ssz() {
        let config = Config::lean(7, 4_000);
        let bytes = config.to_ssz();
        assert_eq!(
            Config::from_ssz_bytes(&bytes).expect("valid config"),
            config
        );
    }

    /// A genesis time whose milliseconds do not fit reads as the latest time
    /// there is, never as one wrapped back near zero.
    #[test]
    fn genesis_time_ms_saturates_past_the_millisecond_range() {
        let genesis_time_ms = |genesis_time| {
            let config = Config {
                genesis_time,
                ..Config::mainnet()
            };
            config.genesis_time_ms()
        };
        let largest = u64::MAX / 1_000;
        assert_eq!(genesis_time_ms(largest), largest * 1_000);
        assert_eq!(genesis_time_ms(largest + 1), u64::MAX);
        assert_eq!(genesis_time_ms(u64::MAX), u64::MAX);
    }

    #[test]
    fn genesis_time_is_not_min_genesis_time() {
        // Different quantities, and mainnet is the case that proves it:
        // min_genesis_time is the earliest the deposit-driven rules permit,
        // 23 seconds before the chain actually started. Reusing it for the
        // clock would put every slot boundary 23 seconds off.
        let config = Config::mainnet();
        assert_eq!(config.min_genesis_time, 1_606_824_000);
        assert_eq!(config.genesis_time, 1_606_824_023);
        assert_ne!(config.genesis_time, config.min_genesis_time);
    }

    #[test]
    fn mainnets_own_config_file_parses_to_the_built_in_config() {
        // The fork schedule, slot timing and churn values in eth-clients'
        // published file must be exactly what `Config::mainnet` hardcodes. If
        // they ever diverge, one of the two is wrong.
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).expect("mainnet config.yaml parses");
        let built_in = Config::mainnet();

        assert_eq!(parsed.genesis_fork_version, built_in.genesis_fork_version);
        assert_eq!(parsed.altair_fork_epoch, built_in.altair_fork_epoch);
        assert_eq!(parsed.electra_fork_epoch, built_in.electra_fork_epoch);
        assert_eq!(parsed.fulu_fork_epoch, built_in.fulu_fork_epoch);
        assert_eq!(parsed.seconds_per_slot, built_in.seconds_per_slot);
        assert_eq!(parsed.churn_limit_quotient, built_in.churn_limit_quotient);
        assert_eq!(parsed.ejection_balance, built_in.ejection_balance);

        // Every equality above holds for an empty document too, since
        // `Config`'s serde default is `Config::mainnet()` itself: this is a
        // drift check between our hardcoded values and eth-clients', not
        // proof the file is read at all. Prove that separately by editing one
        // line the file carries and checking the parsed value follows the
        // edit rather than staying at the default.
        let perturbed_text = text.replacen(
            "CHURN_LIMIT_QUOTIENT: 65536",
            "CHURN_LIMIT_QUOTIENT: 12345",
            1,
        );
        assert_ne!(
            perturbed_text, text,
            "fixture no longer carries CHURN_LIMIT_QUOTIENT in the expected form"
        );
        let perturbed: Config = serde_yaml_ng::from_str(&perturbed_text).unwrap();
        assert_eq!(perturbed.churn_limit_quotient, 12_345);
    }

    #[test]
    fn genesis_time_does_not_come_from_the_config_file() {
        // Whatever serde does for a skipped field under a container-level
        // default, the one thing that must hold is that the file's own
        // MIN_GENESIS_TIME never becomes genesis_time: mainnet's differ by 23
        // seconds, and using the wrong one moves every slot boundary. A later
        // task fills this from the genesis state.
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).unwrap();
        assert_ne!(
            parsed.genesis_time, 1_606_824_000,
            "MIN_GENESIS_TIME leaked in"
        );

        // The assertion above holds for an empty document too: `genesis_time`
        // is `#[serde(skip)]` and always takes the container default,
        // regardless of what the file says. Prove this document is actually
        // being parsed by perturbing MIN_GENESIS_TIME and checking it lands
        // in `min_genesis_time` while `genesis_time` -- unreachable from any
        // config key -- stays exactly where it started.
        let perturbed_text = text.replacen(
            "MIN_GENESIS_TIME: 1606824000",
            "MIN_GENESIS_TIME: 999999999",
            1,
        );
        assert_ne!(
            perturbed_text, text,
            "fixture no longer carries MIN_GENESIS_TIME in the expected form"
        );
        let perturbed: Config = serde_yaml_ng::from_str(&perturbed_text).unwrap();
        assert_eq!(perturbed.min_genesis_time, 999_999_999);
        assert_eq!(perturbed.genesis_time, parsed.genesis_time);
    }

    #[test]
    fn the_networking_and_deposit_keys_come_from_the_file() {
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).unwrap();

        assert_eq!(parsed.attestation_subnet_count, 64);
        assert_eq!(parsed.subnets_per_node, 2);
        assert_eq!(parsed.max_payload_size, 10_485_760);
        assert_eq!(parsed.max_request_blocks, 1_024);
        assert_eq!(parsed.max_request_blocks_deneb, 128);
        assert_eq!(parsed.maximum_gossip_clock_disparity, 500);
        assert_eq!(parsed.message_domain_valid_snappy, [0x01, 0x00, 0x00, 0x00]);
        assert_eq!(
            parsed.message_domain_invalid_snappy,
            [0x00, 0x00, 0x00, 0x00]
        );
        assert_eq!(parsed.deposit_chain_id, 1);
        assert_eq!(parsed.deposit_network_id, 1);
        assert_eq!(
            parsed.deposit_contract_address,
            hex::decode("00000000219ab540356cBB839Cbe05303d7705Fa")
                .unwrap()
                .as_slice()
        );
        assert_eq!(parsed.custody_requirement, 4);
        assert_eq!(parsed.number_of_custody_groups, 128);
        assert_eq!(parsed.samples_per_slot, 8);
        assert_eq!(parsed.validator_custody_requirement, 8);
        assert_eq!(parsed.balance_per_additional_custody_group, 32_000_000_000);

        // Every equality above holds for an empty document too, since each of
        // these fields' serde default is mainnet's own value, which is
        // exactly what the file carries. Prove the file is actually driving
        // the parse: perturb one field from each group above (networking,
        // deposit contract, custody) and check the parsed value follows the
        // file rather than the default.
        let networking_text = text.replacen(
            "ATTESTATION_SUBNET_COUNT: 64",
            "ATTESTATION_SUBNET_COUNT: 32",
            1,
        );
        assert_ne!(
            networking_text, text,
            "fixture no longer carries ATTESTATION_SUBNET_COUNT in the expected form"
        );
        let networking: Config = serde_yaml_ng::from_str(&networking_text).unwrap();
        assert_eq!(networking.attestation_subnet_count, 32);

        let deposit_text = text.replacen("DEPOSIT_CHAIN_ID: 1", "DEPOSIT_CHAIN_ID: 7", 1);
        assert_ne!(
            deposit_text, text,
            "fixture no longer carries DEPOSIT_CHAIN_ID in the expected form"
        );
        let deposit: Config = serde_yaml_ng::from_str(&deposit_text).unwrap();
        assert_eq!(deposit.deposit_chain_id, 7);

        let custody_text = text.replacen("CUSTODY_REQUIREMENT: 4", "CUSTODY_REQUIREMENT: 6", 1);
        assert_ne!(
            custody_text, text,
            "fixture no longer carries CUSTODY_REQUIREMENT in the expected form"
        );
        let custody: Config = serde_yaml_ng::from_str(&custody_text).unwrap();
        assert_eq!(custody.custody_requirement, 6);
    }

    #[test]
    fn a_key_absent_from_the_file_falls_back_to_mainnet() {
        // mainnet's own config.yaml carries no MAX_REQUEST_PAYLOADS. The default
        // has to fill it rather than the parse failing.
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).unwrap();
        assert_eq!(
            parsed.max_request_payloads,
            Config::mainnet().max_request_payloads
        );

        // The assertion above holds for an empty document too: there is
        // nothing in the fixture for MAX_REQUEST_PAYLOADS to differ from.
        // Prove this document is actually parsed, not silently treated as
        // empty, by perturbing an unrelated key and checking it takes effect
        // alongside the still-absent one's default.
        let perturbed_text = text.replacen("SUBNETS_PER_NODE: 2", "SUBNETS_PER_NODE: 5", 1);
        assert_ne!(
            perturbed_text, text,
            "fixture no longer carries SUBNETS_PER_NODE in the expected form"
        );
        let perturbed: Config = serde_yaml_ng::from_str(&perturbed_text).unwrap();
        assert_eq!(perturbed.subnets_per_node, 5);
        assert_eq!(
            perturbed.max_request_payloads,
            Config::mainnet().max_request_payloads,
            "MAX_REQUEST_PAYLOADS is still absent; it must keep defaulting"
        );
    }

    #[test]
    fn the_names_come_from_the_file_and_default_to_empty() {
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).unwrap();
        assert_eq!(parsed.preset_base.as_str(), "mainnet");
        assert_eq!(parsed.config_name.as_str(), "mainnet");

        // Not mainnet's values, which every other absent key falls back to:
        // an absent PRESET_BASE has to fail the startup preset check rather
        // than pass it by default.
        let bare: Config = serde_yaml_ng::from_str("SECONDS_PER_SLOT: 12").unwrap();
        assert_eq!(bare.preset_base, ConfigName::default());
        assert_eq!(bare.config_name, ConfigName::default());
    }

    #[test]
    fn a_config_name_is_bounded_and_round_trips() {
        let longest = "n".repeat(MAX_CONFIG_NAME_LENGTH);
        let name = ConfigName::try_from(longest.as_str()).unwrap();
        assert_eq!(name.as_str(), longest);
        assert_eq!(ConfigName::from_ssz_bytes(&name.to_ssz()).unwrap(), name);
        assert_eq!(
            serde_json::to_value(&name).unwrap(),
            serde_json::Value::String(longest.clone())
        );

        let too_long = format!("{longest}n");
        assert_eq!(
            ConfigName::try_from(too_long.as_str()),
            Err(ConfigNameTooLong {
                length: MAX_CONFIG_NAME_LENGTH + 1
            })
        );
        let yaml = format!("CONFIG_NAME: {too_long}");
        let err = serde_yaml_ng::from_str::<Config>(&yaml).unwrap_err();
        assert!(err.to_string().contains("config name"), "got {err}");
    }

    /// The hand-written SSZ impls must encode exactly what the byte list they
    /// replaced did, or every `DB_VERSION` 4 directory written before them
    /// would decode into the wrong fields.
    #[test]
    fn a_config_name_encodes_as_the_byte_list_it_replaced() {
        let name = ConfigName::fixed("ethlambda-devnet");
        let list: SszList<u8, MAX_CONFIG_NAME_LENGTH> =
            b"ethlambda-devnet".to_vec().try_into().unwrap();
        assert_eq!(name.to_ssz(), list.to_ssz());
        assert_eq!(ConfigName::from_ssz_bytes(&list.to_ssz()).unwrap(), name);

        let over_long = vec![b'n'; MAX_CONFIG_NAME_LENGTH + 1];
        assert!(ConfigName::from_ssz_bytes(&over_long).is_err());

        // Only a corrupt database holds these, and the name survives as text.
        let not_utf8 = ConfigName::from_ssz_bytes(&[b'a', 0xff]).unwrap();
        assert_eq!(not_utf8.as_str(), "a\u{fffd}");
    }

    #[test]
    fn the_blob_schedule_parses_from_the_file() {
        let text = include_str!("../../../../../bin/ethlambda/assets/mainnet/config.yaml");
        let parsed: Config = serde_yaml_ng::from_str(text).unwrap();
        assert_eq!(parsed.blob_schedule, Config::mainnet().blob_schedule);

        // The equality above holds for an empty document too: `blob_schedule`'s
        // serde default is mainnet's own schedule. Perturb one entry's limit
        // and check the parsed schedule follows the file instead of staying
        // at the default.
        let perturbed_text = text.replacen("MAX_BLOBS_PER_BLOCK: 15", "MAX_BLOBS_PER_BLOCK: 99", 1);
        assert_ne!(
            perturbed_text, text,
            "fixture no longer carries the first BLOB_SCHEDULE entry in the expected form"
        );
        let perturbed: Config = serde_yaml_ng::from_str(&perturbed_text).unwrap();
        assert_eq!(perturbed.blob_schedule[0].max_blobs_per_block, 99);
        assert_ne!(perturbed.blob_schedule, Config::mainnet().blob_schedule);
    }

    #[test]
    fn the_spec_config_serializes_in_the_beacon_apis_encoding() {
        let json = serde_json::to_value(Config::mainnet()).expect("serializes");

        // Keys are SCREAMING_SNAKE_CASE, as /eth/v1/config/spec reports them.
        assert!(json.get("SECONDS_PER_SLOT").is_some(), "got keys: {json}");

        // Every integer is a quoted decimal string, not a bare number.
        assert_eq!(json["SECONDS_PER_SLOT"], "12");
        assert!(json["DEPOSIT_CHAIN_ID"].is_string());
        assert!(json["ELECTRA_FORK_EPOCH"].is_string());

        // Byte strings are 0x-prefixed hex.
        assert!(
            json["GENESIS_FORK_VERSION"]
                .as_str()
                .unwrap()
                .starts_with("0x"),
            "got {}",
            json["GENESIS_FORK_VERSION"]
        );
        assert!(
            json["DEPOSIT_CONTRACT_ADDRESS"]
                .as_str()
                .unwrap()
                .starts_with("0x"),
            "got {}",
            json["DEPOSIT_CONTRACT_ADDRESS"]
        );
        assert!(
            json["TERMINAL_BLOCK_HASH"]
                .as_str()
                .unwrap()
                .starts_with("0x"),
            "got {}",
            json["TERMINAL_BLOCK_HASH"]
        );

        // Uint256 is quoted DECIMAL in this API, not hex.
        let ttd = json["TERMINAL_TOTAL_DIFFICULTY"].as_str().expect("quoted");
        assert!(!ttd.starts_with("0x"), "got {ttd}");
        assert!(ttd.chars().all(|c| c.is_ascii_digit()), "got {ttd}");

        // genesis_time is #[serde(skip)]: it is not a config.yaml key and
        // /eth/v1/beacon/genesis is where it is reported.
        assert!(json.get("GENESIS_TIME").is_none());
    }

    fn gas_limit_entry(epoch: Epoch, gas_limit: u64) -> GasLimitScheduleEntry {
        GasLimitScheduleEntry { epoch, gas_limit }
    }

    #[test]
    fn the_gas_limit_schedule_parses_and_is_looked_up_by_epoch() {
        // Listed out of order and with bare and quoted integers, both of
        // which a `config.yaml` may carry.
        let yaml = concat!(
            "GAS_LIMIT_SCHEDULE:\n",
            "  - EPOCH: 200\n",
            "    GAS_LIMIT: 150000000\n",
            "  - EPOCH: '100'\n",
            "    GAS_LIMIT: '100000000'\n",
            "  - EPOCH: 300\n",
            "    GAS_LIMIT: 200000000\n",
        );
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        let schedule = &config.gas_limit_schedule;
        assert_eq!(
            schedule.entries(),
            [
                gas_limit_entry(100, 100_000_000),
                gas_limit_entry(200, 150_000_000),
                gas_limit_entry(300, 200_000_000),
            ],
            "held ascending by epoch"
        );

        // Before the first entry nothing is scheduled.
        assert_eq!(schedule.gas_limit_at(0), None);
        assert_eq!(schedule.gas_limit_at(99), None);
        // Each entry from its own epoch until the next one's.
        assert_eq!(schedule.gas_limit_at(100), Some(100_000_000));
        assert_eq!(schedule.gas_limit_at(199), Some(100_000_000));
        assert_eq!(schedule.gas_limit_at(200), Some(150_000_000));
        assert_eq!(schedule.gas_limit_at(299), Some(150_000_000));
        assert_eq!(schedule.gas_limit_at(300), Some(200_000_000));
        assert_eq!(schedule.gas_limit_at(Epoch::MAX), Some(200_000_000));
    }

    #[test]
    fn an_absent_or_empty_gas_limit_schedule_schedules_nothing() {
        let absent: Config = serde_yaml_ng::from_str("SECONDS_PER_SLOT: 12").unwrap();
        assert!(absent.gas_limit_schedule.is_empty());
        assert_eq!(absent.gas_limit_schedule.gas_limit_at(Epoch::MAX), None);

        let empty: Config = serde_yaml_ng::from_str("GAS_LIMIT_SCHEDULE: []").unwrap();
        assert!(empty.gas_limit_schedule.is_empty());
    }

    /// Mainnet schedules gloas and a gas limit entry at it, but a file that
    /// names neither has scheduled neither: both read as unscheduled, not as
    /// mainnet's, so a network with gloas unscheduled or later than mainnet's
    /// still passes the schedule's check.
    #[test]
    fn an_absent_gloas_schedule_is_unscheduled_not_mainnets() {
        let mainnet = Config::mainnet();
        assert_eq!(mainnet.gloas_fork_epoch, 505_600);
        assert_eq!(
            mainnet.gas_limit_schedule.entries(),
            [gas_limit_entry(505_600, 200_000_000)]
        );

        let absent: Config = serde_yaml_ng::from_str("SECONDS_PER_SLOT: 12").unwrap();
        assert_eq!(absent.gloas_fork_epoch, constants::FAR_FUTURE_EPOCH);
        assert!(absent.gas_limit_schedule.is_empty());

        let unscheduled: Config =
            serde_yaml_ng::from_str("GLOAS_FORK_EPOCH: 18446744073709551615").unwrap();
        assert!(unscheduled.gas_limit_schedule.is_empty());
        assert_eq!(
            unscheduled
                .gas_limit_schedule
                .check(unscheduled.gloas_fork_epoch),
            Ok(())
        );

        let later: Config = serde_yaml_ng::from_str("GLOAS_FORK_EPOCH: 600000").unwrap();
        assert_eq!(
            later.gas_limit_schedule.check(later.gloas_fork_epoch),
            Ok(())
        );

        let lean = Config::lean(0, 4_000);
        assert_eq!(lean.gloas_fork_epoch, constants::FAR_FUTURE_EPOCH);
        assert!(lean.gas_limit_schedule.is_empty());
    }

    #[test]
    fn the_built_in_networks_schedules_parse_from_their_files() {
        let sepolia: Config = serde_yaml_ng::from_str(include_str!(
            "../../../../../bin/ethlambda/assets/sepolia/config.yaml"
        ))
        .unwrap();
        assert_eq!(
            sepolia.gas_limit_schedule.entries(),
            [gas_limit_entry(353_024, 200_000_000)]
        );
        assert_eq!(sepolia.gas_limit_schedule.gas_limit_at(353_023), None);
        assert_eq!(
            sepolia.gas_limit_schedule.gas_limit_at(353_024),
            Some(200_000_000)
        );

        // Hoodi's schedule starts with its gloas, at epoch 143616.
        let hoodi: Config = serde_yaml_ng::from_str(include_str!(
            "../../../../../bin/ethlambda/assets/hoodi/config.yaml"
        ))
        .unwrap();
        assert_eq!(hoodi.gloas_fork_epoch, 143_616);
        assert_eq!(
            hoodi.gas_limit_schedule.entries(),
            [gas_limit_entry(143_616, 200_000_000)]
        );
        assert_eq!(hoodi.gas_limit_schedule.gas_limit_at(143_615), None);
        assert_eq!(
            hoodi.gas_limit_schedule.gas_limit_at(143_616),
            Some(200_000_000)
        );

        let plataberget: Config = serde_yaml_ng::from_str(include_str!(
            "../../../../../bin/ethlambda/assets/plataberget/config.yaml"
        ))
        .unwrap();
        assert_eq!(
            plataberget.gas_limit_schedule.entries(),
            [gas_limit_entry(1_566, 200_000_000)]
        );
        // Platåberget's gloas starts at 1536, before its schedule does.
        assert_eq!(plataberget.gas_limit_schedule.gas_limit_at(1_536), None);
        assert_eq!(
            plataberget.gas_limit_schedule.gas_limit_at(1_566),
            Some(200_000_000)
        );
    }

    #[test]
    fn a_gas_limit_schedule_breaking_the_specifications_rules_is_named() {
        let schedule = GasLimitSchedule::from(vec![gas_limit_entry(20, 1), gas_limit_entry(10, 2)]);
        assert_eq!(schedule.check(10), Ok(()));
        assert_eq!(
            schedule.check(11),
            Err(GasLimitScheduleError::BeforeGloas {
                epoch: 10,
                gloas_fork_epoch: 11
            })
        );

        let duplicate = GasLimitSchedule::from(vec![
            gas_limit_entry(10, 1),
            gas_limit_entry(20, 2),
            gas_limit_entry(10, 3),
        ]);
        assert_eq!(
            duplicate.check(0),
            Err(GasLimitScheduleError::DuplicateEpoch { epoch: 10 })
        );

        let zero = GasLimitSchedule::from(vec![gas_limit_entry(10, 1), gas_limit_entry(20, 0)]);
        assert_eq!(
            zero.check(0),
            Err(GasLimitScheduleError::ZeroGasLimit { epoch: 20 })
        );
        assert_eq!(GasLimitSchedule::default().check(Epoch::MAX), Ok(()));
    }

    /// The schedule must leave `Metadata["config"]`'s encoding alone: rows
    /// written before the field existed decode unchanged, and no `DB_VERSION`
    /// bump is needed. Decoding that row gives an empty schedule; the storage
    /// crate fills it from the schedule's own row.
    #[test]
    fn the_config_row_leaves_the_gas_limit_schedule_to_its_own_row() {
        let mut scheduled = Config::mainnet();
        scheduled.gas_limit_schedule = vec![gas_limit_entry(100, 200_000_000)].into();

        let bytes = scheduled.to_ssz();
        assert_eq!(bytes, Config::mainnet().to_ssz());
        assert_eq!(scheduled.encoded_len(), Config::mainnet().encoded_len());

        let decoded = Config::from_ssz_bytes(&bytes).expect("valid config");
        assert!(decoded.gas_limit_schedule.is_empty());
        assert_eq!(decoded, mainnet_as_its_config_row());
        // `PartialEq` still compares the field, so a resume that finds the
        // stored schedule (its row's) differing from the file's rewrites it.
        assert_ne!(decoded, scheduled);

        assert_eq!(GasLimitSchedule::default().to_ssz(), Vec::<u8>::new());
        assert!(GasLimitSchedule::from_ssz_bytes(&[0]).is_err());
    }

    /// `MIN_TRANSACTION_GAS` was added after `DB_VERSION` 7, so it too must
    /// leave `Metadata["config"]`'s encoding alone and decode from it as the
    /// specification's value, which is the one `Config::lean` carries.
    #[test]
    fn the_config_row_leaves_min_transaction_gas_to_its_own_row() {
        let mut changed = Config::mainnet();
        changed.min_transaction_gas = MinTransactionGas(21_000);

        let bytes = changed.to_ssz();
        assert_eq!(bytes, Config::mainnet().to_ssz());

        let decoded = Config::from_ssz_bytes(&bytes).expect("valid config");
        assert_eq!(decoded.min_transaction_gas, MinTransactionGas::default());
        assert_eq!(decoded, mainnet_as_its_config_row());
        assert_ne!(decoded, changed);
        assert_eq!(
            Config::lean(0, 4_000).min_transaction_gas,
            MinTransactionGas::default()
        );

        assert_eq!(MinTransactionGas::default().to_ssz(), Vec::<u8>::new());
        assert!(MinTransactionGas::from_ssz_bytes(&[0]).is_err());
    }

    #[test]
    fn the_min_transaction_gas_row_round_trips() {
        let value = MinTransactionGas(21_000);
        assert_eq!(value.to_row_ssz(), 21_000u64.to_le_bytes());
        assert_eq!(
            MinTransactionGas::from_row_ssz(&value.to_row_ssz()),
            Ok(value)
        );
        assert!(MinTransactionGas::from_row_ssz(&[0]).is_err());
    }

    /// `ATTESTER_SLASHINGS_DISABLED_EPOCH` came after `DB_VERSION` 7 too: it
    /// leaves `Metadata["config"]`'s encoding alone, decodes from it as
    /// "never", which `Config::lean` also carries, and has a row of its own.
    #[test]
    fn the_config_row_leaves_the_attester_slashings_epoch_to_its_own_row() {
        let never = AttesterSlashingsDisabledEpoch(constants::FAR_FUTURE_EPOCH);
        let changed = Config::mainnet().with_attester_slashings_disabled_epoch(7);
        let bytes = changed.to_ssz();
        assert_eq!(bytes, Config::mainnet().to_ssz());
        let decoded = Config::from_ssz_bytes(&bytes).expect("valid config");
        assert_eq!(decoded.attester_slashings_disabled_epoch, never);
        assert_eq!(
            Config::lean(0, 4_000).attester_slashings_disabled_epoch,
            never
        );
        assert!(AttesterSlashingsDisabledEpoch::from_ssz_bytes(&[0]).is_err());

        let value = changed.attester_slashings_disabled_epoch;
        assert_eq!(value.to_row_ssz(), 7u64.to_le_bytes());
        assert_eq!(
            AttesterSlashingsDisabledEpoch::from_row_ssz(&value.to_row_ssz()),
            Ok(value)
        );
        assert!(AttesterSlashingsDisabledEpoch::from_row_ssz(&[0]).is_err());
    }

    /// A network that leaves the key out never disables attester slashings
    /// (consensus-specs #6072), where every other key left out is mainnet's.
    #[test]
    fn an_absent_attester_slashings_epoch_is_never_and_a_set_one_is_read() {
        let absent: Config = serde_yaml_ng::from_str("CONFIG_NAME: devnet\n").expect("parses");
        assert_eq!(
            absent.attester_slashings_disabled_epoch.0,
            constants::FAR_FUTURE_EPOCH
        );
        let set: Config =
            serde_yaml_ng::from_str("ATTESTER_SLASHINGS_DISABLED_EPOCH: 12\n").expect("parses");
        assert_eq!(set.attester_slashings_disabled_epoch.0, 12);
        let json = serde_json::to_value(Config::mainnet()).expect("serializes");
        assert_eq!(
            json["ATTESTER_SLASHINGS_DISABLED_EPOCH"],
            serde_json::json!("501248")
        );
    }

    /// Quoted on the way out, as the Beacon API writes integers. On the way
    /// in, quoted in a node's spec (JSON), and quoted or bare in a
    /// `config.yaml`: `quoted_or_bare` reads a string, which YAML gives for a
    /// bare scalar too and JSON does not.
    #[test]
    fn min_transaction_gas_serializes_as_a_quoted_number() {
        let json = serde_json::to_value(Config::mainnet()).expect("serializes");
        assert_eq!(json["MIN_TRANSACTION_GAS"], serde_json::json!("4096"));
        let parsed: MinTransactionGas = serde_json::from_str("\"21000\"").expect("parses");
        assert_eq!(parsed, 21_000u64);
        for text in ["\"21000\"", "21000"] {
            let parsed: MinTransactionGas = serde_yaml_ng::from_str(text).expect("parses");
            assert_eq!(parsed, 21_000u64);
        }
        assert_eq!(format!("{:?}", MinTransactionGas(21_000)), "21000");
    }

    #[test]
    fn the_gas_limit_schedule_row_round_trips() {
        let schedule = GasLimitSchedule::from(vec![
            gas_limit_entry(1_566, 200_000_000),
            gas_limit_entry(1_536, 60_000_000),
        ]);
        let decoded = GasLimitSchedule::from_row_ssz(&schedule.to_row_ssz()).expect("valid row");
        assert_eq!(decoded, schedule);
        assert_eq!(decoded.gas_limit_at(1_566), Some(200_000_000));

        let empty = GasLimitSchedule::default();
        assert_eq!(
            GasLimitSchedule::from_row_ssz(&empty.to_row_ssz()),
            Ok(empty)
        );
        // One byte is not a whole 16-byte entry.
        assert!(GasLimitSchedule::from_row_ssz(&[0]).is_err());
    }

    /// The stored row holds at most `MAX_GAS_LIMIT_SCHEDULE_ENTRIES`, so
    /// `check` (a beacon node's config file) refuses a longer schedule rather
    /// than the write failing. Deserializing alone does not: a validator
    /// client reads a node's schedule and stores nothing.
    #[test]
    fn a_gas_limit_schedule_longer_than_its_row_is_refused_by_check_only() {
        let schedule = |count: usize| {
            let entries = (0..count as u64).map(|epoch| gas_limit_entry(epoch, 60_000_000));
            GasLimitSchedule::from(entries.collect::<Vec<_>>())
        };
        assert_eq!(schedule(MAX_GAS_LIMIT_SCHEDULE_ENTRIES).check(0), Ok(()));
        assert_eq!(
            schedule(MAX_GAS_LIMIT_SCHEDULE_ENTRIES + 1).check(0),
            Err(GasLimitScheduleError::TooManyEntries {
                entries: MAX_GAS_LIMIT_SCHEDULE_ENTRIES + 1
            })
        );

        let entry = |epoch| format!("  - EPOCH: {epoch}\n    GAS_LIMIT: 60000000\n");
        let over: String = (0..=MAX_GAS_LIMIT_SCHEDULE_ENTRIES).map(entry).collect();
        let parsed: Config = serde_yaml_ng::from_str(&format!("GAS_LIMIT_SCHEDULE:\n{over}"))
            .expect("deserializing takes any length");
        assert_eq!(
            parsed.gas_limit_schedule.entries().len(),
            MAX_GAS_LIMIT_SCHEDULE_ENTRIES + 1
        );
    }

    #[test]
    fn the_gas_limit_schedule_serializes_as_a_list_of_quoted_entries() {
        let mut config = Config::mainnet();
        config.gas_limit_schedule = vec![
            gas_limit_entry(100, 75_000_000),
            gas_limit_entry(42, 60_000_000),
        ]
        .into();

        let json = serde_json::to_value(&config).expect("serializes");
        assert_eq!(
            json["GAS_LIMIT_SCHEDULE"],
            serde_json::json!([
                {"EPOCH": "42", "GAS_LIMIT": "60000000"},
                {"EPOCH": "100", "GAS_LIMIT": "75000000"},
            ])
        );

        // An empty schedule is still reported, as the file may carry it.
        let json = serde_json::to_value(mainnet_as_its_config_row()).expect("serializes");
        assert_eq!(json["GAS_LIMIT_SCHEDULE"], serde_json::json!([]));
    }

    #[test]
    fn the_blob_schedule_serializes_as_a_list_of_quoted_entries() {
        let mut config = Config::mainnet();
        config.blob_schedule = SszList::try_from(vec![BlobScheduleEntry {
            epoch: 100,
            max_blobs_per_block: 9,
        }])
        .expect("within capacity");

        let json = serde_json::to_value(&config).expect("serializes");
        let entry = &json["BLOB_SCHEDULE"][0];
        assert_eq!(entry["EPOCH"], "100");
        assert_eq!(entry["MAX_BLOBS_PER_BLOCK"], "9");
    }
}
