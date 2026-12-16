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
//!   `EIP8321_FORK_VERSION`/`EIP8321_FORK_EPOCH`, and
//!   `EIP8453_FORK_VERSION`/`EIP8453_FORK_EPOCH`, decoupled consensus on top
//!   of PQ, with its `HEAD_VOTE_DUE_BPS`, `SUPPORT_CUTOFF_BPS` and
//!   `VIEW_FREEZE_BPS`), stay out for the same reason `GLOAS_*` and `HEZE_*`
//!   used to: a fork version stored here would give [`Config::fork_at_epoch`]
//!   a fork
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
//! `MIN_TRANSACTION_GAS` (gloas p2p, from v1.7.0-beta.5) is stored the same
//! way: see [`MinTransactionGas`].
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
use crate::beacon::preset::{self, Preset};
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
/// after `DB_VERSION` 10, so, like [`GasLimitSchedule`] ("Stored in a row of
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

/// Maximum entries in [`CommitteeCounts`] (`X_COMMITTEE_COUNTS`, PR-5879).
/// Every entry is a distinct positive `u64` power of two, so at most 64 can
/// ever exist.
pub const MAX_COMMITTEE_COUNTS_ENTRIES: usize = 64;

/// Epochs each stage of `X_COMMITTEE_COUNTS` holds before advancing (PR-5879).
pub const PQ_ROTATION_EPOCHS_PER_STAGE: u64 = 8;

type CommitteeCountsRow = SszList<u64, MAX_COMMITTEE_COUNTS_ENTRIES>;

/// Experimental PQ rotating committee schedule (`X_COMMITTEE_COUNTS`, PR-5879).
///
/// Preserves exact entry order (never sorted, clamped, or filtered). Empty `[]`
/// disables rotation and uses the static `X_MAX_COMMITTEE_COUNT_PER_SLOT` cap.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommitteeCounts(Vec<u64>);

impl CommitteeCounts {
    pub fn entries(&self) -> &[u64] {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Committee count per slot at `epoch` (`X_COMMITTEE_COUNTS[(epoch / 8) % len]`),
    /// or `None` when rotation is disabled (`[]`).
    pub fn count_at(&self, epoch: Epoch) -> Option<u64> {
        if self.0.is_empty() {
            return None;
        }
        let stage = ((epoch / PQ_ROTATION_EPOCHS_PER_STAGE) % self.0.len() as u64) as usize;
        Some(self.0[stage])
    }

    /// Construct and validate an ordered list of distinct positive powers of two.
    pub fn try_new(entries: Vec<u64>) -> Result<Self, PqCommitteeConfigError> {
        if entries.len() > MAX_COMMITTEE_COUNTS_ENTRIES {
            return Err(PqCommitteeConfigError::TooManyEntries(entries.len()));
        }
        let mut seen = Vec::with_capacity(entries.len());
        for &count in &entries {
            if count == 0 || !count.is_power_of_two() {
                return Err(PqCommitteeConfigError::NotPowerOfTwo(count));
            }
            if seen.contains(&count) {
                return Err(PqCommitteeConfigError::DuplicateCount(count));
            }
            seen.push(count);
        }
        Ok(Self(entries))
    }

    pub fn to_row_ssz(&self) -> Vec<u8> {
        let row = CommitteeCountsRow::try_from(self.0.clone()).expect("bounded by try_new");
        libssz::SszEncode::to_ssz(&row)
    }

    pub fn from_row_ssz(bytes: &[u8]) -> Result<Self, libssz::DecodeError> {
        let row = <CommitteeCountsRow as libssz::SszDecode>::from_ssz_bytes(bytes)?;
        Self::try_new(row.to_vec()).map_err(|_| libssz::DecodeError::InvalidByteLength {
            expected: 0,
            got: bytes.len(),
        })
    }
}

impl TryFrom<Vec<u64>> for CommitteeCounts {
    type Error = PqCommitteeConfigError;

    fn try_from(entries: Vec<u64>) -> Result<Self, Self::Error> {
        Self::try_new(entries)
    }
}

impl serde::Serialize for CommitteeCounts {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::SerializeSeq as _;
        let mut seq = serializer.serialize_seq(Some(self.0.len()))?;
        for count in &self.0 {
            seq.serialize_element(&count.to_string())?;
        }
        seq.end()
    }
}

impl<'de> serde::Deserialize<'de> for CommitteeCounts {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct SeqVisitor;

        impl<'de> serde::de::Visitor<'de> for SeqVisitor {
            type Value = CommitteeCounts;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a sequence of distinct positive power-of-two uint64 integers or decimal strings")
            }

            fn visit_seq<A: serde::de::SeqAccess<'de>>(
                self,
                mut seq: A,
            ) -> Result<Self::Value, A::Error> {
                struct ScalarOrDecimal;
                impl<'de> serde::de::Visitor<'de> for ScalarOrDecimal {
                    type Value = u64;
                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("a uint64 integer or decimal string")
                    }
                    fn visit_u64<E: serde::de::Error>(self, v: u64) -> Result<u64, E> {
                        Ok(v)
                    }
                    fn visit_i64<E: serde::de::Error>(self, v: i64) -> Result<u64, E> {
                        u64::try_from(v).map_err(|_| E::custom("negative X_COMMITTEE_COUNTS entry"))
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<u64, E> {
                        if v.is_empty()
                            || (v.len() > 1 && v.starts_with('0'))
                            || !v.bytes().all(|b| b.is_ascii_digit())
                        {
                            return Err(E::custom(format!(
                                "invalid X_COMMITTEE_COUNTS decimal string {v:?}"
                            )));
                        }
                        v.parse::<u64>().map_err(E::custom)
                    }
                }
                struct Entry(u64);
                impl<'de> serde::Deserialize<'de> for Entry {
                    fn deserialize<D2: serde::Deserializer<'de>>(d: D2) -> Result<Self, D2::Error> {
                        d.deserialize_any(ScalarOrDecimal).map(Entry)
                    }
                }

                let mut entries = Vec::new();
                while let Some(Entry(value)) = seq.next_element()? {
                    entries.push(value);
                }
                CommitteeCounts::try_new(entries).map_err(serde::de::Error::custom)
            }
        }

        deserializer.deserialize_seq(SeqVisitor)
    }
}

impl libssz::SszEncode for CommitteeCounts {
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

impl libssz::SszDecode for CommitteeCounts {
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
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub gloas_fork_epoch: Epoch,
    /// The `Fork.current_version` an EIP-8483 block signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub eip8483_fork_version: Version,
    /// The epoch EIP-8483 activates at, or [`constants::FAR_FUTURE_EPOCH`] if
    /// it is not scheduled. A consensus-specs feature fork, never scheduled
    /// on a built-in network.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub eip8483_fork_epoch: Epoch,
    /// The `Fork.current_version` a PQ block signs under.
    #[serde(with = "crate::beacon::serde_helpers::hex_array")]
    pub pq_fork_version: Version,
    /// The epoch PQ activates at, or [`constants::FAR_FUTURE_EPOCH`] if it is
    /// not scheduled. A consensus-specs feature fork, never scheduled on a
    /// built-in network.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub pq_fork_epoch: Epoch,
    /// The `Fork.current_version` a heze block or attestation signs under.
    /// Stored in a row of its own: see [`HezeForkVersion`].
    pub heze_fork_version: HezeForkVersion,
    /// The epoch heze activates at, or [`constants::FAR_FUTURE_EPOCH`] if it
    /// is not scheduled. Stored in a row of its own: see [`HezeForkEpoch`].
    pub heze_fork_epoch: HezeForkEpoch,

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
    /// PQ: epochs after the fork at which a validator that registered no PQ
    /// key before it becomes withdrawable (`upgrade_to_pq`'s
    /// `compute_validators`).
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub unregistered_validator_withdrawability_delay: Epoch,
    /// PQ: basis points of [`Self::slot_duration_ms`] by which the first
    /// aggregator of an aggregation committee stops collecting attestations
    /// and starts proving its aggregate; each later one stops
    /// [`Self::aggregator_delay_bps`] after the one before it
    /// (`get_aggregation_cutoff_ms`).
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub aggregation_cutoff_bps: u64,
    /// PQ: [`Self::aggregate_due_bps_gloas`]'s replacement, the basis points
    /// by which the first aggregator of an aggregation committee broadcasts
    /// its aggregate; later than gloas's, to leave time to prove one
    /// (`get_aggregate_due_ms` modified in PQ).
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub aggregate_due_bps_pq: u64,
    /// PQ: basis points of [`Self::slot_duration_ms`] between the cutoffs,
    /// and between the broadcasts, of two aggregators next to each other in
    /// an aggregation committee. Staggering them lets a later aggregator
    /// skip an aggregate an earlier one already covered.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub aggregator_delay_bps: u64,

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
    /// PQ (consensus-specs pq `af898d07`): the most committees a PQ slot has,
    /// `MAX_COMMITTEES_PER_SLOT_PQ` replaced in `get_committee_count_per_slot`.
    /// Temporary and testing-only: a devnet lowers it to put its validators
    /// into fewer, larger committees. It may not exceed the preset's
    /// `MAX_COMMITTEES_PER_SLOT_PQ`, the length of `CommitteeBits`; the
    /// state transition reads it through
    /// [`x_max_committee_count_per_slot`], which the node sets from this.
    ///
    /// Like every key, absent from a file it parses as mainnet's value. For
    /// this one that is wrong on a minimal network, so the node replaces an
    /// absent key with its preset's `MAX_COMMITTEES_PER_SLOT_PQ` once the
    /// preset is selected (`network::select_committee_cap` in the binary).
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub x_max_committee_count_per_slot: u64,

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
    /// PQ: how many attestation subnets the PQ fork's digests carry
    /// (`ATTESTATION_SUBNET_COUNT_PQ`, `specs/_features/pq/p2p-interface.md`).
    /// `attnets` keeps [`Self::attestation_subnet_count`] bits; only the first
    /// this many may be set under a PQ digest.
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub attestation_subnet_count_pq: u64,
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
    #[serde(with = "crate::beacon::serde_helpers::quoted_or_bare")]
    pub subnets_per_node: u64,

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
    // Every key added after `DB_VERSION` 10 goes here: it takes zero bytes in
    // `Metadata["config"]`, and the storage crate keeps it in a `Metadata` row
    // of its own, so a directory that predates the key loads, and a resume
    // adds the config file's value instead of failing.
    /// Gloas (EIP-8261): the gas limit schedule, a validator client's default
    /// gas limit per epoch. Empty when the file omits it, as mainnet's does.
    /// See [`GasLimitSchedule`].
    pub gas_limit_schedule: GasLimitSchedule,

    /// PQ (consensus-specs PR-5879): ordered rotating committee counts per
    /// slot, eight epochs per stage from PQ genesis (`[]` disables rotation).
    pub x_committee_counts: CommitteeCounts,
}

/// The PQ committee cap this process runs on, `0` until
/// [`select_x_max_committee_count_per_slot`] or [`select_pq_committee_config`]
/// sets one.
static X_MAX_COMMITTEE_COUNT_PER_SLOT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

static X_COMMITTEE_COUNTS_LEN: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

static X_COMMITTEE_COUNTS_STAGES: [std::sync::atomic::AtomicU64; MAX_COMMITTEE_COUNTS_ENTRIES] =
    [const { std::sync::atomic::AtomicU64::new(0) }; MAX_COMMITTEE_COUNTS_ENTRIES];

/// Errors validating PQ static cap and `X_COMMITTEE_COUNTS` rotation (PR-5879).
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum PqCommitteeConfigError {
    #[error("X_MAX_COMMITTEE_COUNT_PER_SLOT must be at least 1, got 0")]
    CapZero,
    #[error(
        "X_MAX_COMMITTEE_COUNT_PER_SLOT is {declared}, above MAX_COMMITTEES_PER_SLOT_PQ ({max}), \
         the most committees an attestation's committee bits can name"
    )]
    CapTooLarge { declared: u64, max: u64 },
    #[error(
        "X_COMMITTEE_COUNTS has {0} entries, exceeding MAX_COMMITTEE_COUNTS_ENTRIES ({MAX_COMMITTEE_COUNTS_ENTRIES})"
    )]
    TooManyEntries(usize),
    #[error("X_COMMITTEE_COUNTS entry {0} must be a positive power of two")]
    NotPowerOfTwo(u64),
    #[error("X_COMMITTEE_COUNTS contains duplicate entry {0}")]
    DuplicateCount(u64),
    #[error("X_COMMITTEE_COUNTS entry {count} exceeds X_MAX_COMMITTEE_COUNT_PER_SLOT ({cap})")]
    CountExceedsCap { count: u64, cap: u64 },
    #[error(
        "X_COMMITTEE_COUNTS requires PQ_FORK_EPOCH == 0 (PQ from genesis), got {pq_fork_epoch}"
    )]
    RotationRequiresPqFromGenesis { pq_fork_epoch: Epoch },
    #[error("X_COMMITTEE_COUNTS requires a PQ genesis state at slot 0")]
    GenesisNotPq,
    #[error(
        "X_COMMITTEE_COUNTS stage {count} is infeasible for {active_validators} genesis active validators"
    )]
    InfeasibleStage { count: u64, active_validators: u64 },
    #[error("genesis aggregation_committee_window does not match X_COMMITTEE_COUNTS")]
    GenesisWindowMismatch,
}

/// An `X_MAX_COMMITTEE_COUNT_PER_SLOT` above the preset's
/// `MAX_COMMITTEES_PER_SLOT_PQ`, which the specification says it must not
/// exceed: `CommitteeBits` has that many bits, so a slot with more committees
/// could not name them all in an attestation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "X_MAX_COMMITTEE_COUNT_PER_SLOT is {declared}, above MAX_COMMITTEES_PER_SLOT_PQ ({max}), \
     the most committees an attestation's committee bits can name"
)]
pub struct CommitteeCapTooLarge {
    pub declared: u64,
    pub max: u64,
}

/// Validate `config`'s `X_MAX_COMMITTEE_COUNT_PER_SLOT` and
/// `X_COMMITTEE_COUNTS`, and install both for this process (PR-5879).
pub fn select_pq_committee_config(config: &Config) -> Result<u64, PqCommitteeConfigError> {
    let max = preset::max_committees_per_slot_pq() as u64;
    let declared = config.x_max_committee_count_per_slot;
    if declared == 0 {
        return Err(PqCommitteeConfigError::CapZero);
    }
    if declared > max {
        return Err(PqCommitteeConfigError::CapTooLarge { declared, max });
    }
    if !config.x_committee_counts.is_empty() && config.pq_fork_epoch != 0 {
        return Err(PqCommitteeConfigError::RotationRequiresPqFromGenesis {
            pq_fork_epoch: config.pq_fork_epoch,
        });
    }
    for &count in config.x_committee_counts.entries() {
        if count > declared {
            return Err(PqCommitteeConfigError::CountExceedsCap {
                count,
                cap: declared,
            });
        }
    }
    X_MAX_COMMITTEE_COUNT_PER_SLOT.store(declared, std::sync::atomic::Ordering::Relaxed);
    store_x_committee_counts(config.x_committee_counts.entries());
    Ok(declared)
}

fn store_x_committee_counts(entries: &[u64]) {
    X_COMMITTEE_COUNTS_LEN.store(0, std::sync::atomic::Ordering::Release);
    for (slot, &value) in X_COMMITTEE_COUNTS_STAGES.iter().zip(entries.iter()) {
        slot.store(value, std::sync::atomic::Ordering::Relaxed);
    }
    X_COMMITTEE_COUNTS_LEN.store(entries.len(), std::sync::atomic::Ordering::Release);
}

/// Marks the process a test started to run alone in, see
/// [`in_own_process_for_test`].
const OWN_PROCESS_FOR_TEST: &str = "ETHLAMBDA_TEST_IN_ITS_OWN_PROCESS";

/// For a test that changes what is one per process, as `X_COMMITTEE_COUNTS`
/// is: runs the test `name`, its path as the test harness prints it, alone in
/// a child process, and returns whether the caller is that child. The test
/// returns at once if it is not, and runs its body if it is.
///
/// The tests of a binary run side by side in one process. One that installs
/// a committee schedule changes the committees every other test computes
/// while it runs, so a test that builds an aggregate for one committee has it
/// checked against another now and then.
pub fn in_own_process_for_test(name: &str) -> bool {
    if std::env::var_os(OWN_PROCESS_FOR_TEST).is_some() {
        return true;
    }
    let test_binary = std::env::current_exe().expect("a test binary has a path");
    let output = std::process::Command::new(test_binary)
        .args(["--exact", name, "--nocapture"])
        .env(OWN_PROCESS_FOR_TEST, "1")
        .output()
        .expect("the test binary runs");
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    // A name that matches no test runs none, and that succeeds.
    assert!(
        output.status.success() && stdout.contains("1 passed"),
        "{name} did not pass in its own process:\n{stdout}\n{stderr}"
    );
    false
}

/// Install an explicit `X_COMMITTEE_COUNTS` stage list in tests; pass `&[]` to
/// restore static cap behavior.
///
/// Only in a process the test has to itself, see [`in_own_process_for_test`]:
/// anywhere else it panics.
pub fn set_x_committee_counts_for_test(entries: &[u64]) {
    assert!(
        std::env::var_os(OWN_PROCESS_FOR_TEST).is_some(),
        "X_COMMITTEE_COUNTS is one per process, so a test that sets it changes the committees \
         of every test running beside it: run it in a process of its own, see \
         `in_own_process_for_test`"
    );
    let validated = CommitteeCounts::try_new(entries.to_vec())
        .expect("test X_COMMITTEE_COUNTS must be distinct positive powers of two");
    store_x_committee_counts(validated.entries());
}

/// Whether experimental PQ committee rotation (`X_COMMITTEE_COUNTS`) is active
/// in this process.
pub fn x_committee_counts_enabled() -> bool {
    X_COMMITTEE_COUNTS_LEN.load(std::sync::atomic::Ordering::Acquire) > 0
}

/// `X_COMMITTEE_COUNTS[(epoch / 8) % len]` when rotation is active, or `None`
/// when `X_COMMITTEE_COUNTS` is empty.
pub fn x_committee_count_at_epoch(epoch: Epoch) -> Option<u64> {
    let len = X_COMMITTEE_COUNTS_LEN.load(std::sync::atomic::Ordering::Acquire);
    if len == 0 {
        return None;
    }
    let stage = ((epoch / PQ_ROTATION_EPOCHS_PER_STAGE) % len as u64) as usize;
    Some(X_COMMITTEE_COUNTS_STAGES[stage].load(std::sync::atomic::Ordering::Relaxed))
}

/// Makes `config`'s `X_MAX_COMMITTEE_COUNT_PER_SLOT` the cap every PQ
/// committee count of this process uses, and returns it.
pub fn select_x_max_committee_count_per_slot(config: &Config) -> Result<u64, CommitteeCapTooLarge> {
    let cap = committee_cap(
        config.x_max_committee_count_per_slot,
        preset::max_committees_per_slot_pq() as u64,
    )?;
    X_MAX_COMMITTEE_COUNT_PER_SLOT.store(cap, std::sync::atomic::Ordering::Relaxed);
    Ok(cap)
}

/// The cap a `declared` `X_MAX_COMMITTEE_COUNT_PER_SLOT` gives under a preset
/// of `max` committees per slot. A zero is one: `get_committee_count_per_slot`
/// never goes below one committee, whatever the cap.
fn committee_cap(declared: u64, max: u64) -> Result<u64, CommitteeCapTooLarge> {
    if declared > max {
        return Err(CommitteeCapTooLarge { declared, max });
    }
    Ok(declared.max(1))
}

/// `X_MAX_COMMITTEE_COUNT_PER_SLOT` as selected for this process, or the
/// preset's `MAX_COMMITTEES_PER_SLOT_PQ` when none was: the specification's
/// own configs set the two equal, so a process that never selects one (a
/// spec test, a lean node) runs on the specification's value.
pub fn x_max_committee_count_per_slot() -> u64 {
    match X_MAX_COMMITTEE_COUNT_PER_SLOT.load(std::sync::atomic::Ordering::Relaxed) {
        0 => preset::max_committees_per_slot_pq() as u64,
        cap => cap,
    }
}

/// Mainnet's values, which is what an absent key in a `config.yaml` falls back
/// to.
///
/// Deserialization is deliberately permissive: no client surveyed rejects a
/// configuration for a missing key, and a network that predates a field should
/// still load. Mainnet is the right fallback because every other network is
/// described as a deviation from it.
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
    /// specification version's `configs/mainnet.yaml`.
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
            gloas_fork_epoch: constants::FAR_FUTURE_EPOCH,
            eip8483_fork_version: [0xe8, 0x48, 0x30, 0x00],
            eip8483_fork_epoch: constants::FAR_FUTURE_EPOCH,
            pq_fork_version: [0xe0, 0x00, 0x00, 0x00],
            pq_fork_epoch: constants::FAR_FUTURE_EPOCH,
            heze_fork_version: HezeForkVersion([0x08, 0x00, 0x00, 0x00]),
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),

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
            unregistered_validator_withdrawability_delay: 16_384,
            aggregation_cutoff_bps: 4_000,
            aggregate_due_bps_pq: 6_000,
            aggregator_delay_bps: 500,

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
            x_max_committee_count_per_slot: 16,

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
            attestation_subnet_count_pq: 16,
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
            subnets_per_node: 2,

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

            gas_limit_schedule: GasLimitSchedule::default(),
            x_committee_counts: CommitteeCounts::default(),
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
            eip8483_fork_version: [0xe8, 0x48, 0x30, 0x01],
            eip8483_fork_epoch: constants::FAR_FUTURE_EPOCH,
            pq_fork_version: [0xe0, 0x00, 0x00, 0x01],
            pq_fork_epoch: constants::FAR_FUTURE_EPOCH,
            heze_fork_version: HezeForkVersion([0x08, 0x00, 0x00, 0x01]),
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),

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
            unregistered_validator_withdrawability_delay: 16_384,
            aggregation_cutoff_bps: 4_000,
            aggregate_due_bps_pq: 6_000,
            aggregator_delay_bps: 500,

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
            x_max_committee_count_per_slot: 4,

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
            attestation_subnet_count_pq: 16,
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
            subnets_per_node: 2,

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
            x_committee_counts: CommitteeCounts::default(),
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
            eip8483_fork_epoch: constants::FAR_FUTURE_EPOCH,
            pq_fork_epoch: constants::FAR_FUTURE_EPOCH,
            heze_fork_epoch: HezeForkEpoch(constants::FAR_FUTURE_EPOCH),
            ..Config::mainnet()
        }
    }

    /// Genesis as a millisecond timestamp, the zero point every tick
    /// computation measures from.
    pub fn genesis_time_ms(&self) -> u64 {
        self.genesis_time * 1_000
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
            ForkName::Eip8483 => self.eip8483_fork_version,
            ForkName::Pq => self.pq_fork_version,
            ForkName::Heze => self.heze_fork_version.0,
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
            ForkName::Eip8483 => self.eip8483_fork_epoch,
            ForkName::Pq => self.pq_fork_epoch,
            ForkName::Heze => self.heze_fork_epoch.0,
            ForkName::Lean => lean_fork_unreachable("Config::fork_epoch"),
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
            ForkName::Eip8483 => self.eip8483_fork_epoch = epoch,
            ForkName::Pq => self.pq_fork_epoch = epoch,
            ForkName::Heze => self.heze_fork_epoch = HezeForkEpoch(epoch),
            ForkName::Lean => lean_fork_unreachable("Config::with_fork_epoch"),
        }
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
            ForkName::Eip8483 => self.eip8483_fork_version = version,
            ForkName::Pq => self.pq_fork_version = version,
            ForkName::Heze => self.heze_fork_version = HezeForkVersion(version),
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
    fn the_pq_committee_cap_is_claimed_and_parses() {
        assert_eq!(Config::mainnet().x_max_committee_count_per_slot, 16);
        assert_eq!(Config::minimal().x_max_committee_count_per_slot, 4);
        let config: Config =
            serde_yaml_ng::from_str("X_MAX_COMMITTEE_COUNT_PER_SLOT: 1\n").unwrap();
        assert_eq!(config.x_max_committee_count_per_slot, 1);
        // Absent, it parses as mainnet's, like every other key a file omits;
        // the node then replaces it with its preset's value.
        let config: Config = serde_yaml_ng::from_str("CONFIG_NAME: x\n").unwrap();
        assert_eq!(config.x_max_committee_count_per_slot, 16);
    }

    #[test]
    fn the_pq_committee_cap_may_not_exceed_committee_bits() {
        assert_eq!(committee_cap(1, 16), Ok(1));
        assert_eq!(committee_cap(4, 16), Ok(4));
        assert_eq!(committee_cap(16, 16), Ok(16));
        // Mainnet's value on a minimal preset, and anything else above it.
        let too_large = CommitteeCapTooLarge {
            declared: 16,
            max: 4,
        };
        assert_eq!(committee_cap(16, 4), Err(too_large));
        assert!(too_large.to_string().contains("is 16, above"));
        // `max(1, min(cap, ..))` in the specification: a zero cap is one
        // committee, not none.
        assert_eq!(committee_cap(0, 16), Ok(1));
    }

    #[test]
    fn pq_timing_keys_are_claimed_and_parse() {
        let yaml = "UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY: 8\n\
                    AGGREGATION_CUTOFF_BPS: 3500\nAGGREGATE_DUE_BPS_PQ: 5500\n\
                    AGGREGATOR_DELAY_BPS: 250\n";
        let config: Config = serde_yaml_ng::from_str(yaml).unwrap();
        assert_eq!(config.unregistered_validator_withdrawability_delay, 8);
        assert_eq!(config.aggregation_cutoff_bps, 3_500);
        assert_eq!(config.aggregate_due_bps_pq, 5_500);
        assert_eq!(config.aggregator_delay_bps, 250);
    }

    /// consensus-specs' `test_config_invariants` for PQ: an aggregator stops
    /// collecting before it broadcasts, and the last aggregator of a full
    /// aggregation committee still broadcasts within the slot.
    #[test]
    fn pq_aggregation_timing_fits_the_slot() {
        for config in [Config::mainnet(), Config::minimal()] {
            assert!(config.aggregation_cutoff_bps < config.aggregate_due_bps_pq);
            let last_delay =
                (constants::AGGREGATORS_PER_COMMITTEE - 1) * config.aggregator_delay_bps;
            assert!(config.aggregate_due_bps_pq + last_delay <= constants::BASIS_POINTS);
        }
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

    #[test]
    fn a_config_round_trips_through_ssz() {
        let config = Config::mainnet();
        let bytes = config.to_ssz();
        assert_eq!(
            Config::from_ssz_bytes(&bytes).expect("valid config"),
            config
        );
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
        assert!(Config::mainnet().gas_limit_schedule.is_empty());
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
        assert_eq!(decoded, Config::mainnet());
        // `PartialEq` still compares the field, so a resume that finds the
        // stored schedule (its row's) differing from the file's rewrites it.
        assert_ne!(decoded, scheduled);

        assert_eq!(GasLimitSchedule::default().to_ssz(), Vec::<u8>::new());
        assert!(GasLimitSchedule::from_ssz_bytes(&[0]).is_err());
    }

    /// `MIN_TRANSACTION_GAS` was added after `DB_VERSION` 10, so it too must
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
        assert_eq!(decoded, Config::mainnet());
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
        let json = serde_json::to_value(Config::mainnet()).expect("serializes");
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

    /// A test beside others cannot install a committee schedule: it would change the
    /// committees the others compute.
    #[test]
    #[should_panic(expected = "run it in a process of its own")]
    fn a_committee_schedule_is_not_installed_beside_other_tests() {
        set_x_committee_counts_for_test(&[2, 1]);
    }

    #[test]
    fn x_committee_counts_parses_preserves_order_rotates_and_rejects_invalid() {
        let yaml = "PQ_FORK_EPOCH: 0\nX_MAX_COMMITTEE_COUNT_PER_SLOT: 16\nX_COMMITTEE_COUNTS: [16, 1, 8, 2, 4]\n";
        let config: Config = serde_yaml_ng::from_str(yaml).expect("valid yaml");
        assert_eq!(config.x_committee_counts.entries(), &[16, 1, 8, 2, 4]);
        assert_eq!(config.x_committee_counts.count_at(0), Some(16));
        assert_eq!(config.x_committee_counts.count_at(7), Some(16));
        assert_eq!(config.x_committee_counts.count_at(8), Some(1));
        assert_eq!(config.x_committee_counts.count_at(15), Some(1));
        assert_eq!(config.x_committee_counts.count_at(16), Some(8));
        assert_eq!(config.x_committee_counts.count_at(24), Some(2));
        assert_eq!(config.x_committee_counts.count_at(32), Some(4));
        assert_eq!(config.x_committee_counts.count_at(40), Some(16));

        let json = serde_json::to_value(&config).expect("serializes");
        assert_eq!(
            json["X_COMMITTEE_COUNTS"],
            serde_json::json!(["16", "1", "8", "2", "4"])
        );
        let roundtrip: Config = serde_json::from_value(json).expect("deserializes strings");
        assert_eq!(roundtrip.x_committee_counts, config.x_committee_counts);

        let row = config.x_committee_counts.to_row_ssz();
        assert_eq!(
            CommitteeCounts::from_row_ssz(&row).unwrap(),
            config.x_committee_counts
        );

        for bad in [
            "X_COMMITTEE_COUNTS: [0]\n",
            "X_COMMITTEE_COUNTS: [3]\n",
            "X_COMMITTEE_COUNTS: [4, 4]\n",
            "X_COMMITTEE_COUNTS: [-1]\n",
            "X_COMMITTEE_COUNTS: [\"01\"]\n",
            "X_COMMITTEE_COUNTS: [\"abc\"]\n",
        ] {
            assert!(serde_yaml_ng::from_str::<Config>(bad).is_err(), "{bad}");
        }

        // Requires cap <= MAX_COMMITTEES_PER_SLOT_PQ, PQ from genesis, and stages <= cap.
        // Use stages within minimal's `MAX_COMMITTEES_PER_SLOT_PQ` (4) so both presets
        // reach each check.
        let preset_valid: Config = serde_yaml_ng::from_str(
            "PQ_FORK_EPOCH: 0\nX_MAX_COMMITTEE_COUNT_PER_SLOT: 4\nX_COMMITTEE_COUNTS: [4, 1, 2]\n",
        )
        .expect("valid yaml");
        let max = preset::max_committees_per_slot_pq() as u64;
        let mut over_preset = preset_valid.clone();
        over_preset.x_max_committee_count_per_slot = max + 1;
        assert_eq!(
            select_pq_committee_config(&over_preset).unwrap_err(),
            PqCommitteeConfigError::CapTooLarge {
                declared: max + 1,
                max,
            }
        );
        let mut not_genesis = preset_valid.clone();
        not_genesis.pq_fork_epoch = 1;
        assert_eq!(
            select_pq_committee_config(&not_genesis).unwrap_err(),
            PqCommitteeConfigError::RotationRequiresPqFromGenesis { pq_fork_epoch: 1 }
        );
        let mut over_cap = preset_valid;
        over_cap.x_max_committee_count_per_slot = 2;
        assert_eq!(
            select_pq_committee_config(&over_cap).unwrap_err(),
            PqCommitteeConfigError::CountExceedsCap { count: 4, cap: 2 }
        );
        // A configuration that is refused installs nothing, so this test changes nothing for
        // the ones running beside it.
        assert!(!x_committee_counts_enabled());
    }
}
