//! What each validator proposes with: its fee recipient, graffiti, gas limit
//! and, from gloas, its builder configuration.
//!
//! Every validator starts on the process-wide defaults from the command line.
//! The gas limit's default without `--gas-limit` depends on the epoch: the
//! network's `GAS_LIMIT_SCHEDULE`, read off the beacon node, names one per
//! epoch, and [`DEFAULT_GAS_LIMIT`] covers every epoch it does not. The
//! keymanager API's `feerecipient`, `graffiti` and `gas_limit` endpoints
//! override them per key, and `DELETE` puts a key back on the defaults.
//!
//! The builder configuration (`/eth/v1/validator/{pubkey}/builder_config`)
//! works the same way, over the client-wide [`BuilderDefaults`] held here, so
//! the keymanager's answer and a proposal's request both come from
//! [`ProposerSettings::resolved_builder_config`]. See [`crate::builder_config`].
//!
//! Graffiti has one source more, `--graffiti-file`, read before every
//! proposal and ahead of the other two. [`ProposerSettings::next_graffiti`]
//! gives the order; [`crate::graffiti_file`] the format.
//!
//! # The definitions file is the record; this is the cache
//!
//! Each override is persisted on its validator's entry in
//! `validator_definitions.yml` (`suggested_fee_recipient`, `graffiti`,
//! `gas_limit`, Lighthouse's layout, so a file Lighthouse wrote loads here
//! with the three in effect). The keymanager writes the file before it
//! changes anything here, and startup seeds this from the file, so what an
//! operator set is what the next restart runs with. An operator may also put
//! the fields in the file by hand before starting the client.
//!
//! That is why nothing outside the tests changes one setting without the
//! file: the only ways in are [`ProposerSettings::apply`], which the
//! keymanager calls once the same change is on disk, and
//! [`ProposerSettings::seed`], which installs what an entry read from the
//! file carries.
//!
//! # When a change takes effect
//!
//! Graffiti and gas limit are read when they are used: the next proposal
//! carries the new value. A fee recipient reaches the beacon node through
//! `prepare_beacon_proposer`, which the duty loop sends again once every
//! slot's duties are done, so a change is registered after the duties of the
//! slot it is made in (the next slot's while a slow node holds the last
//! send). That is for a validator the last epoch refresh resolved; one
//! imported since is first sent once the next refresh resolves its index. A
//! block proposed before then pays the address the node was last told, which
//! the check before signing reports as a mismatch. A `DELETE` that leaves a
//! validator no address at all sends nothing for it, so the node keeps the
//! old one until it expires it or restarts.
//!
//! From gloas a node pays the address in the proposer preferences it holds for
//! the slot instead, and gas limit likewise, and a preference cannot be
//! replaced for its dependent root: a change reaches gloas blocks from the next
//! dependent root on. The check before signing accepts the address of a
//! preference a node accepted.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{PoisonError, RwLock};

use ethlambda_types::beacon::config::GasLimitSchedule;
use ethlambda_types::beacon::primitives::{
    BlsPubkey, Bytes32, Epoch, ExecutionAddress, H160, H256,
};
use tracing::{debug, info, warn};

use crate::builder_config::{BuilderDefaults, ResolvedBuilderConfig, StoredBuilderConfig};
use crate::graffiti_file::{GraffitiFile, GraffitiFileError, GraffitiTable};

/// A block's graffiti field is exactly this wide.
pub const GRAFFITI_BYTES: usize = 32;

/// `text` as a graffiti field: its UTF-8 bytes, right-padded with zeros.
///
/// `None` when it does not fit. Refused rather than truncated: a silently
/// clipped string appears in every block the validator proposes, where its
/// operator is least likely to look. Measured in bytes, which is what the field
/// holds, so a 32-character string of anything outside ASCII does not fit.
pub fn graffiti_from_text(text: &str) -> Option<Bytes32> {
    let text = text.as_bytes();
    if text.len() > GRAFFITI_BYTES {
        return None;
    }
    let mut bytes = [0u8; GRAFFITI_BYTES];
    bytes[..text.len()].copy_from_slice(text);
    Some(H256(bytes))
}

/// A graffiti field as text: the bytes before the trailing zeros, with
/// anything that is not UTF-8 replaced.
pub fn graffiti_to_text(graffiti: &Bytes32) -> String {
    let padding = graffiti
        .0
        .iter()
        .rev()
        .take_while(|byte| **byte == 0)
        .count();
    String::from_utf8_lossy(&graffiti.0[..GRAFFITI_BYTES - padding]).into_owned()
}

/// The gas limit of last resort: what a validator with no override reports
/// when `--gas-limit` was not given and the network's `GAS_LIMIT_SCHEDULE`
/// schedules nothing for the epoch (the beacon node does not serve the key,
/// the schedule is empty, or its first entry is still ahead).
///
/// Lighthouse's and Nimbus's default, and what Lighthouse falls back to when
/// its schedule names none. Builder registrations carry the resulting gas
/// limit as the one the builder should target, from gloas the proposer
/// preferences carry it as the target the node's own payload is built toward
/// too, and the keymanager API serves it as the specification requires.
pub const DEFAULT_GAS_LIMIT: u64 = 60_000_000;

/// `text` as a fee recipient: `0x` and forty hex digits, the keymanager
/// specification's `EthAddress` pattern. The zero address is refused: the
/// specification forbids it outright, since it would read as an address
/// chosen on purpose and pays nobody.
pub fn fee_recipient_from_text(text: &str) -> Result<ExecutionAddress, String> {
    let Some(digits) = text.strip_prefix("0x") else {
        return Err("must be 0x-prefixed hex".to_string());
    };
    let bytes = hex::decode(digits).map_err(|err| format!("is not hex: {err}"))?;
    let bytes: [u8; ADDRESS_BYTES] = bytes
        .try_into()
        .map_err(|got: Vec<u8>| format!("is {} bytes, expected {ADDRESS_BYTES}", got.len()))?;
    if bytes == [0; ADDRESS_BYTES] {
        return Err("is the zero address, which cannot be a fee recipient".to_string());
    }
    Ok(H160(bytes))
}

/// A fee recipient as the `0x`-prefixed hex the file and the API carry.
pub fn fee_recipient_to_text(address: &ExecutionAddress) -> String {
    format!("0x{}", hex::encode(address.0))
}

/// An execution address is exactly this wide.
pub const ADDRESS_BYTES: usize = 20;

/// One validator's overrides; `None` means the default applies.
///
/// Not `Copy`: the builder configuration carries a list of builders.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Overrides {
    pub fee_recipient: Option<ExecutionAddress>,
    pub graffiti: Option<Bytes32>,
    pub gas_limit: Option<u64>,
    /// Never an empty configuration: one that sets nothing is stored as
    /// `None`, so a key put back on every default holds no entry here.
    pub builder_config: Option<StoredBuilderConfig>,
}

impl Overrides {
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The overrides a builder registration carries.
    fn registered(&self) -> (Option<ExecutionAddress>, Option<u64>) {
        (self.fee_recipient, self.gas_limit)
    }

    /// `change` applied on top of these.
    pub fn apply(&mut self, change: SettingChange) {
        match change {
            SettingChange::FeeRecipient(address) => self.fee_recipient = address,
            SettingChange::Graffiti(graffiti) => self.graffiti = graffiti,
            SettingChange::GasLimit(gas_limit) => self.gas_limit = gas_limit,
            SettingChange::BuilderConfig(config) => {
                self.builder_config = config.filter(|config| !config.is_empty());
            }
        }
    }
}

/// One change to one validator's overrides: a new value, or `None` to put
/// that setting back on the default. One type for the four, so the
/// keymanager's persist-then-apply step is written once rather than eight
/// times.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SettingChange {
    FeeRecipient(Option<ExecutionAddress>),
    Graffiti(Option<Bytes32>),
    GasLimit(Option<u64>),
    /// Replaces the key's builder configuration in full, never merged with
    /// the one before. An empty configuration is the same as `None`.
    BuilderConfig(Option<StoredBuilderConfig>),
}

#[derive(Debug)]
struct Inner {
    default_fee_recipient: Option<ExecutionAddress>,
    default_graffiti: Option<Bytes32>,
    /// `--gas-limit`, or `None` when it was not given.
    default_gas_limit: Option<u64>,
    /// The network's `GAS_LIMIT_SCHEDULE`, from the beacon node's
    /// `/eth/v1/config/spec`; empty until it is fetched, or when the node does
    /// not serve the key.
    gas_limit_schedule: GasLimitSchedule,
    /// The builder settings every key without its own falls back to.
    builder_defaults: BuilderDefaults,
    overrides: HashMap<BlsPubkey, Overrides>,
}

impl Inner {
    /// The gas limit at `epoch` of a validator with no override of its own:
    /// `--gas-limit`, else the one the schedule names for `epoch`, else
    /// [`DEFAULT_GAS_LIMIT`]. Lighthouse's order.
    fn default_gas_limit(&self, epoch: Epoch) -> u64 {
        self.default_gas_limit
            .or_else(|| self.gas_limit_schedule.gas_limit_at(epoch))
            .unwrap_or(DEFAULT_GAS_LIMIT)
    }

    /// `pubkey`'s gas limit at `epoch`: its override, else the default.
    fn gas_limit(&self, pubkey: &BlsPubkey, epoch: Epoch) -> u64 {
        let overridden = self.overrides.get(pubkey).and_then(|o| o.gas_limit);
        overridden.unwrap_or_else(|| self.default_gas_limit(epoch))
    }
}

/// The defaults and every per-key override, shared by the duty loop and the
/// keymanager API.
///
/// A `std::sync::RwLock` rather than an async one because no critical section
/// here awaits: each is one lookup or one insert.
///
/// A poisoned lock is recovered rather than propagated. The lock is poisoned
/// only by a panic while it is held, and every write is a single map
/// operation, so the data behind it is never left half-changed.
#[derive(Debug)]
pub struct ProposerSettings {
    inner: RwLock<Inner>,
    /// Bumped whenever a write or delete changes a fee recipient or gas limit
    /// override, so a reader that caches something derived from those (the
    /// builder registrations) can tell that nothing changed without reading
    /// every key. A graffiti write leaves it alone: nothing cached reads it.
    generation: AtomicU64,
    /// `--graffiti-file`, read ahead of every other graffiti source. Outside
    /// the lock: it is only a path, and each read parses the file afresh.
    graffiti_file: Option<GraffitiFile>,
    /// Whether the last read of [`Self::graffiti_file`] failed, so a run of
    /// failures `GET graffiti` meets is warned about once. See
    /// [`Self::graffiti_file_table`].
    graffiti_file_failing: AtomicBool,
}

impl ProposerSettings {
    /// Settings with no overrides, where every validator gets `graffiti` and
    /// `fee_recipient`. A `graffiti` of `None` sends none, so the beacon node
    /// applies its own default.
    pub fn new(
        graffiti: impl Into<Option<Bytes32>>,
        fee_recipient: Option<ExecutionAddress>,
    ) -> Self {
        Self {
            inner: RwLock::new(Inner {
                default_fee_recipient: fee_recipient,
                default_graffiti: graffiti.into(),
                default_gas_limit: None,
                gas_limit_schedule: GasLimitSchedule::default(),
                builder_defaults: BuilderDefaults::default(),
                overrides: HashMap::new(),
            }),
            generation: AtomicU64::new(0),
            graffiti_file: None,
            graffiti_file_failing: AtomicBool::new(false),
        }
    }

    /// These settings with `file` read before every proposal, ahead of every
    /// other graffiti source (see [`Self::next_graffiti`]). `None` leaves them
    /// without one.
    pub fn with_graffiti_file(mut self, file: Option<GraffitiFile>) -> Self {
        self.graffiti_file = file;
        self
    }

    /// These settings with `gas_limit` (`--gas-limit`) as the gas limit of
    /// every validator with no override of its own, at every epoch, in place
    /// of the schedule's and [`DEFAULT_GAS_LIMIT`]. `None` leaves those two.
    pub fn with_default_gas_limit(mut self, gas_limit: Option<u64>) -> Self {
        self.inner
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .default_gas_limit = gas_limit;
        self
    }

    /// These settings with `defaults` as the builder settings of every key
    /// without its own: the command line's `--builder-min-bid`, gloas boost
    /// factor and `--self-build-only`. [`BuilderDefaults::default`] unless
    /// given.
    pub fn with_builder_defaults(mut self, defaults: BuilderDefaults) -> Self {
        self.inner
            .get_mut()
            .unwrap_or_else(PoisonError::into_inner)
            .builder_defaults = defaults;
        self
    }

    /// The client-wide builder settings.
    pub fn builder_defaults(&self) -> BuilderDefaults {
        self.read(|inner| inner.builder_defaults)
    }

    /// The builder configuration `pubkey` runs with: its own, resolved against
    /// the client's defaults (see [`crate::builder_config::resolve`]). What
    /// the keymanager's `GET builder_config` answers and what a gloas block
    /// request carries, read under one lock so neither can pair one write's
    /// key configuration with another's defaults.
    pub fn resolved_builder_config(&self, pubkey: &BlsPubkey) -> ResolvedBuilderConfig {
        self.read(|inner| {
            let stored = inner
                .overrides
                .get(pubkey)
                .and_then(|overrides| overrides.builder_config.as_ref());
            crate::builder_config::resolve(stored, &inner.builder_defaults)
        })
    }

    /// Take the gas limit of a validator with neither an override nor
    /// `--gas-limit` from `schedule` (the network's `GAS_LIMIT_SCHEDULE`), at
    /// the epoch each reader names.
    ///
    /// Set when the beacon node's `/eth/v1/config/spec` is in, which is after
    /// these settings are built and before anything that signs reads them,
    /// and again whenever the chain check takes another schedule from the
    /// nodes, as it swaps that one in (`chain_check::check_once`). It leaves
    /// [`Self::generation`] alone: that counts override writes, and the full
    /// registration send each epoch compares every gas limit it signs anyway.
    pub fn set_gas_limit_schedule(&self, schedule: GasLimitSchedule) {
        self.inner
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .gas_limit_schedule = schedule;
    }

    /// A counter that moves whenever a write or delete changes a fee
    /// recipient or gas limit override; one that leaves them as they were
    /// does not move it. Equal readings mean no per-key fee recipient or gas
    /// limit changed between them.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    fn read<T>(&self, f: impl FnOnce(&Inner) -> T) -> T {
        f(&self.inner.read().unwrap_or_else(PoisonError::into_inner))
    }

    /// Apply `f` to `pubkey`'s overrides, dropping the entry once it holds
    /// none, so a key put back on every default leaves nothing behind.
    /// A builder configuration change never moves [`Self::generation`]:
    /// nothing a registration signs reads it.
    fn update(&self, pubkey: &BlsPubkey, f: impl FnOnce(&mut Overrides)) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let entry = inner.overrides.entry(*pubkey).or_default();
        let before = entry.registered();
        f(entry);
        let changed = entry.registered() != before;
        if entry.is_empty() {
            inner.overrides.remove(pubkey);
        }
        // Inside the write lock, so a reader that sees the new generation also
        // sees the new value.
        if changed {
            self.generation.fetch_add(1, Ordering::Release);
        }
    }

    /// Where `pubkey`'s execution-layer rewards should go, or `None` when
    /// neither an override nor a default names an address.
    pub fn fee_recipient(&self, pubkey: &BlsPubkey) -> Option<ExecutionAddress> {
        self.read(|inner| {
            let overridden = inner.overrides.get(pubkey).and_then(|o| o.fee_recipient);
            overridden.or(inner.default_fee_recipient)
        })
    }

    /// `pubkey`'s fee recipient and its gas limit at `epoch` read together,
    /// under one lock, or `None` when it has no fee recipient.
    ///
    /// For a signed message that carries both (a builder registration, proposer
    /// preferences): two separate reads could straddle a keymanager write and
    /// pair an old address with a new gas limit, a combination the operator
    /// never configured, which the builder then keeps.
    ///
    /// `epoch` picks the schedule's entry when neither an override nor
    /// `--gas-limit` names a gas limit: a preference's proposal epoch, a
    /// registration's current one.
    pub fn fee_recipient_and_gas_limit(
        &self,
        pubkey: &BlsPubkey,
        epoch: Epoch,
    ) -> Option<(ExecutionAddress, u64)> {
        self.read(|inner| {
            let fee_recipient = inner
                .overrides
                .get(pubkey)
                .and_then(|o| o.fee_recipient)
                .or(inner.default_fee_recipient)?;
            Some((fee_recipient, inner.gas_limit(pubkey, epoch)))
        })
    }

    /// The graffiti `pubkey` proposes with when the graffiti file gives it
    /// none: its own, from the keymanager API or the definitions file, else
    /// `--graffiti`, else `None`. What a proposal sends is
    /// [`Self::next_graffiti`], which reads the file first.
    pub fn graffiti(&self, pubkey: &BlsPubkey) -> Option<Bytes32> {
        self.read(|inner| {
            let overridden = inner.overrides.get(pubkey).and_then(|o| o.graffiti);
            overridden.or(inner.default_graffiti)
        })
    }

    /// The graffiti `pubkey`'s next block request carries, and what the
    /// keymanager API's `GET graffiti` answers, so the two cannot disagree.
    /// The first of:
    ///
    /// - the graffiti file's line for `pubkey`;
    /// - the graffiti file's `default` line;
    /// - the validator's own graffiti, from the keymanager API or the
    ///   definitions file;
    /// - `--graffiti`.
    ///
    /// Lighthouse's order, so a `default` line in the file shadows a
    /// validator's own graffiti too. `None` when none is set: the request then
    /// carries no graffiti, and the beacon node applies its own default. The
    /// binary never sets both a file and `--graffiti` (its CLI refuses the
    /// pair, as Lighthouse's does), so with a file the last source reached is
    /// the validator's own graffiti.
    ///
    /// The file is read afresh on every call, off the runtime (see
    /// [`GraffitiFile::read`]). One that cannot be read or no longer parses
    /// is skipped with a warning, every time, since this is what a proposal
    /// calls; the next source applies.
    pub async fn next_graffiti(&self, pubkey: &BlsPubkey) -> Option<Bytes32> {
        self.graffiti_through_file(pubkey, false).await
    }

    /// [`Self::next_graffiti`]'s answer, for the keymanager API's
    /// `GET graffiti`. Only the logging differs: a failed read of the file is
    /// warned about at the first of a run of them and logged at debug after
    /// that, so a client polling the route does not repeat the warning every
    /// poll.
    pub async fn reported_graffiti(&self, pubkey: &BlsPubkey) -> Option<Bytes32> {
        self.graffiti_through_file(pubkey, true).await
    }

    /// The order [`Self::next_graffiti`] gives. `quiet_repeats` logs a failed
    /// read of the file at debug when the one before it failed too.
    async fn graffiti_through_file(
        &self,
        pubkey: &BlsPubkey,
        quiet_repeats: bool,
    ) -> Option<Bytes32> {
        let from_file = match &self.graffiti_file {
            Some(file) => self
                .graffiti_file_table(file.read().await, quiet_repeats)
                .and_then(|table| table.graffiti(pubkey)),
            None => None,
        };
        from_file.or_else(|| self.graffiti(pubkey))
    }

    /// One read of the graffiti file, or `None` when it failed, which is
    /// logged at warn, or at debug for a repeat under `quiet_repeats`. The
    /// read that ends a run of failures is logged too.
    fn graffiti_file_table(
        &self,
        read: Result<GraffitiTable, GraffitiFileError>,
        quiet_repeats: bool,
    ) -> Option<GraffitiTable> {
        read.inspect(|_| {
            if self.graffiti_file_failing.swap(false, Ordering::Relaxed) {
                info!("Graffiti file read again; its graffiti applies from now on");
            }
        })
        .inspect_err(|err| {
            let repeat = self.graffiti_file_failing.swap(true, Ordering::Relaxed);
            if repeat && quiet_repeats {
                debug!(%err, "Graffiti file still skipped");
            } else {
                warn!(
                    %err,
                    "Graffiti file skipped; the validator's own graffiti applies, if it \
                     has one"
                );
            }
        })
        .ok()
    }

    /// The gas limit `pubkey` targets at `epoch`: its override, else
    /// `--gas-limit`, else the schedule's for `epoch`, else
    /// [`DEFAULT_GAS_LIMIT`].
    pub fn gas_limit(&self, pubkey: &BlsPubkey, epoch: Epoch) -> u64 {
        self.read(|inner| inner.gas_limit(pubkey, epoch))
    }

    /// Every override `pubkey` holds, defaults left as `None`.
    pub fn overrides(&self, pubkey: &BlsPubkey) -> Overrides {
        self.read(|inner| inner.overrides.get(pubkey).cloned().unwrap_or_default())
    }

    /// Apply one change to `pubkey`'s overrides. The keymanager calls this
    /// only after the same change is in the definitions file.
    pub fn apply(&self, pubkey: &BlsPubkey, change: SettingChange) {
        self.update(pubkey, |entry| entry.apply(change));
    }

    /// Install `pubkey`'s overrides wholesale, replacing any it had. What
    /// startup does with each entry read from the definitions file.
    pub fn seed(&self, pubkey: &BlsPubkey, overrides: Overrides) {
        self.update(pubkey, |entry| *entry = overrides);
    }

    // The six below change one setting in memory and nothing in the file,
    // which is the drift `apply`'s contract rules out. They are for tests,
    // which have no file to keep in step.

    #[cfg(test)]
    pub fn set_fee_recipient(&self, pubkey: &BlsPubkey, address: ExecutionAddress) {
        self.apply(pubkey, SettingChange::FeeRecipient(Some(address)));
    }

    #[cfg(test)]
    pub fn clear_fee_recipient(&self, pubkey: &BlsPubkey) {
        self.apply(pubkey, SettingChange::FeeRecipient(None));
    }

    #[cfg(test)]
    pub fn set_graffiti(&self, pubkey: &BlsPubkey, graffiti: Bytes32) {
        self.apply(pubkey, SettingChange::Graffiti(Some(graffiti)));
    }

    #[cfg(test)]
    pub fn clear_graffiti(&self, pubkey: &BlsPubkey) {
        self.apply(pubkey, SettingChange::Graffiti(None));
    }

    #[cfg(test)]
    pub fn set_gas_limit(&self, pubkey: &BlsPubkey, gas_limit: u64) {
        self.apply(pubkey, SettingChange::GasLimit(Some(gas_limit)));
    }

    #[cfg(test)]
    pub fn clear_gas_limit(&self, pubkey: &BlsPubkey) {
        self.apply(pubkey, SettingChange::GasLimit(None));
    }

    /// Drop every override `pubkey` holds, for a key this client no longer
    /// signs with. A key imported again later starts on the defaults.
    pub fn forget(&self, pubkey: &BlsPubkey) {
        let mut inner = self.inner.write().unwrap_or_else(PoisonError::into_inner);
        let removed = inner.overrides.remove(pubkey);
        let unset = (None, None);
        if removed.is_some_and(|overrides| overrides.registered() != unset) {
            self.generation.fetch_add(1, Ordering::Release);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_types::beacon::config::GasLimitScheduleEntry;
    use ethlambda_types::beacon::primitives::H160;

    fn key(byte: u8) -> BlsPubkey {
        BlsPubkey([byte; 48])
    }

    fn settings() -> ProposerSettings {
        ProposerSettings::new(Bytes32::repeat_byte(0x11), Some(H160([0xaa; 20])))
    }

    #[test]
    fn a_key_without_overrides_gets_the_defaults() {
        let settings = settings();
        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xaa; 20])));
        assert_eq!(settings.graffiti(&key(1)), Some(Bytes32::repeat_byte(0x11)));
        assert_eq!(settings.gas_limit(&key(1), 0), DEFAULT_GAS_LIMIT);
    }

    #[test]
    fn an_override_applies_to_its_key_only() {
        let settings = settings();
        settings.set_fee_recipient(&key(1), H160([0xbb; 20]));
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));
        settings.set_gas_limit(&key(1), 30_000_000);

        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xbb; 20])));
        assert_eq!(settings.graffiti(&key(1)), Some(Bytes32::repeat_byte(0x22)));
        assert_eq!(settings.gas_limit(&key(1), 0), 30_000_000);

        assert_eq!(settings.fee_recipient(&key(2)), Some(H160([0xaa; 20])));
        assert_eq!(settings.graffiti(&key(2)), Some(Bytes32::repeat_byte(0x11)));
        assert_eq!(settings.gas_limit(&key(2), 0), DEFAULT_GAS_LIMIT);
    }

    /// `--gas-limit` replaces the default every key without an override gets,
    /// in the pair a preference signs too; an override still wins, and
    /// clearing it falls back to the configured default, not the built-in one.
    #[test]
    fn a_configured_default_gas_limit_replaces_the_built_in_one() {
        let settings = settings().with_default_gas_limit(Some(200_000_000));
        assert_eq!(settings.gas_limit(&key(1), 0), 200_000_000);
        assert_eq!(
            settings.fee_recipient_and_gas_limit(&key(1), 0),
            Some((H160([0xaa; 20]), 200_000_000))
        );

        settings.set_gas_limit(&key(1), 30_000_000);
        assert_eq!(settings.gas_limit(&key(1), 0), 30_000_000);
        assert_eq!(settings.gas_limit(&key(2), 0), 200_000_000);
        settings.clear_gas_limit(&key(1));
        assert_eq!(settings.gas_limit(&key(1), 0), 200_000_000);
    }

    /// Two entries, at epochs 100 and 200.
    fn schedule() -> GasLimitSchedule {
        vec![
            GasLimitScheduleEntry {
                epoch: 100,
                gas_limit: 200_000_000,
            },
            GasLimitScheduleEntry {
                epoch: 200,
                gas_limit: 300_000_000,
            },
        ]
        .into()
    }

    /// Without `--gas-limit`, the schedule names the default per epoch, and
    /// [`DEFAULT_GAS_LIMIT`] covers the epochs before its first entry.
    #[test]
    fn the_schedule_names_the_default_at_each_epoch() {
        let settings = settings();
        settings.set_gas_limit_schedule(schedule());

        assert_eq!(settings.gas_limit(&key(1), 0), DEFAULT_GAS_LIMIT);
        assert_eq!(settings.gas_limit(&key(1), 99), DEFAULT_GAS_LIMIT);
        assert_eq!(settings.gas_limit(&key(1), 100), 200_000_000);
        assert_eq!(settings.gas_limit(&key(1), 199), 200_000_000);
        assert_eq!(settings.gas_limit(&key(1), 200), 300_000_000);
        assert_eq!(
            settings.fee_recipient_and_gas_limit(&key(1), 150),
            Some((H160([0xaa; 20]), 200_000_000))
        );
    }

    /// A node that does not serve `GAS_LIMIT_SCHEDULE` leaves the schedule
    /// empty, and every epoch gets [`DEFAULT_GAS_LIMIT`].
    #[test]
    fn without_a_schedule_every_epoch_gets_the_built_in_default() {
        let settings = settings();
        settings.set_gas_limit_schedule(GasLimitSchedule::default());
        for epoch in [0, 100, Epoch::MAX] {
            assert_eq!(settings.gas_limit(&key(1), epoch), DEFAULT_GAS_LIMIT);
        }
    }

    /// The order: a key's own override, then `--gas-limit`, then the
    /// schedule, then [`DEFAULT_GAS_LIMIT`].
    #[test]
    fn an_override_and_the_flag_both_win_over_the_schedule() {
        let flagged = settings().with_default_gas_limit(Some(45_000_000));
        flagged.set_gas_limit_schedule(schedule());
        assert_eq!(flagged.gas_limit(&key(1), 0), 45_000_000);
        assert_eq!(flagged.gas_limit(&key(1), 150), 45_000_000);
        flagged.set_gas_limit(&key(1), 30_000_000);
        assert_eq!(flagged.gas_limit(&key(1), 150), 30_000_000);
        assert_eq!(
            flagged.fee_recipient_and_gas_limit(&key(1), 150),
            Some((H160([0xaa; 20]), 30_000_000))
        );

        let scheduled = settings().with_default_gas_limit(None);
        scheduled.set_gas_limit_schedule(schedule());
        scheduled.set_gas_limit(&key(1), 30_000_000);
        assert_eq!(scheduled.gas_limit(&key(1), 150), 30_000_000);
        assert_eq!(scheduled.gas_limit(&key(2), 150), 200_000_000);
        // Clearing the override puts the key back on the schedule.
        scheduled.clear_gas_limit(&key(1));
        assert_eq!(scheduled.gas_limit(&key(1), 150), 200_000_000);
    }

    /// The pair a signed registration or preference carries agrees with the
    /// two separate reads, and is `None` exactly when there is no address.
    #[test]
    fn the_fee_recipient_and_gas_limit_read_together_match_the_single_reads() {
        let settings = ProposerSettings::new(Bytes32::ZERO, None);
        assert_eq!(settings.fee_recipient_and_gas_limit(&key(1), 0), None);

        settings.set_gas_limit(&key(1), 30_000_000);
        assert_eq!(settings.fee_recipient_and_gas_limit(&key(1), 0), None);
        settings.set_fee_recipient(&key(1), H160([0xbb; 20]));
        assert_eq!(
            settings.fee_recipient_and_gas_limit(&key(1), 0),
            Some((H160([0xbb; 20]), 30_000_000))
        );

        let defaults = self::settings();
        assert_eq!(
            defaults.fee_recipient_and_gas_limit(&key(2), 0),
            Some((H160([0xaa; 20]), DEFAULT_GAS_LIMIT))
        );
    }

    /// Clearing one field leaves the others overridden.
    #[test]
    fn clearing_an_override_restores_that_default_only() {
        let settings = settings();
        settings.set_fee_recipient(&key(1), H160([0xbb; 20]));
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));

        settings.clear_fee_recipient(&key(1));
        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xaa; 20])));
        assert_eq!(settings.graffiti(&key(1)), Some(Bytes32::repeat_byte(0x22)));
    }

    /// A per-key address counts even with no process-wide default: it is how
    /// an operator who never passed `--suggested-fee-recipient` names one.
    #[test]
    fn an_override_needs_no_default_fee_recipient() {
        let settings = ProposerSettings::new(Bytes32::ZERO, None);
        assert_eq!(settings.fee_recipient(&key(1)), None);
        settings.set_fee_recipient(&key(1), H160([0xbb; 20]));
        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xbb; 20])));
    }

    #[test]
    fn a_forgotten_key_is_back_on_every_default() {
        let settings = settings();
        settings.set_fee_recipient(&key(1), H160([0xbb; 20]));
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));
        settings.set_gas_limit(&key(1), 30_000_000);

        settings.forget(&key(1));
        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xaa; 20])));
        assert_eq!(settings.graffiti(&key(1)), Some(Bytes32::repeat_byte(0x11)));
        assert_eq!(settings.gas_limit(&key(1), 0), DEFAULT_GAS_LIMIT);
    }

    #[test]
    fn graffiti_text_round_trips_through_the_field() {
        let graffiti = graffiti_from_text("hello").expect("fits");
        assert_eq!(&graffiti.0[..5], b"hello");
        assert!(graffiti.0[5..].iter().all(|byte| *byte == 0));
        assert_eq!(graffiti_to_text(&graffiti), "hello");
        assert_eq!(graffiti_to_text(&Bytes32::ZERO), "");
    }

    #[test]
    fn graffiti_of_exactly_the_field_width_fits_and_one_byte_more_does_not() {
        assert!(graffiti_from_text(&"a".repeat(GRAFFITI_BYTES)).is_some());
        assert!(graffiti_from_text(&"a".repeat(GRAFFITI_BYTES + 1)).is_none());
        // Sixteen two-byte characters fill the field; seventeen do not.
        assert!(graffiti_from_text(&"ñ".repeat(16)).is_some());
        assert!(graffiti_from_text(&"ñ".repeat(17)).is_none());
    }

    #[test]
    fn seeding_replaces_a_keys_overrides_wholesale() {
        let settings = settings();
        settings.set_gas_limit(&key(1), 30_000_000);
        settings.seed(
            &key(1),
            Overrides {
                fee_recipient: Some(H160([0xbb; 20])),
                graffiti: None,
                gas_limit: None,
                builder_config: None,
            },
        );
        assert_eq!(settings.fee_recipient(&key(1)), Some(H160([0xbb; 20])));
        assert_eq!(
            settings.gas_limit(&key(1), 0),
            DEFAULT_GAS_LIMIT,
            "an override the seed does not carry is gone"
        );
        settings.seed(&key(1), Overrides::default());
        assert!(settings.read(|inner| inner.overrides.is_empty()));
    }

    #[test]
    fn a_fee_recipient_round_trips_through_text_and_the_zero_address_is_refused() {
        let text = format!("0x{}", "ab".repeat(ADDRESS_BYTES));
        let address = fee_recipient_from_text(&text).expect("valid");
        assert_eq!(address, H160([0xab; ADDRESS_BYTES]));
        assert_eq!(fee_recipient_to_text(&address), text);
        for bad in [
            "ab".repeat(ADDRESS_BYTES),
            format!("0x{}", "ab".repeat(ADDRESS_BYTES - 1)),
            format!("0x{}", "zz".repeat(ADDRESS_BYTES)),
            format!("0x{}", "00".repeat(ADDRESS_BYTES)),
        ] {
            assert!(fee_recipient_from_text(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_key_cleared_of_every_override_leaves_no_entry() {
        let settings = settings();
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));
        settings.clear_graffiti(&key(1));
        assert!(settings.read(|inner| inner.overrides.is_empty()));
    }

    /// The generation moves with what a registration carries, and only then:
    /// a graffiti write, a write of the value already held, or forgetting a
    /// key with no such override makes no reader re-check every key.
    #[test]
    fn the_generation_moves_only_with_a_fee_recipient_or_gas_limit() {
        let settings = settings();
        let moved = |settings: &ProposerSettings, write: &dyn Fn(&ProposerSettings)| {
            let before = settings.generation();
            write(settings);
            settings.generation() != before
        };
        let address = H160([0x33; 20]);

        assert!(moved(&settings, &|s| s.set_fee_recipient(&key(1), address)));
        assert!(!moved(&settings, &|s| s.set_fee_recipient(&key(1), address)));
        assert!(moved(&settings, &|s| s.set_gas_limit(&key(1), 30_000_000)));
        assert!(!moved(&settings, &|s| s
            .set_graffiti(&key(1), Bytes32::repeat_byte(0x22))));
        assert!(!moved(&settings, &|s| s.clear_graffiti(&key(1))));
        assert!(moved(&settings, &|s| s.clear_gas_limit(&key(1))));
        assert!(!moved(&settings, &|s| s.clear_gas_limit(&key(1))));
        assert!(moved(&settings, &|s| s.clear_fee_recipient(&key(1))));
        assert!(!moved(&settings, &|s| s.clear_fee_recipient(&key(1))));
        assert!(moved(&settings, &|s| s.set_fee_recipient(&key(1), address)));
        assert!(moved(&settings, &|s| s.forget(&key(1))));

        settings.set_graffiti(&key(2), Bytes32::repeat_byte(0x22));
        assert!(!moved(&settings, &|s| s.forget(&key(2))));
        assert!(!moved(&settings, &|s| s.forget(&key(3))));
    }

    fn text(graffiti: &str) -> Option<Bytes32> {
        Some(graffiti_from_text(graffiti).expect("fits"))
    }

    /// A graffiti file at a fresh path holding `contents`, with the directory
    /// that keeps it alive. Read with a timeout a loaded runner cannot reach,
    /// so a slow read is not skipped for the next source.
    fn graffiti_file(contents: &str) -> (tempfile::TempDir, std::path::PathBuf, GraffitiFile) {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("graffiti.txt");
        std::fs::write(&path, contents).expect("writes");
        let file = GraffitiFile::open(&path)
            .expect("opens")
            .with_read_timeout(crate::graffiti_file::PATIENT_READ_TIMEOUT);
        (dir, path, file)
    }

    fn line(byte: u8, graffiti: &str) -> String {
        format!("0x{}: {graffiti}\n", hex::encode(key(byte).0))
    }

    /// The file's line for the key, then its `default` line, then the
    /// validator's own graffiti, then `--graffiti`: Lighthouse's order, a
    /// `default` line shadowing a validator's own graffiti included.
    #[tokio::test]
    async fn the_file_comes_first_then_the_validators_own_then_the_flag() {
        let contents = format!("default: wall\n{}", line(1, "from the file"));
        let (_dir, path, file) = graffiti_file(&contents);
        let settings = ProposerSettings::new(text("flag"), None).with_graffiti_file(Some(file));
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));
        settings.set_graffiti(&key(2), Bytes32::repeat_byte(0x33));

        assert_eq!(settings.next_graffiti(&key(1)).await, text("from the file"));
        assert_eq!(settings.next_graffiti(&key(2)).await, text("wall"));
        assert_eq!(settings.next_graffiti(&key(3)).await, text("wall"));

        // Without a `default` line, a key the file does not name falls
        // through to its own graffiti, then to the flag.
        std::fs::write(&path, line(1, "from the file")).expect("rewrites");
        assert_eq!(settings.next_graffiti(&key(1)).await, text("from the file"));
        assert_eq!(
            settings.next_graffiti(&key(2)).await,
            Some(Bytes32::repeat_byte(0x33))
        );
        assert_eq!(settings.next_graffiti(&key(3)).await, text("flag"));

        // A line deleted from the file stops applying at the next read.
        std::fs::write(&path, "").expect("empties");
        assert_eq!(
            settings.next_graffiti(&key(1)).await,
            Some(Bytes32::repeat_byte(0x22))
        );
    }

    /// A file that stopped parsing, or is gone, is skipped: the next source
    /// applies as if there were no file.
    #[tokio::test]
    async fn an_unreadable_file_falls_back_to_the_validators_own_then_the_flag() {
        let (_dir, path, file) = graffiti_file(&format!("default: wall\n{}", line(1, "mine")));
        let settings = ProposerSettings::new(text("flag"), None).with_graffiti_file(Some(file));
        settings.set_graffiti(&key(1), Bytes32::repeat_byte(0x22));

        std::fs::write(&path, "default: wall\nnot a line\n").expect("breaks");
        assert_eq!(
            settings.next_graffiti(&key(1)).await,
            Some(Bytes32::repeat_byte(0x22))
        );
        assert_eq!(settings.next_graffiti(&key(2)).await, text("flag"));

        std::fs::remove_file(&path).expect("removes");
        assert_eq!(
            settings.next_graffiti(&key(1)).await,
            Some(Bytes32::repeat_byte(0x22))
        );
        assert_eq!(settings.next_graffiti(&key(2)).await, text("flag"));
    }

    /// With no graffiti anywhere there is none to send, rather than 32 zero
    /// bytes the beacon node cannot tell from a chosen empty graffiti.
    #[tokio::test]
    async fn with_nothing_set_there_is_no_graffiti() {
        let settings = ProposerSettings::new(None, None);
        assert_eq!(settings.graffiti(&key(1)), None);
        assert_eq!(settings.next_graffiti(&key(1)).await, None);

        let (_dir, _path, file) = graffiti_file(&line(2, "only two"));
        let settings = ProposerSettings::new(None, None).with_graffiti_file(Some(file));
        assert_eq!(settings.next_graffiti(&key(1)).await, None);
        assert_eq!(settings.next_graffiti(&key(2)).await, text("only two"));

        let chosen_empty = ProposerSettings::new(text(""), None);
        assert_eq!(
            chosen_empty.next_graffiti(&key(1)).await,
            Some(Bytes32::ZERO)
        );
    }

    /// A builder configuration lives with the key's other overrides: the
    /// keymanager's answer and a proposal both resolve it, a change to it
    /// moves no registration generation (nothing a registration signs reads
    /// it), clearing it leaves no entry behind, and forgetting the key drops
    /// it with the rest.
    #[test]
    fn a_builder_config_is_an_override_like_the_others() {
        use crate::builder_config::{BuilderConfigBody, BuilderDefaults, StoredBuilderConfig};

        let settings = settings().with_builder_defaults(BuilderDefaults {
            min_bid: 3,
            boost_factor: 90,
            self_build_only: false,
        });
        assert_eq!(settings.resolved_builder_config(&key(1)).min_bid, 3);
        assert_eq!(
            settings
                .resolved_builder_config(&key(1))
                .builder_boost_factor,
            90
        );

        let body: BuilderConfigBody = serde_json::from_value(serde_json::json!({
            "min_bid": "7",
            "builders": [{ "url": "https://b.example" }],
        }))
        .unwrap();
        let stored = StoredBuilderConfig::from_body(&body).unwrap();
        let before = settings.generation();
        settings.apply(&key(1), SettingChange::BuilderConfig(Some(stored)));
        assert_eq!(settings.generation(), before, "no registration reads it");
        let resolved = settings.resolved_builder_config(&key(1));
        assert_eq!((resolved.min_bid, resolved.builder_boost_factor), (7, 90));
        assert_eq!(resolved.builders.len(), 1);
        assert_eq!(settings.resolved_builder_config(&key(2)).builders.len(), 0);

        // An empty configuration is no configuration: nothing is held.
        let empty = StoredBuilderConfig::default();
        settings.apply(&key(1), SettingChange::BuilderConfig(Some(empty)));
        assert_eq!(settings.overrides(&key(1)), Overrides::default());

        let stored = StoredBuilderConfig::from_body(&body).unwrap();
        settings.apply(&key(1), SettingChange::BuilderConfig(Some(stored)));
        settings.forget(&key(1));
        assert_eq!(settings.overrides(&key(1)), Overrides::default());
        assert_eq!(settings.generation(), before);
    }
}
