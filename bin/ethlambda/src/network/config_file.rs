//! Parsing one network's `config.yaml`.
//!
//! Three passes over the same text: [`Config`], the document's keys alone, to
//! report the ones no field claimed, and [`RenamedKeys`], for the values an
//! older file names differently.
//!
//! Passes of their own rather than one untyped map the typed ones read out of,
//! because this document has no untyped representation. Both
//! `TERMINAL_TOTAL_DIFFICULTY` and an unquoted `DEPOSIT_CONTRACT_ADDRESS`
//! parse as integers wider than `u64`, and `serde_yaml_ng::Value` has no
//! variant that holds one; serde's own buffering, which a
//! `#[serde(flatten)]` catch-all field would route every scalar through, is
//! no better. The key pass therefore reads its values as [`IgnoredAny`],
//! which skips each one whole rather than typing it. The file is a few
//! kilobytes and this runs once at startup.

use std::collections::BTreeMap;

use ethlambda_types::beacon::config::{
    AttestationSubnetCountIzar, Config, GasLimitScheduleError, SubnetsPerNodeIzar,
};
use ethlambda_types::beacon::primitives::Epoch;
use serde::Deserialize;
use serde::de::{IgnoredAny, Visitor};

/// What one `config.yaml` yields.
#[derive(Debug)]
pub(crate) struct ConfigFile {
    /// The typed runtime configuration, `PRESET_BASE` and `CONFIG_NAME`
    /// included.
    pub(crate) config: Config,
    /// Keys no field claimed: a typo, or a fork this build cannot process.
    pub(crate) ignored: Vec<String>,
    /// `(IZAR_FORK_EPOCH, PQ_FORK_EPOCH)` when the file names both and they
    /// differ: the fork runs at Izar's, as Prysm and Lodestar read it.
    pub(crate) pq_fork_epoch_set_aside: Option<(Epoch, Epoch)>,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum ConfigFileError {
    #[error("could not parse the network config: {0}")]
    Malformed(#[from] serde_yaml_ng::Error),
    #[error(
        "SECONDS_PER_SLOT ({seconds}) and SLOT_DURATION_MS ({millis}) disagree: \
         SECONDS_PER_SLOT * 1000 must equal SLOT_DURATION_MS"
    )]
    SlotTimeMismatch { seconds: u64, millis: u64 },
    #[error(
        "SLOT_DURATION_MS is {millis}, but a beacon slot is a non-zero whole number of seconds"
    )]
    SlotDurationNotWholeSeconds { millis: u64 },
    #[error(
        "SECONDS_PER_SLOT is {seconds}, too large for its SLOT_DURATION_MS \
         (SECONDS_PER_SLOT * 1000) to fit in a u64"
    )]
    SlotDurationOverflow { seconds: u64 },
    /// A schedule the specification forbids. Refused rather than read, as
    /// Lighthouse refuses it: with two entries at one epoch there is no one
    /// gas limit to report for it.
    #[error("GAS_LIMIT_SCHEDULE is malformed: {0}")]
    GasLimitSchedule(#[from] GasLimitScheduleError),
}

impl ConfigFile {
    /// Parse one `config.yaml`'s text.
    pub(crate) fn parse(text: &str) -> Result<Self, ConfigFileError> {
        let mut config: Config = serde_yaml_ng::from_str(text)?;
        let document: BTreeMap<String, IgnoredAny> = serde_yaml_ng::from_str(text)?;

        reconcile_slot_time(
            &mut config,
            document.contains_key("SECONDS_PER_SLOT"),
            document.contains_key("SLOT_DURATION_MS"),
        )?;
        config.gas_limit_schedule.check(config.gloas_fork_epoch)?;
        // Until consensus-specs #6044 merged the PQ fork into Izar, a file
        // named it `PQ_FORK_*`, and its subnet counts `*_PQ`: Izar's keys win,
        // each absent one taken from its older twin.
        let named = |key: &str| document.contains_key(key);
        let pq_fork_epoch_set_aside = config.settle_pq_fork_keys(named);
        serde_yaml_ng::from_str::<RenamedKeys>(text)?.fill_absent(&mut config, named);

        let (claimed, renamed) = (field_names::<Config>(), field_names::<RenamedKeys>());
        let ignored = document
            .into_keys()
            .filter(|key| !claimed.contains(&key.as_str()) && !renamed.contains(&key.as_str()))
            .collect();

        Ok(Self {
            config,
            ignored,
            pq_fork_epoch_set_aside,
        })
    }

    /// Log what was ignored, as one line naming each key.
    ///
    /// One line rather than one per key: a current `config.yaml` carries keys
    /// this build does not claim (EIP-7805's inclusion-list values, a feature
    /// fork's schedule), so per-key lines would flood every valid startup with
    /// one warning per ignored key and bury a real typo among them.
    ///
    /// A `PQ_FORK_EPOCH` set aside for Izar's is said on a line of its own, and
    /// so is a registration cutoff too close to Izar.
    pub(crate) fn warn_about_ignored_keys(&self) {
        if let Some((izar, pq)) = self.pq_fork_epoch_set_aside {
            tracing::warn!(
                izar_fork_epoch = izar,
                pq_fork_epoch = pq,
                "IZAR_FORK_EPOCH and PQ_FORK_EPOCH differ; the PQ fork runs at IZAR_FORK_EPOCH, \
                 as Prysm and Lodestar read it"
            );
        }
        if self.config.pq_registration_cutoff_is_too_late() {
            tracing::warn!(
                pq_registration_cutoff_epoch = self.config.pq_registration_cutoff_epoch.0,
                izar_fork_epoch = self.config.izar_fork_epoch.0,
                "PQ_REGISTRATION_CUTOFF_EPOCH is less than two epochs before IZAR_FORK_EPOCH; \
                 the last registrations cannot be final at the upgrade, which drops them"
            );
        }
        if self.ignored.is_empty() {
            return;
        }
        tracing::warn!(
            count = self.ignored.len(),
            keys = %self.ignored.join(", "),
            "Ignored config keys this build does not read"
        );
    }
}

/// Make `seconds_per_slot` and `slot_duration_ms` agree, from whichever the
/// file actually carried.
///
/// `Config` has a container-level serde `default`, so a missing key and a key
/// holding the default value parse identically; only the raw key set tells
/// them apart, hence the two flags. A beacon slot is a whole number of
/// seconds, and generated configs (kurtosis' ethereum-genesis-generator)
/// carry only `SLOT_DURATION_MS` since consensus-specs dropped
/// `SECONDS_PER_SLOT`, so:
/// - both present: they must agree, since either could be the stale one and
///   guessing would run every duty at the wrong time;
/// - only `SLOT_DURATION_MS`: it must be a non-zero whole number of seconds,
///   and the seconds are derived from it, rather than left at mainnet's 12;
/// - only `SECONDS_PER_SLOT`: the milliseconds are derived from it, and a
///   value whose milliseconds do not fit in a `u64` is refused rather than
///   saturated, which would leave the two fields disagreeing;
/// - neither: the defaults stand.
///
/// Shared by a loaded directory and the built-in networks, which both parse
/// through [`ConfigFile::parse`], so one place owns the rule. A zero
/// `SECONDS_PER_SLOT` passes here (0 ms agrees with it) and is refused by the
/// directory loader.
fn reconcile_slot_time(
    config: &mut Config,
    has_seconds: bool,
    has_millis: bool,
) -> Result<(), ConfigFileError> {
    match (has_seconds, has_millis) {
        (true, true) => {
            let (seconds, millis) = (config.seconds_per_slot, config.slot_duration_ms);
            if seconds.checked_mul(1_000) != Some(millis) {
                return Err(ConfigFileError::SlotTimeMismatch { seconds, millis });
            }
        }
        (false, true) => {
            let millis = config.slot_duration_ms;
            if millis == 0 || !millis.is_multiple_of(1_000) {
                return Err(ConfigFileError::SlotDurationNotWholeSeconds { millis });
            }
            config.seconds_per_slot = millis / 1_000;
        }
        (true, false) => {
            let seconds = config.seconds_per_slot;
            config.slot_duration_ms = seconds
                .checked_mul(1_000)
                .ok_or(ConfigFileError::SlotDurationOverflow { seconds })?;
        }
        (false, false) => {}
    }
    Ok(())
}

/// The subnet counts under the names a `config.yaml` gave them before
/// consensus-specs #6044, `*_PQ` for today's `*_IZAR`.
///
/// Read in a pass of its own rather than through a `#[serde(alias)]` on
/// [`Config`]'s fields: a file shared by clients on both sides of the rename
/// names each count twice, as orb-devnet-1's names the fork's epoch, and an
/// alias refuses that as a duplicate field.
#[derive(Default, Deserialize)]
#[serde(default, rename_all = "SCREAMING_SNAKE_CASE")]
struct RenamedKeys {
    attestation_subnet_count_pq: Option<AttestationSubnetCountIzar>,
    subnets_per_node_pq: Option<SubnetsPerNodeIzar>,
}

impl RenamedKeys {
    /// Give `config` each value whose current key the file does not name,
    /// `named(key)` answering whether it does.
    fn fill_absent(self, config: &mut Config, named: impl Fn(&str) -> bool) {
        if let Some(count) = self.attestation_subnet_count_pq
            && !named("ATTESTATION_SUBNET_COUNT_IZAR")
        {
            config.attestation_subnet_count_izar = count;
        }
        if let Some(count) = self.subnets_per_node_pq
            && !named("SUBNETS_PER_NODE_IZAR")
        {
            config.subnets_per_node_izar = count;
        }
    }
}

/// The keys `T`'s derived `Deserialize` accepts.
///
/// serde's derive hands its field list to `Deserializer::deserialize_struct`
/// and nowhere else, so capturing that argument is how a caller reads it from
/// outside the macro. Asking the derive rather than keeping a list here is
/// what holds the two in step: a field added to [`Config`] is claimed here
/// with nothing to update.
fn field_names<T: for<'de> Deserialize<'de>>() -> &'static [&'static str] {
    let mut fields: &'static [&'static str] = &[];
    // Always `Err`: the list arrives before any field is read, and there is
    // nothing here to build a `T` out of.
    let _ = T::deserialize(CaptureFields(&mut fields));
    fields
}

/// A deserializer that answers nothing and takes only the field list.
struct CaptureFields<'a>(&'a mut &'static [&'static str]);

impl<'de> serde::Deserializer<'de> for CaptureFields<'_> {
    // Borrowed rather than declared: nothing reads the message, so the type
    // only has to satisfy `de::Error`.
    type Error = serde::de::value::Error;

    fn deserialize_struct<V>(
        self,
        _name: &'static str,
        fields: &'static [&'static str],
        _visitor: V,
    ) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        *self.0 = fields;
        Err(serde::de::Error::custom("field list captured"))
    }

    fn deserialize_any<V>(self, _visitor: V) -> Result<V::Value, Self::Error>
    where
        V: Visitor<'de>,
    {
        // Reached only if `T` stops deserializing as a plain struct: a
        // `#[serde(flatten)]` field makes the derive call `deserialize_map`
        // and publish no field list at all. The capture then stays empty and
        // every key reads as ignored, which the tests below fail on.
        Err(serde::de::Error::custom("not a plain struct"))
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map enum identifier ignored_any
    }
}

#[cfg(test)]
mod tests {
    use ethlambda_types::beacon::constants;
    use ethlambda_types::beacon::fork::ForkName;

    use super::*;

    const DEVNET: &str = include_str!("../../tests/fixtures/networks/devnet/config.yaml");
    const MAINNET: &str = include_str!("../../assets/mainnet/config.yaml");

    #[test]
    fn slot_time_keys_are_reconciled_whichever_are_present() {
        let both_agree =
            ConfigFile::parse("SECONDS_PER_SLOT: 12\nSLOT_DURATION_MS: 12000").unwrap();
        assert_eq!(both_agree.config.slot_duration_ms, 12_000);

        let err = ConfigFile::parse("SECONDS_PER_SLOT: 12\nSLOT_DURATION_MS: 6000").unwrap_err();
        assert!(
            matches!(err, ConfigFileError::SlotTimeMismatch { .. }),
            "got {err}"
        );

        let secs_only = ConfigFile::parse("SECONDS_PER_SLOT: 6").unwrap();
        assert_eq!(secs_only.config.slot_duration_ms, 6_000);

        let millis_only = ConfigFile::parse("SLOT_DURATION_MS: 6000").unwrap();
        assert_eq!(millis_only.config.seconds_per_slot, 6);
    }

    #[test]
    fn seconds_only_is_refused_once_its_milliseconds_overflow() {
        let largest = u64::MAX / 1_000;
        let at_limit = ConfigFile::parse(&format!("SECONDS_PER_SLOT: {largest}")).unwrap();
        assert_eq!(at_limit.config.seconds_per_slot, largest);
        assert_eq!(at_limit.config.slot_duration_ms, largest * 1_000);

        let past_limit = largest + 1;
        let err = ConfigFile::parse(&format!("SECONDS_PER_SLOT: {past_limit}")).unwrap_err();
        assert!(
            matches!(err, ConfigFileError::SlotDurationOverflow { seconds } if seconds == past_limit),
            "got {err}"
        );
    }

    #[test]
    fn the_devnets_values_are_read() {
        let parsed = ConfigFile::parse(DEVNET).unwrap();
        assert_eq!(parsed.config.config_name.as_str(), "ethlambda-devnet");
        assert_eq!(parsed.config.preset_base.as_str(), "mainnet");
        assert_eq!(parsed.config.deposit_chain_id, 3_151_908);
        assert_eq!(parsed.config.seconds_per_slot, 6);
    }

    #[test]
    fn a_key_with_no_reader_in_this_build_is_reported_as_ignored() {
        // EIP-7805's inclusion lists are a feature fork upstream, not part of
        // any fork this build models.
        let parsed = ConfigFile::parse(DEVNET).unwrap();
        assert!(
            parsed
                .ignored
                .contains(&"INCLUSION_LIST_DUE_BPS".to_string()),
            "INCLUSION_LIST_DUE_BPS not reported"
        );
        let feature_fork =
            ConfigFile::parse("EIP7805_FORK_VERSION: 0xe7805000\nEIP7805_FORK_EPOCH: 5\n").unwrap();
        // Reported in key order, whatever order the file lists them in.
        assert_eq!(
            feature_fork.ignored,
            ["EIP7805_FORK_EPOCH", "EIP7805_FORK_VERSION"]
        );
    }

    #[test]
    fn the_heze_keys_are_claimed_rather_than_ignored() {
        // HEZE_* used to be reported as ignored; `Config` has fields for them
        // now, so they must not be.
        let parsed = ConfigFile::parse(DEVNET).unwrap();
        for key in ["HEZE_FORK_VERSION", "HEZE_FORK_EPOCH"] {
            assert!(
                !parsed.ignored.contains(&key.to_string()),
                "{key} reported as ignored"
            );
        }
        assert_eq!(parsed.config.fork_version(ForkName::Heze), [0x08, 0, 0, 0]);
        assert_eq!(
            parsed.config.fork_epoch(ForkName::Heze),
            constants::FAR_FUTURE_EPOCH
        );

        // hegota-devnet-0's schedule: gloas at genesis, heze an epoch later.
        let scheduled = ConfigFile::parse("GLOAS_FORK_EPOCH: 0\nHEZE_FORK_EPOCH: 1\n").unwrap();
        assert!(scheduled.ignored.is_empty(), "{:?}", scheduled.ignored);
        assert_eq!(scheduled.config.fork_at_epoch(0), ForkName::Gloas);
        assert_eq!(scheduled.config.fork_at_epoch(1), ForkName::Heze);
    }

    #[test]
    fn the_gas_limit_schedule_is_claimed_rather_than_ignored() {
        // The devnet's is empty, Sepolia's, Hoodi's and Platåberget's are not;
        // none is reported as ignored any more.
        for text in [
            DEVNET,
            include_str!("../../assets/sepolia/config.yaml"),
            include_str!("../../assets/hoodi/config.yaml"),
            include_str!("../../assets/plataberget/config.yaml"),
        ] {
            let parsed = ConfigFile::parse(text).unwrap();
            assert!(
                !parsed.ignored.iter().any(|key| key == "GAS_LIMIT_SCHEDULE"),
                "GAS_LIMIT_SCHEDULE reported as ignored"
            );
        }
        let sepolia = ConfigFile::parse(include_str!("../../assets/sepolia/config.yaml")).unwrap();
        assert_eq!(
            sepolia.config.gas_limit_schedule.gas_limit_at(353_024),
            Some(200_000_000)
        );
    }

    /// The PQ fork is read off `IZAR_FORK_*` first, each absent key taken
    /// from its `PQ_FORK_*` twin: orb-devnet-1's file (both pairs, one epoch,
    /// two versions), an Izar-only file (Prysm's and Lodestar's keys) and a
    /// PQ-only one (the genesis generator before Izar) all run it at the
    /// epoch named, under the version Izar's key names when there is one.
    #[test]
    fn the_pq_fork_is_read_off_izars_keys_first() {
        let shared = "IZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: 5\n\
                      PQ_FORK_VERSION: 0xef000038\nPQ_FORK_EPOCH: 5\n";
        let izar_only = "IZAR_FORK_VERSION: 0xa0000038\nIZAR_FORK_EPOCH: 5\n";
        for text in [shared, izar_only] {
            let parsed = ConfigFile::parse(text).unwrap();
            assert_eq!(parsed.pq_fork_epoch_set_aside, None);
            assert_eq!(parsed.config.fork_version(ForkName::Pq), [0xa0, 0, 0, 0x38]);
            assert_eq!(parsed.config.fork_epoch(ForkName::Pq), 5);
            assert_eq!(parsed.config.pq_fork_epoch.0, 5);
            assert!(parsed.ignored.is_empty(), "{:?}", parsed.ignored);
        }

        // A file naming no Izar key runs at PQ's, under its version.
        let pq_alone =
            ConfigFile::parse("PQ_FORK_VERSION: 0xef000038\nPQ_FORK_EPOCH: 5\n").unwrap();
        assert_eq!(pq_alone.config.izar_fork_epoch.0, 5);
        assert_eq!(
            pq_alone.config.fork_version(ForkName::Pq),
            [0xef, 0, 0, 0x38]
        );
        let unscheduled = ConfigFile::parse("ALTAIR_FORK_EPOCH: 0\n").unwrap();
        assert_eq!(
            unscheduled.config.fork_epoch(ForkName::Pq),
            constants::FAR_FUTURE_EPOCH
        );
        assert_eq!(
            unscheduled.config.fork_version(ForkName::Pq),
            Config::mainnet().fork_version(ForkName::Pq)
        );

        // Two epochs: Izar's is taken, not refused, and the warning names
        // both.
        let apart = ConfigFile::parse("IZAR_FORK_EPOCH: 4\nPQ_FORK_EPOCH: 5\n").unwrap();
        assert_eq!(apart.pq_fork_epoch_set_aside, Some((4, 5)));
        assert_eq!(apart.config.fork_epoch(ForkName::Pq), 4);
    }

    /// The subnet counts are read off their `*_IZAR` keys, off the `*_PQ`
    /// ones they were renamed from when a file has no other, and off Izar's
    /// when it names both, which must not be a parse error. Neither name is
    /// reported as ignored.
    #[test]
    fn the_izar_subnet_counts_are_read_under_their_older_names_too() {
        let izar = "ATTESTATION_SUBNET_COUNT_IZAR: 2\nSUBNETS_PER_NODE_IZAR: 3\n";
        let pq = "ATTESTATION_SUBNET_COUNT_PQ: 2\nSUBNETS_PER_NODE_PQ: 3\n";
        let both = "ATTESTATION_SUBNET_COUNT_PQ: 8\nSUBNETS_PER_NODE_PQ: 9\n\
                    ATTESTATION_SUBNET_COUNT_IZAR: 2\nSUBNETS_PER_NODE_IZAR: 3\n";
        // Key by key: each count from the one name the file gives it.
        let mixed = "ATTESTATION_SUBNET_COUNT_IZAR: 2\nSUBNETS_PER_NODE_PQ: 3\n";
        for text in [izar, pq, both, mixed] {
            let parsed = ConfigFile::parse(text).unwrap();
            assert_eq!(parsed.config.attestation_subnet_count_izar.0, 2, "{text}");
            assert_eq!(parsed.config.subnets_per_node_izar.0, 3, "{text}");
            assert!(parsed.ignored.is_empty(), "{:?}", parsed.ignored);
        }

        // Neither: the defaults stand, in a file whose integers wider than
        // `u64` this pass has to skip too.
        let parsed = ConfigFile::parse(MAINNET).unwrap();
        assert_eq!(parsed.config.attestation_subnet_count_izar.0, 1);
        assert_eq!(parsed.config.subnets_per_node_izar.0, 1);

        // An older name's value is checked like any other.
        assert!(matches!(
            ConfigFile::parse("SUBNETS_PER_NODE_PQ: many\n"),
            Err(ConfigFileError::Malformed(_))
        ));
    }

    #[test]
    fn a_gas_limit_schedule_the_specification_forbids_is_refused() {
        let before_gloas = concat!(
            "GLOAS_FORK_EPOCH: 10\n",
            "GAS_LIMIT_SCHEDULE:\n",
            "  - EPOCH: 9\n",
            "    GAS_LIMIT: 100000000\n",
        );
        let err = ConfigFile::parse(before_gloas).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigFileError::GasLimitSchedule(GasLimitScheduleError::BeforeGloas {
                    epoch: 9,
                    gloas_fork_epoch: 10
                })
            ),
            "got {err}"
        );

        let shared_epoch = concat!(
            "GLOAS_FORK_EPOCH: 10\n",
            "GAS_LIMIT_SCHEDULE:\n",
            "  - EPOCH: 10\n",
            "    GAS_LIMIT: 100000000\n",
            "  - EPOCH: 10\n",
            "    GAS_LIMIT: 200000000\n",
        );
        let err = ConfigFile::parse(shared_epoch).unwrap_err();
        assert!(
            matches!(
                err,
                ConfigFileError::GasLimitSchedule(GasLimitScheduleError::DuplicateEpoch {
                    epoch: 10
                })
            ),
            "got {err}"
        );

        // Starting at the fork itself is allowed.
        let from_gloas = concat!(
            "GLOAS_FORK_EPOCH: 10\n",
            "GAS_LIMIT_SCHEDULE:\n",
            "  - EPOCH: 10\n",
            "    GAS_LIMIT: 100000000\n",
            "  - EPOCH: 11\n",
            "    GAS_LIMIT: 200000000\n",
        );
        ConfigFile::parse(from_gloas).unwrap();
    }

    #[test]
    fn the_gloas_keys_are_claimed_rather_than_ignored() {
        // GLOAS_* and PAYLOAD_DUE_BPS used to be reported as ignored; now
        // that `Config` has fields for them, they must not be.
        let parsed = ConfigFile::parse(DEVNET).unwrap();
        for key in ["GLOAS_FORK_VERSION", "GLOAS_FORK_EPOCH", "PAYLOAD_DUE_BPS"] {
            assert!(
                !parsed.ignored.contains(&key.to_string()),
                "{key} reported as ignored"
            );
        }
        assert_eq!(parsed.config.gloas_fork_version, [0x07, 0, 0, 0]);
    }

    #[test]
    fn preset_base_and_config_name_are_not_reported_as_ignored() {
        // Both are `Config` fields now, so the derive claims them.
        let parsed = ConfigFile::parse(DEVNET).unwrap();
        assert!(!parsed.ignored.iter().any(|key| key == "PRESET_BASE"));
        assert!(!parsed.ignored.iter().any(|key| key == "CONFIG_NAME"));
    }

    #[test]
    fn a_valid_mainnet_config_reports_nothing_ignored() {
        let parsed = ConfigFile::parse(MAINNET).unwrap();
        assert!(
            parsed.ignored.is_empty(),
            "unexpectedly ignored: {:?}",
            parsed.ignored
        );
    }

    #[test]
    fn a_misspelled_key_is_reported_as_ignored() {
        let parsed = ConfigFile::parse("SECONDS_PER_SLOTT: 12").unwrap();
        assert_eq!(parsed.ignored, ["SECONDS_PER_SLOTT"]);
    }

    #[test]
    fn a_malformed_document_is_an_error() {
        let err = ConfigFile::parse("ALTAIR_FORK_EPOCH: [1, 2]")
            .unwrap_err()
            .to_string();
        assert!(err.contains("ALTAIR_FORK_EPOCH"), "got {err}");
    }

    #[test]
    fn the_claimed_keys_come_from_the_derive() {
        let claimed = field_names::<Config>();
        // A populated list is what proves the capture fired at all.
        assert!(claimed.contains(&"ALTAIR_FORK_EPOCH"));
        // The one renamed field is listed under its wire name, not its Rust
        // one, so a rename stays claimed without a second edit here.
        assert!(claimed.contains(&"MAX_BLOBS_PER_BLOCK"));
        assert!(!claimed.contains(&"MAX_BLOBS_PER_BLOCK_DENEB"));
        // `#[serde(skip)]` fields are not deserialized, so the derive does not
        // list them: a config carrying one is ignored, and reported as such.
        assert!(!claimed.contains(&"GENESIS_TIME"));
    }

    #[test]
    fn the_document_has_no_untyped_representation() {
        // Why the key pass reads `IgnoredAny` values, and why the three passes
        // cannot collapse into one map the others read out of: both of these
        // parse as integers wider than `u64`, which `Value` cannot hold.
        for line in [
            "TERMINAL_TOTAL_DIFFICULTY: 58750000000000000000000",
            "DEPOSIT_CONTRACT_ADDRESS: 0x00000000219ab540356cBB839Cbe05303d7705Fa",
        ] {
            let err = serde_yaml_ng::from_str::<serde_yaml_ng::Mapping>(line).unwrap_err();
            assert!(
                err.to_string().contains("invalid type: integer"),
                "got {err}"
            );
        }
        // Skipping the values rather than typing them is what makes the same
        // document readable, which is what `parse` relies on.
        serde_yaml_ng::from_str::<BTreeMap<String, IgnoredAny>>(MAINNET).unwrap();
    }
}
