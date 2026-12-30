//! Startup of the `eth.telemetry/0.6` measurement events
//! (`--telemetry-events`), for `ethlambda beacon` and `ethlambda validator`.
//!
//! [`requested`] reads the flags and the standard `OTEL_*` settings before
//! the node does anything else, so a configuration error stops startup
//! early; [`start`] builds every selected profile's context once the chain is
//! known, and installs the process's recorder. Nothing here waits for the
//! collector: an unreachable one never delays startup.

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ethlambda_p2p::beacon::fork_schedule::ForkSchedule;
use ethlambda_telemetry::pq_events::{
    self, BEACON_SELECTORS, Event, ExportSettings, Role, Selectors, StartParams,
    VALIDATOR_SELECTORS, orbit,
};
use ethlambda_types::beacon::{
    config::Config,
    constants::XMSS_SIGNATURE_SIZE,
    fork::ForkName,
    preset,
    primitives::Root,
    signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
};

/// The measurement configuration a process was started with, checked.
#[derive(Debug)]
pub(crate) struct Requested {
    role: Role,
    selectors: Selectors,
    attestation_slots: Option<Vec<u64>>,
    ptc_slots: Option<Vec<u64>>,
    settings: ExportSettings,
}

impl Requested {
    #[cfg(test)]
    pub(crate) fn selectors(&self) -> Selectors {
        self.selectors
    }
}

/// Check `--telemetry-events`, `--telemetry-attestation-slots` and the
/// `OTEL_*` settings; `None` when no event is selected.
pub(crate) fn requested(
    role: Role,
    events: Option<&str>,
    attestation_slots: Option<&[u64]>,
) -> Result<Option<Requested>, String> {
    requested_with(role, events, attestation_slots, || {
        ExportSettings::from_env(role.default_service_name())
    })
}

/// [`requested`] with the settings read by `settings`, which is not called
/// when no event is selected.
pub(crate) fn requested_with(
    role: Role,
    events: Option<&str>,
    attestation_slots: Option<&[u64]>,
    settings: impl FnOnce() -> Result<ExportSettings, String>,
) -> Result<Option<Requested>, String> {
    let Some(events) = events else {
        if attestation_slots.is_some() {
            return Err(
                "--telemetry-attestation-slots requires --telemetry-events=cl-attestation".into(),
            );
        }
        return Ok(None);
    };
    let allowed = match role {
        Role::BeaconNode => BEACON_SELECTORS,
        Role::ValidatorClient => VALIDATOR_SELECTORS,
    };
    let selectors = Selectors::parse(events, allowed)?;
    if attestation_slots.is_some() && !selectors.cl_attestation {
        return Err(
            "--telemetry-attestation-slots requires --telemetry-events to select cl-attestation"
                .into(),
        );
    }
    let settings = settings().map_err(|err| format!("telemetry events: {err}"))?;
    Ok(Some(Requested {
        role,
        selectors,
        attestation_slots: attestation_slots.map(<[u64]>::to_vec),
        ptc_slots: None,
        settings,
    }))
}

/// Add `--telemetry-ptc-slots` (a beacon node's only) to what [`requested`]
/// checked: it needs `--telemetry-events` to select `cl-ptc`.
pub(crate) fn with_ptc_slots(
    requested: Option<Requested>,
    ptc_slots: Option<&[u64]>,
) -> Result<Option<Requested>, String> {
    let Some(ptc_slots) = ptc_slots else {
        return Ok(requested);
    };
    match requested {
        Some(requested) if requested.selectors.cl_ptc => Ok(Some(Requested {
            ptc_slots: Some(ptc_slots.to_vec()),
            ..requested
        })),
        _ => Err("--telemetry-ptc-slots requires --telemetry-events to select cl-ptc".into()),
    }
}

/// What the chain says about itself, for the contexts.
pub(crate) struct Chain<'a> {
    /// With the chain's own blob limits, which its fork digests hash.
    pub(crate) config: &'a Config,
    pub(crate) genesis_validators_root: Root,
}

/// The Orbit profile's chain settings: the PQ block signature caps of the
/// active preset, and every fork digest a PQ block can be published under,
/// from the schedule the node's own gossip topics follow. That is the fork's
/// own and one per blob schedule entry after it. Where PQ is not scheduled
/// there is no such block, and the one context names the digest in force
/// `now`.
pub(crate) fn orbit_params(chain: &Chain<'_>, now: SystemTime) -> orbit::ChainParams {
    let schedule = ForkSchedule::new(chain.config, chain.genesis_validators_root);
    let mut digests: Vec<(u64, [u8; 4])> = schedule
        .entries()
        .iter()
        .filter(|entry| entry.fork == ForkName::Pq)
        .map(|entry| {
            let first_slot = compute_start_slot_at_epoch(entry.activation_epoch);
            (first_slot, entry.digest)
        })
        .collect();
    if digests.is_empty() {
        let since_genesis = now
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .saturating_sub(Duration::from_secs(chain.config.genesis_time));
        let slot = since_genesis.as_millis() / u128::from(chain.config.slot_duration_ms.max(1));
        let epoch = compute_epoch_at_slot(u64::try_from(slot).unwrap_or(u64::MAX));
        digests.push((0, schedule.digest_at(epoch)));
    }
    orbit::ChainParams {
        digests,
        limits: orbit::SignatureLimits {
            total: preset::max_attestation_signatures_per_block(),
            orbit: preset::max_orbit_attestation_signatures_per_block(),
            // They have no budget of their own since consensus-specs #6135, and
            // a block carries none under EIP-8560.
            attester_slashing: 0,
            xmss_signature_bytes: XMSS_SIGNATURE_SIZE as u64,
        },
    }
}

/// Hand the Orbit profile the fork digests of a schedule the process adopted
/// while it runs (see [`orbit_params`]): its records name them from then on,
/// a new digest under a context of its own. Nothing while the profile is off.
pub(crate) fn schedule_changed(chain: &Chain<'_>) {
    if orbit::is_enabled() {
        orbit::schedule_changed(&orbit_params(chain, SystemTime::now()).digests);
    }
}

/// Account for the proposal duties a validator client was asked to measure
/// and cannot, for want of the fork digest they would be reported under.
pub(crate) fn unmeasured_duties() {
    pq_events::record_unmeasured(&[Event::OrbitDutyScheduled, Event::OrbitDutyCompleted]);
}

/// Build the selected profiles' contexts and install the process's recorder.
/// Must run on the Tokio runtime, after the preset is selected.
pub(crate) fn start(
    requested: Requested,
    chain: &Chain<'_>,
    execution_engine: bool,
    client_revision: &str,
) -> Result<(), String> {
    let params = StartParams {
        role: requested.role,
        selectors: requested.selectors,
        execution_engine,
        genesis_validators_root: chain.genesis_validators_root.0,
        genesis_time: chain.config.genesis_time,
        slot_duration: Duration::from_millis(chain.config.slot_duration_ms),
        slots_per_epoch: preset::slots_per_epoch(),
        client_revision,
        attestation_slots: requested.attestation_slots,
        ptc_slots: requested.ptc_slots,
        orbit: requested
            .selectors
            .orbit
            .then(|| orbit_params(chain, SystemTime::now())),
    };
    let config = pq_events::build_config_with(&params, requested.settings)?;
    tracing::info!(
        selectors = %requested.selectors.canonical(),
        endpoint = %config.settings.endpoint_authority(),
        "Exporting telemetry events over OTLP"
    );
    pq_events::start(config)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_telemetry::pq_events::Protocol;
    use ethlambda_types::beacon::{
        config::BlobScheduleEntry, constants::FAR_FUTURE_EPOCH, fork_digest::compute_fork_digest,
    };

    fn settings() -> Result<ExportSettings, String> {
        Ok(ExportSettings::new(
            "http://127.0.0.1:4317",
            Protocol::Grpc,
            "node-a",
            "ethlambda-bn",
        ))
    }

    #[test]
    fn the_slot_option_needs_the_attestation_selector() {
        assert!(
            requested_with(Role::BeaconNode, None, None, settings)
                .unwrap()
                .is_none()
        );
        assert!(requested_with(Role::BeaconNode, None, Some(&[1]), settings).is_err());
        assert!(requested_with(Role::BeaconNode, Some("cl,orbit"), Some(&[1]), settings).is_err());
        let ok = requested_with(
            Role::BeaconNode,
            Some("cl-attestation"),
            Some(&[1]),
            settings,
        )
        .unwrap()
        .unwrap();
        assert!(ok.selectors().cl_attestation);
    }

    #[test]
    fn the_ptc_slot_option_needs_the_ptc_selector() {
        let requested = |events| requested_with(Role::BeaconNode, events, None, settings).unwrap();
        assert!(with_ptc_slots(None, None).unwrap().is_none());
        assert!(with_ptc_slots(None, Some(&[1])).is_err());
        assert!(with_ptc_slots(requested(Some("cl,cl-attestation,orbit")), Some(&[1])).is_err());
        let ok = with_ptc_slots(requested(Some("cl,cl-ptc")), Some(&[6, 10]))
            .unwrap()
            .unwrap();
        assert!(ok.selectors().cl_ptc);
        assert_eq!(ok.ptc_slots.as_deref(), Some(&[6, 10][..]));
        // Without the option the profile samples every slot.
        let every = with_ptc_slots(requested(Some("cl-ptc")), None)
            .unwrap()
            .unwrap();
        assert_eq!(every.ptc_slots, None);
    }

    #[test]
    fn each_process_takes_its_own_selectors() {
        assert!(requested_with(Role::ValidatorClient, Some("orbit"), None, settings).is_ok());
        for refused in ["cl", "cl-attestation", "cl-ptc", "pq", "*"] {
            assert!(
                requested_with(Role::ValidatorClient, Some(refused), None, settings).is_err(),
                "{refused}"
            );
        }
        assert!(
            requested_with(
                Role::BeaconNode,
                Some("cl,cl-attestation,cl-ptc,orbit"),
                None,
                settings
            )
            .is_ok()
        );
    }

    #[test]
    fn a_bad_otel_setting_is_a_startup_error() {
        let bad = || {
            Err::<ExportSettings, _>("OTEL_RESOURCE_ATTRIBUTES must provide eth.node.id".to_owned())
        };
        let err = requested_with(Role::BeaconNode, Some("cl"), None, bad).unwrap_err();
        assert!(err.contains("eth.node.id"));
        // Not read at all when no event is selected.
        assert!(
            requested_with(Role::BeaconNode, None, None, bad)
                .unwrap()
                .is_none()
        );
    }

    /// PQ at epoch 4, with blob schedule entries before it, at 6 and at 9.
    fn pq_config() -> Config {
        let mut config = ForkName::ALL
            .into_iter()
            .filter(|&fork| fork < ForkName::Pq)
            .fold(Config::active(), |config, fork| {
                config.with_fork_epoch(fork, 0)
            })
            .with_fork_epoch(ForkName::Pq, 4);
        let entry = |epoch, max_blobs_per_block| BlobScheduleEntry {
            epoch,
            max_blobs_per_block,
        };
        config.blob_schedule = vec![entry(2, 12), entry(6, 15), entry(9, 21)]
            .try_into()
            .unwrap();
        config
    }

    /// Every PQ-era digest is named, each from the slot it takes effect at,
    /// and they are the digests the node's gossip topics carry.
    #[test]
    fn the_orbit_contexts_follow_the_blob_schedule() {
        let config = pq_config();
        let root = Root::repeat_byte(7);
        let chain = Chain {
            config: &config,
            genesis_validators_root: root,
        };
        let params = orbit_params(&chain, UNIX_EPOCH);
        let digest = |epoch| compute_fork_digest(&config, root, epoch);
        let first_slot = compute_start_slot_at_epoch;
        assert_eq!(
            params.digests,
            [
                (first_slot(4), digest(4)),
                (first_slot(6), digest(6)),
                (first_slot(9), digest(9)),
            ]
        );
        assert_ne!(digest(4), digest(6));
        assert_eq!(digest(6), digest(8));
        assert_eq!(
            params.limits.total,
            preset::max_attestation_signatures_per_block()
        );
        assert_eq!(params.limits.xmss_signature_bytes, 2_264);
    }

    /// With PQ unscheduled, the digest in force when the process starts.
    #[test]
    fn without_pq_the_orbit_context_names_the_digest_in_force() {
        let mut config = pq_config().with_fork_epoch(ForkName::Pq, FAR_FUTURE_EPOCH);
        config.genesis_time = 1_000;
        let root = Root::repeat_byte(7);
        let chain = Chain {
            config: &config,
            genesis_validators_root: root,
        };
        let epoch_ms = preset::slots_per_epoch() * config.slot_duration_ms;
        let at_epoch = |epoch: u64| {
            UNIX_EPOCH + Duration::from_secs(1_000) + Duration::from_millis(epoch * epoch_ms)
        };
        for epoch in [0, 2, 7] {
            assert_eq!(
                orbit_params(&chain, at_epoch(epoch)).digests,
                [(0, compute_fork_digest(&config, root, epoch))],
                "epoch {epoch}"
            );
        }
        // Before genesis, the chain's first.
        assert_eq!(
            orbit_params(&chain, UNIX_EPOCH).digests,
            [(0, compute_fork_digest(&config, root, 0))]
        );
    }
}
