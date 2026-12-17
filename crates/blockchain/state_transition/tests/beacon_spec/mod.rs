//! Loading the Ethereum consensus spec test fixtures.
//!
//! The fixture tree is the definition of correctness for this crate. Every
//! runner below discovers its cases from disk rather than listing them, so a
//! fixture release that adds cases is picked up without touching code, and a
//! suite that silently stops matching any case fails instead of reporting green.
//!
//! # Layout
//!
//! The two release tarballs (mainnet, minimal) both unpack to
//! `tests/<config>/...`, so they extract into one directory:
//!
//! ```text
//! consensus-spec-tests/tests/<config>/<fork>/<runner>/<handler>/<suite>/<case>/
//! ```
//!
//! `<config>` is the preset name. Since the preset is compiled in, a test run
//! walks only the tree matching its own build. The BLS and KZG vectors are a
//! separate, preset-independent download (`make cryptography-specs`; see
//! [`crypto_root`]), in a flatter layout with no fork or suite level:
//!
//! ```text
//! cryptography-specs/tests/<kind>/<handler>/<case>/
//! ```
//!
//! consensus-specs shipped these itself, under a `general` config, through
//! v1.7.0-alpha.12; v1.7.0-alpha.13 (consensus-specs #5398) moved them to
//! `ethereum/cryptography-specs` instead, and `general` is gone from this tree.
//!
//! # File formats
//!
//! State and container files are `.ssz_snappy`: SSZ, compressed with *raw*
//! snappy, not the framed format. Everything else is YAML.

#![allow(
    dead_code,
    reason = "each runner uses a different part of this harness"
)]

pub mod bls;
pub mod epoch_processing;
pub mod fast_confirmation;
pub mod fork;
pub mod fork_choice;
pub mod genesis;
pub mod gossip;
pub mod harness;
pub mod kzg;
pub mod merkle_proof;
pub mod networking;
pub mod operations;
pub mod rewards;
pub mod sanity;
pub mod shuffling;
pub mod ssz_static;
pub mod sync;
pub mod transition;

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use ethlambda_state_transition::beacon::ForkName;
use ethlambda_state_transition::beacon::config::Config;
use ethlambda_state_transition::beacon::containers::BeaconState;
use ethlambda_state_transition::beacon::preset::Preset;
use libssz::SszDecode;
use libtest_mimic::{Failed, Trial};
use serde::de::DeserializeOwned;

/// The environment variable naming the preset a run tests: `mainnet` or
/// `minimal`. Unset runs [`Preset::DEFAULT`].
pub const PRESET_VAR: &str = "BEACON_SPEC_PRESET";

/// Run this process on the preset [`PRESET_VAR`] names, before any runner
/// reads one.
///
/// One build serves both fixture trees: the preset is a runtime choice, so
/// testing minimal is this selection, not a second compilation. A run is
/// still one preset, since a process runs one.
pub fn select_preset() {
    let Ok(name) = std::env::var(PRESET_VAR) else {
        return;
    };
    let preset: Preset = name
        .parse()
        .unwrap_or_else(|_| panic!("{PRESET_VAR}={name} names neither mainnet nor minimal"));
    Preset::select(preset).expect("the harness selects before anything reads a preset");
}

/// The configuration directory whose fixtures match the preset this run
/// tests.
pub fn preset() -> &'static str {
    Preset::active().name()
}

/// The active preset's configuration with every fork up to and including `case.fork`
/// pulled back to genesis, never a later one.
///
/// The fallback [`case_config`] uses when a case carries no `config.yaml` of
/// its own to read a fork schedule from. Those vectors are generated as if
/// their own fork, and every one before it, had activated at genesis: the
/// ones that ship a `config.yaml` set exactly that, apart from deliberate
/// pre-fork cases such as `payload_attestation`'s
/// `process_payload_attestation_pre_fork_epoch`, which schedules the fork
/// later. Never a later fork: pulling forward one this case does not itself
/// reach would let `Config::fork_at_epoch` resolve a state the case never
/// claims to be, on any config a later runner builds this way.
pub fn fork_active_from_genesis(case: &Case) -> Config {
    ForkName::ALL
        .into_iter()
        .take_while(|fork| *fork <= case.fork)
        .filter(|fork| *fork != ForkName::Phase0)
        .fold(Config::active(), |config, fork| {
            config.with_fork_epoch(fork, 0)
        })
}

/// The config to process one case against: its own `config.yaml` when it
/// ships one, [`fork_active_from_genesis`]'s all-forks-at-genesis default
/// otherwise. Shared by [`gossip`], [`operations`], [`sanity`] and
/// [`fork_choice`], the runners whose cases can carry a fork schedule (or, for
/// gossip, a blob schedule) of their own.
///
/// The fork schedule matters in these suites because gloas's `get_ptc`,
/// reached through attestation and payload attestation processing, reads
/// `config.gloas_fork_epoch` for the specification's `assert epoch >=
/// GLOAS_FORK_EPOCH`. [`Config::active`] alone leaves that epoch at
/// `FAR_FUTURE_EPOCH`, which would reject every gloas case's attestations.
/// The case's own file is read first, rather than always overridden, because
/// deliberate pre-fork cases depend on it: `payload_attestation`'s
/// `process_payload_attestation_pre_fork_epoch` sets `GLOAS_FORK_EPOCH: 1` to
/// exercise that assertion's rejection path.
///
/// `seconds_per_slot` is corrected from `slot_duration_ms` unconditionally,
/// whichever branch supplied `config`: per the consensus-specs tests format
/// README, a case's `config.yaml` may name only `SLOT_DURATION_MS`, the field
/// newer configs use, and leaving `seconds_per_slot` alone would keep
/// whatever [`Config`]'s own `#[serde(default)]` gives it
/// ([`Config::mainnet`]'s `12`, via `Config::default`) rather than the value
/// that config's own slot duration actually implies. [`fork_active_from_genesis`]'s
/// own default already keeps the two fields in agreement, so the correction
/// is a no-op on that branch.
pub fn case_config(case: &Case) -> Config {
    let mut config: Config = case
        .yaml_opt("config")
        .unwrap_or_else(|| fork_active_from_genesis(case));
    config.seconds_per_slot = config.slot_duration_ms / 1000;
    config
}

/// The newest fork whose state transition this crate implements.
///
/// Every runner gates on this, and a case past it becomes an ignored test
/// rather than a missing one, so the output can never imply more coverage than
/// exists. Turning on a fork is a one-line change here once its state
/// transition lands: bump this constant and every runner picks up that fork's
/// cases on its own, since [`case_trial`] reads the gate itself. A runner may
/// still need its own edit to *map* a fork's new or changed handlers to the
/// right function, since that mapping is specific to each runner; only the gate
/// is one line.
///
/// Heze is the last fork [`ForkName`] models, so every fork directory the
/// pinned release ships is in scope. Its `heze` tree is the heze this crate
/// follows from `v1.7.0-beta.6` on: EIP-7805's inclusion lists moved back to a
/// feature fork (consensus-specs #5927) and EIP-8483 moved in (#5933).
pub const HIGHEST_IMPLEMENTED_FORK: ForkName = ForkName::Heze;

/// The root of the extracted fixture tree.
///
/// Panics rather than skipping when the fixtures are absent. A spec suite that
/// reports success because it found nothing to run is worse than one that fails.
pub fn fixture_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../consensus-spec-tests")
        .join("tests");
    assert!(
        root.is_dir(),
        "spec test fixtures are missing from {}; run `make consensus-spec-tests`",
        root.display()
    );
    root
}

/// The root of the BLS and KZG vectors, a download of their own
/// (`make cryptography-specs`) since consensus-specs moved them out in
/// v1.7.0-alpha.13.
pub fn crypto_root() -> PathBuf {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../../cryptography-specs")
        .join("tests");
    assert!(
        root.is_dir(),
        "BLS/KZG vectors are missing from {}; run `make cryptography-specs`",
        root.display()
    );
    root
}

/// Every case under `cryptography-specs/tests/<kind>`, paired with its handler.
///
/// The layout is flat, `<kind>/<handler>/<case>/data.yaml`, with no fork or
/// suite level. `fork_of` supplies the fork each handler's function belongs
/// to, so a case still has one for [`Case::in_scope`]. The handler goes in
/// [`Case::suite`], which makes [`Case::id`] read `<fork>/<kind>/<handler>/<case>`.
/// Files beside the case directories (`format.md` on cryptography-specs
/// master) are skipped.
pub fn collect_crypto(kind: &str, fork_of: impl Fn(&str) -> ForkName) -> Vec<(String, Case)> {
    let mut out = Vec::new();
    for handler_entry in read_dir_sorted(&crypto_root().join(kind)) {
        if !handler_entry.path().is_dir() {
            continue;
        }
        let handler = handler_entry.file_name().to_string_lossy().into_owned();
        let fork = fork_of(&handler);
        for case_entry in read_dir_sorted(&handler_entry.path()) {
            if !case_entry.path().is_dir() {
                continue;
            }
            out.push((
                handler.clone(),
                // `suite: handler.clone()` is what makes `Case::id()` read
                // `<fork>/<kind>/<handler>/<case>` for one of these cases:
                // `id()` climbs two directories above `self.path` (the case
                // directory) and calls what it finds there `handler`, which
                // for a crypto case is actually `kind` (`crypto_root().join(kind)`
                // is two levels up from a case). Putting the real handler name
                // in `suite` instead is what lines the two up; changing either
                // side without the other breaks that reading.
                Case {
                    path: case_entry.path(),
                    fork,
                    suite: handler.clone(),
                    name: case_entry.file_name().to_string_lossy().into_owned(),
                },
            ));
        }
    }
    out
}

/// One fixture case: a directory of input and expected-output files.
#[derive(Debug, Clone)]
pub struct Case {
    /// The case directory.
    pub path: PathBuf,
    /// The fork whose rules apply.
    pub fork: ForkName,
    /// The suite directory name, which groups related cases.
    pub suite: String,
    /// The case directory name, which is what test output should identify.
    pub name: String,
}

impl Case {
    /// A human-readable identifier for failure messages.
    ///
    /// Includes the two directory levels above the case, since case names repeat
    /// across handlers and a bare name would not say which one failed.
    pub fn id(&self) -> String {
        let handler = self
            .path
            .parent()
            .and_then(|suite| suite.parent())
            .and_then(|handler| handler.file_name())
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_default();
        format!("{}/{}/{}/{}", self.fork, handler, self.suite, self.name)
    }

    /// Whether the case carries the named file.
    ///
    /// Absence is meaningful: an operations case with no `post` expects the
    /// operation to be rejected.
    pub fn has(&self, name: &str) -> bool {
        self.path.join(format!("{name}.ssz_snappy")).is_file()
            || self.path.join(format!("{name}.yaml")).is_file()
    }

    /// Reads and decompresses `<name>.ssz_snappy`, returning the SSZ bytes.
    ///
    /// Containers whose shape depends on the fork are decoded by the caller,
    /// which knows the fork, so this stops at the bytes.
    pub fn ssz_bytes(&self, name: &str) -> Vec<u8> {
        let path = self.path.join(format!("{name}.ssz_snappy"));
        let compressed =
            fs::read(&path).unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
        snap::raw::Decoder::new()
            .decompress_vec(&compressed)
            .unwrap_or_else(|err| panic!("decompressing {}: {err}", path.display()))
    }

    /// Decodes `<name>.ssz_snappy` into a fork-independent container.
    pub fn ssz<T: SszDecode>(&self, name: &str) -> T {
        let bytes = self.ssz_bytes(name);
        T::from_ssz_bytes(&bytes)
            .unwrap_or_else(|err| panic!("decoding {} of {}: {err:?}", name, self.id()))
    }

    /// Decodes an indexed file such as `blocks_0.ssz_snappy`.
    pub fn ssz_bytes_indexed(&self, name: &str, index: usize) -> Vec<u8> {
        self.ssz_bytes(&format!("{name}_{index}"))
    }

    /// Parses `<name>.yaml`.
    pub fn yaml<T: DeserializeOwned>(&self, name: &str) -> T {
        let path = self.path.join(format!("{name}.yaml"));
        let text = fs::read_to_string(&path)
            .unwrap_or_else(|err| panic!("reading {}: {err}", path.display()));
        serde_yaml_ng::from_str(&text)
            .unwrap_or_else(|err| panic!("parsing {}: {err}", path.display()))
    }

    /// Parses `<name>.yaml` if it exists.
    pub fn yaml_opt<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
        self.path
            .join(format!("{name}.yaml"))
            .is_file()
            .then(|| self.yaml(name))
    }

    /// Whether this case's fork has a state transition this crate implements.
    ///
    /// The one gate every runner checks before running a case. Forks after
    /// [`HIGHEST_IMPLEMENTED_FORK`] fail this, and [`case_trial`] marks such a
    /// case ignored rather than running it, so a fixture release this crate has
    /// only partially caught up with is never misreported as fully covered.
    pub fn in_scope(&self) -> bool {
        self.fork <= HIGHEST_IMPLEMENTED_FORK
    }
}

/// Collects every case for one runner and handler across all supported forks.
///
/// `config` selects the fixture tree; every caller here passes [`preset`], since
/// consensus-spec-tests no longer ships a preset-independent `general` tree (see
/// the module doc). Forks this crate does not implement are skipped, so an
/// upstream release that adds a fork does not break the build.
pub fn collect(config: &str, runner: &str, handler: &str) -> Vec<Case> {
    collect_in(&fixture_root(), config, runner, handler)
}

/// [`collect`] over any fixture tree laid out like the release tarballs.
fn collect_in(root: &Path, config: &str, runner: &str, handler: &str) -> Vec<Case> {
    let root = root.join(config);
    let mut cases = Vec::new();

    for fork_entry in read_dir_sorted(&root) {
        let Some(fork) = fork_entry.file_name().to_str().and_then(ForkName::parse) else {
            continue;
        };

        let handler_dir = fork_entry.path().join(runner).join(handler);
        collect_suites(&handler_dir, fork, &mut |case| cases.push(case));
    }

    cases
}

/// Collects cases for one runner across every handler it has.
///
/// Returns pairs of handler name and case, which suits runners like
/// `epoch_processing` where the handler names the sub-function under test.
pub fn collect_all_handlers(config: &str, runner: &str) -> Vec<(String, Case)> {
    let root = fixture_root().join(config);
    let mut out = Vec::new();

    for fork_entry in read_dir_sorted(&root) {
        let Some(fork) = fork_entry.file_name().to_str().and_then(ForkName::parse) else {
            continue;
        };
        let runner_dir = fork_entry.path().join(runner);
        if !runner_dir.is_dir() {
            continue;
        }

        for handler_entry in read_dir_sorted(&runner_dir) {
            let handler = handler_entry.file_name().to_string_lossy().into_owned();
            // Walk this fork's handler directory directly. Delegating to
            // `collect` here would be wrong: `collect` walks every fork itself,
            // so nesting it inside this fork loop would yield each case once per
            // fork that happens to ship the runner.
            collect_suites(&handler_entry.path(), fork, &mut |case| {
                out.push((handler.clone(), case))
            });
        }
    }

    out
}

/// Walks the suite and case directories under one fork's handler directory.
///
/// Shared by both collectors so there is one definition of what a case directory
/// is, and so neither can drift from the other.
fn collect_suites(handler_dir: &Path, fork: ForkName, emit: &mut impl FnMut(Case)) {
    if !handler_dir.is_dir() {
        return;
    }

    for suite_entry in read_dir_sorted(handler_dir) {
        let suite = suite_entry.file_name().to_string_lossy().into_owned();
        for case_entry in read_dir_sorted(&suite_entry.path()) {
            emit(Case {
                path: case_entry.path(),
                fork,
                suite: suite.clone(),
                name: case_entry.file_name().to_string_lossy().into_owned(),
            });
        }
    }
}

/// Directory entries, sorted, so a failing run is reproducible and its output
/// is comparable between runs.
fn read_dir_sorted(path: &Path) -> Vec<fs::DirEntry> {
    let mut entries: Vec<_> = match fs::read_dir(path) {
        Ok(entries) => entries.filter_map(Result::ok).collect(),
        Err(_) => return Vec::new(),
    };
    entries.sort_by_key(fs::DirEntry::file_name);
    entries
}

/// Fixture fork directories this crate deliberately does not model.
///
/// Empty today. `gloas` and then `heze` moved out of this list once
/// [`ForkName`] gained their variants, since their directories now parse and
/// their cases fall under [`HIGHEST_IMPLEMENTED_FORK`]'s gate
/// ([`Case::in_scope`]) instead of this one. At `v1.7.0-beta.6` the release
/// ships no directory under either preset tree that `ForkName::parse` does not
/// know: no in-flight-EIP directory (`eipNNNN`) remains, `eip7805` included,
/// although consensus-specs #5927 made EIP-7805 a feature fork again. A release
/// that ships that directory needs it named here.
///
/// Naming it is not bookkeeping for its own sake. A directory [`ForkName::parse`]
/// does not recognize is how [`collect`] skips a fork, and that skip is *silent*
/// in a way [`Case::in_scope`] is not: the cases never become tests at all, so
/// they are not counted as ignored either, and nothing in the output says they
/// exist. This module's own doc promises the opposite, that a suite which stops
/// matching fails rather than reporting green, and an unparsed fork slips past
/// [`HIGHEST_IMPLEMENTED_FORK`] entirely because the gate never sees the case.
/// So [`fixture_fork_trials`] checks this list against the tree instead.
pub const UNMODELED_FORKS: &[&str] = &[];

/// Panics: a fixture case cannot be a lean case.
///
/// [`ForkName`] carries a `Lean` variant, because `ethlambda-types` holds one
/// fork name for both chains, so every match on a case's own fork needs an arm
/// for it. No case can ever take that arm: a case's fork comes from
/// [`ForkName::parse`] on a fixture directory name, and `Lean` is deliberately
/// absent from `ForkName::ALL`, which is what `parse` searches. Written once
/// here rather than as a catch-all `_` at each site, so that a *real* fork added
/// to the enum still breaks every match that has to grow an arm for it.
///
/// `#[track_caller]` so the panic reports the runner's own arm rather than this
/// file, matching the two functions the module under test uses for its own
/// lean arms.
#[cold]
#[track_caller]
pub fn lean_is_not_a_fixture_fork(handler: &str) -> ! {
    unreachable!(
        "ForkName::Lean reached the {handler} fixture handler; \
         a case's fork is parsed from a directory name, and lean is not one"
    )
}

/// Accounts for every fork directory the fixture release ships.
///
/// Reports each directory in [`UNMODELED_FORKS`] as an ignored test, so a
/// deliberate exclusion is visible in the output rather than inferred from its
/// absence, and fails when the tree holds a fork directory that is neither
/// parseable nor listed. That failure is the point: a release that adds a fork
/// would otherwise have its cases skipped without a trace, and someone has to
/// decide whether to implement it or name it here.
pub fn fixture_fork_trials() -> Vec<Trial> {
    let mut unknown: Vec<String> = Vec::new();
    let mut unmodeled: BTreeSet<String> = BTreeSet::new();

    // Just the preset's own tree: `collect` is never called with any other
    // config now that the BLS/KZG vectors live in `cryptography-specs`, whose
    // flat `<kind>/<handler>/<case>` layout has no fork level for this check
    // to walk in the first place.
    for config in [preset()] {
        for entry in read_dir_sorted(&fixture_root().join(config)) {
            if !entry.path().is_dir() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            if ForkName::parse(&name).is_some() {
                continue;
            }
            if UNMODELED_FORKS.contains(&name.as_str()) {
                unmodeled.insert(name);
            } else {
                unknown.push(format!("{config}/{name}"));
            }
        }
    }

    let mut trials: Vec<Trial> = unmodeled
        .into_iter()
        .map(|name| {
            Trial::test(format!("fixture_forks/unmodeled/{name}"), || Ok(()))
                .with_ignored_flag(true)
        })
        .collect();

    trials.push(Trial::test(
        "fixture_forks/every_directory_is_accounted_for",
        move || {
            if unknown.is_empty() {
                return Ok(());
            }
            Err(Failed::from(format!(
                "the fixture release ships fork directories this harness neither parses nor \
                 lists in UNMODELED_FORKS, so every case under them is skipped without \
                 appearing anywhere in the output: {}",
                unknown.join(", ")
            )))
        },
    ));

    trials
}

/// Wraps one fixture case as a test of its own.
///
/// Each case becomes a separate entry in the test binary, named for the case
/// rather than for the suite around it, so a failure points at the one case that
/// failed and every other case in that suite still reports its own result. The
/// suites used to be one test apiece, aggregating outcomes and failing as a
/// whole, which meant a single bad case marked thousands of passing ones as part
/// of a failed test and the name in the output was the suite's.
///
/// The name is prefixed with `runner` so that a filter can select a whole suite
/// (`cargo test --test spec_tests -- operations`) as well as one case. The
/// runner name is not part of [`Case::id`], which starts at the fork, so nothing
/// is repeated here.
///
/// A case whose fork this crate does not implement is marked ignored rather than
/// run, which is what [`Case::in_scope`] gates. The harness used to tally those
/// itself and print the count; the test harness counts ignored tests already,
/// and names each one, which is strictly more than the tally said.
///
/// A panic inside `run` fails this case alone: the harness catches it per test.
/// So a fixture that will not decode takes its own case down and no other.
///
/// A heze case that carries the pinned release's EIP-8483 registration
/// material is ignored too; see [`carries_narrow_pq_material`].
pub fn case_trial(
    runner: &str,
    case: Case,
    run: impl FnOnce(&Case) -> Result<(), String> + Send + 'static,
) -> Trial {
    let name = format!("{runner}/{}", case.id());
    let ignored = !case.in_scope() || carries_narrow_pq_material(&name);
    Trial::test(name, move || run(&case).map_err(Failed::from)).with_ignored_flag(ignored)
}

/// Whether the trial named `name` is a heze case whose bytes hold EIP-8483
/// registration material at the pinned release's sizes.
///
/// `v1.7.0-beta.6` registers 72 bytes for a validator and 36 for a builder
/// (consensus-specs #5980, 144-bit keys). pq-devnet-5's `pq` branch
/// (`4aa9b2e5`, #5987) widens them to 80 and 40, for leanVM 0.24's 40-byte
/// leanXMSS key and VRF root, and this crate's heze containers follow it. A
/// case holding even one registration then does not decode. These cases are
/// ignored, each named here, until fixtures with the wider material exist
/// (heze's cases generated from the `pq` branch would be): a decode failure
/// alone never ignores a case. Until a registration is made the sizes give
/// the same bytes and roots, so every other heze case still runs.
fn carries_narrow_pq_material(name: &str) -> bool {
    /// `ssz_static` containers whose random cases hold registrations.
    const CONTAINERS: &[&str] = &[
        "BeaconBlock",
        "BeaconBlockBody",
        "BeaconState",
        "BuilderPQRegistration",
        "BuilderPQRegistrationRequest",
        "BuilderPQRegistrationRequests",
        "ExecutionPayloadEnvelope",
        "ExecutionRequests",
        "NewPayloadRequest",
        "SignedBeaconBlock",
        "SignedExecutionPayloadEnvelope",
        "ValidatorPQRegistration",
        "ValidatorPQRegistrationRequest",
        "ValidatorPQRegistrationRequests",
    ];
    /// `operations` handlers every case of which decodes a request.
    const HANDLERS: &[&str] = &[
        "builder_pq_registration_request",
        "validator_pq_registration_request",
    ];
    /// The other cases whose pre-state or block holds registrations.
    const CASES: &[&str] = &[
        "operations/heze/builder_exit_request/pyspec_tests/process_builder_exit_request__no_pq_registration",
        "operations/heze/builder_exit_request/pyspec_tests/process_builder_exit_request__removes_pq_registration",
        "operations/heze/builder_exit_request/pyspec_tests/process_builder_exit_request__swaps_last_pq_registration",
        "operations/heze/consolidation_request/pyspec_tests/process_consolidation_request__removes_source_pq_registration",
        "operations/heze/consolidation_request/pyspec_tests/process_consolidation_request__switch_to_compounding_keeps_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__builder_deposit_and_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__builder_exit_and_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__builder_exits_remove_pq_registrations",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__consolidation_and_source_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__deposit_and_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__exit_and_consolidation_remove_pq_registrations",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__full_exit_and_pq_registration",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__full_exits_remove_pq_registrations",
        "operations/heze/parent_execution_payload/pyspec_tests/process_parent_execution_payload__pq_registrations_with_same_pq_data",
        "operations/heze/withdrawal_request/pyspec_tests/process_withdrawal_request__full_exit_removes_last_pq_registration",
        "operations/heze/withdrawal_request/pyspec_tests/process_withdrawal_request__full_exit_removes_pq_registration",
        "operations/heze/withdrawal_request/pyspec_tests/process_withdrawal_request__full_exit_swaps_last_pq_registration",
        "sanity/heze/blocks/pyspec_tests/bls_to_execution_change_and_parent_payload_pq_registration",
        "sanity/heze/blocks/pyspec_tests/proposer_slashing_and_voluntary_exits_remove_pq_registrations",
        "sanity/heze/blocks/pyspec_tests/voluntary_exit_after_parent_payload_pq_registration",
    ];

    let mut segments = name.split('/');
    let (runner, fork, handler) = (segments.next(), segments.next(), segments.next());
    if fork != Some("heze") {
        return false;
    }
    match (runner, handler) {
        (Some("ssz_static"), Some(container)) if CONTAINERS.contains(&container) => true,
        (Some("operations"), Some(handler)) if HANDLERS.contains(&handler) => true,
        _ => CASES.contains(&name),
    }
}

/// Asserts a suite matched at least one fixture case.
///
/// The aggregate each suite used to report through carried this check, and
/// dropping it along with that aggregate would have quietly given up the thing
/// it guarded: a suite whose
/// fixtures moved, or whose runner or handler name went stale upstream, matches
/// nothing, and a run of no cases at all passes. Per-case tests make that worse
/// rather than better, since a suite that matches nothing now contributes no
/// tests to even look for. Hence one test per suite whose whole job is to fail
/// when the suite is empty.
///
/// A case that matched but was skipped still counts as matching: the fixture
/// layout is fine, this crate just does not implement that fork yet, which is
/// what the ignored tests report.
pub fn discovery_trial(runner: &str, matched: usize) -> Trial {
    let runner = runner.to_string();
    Trial::test(format!("{runner}/matched_fixture_cases"), move || {
        if matched == 0 {
            return Err(Failed::from(format!(
                "{runner} matched no fixture cases; the fixture layout or the suite name is wrong"
            )));
        }
        Ok(())
    })
}

/// Judges a state transition against what the case expects.
///
/// The rule the whole fixture format rests on: a case with a `post` state must
/// succeed and land exactly on it, and a case *without* one must be rejected.
/// Getting the second half right is what keeps the suites honest, since an
/// implementation that accepted everything would otherwise pass every case that
/// ships a `post`.
///
/// Comparison is by `hash_tree_root` rather than field by field, because that is
/// the value consensus actually agrees on, and a mismatch anywhere in the state
/// changes it.
pub fn check_transition(
    case: &Case,
    outcome: Result<(), String>,
    state: &BeaconState,
) -> Result<(), String> {
    match (case.has("post"), outcome) {
        (true, Ok(())) => {
            let expected = BeaconState::from_ssz(case.fork, &case.ssz_bytes("post"))
                .map_err(|err| format!("the fixture's post-state does not decode: {err:?}"))?;
            let actual_root = state.hash_tree_root();
            let expected_root = expected.hash_tree_root();
            if actual_root != expected_root {
                return Err(format!(
                    "post-state root 0x{} != expected 0x{}",
                    hex::encode(actual_root.0),
                    hex::encode(expected_root.0)
                ));
            }
            Ok(())
        }
        (true, Err(err)) => Err(format!(
            "rejected, but the case expects a post-state: {err}"
        )),
        (false, Ok(())) => {
            Err("accepted, but the case has no post-state, so it must be rejected".to_string())
        }
        (false, Err(_)) => Ok(()),
    }
}

/// Warms `committees`' key sums for the epochs a block applied to `state` can
/// reach: its previous, current and next epochs, the same three the node pins
/// for its head. A case that crosses an epoch boundary asks the next epoch's
/// shuffling after `process_slots`, whose key `state` already names.
///
/// The fixture runners run an electra-or-later attestation twice, once with a
/// fresh cache and once after this, because a fresh cache only ever exercises
/// the cold branch of the attestation key builder. Both runs must reach the
/// same verdict and the same post-state.
pub fn warm_key_sums_around(
    committees: &ethlambda_state_transition::beacon::helpers::accessors::CommitteeCache,
    state: &BeaconState,
) {
    use ethlambda_state_transition::beacon::helpers::accessors::{
        CommitteeCacheExt as _, get_current_epoch, get_previous_epoch,
    };
    let current = get_current_epoch(state);
    for epoch in [get_previous_epoch(state), current, current + 1] {
        committees.warm_key_sums(state, epoch);
    }
}
