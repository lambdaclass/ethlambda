//! The Ethereum consensus spec test suites.
//!
//! One integration binary holds every runner, so the fixture harness in
//! [`beacon_spec`] is compiled once and each runner lives in its own file with a single
//! owner. Add a runner by adding a module to [`beacon_spec`] and one line below.
//!
//! Run with `make test-beacon`, which downloads the fixtures, builds this
//! binary once, and runs it once per preset (`BEACON_SPEC_PRESET`, see
//! [`beacon_spec::select_preset`]).
//!
//! # Why this binary supplies its own harness
//!
//! Built with `harness = false`, so [`main`] below is the entry point instead of
//! the one the `#[test]` attribute generates. The reason is that a fixture case
//! is not known until the fixture tree is walked, and `#[test]` needs its tests
//! at compile time. Under the generated harness the only thing a suite could be
//! was one test looping over its own cases, which made every failure a failure
//! of the whole suite: the name in the output was the suite's, one bad case
//! marked thousands of passing ones as part of a failed test, and a run stopped
//! reporting anything per case at all.
//!
//! `libtest_mimic` takes a list of tests built at run time and otherwise behaves
//! as the standard harness does, so each case is named, counted, filtered, and
//! attributed on its own, and `--test-threads`, `--ignored`, `--list`, and a
//! plain substring filter all keep working. Every case is independent, so the
//! harness's own pool runs them concurrently, one case per work item, which is
//! finer-grained than anything a suite-per-test layout could balance.

mod beacon_spec;

fn main() {
    // First: every runner below reads the preset, and the first read freezes it.
    beacon_spec::select_preset();
    let args = libtest_mimic::Arguments::from_args();

    let mut trials = Vec::new();
    trials.extend(beacon_spec::harness::trials());
    trials.extend(beacon_spec::fixture_fork_trials());
    trials.extend(beacon_spec::bls::trials());
    trials.extend(beacon_spec::kzg::trials());
    trials.extend(beacon_spec::light_client::trials());
    trials.extend(beacon_spec::merkle_proof::trials());
    trials.extend(beacon_spec::networking::trials());
    trials.extend(beacon_spec::epoch_processing::trials());
    trials.extend(beacon_spec::fast_confirmation::trials());
    trials.extend(beacon_spec::fork::trials());
    trials.extend(beacon_spec::fork_choice::trials());
    trials.extend(beacon_spec::gossip::trials());
    trials.extend(beacon_spec::operations::trials());
    trials.extend(beacon_spec::rewards::trials());
    trials.extend(beacon_spec::sanity::trials());
    trials.extend(beacon_spec::shuffling::trials());
    trials.extend(beacon_spec::ssz_static::trials());
    trials.extend(beacon_spec::sync::trials());
    trials.extend(beacon_spec::transition::trials());

    // The release ships genesis fixtures for the minimal preset only (see the
    // module's own doc).
    if beacon_spec::preset() == "minimal" {
        trials.extend(beacon_spec::genesis::trials());
    }

    if beacon_spec::altered::enabled() {
        trials.extend(beacon_spec::altered::coverage_trials());
        // Unsampled cases would be tens of thousands of ignored lines.
        trials.retain(|trial| !trial.has_ignored_flag());
        let conclusion = libtest_mimic::run(&args, trials);
        beacon_spec::altered::print_summary();
        conclusion.exit();
    }
    libtest_mimic::run(&args, trials).exit();
}
