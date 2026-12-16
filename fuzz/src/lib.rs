//! Fuzz and differential-fuzz targets for ethlambda.
//!
//! Every target is a plain function of its input bytes, `fuzz_<target>`, so
//! the libFuzzer binaries in `fuzz_targets/` and the stable-Rust corpus replay
//! in `tests/corpus_replay.rs` run exactly the same code. A target panics only
//! on a finding: a decoder or the state transition panicking on hostile input,
//! a round trip that does not reproduce its bytes, or a production fast path
//! disagreeing with its reference.
//!
//! Each returns an [`Outcome`], which libFuzzer ignores and the replay reads:
//! a corpus whose seeds never reach past the first rejection would pass
//! without testing anything, so the replay requires every target to reach
//! [`Outcome::Deep`] at least once.
//!
//! The process runs the minimal preset ([`select_preset`]): the beacon preset
//! is chosen once per process, the replay runs every target in one process,
//! and minimal keeps states small enough to clone per input.

mod input;
mod light_client_proofs;
mod light_client_ranking;
mod p2p_gossip_decode;
mod p2p_reqresp_decode;
mod rewards_diff;
mod rpc_parsers;
mod ssz_roundtrip;
mod stf_block_fuzz;
mod stf_forkchoice_diff;

use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset::Preset;

pub use light_client_proofs::fuzz_light_client_proofs;
pub use light_client_ranking::fuzz_light_client_ranking;
pub use p2p_gossip_decode::fuzz_p2p_gossip_decode;
pub use p2p_reqresp_decode::fuzz_p2p_reqresp_decode;
pub use rewards_diff::fuzz_rewards_diff;
pub use rpc_parsers::fuzz_rpc_parsers;
pub use ssz_roundtrip::fuzz_ssz_roundtrip;
pub use stf_block_fuzz::fuzz_stf_block_fuzz;
pub use stf_forkchoice_diff::fuzz_stf_forkchoice_diff;

/// How far one input got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Refused before the interesting part: a malformed frame, bytes that do
    /// not decode, a block the state transition rejects.
    Shallow,
    /// Reached the property the target checks: a decoded value round-tripped,
    /// a block was applied, both implementations were compared.
    Deep,
}

impl Outcome {
    /// [`Outcome::Deep`] when `deep`, else [`Outcome::Shallow`].
    pub fn from_deep(deep: bool) -> Self {
        if deep { Self::Deep } else { Self::Shallow }
    }

    /// The deeper of two outcomes, for a target that checks several things.
    pub fn max(self, other: Self) -> Self {
        Self::from_deep(self == Self::Deep || other == Self::Deep)
    }
}

/// A target's entry point.
pub type Target = fn(&[u8]) -> Outcome;

/// Every target, by the name its corpus directory and binary carry.
pub const TARGETS: [(&str, Target); 9] = [
    ("ssz_roundtrip", fuzz_ssz_roundtrip),
    ("p2p_gossip_decode", fuzz_p2p_gossip_decode),
    ("p2p_reqresp_decode", fuzz_p2p_reqresp_decode),
    ("rpc_parsers", fuzz_rpc_parsers),
    ("stf_block_fuzz", fuzz_stf_block_fuzz),
    ("stf_forkchoice_diff", fuzz_stf_forkchoice_diff),
    ("light_client_proofs", fuzz_light_client_proofs),
    ("light_client_ranking", fuzz_light_client_ranking),
    ("rewards_diff", fuzz_rewards_diff),
];

/// Selects the minimal preset for this process. Every target calls it first;
/// selecting the preset already in force is a no-op.
pub fn select_preset() {
    Preset::select(Preset::Minimal).expect("nothing in the harness selects another preset");
}

/// A minimal-preset config with every beacon fork scheduled, one epoch apart
/// (altair at epoch 1 through gloas at epoch 7), so that a decoder reading the
/// fork off a slot meets every container shape.
pub fn every_fork_config() -> Config {
    ForkName::ALL
        .into_iter()
        .skip(1)
        .zip(1..)
        .fold(Config::minimal(), |config, (fork, epoch)| {
            config.with_fork_epoch(fork, epoch)
        })
}

/// The fork `selector` names, over the beacon forks only: `ForkName::ALL`
/// leaves out lean, which no beacon decoder accepts.
pub fn fork_from(selector: u8) -> ForkName {
    ForkName::ALL[usize::from(selector) % ForkName::ALL.len()]
}

/// Runs `target` on every file named on the command line: the stable-Rust
/// fallback of each `fuzz_targets/` binary, for reproducing a crash without
/// nightly or libFuzzer.
pub fn replay_files(target: Target) {
    for path in std::env::args_os().skip(1) {
        let bytes = std::fs::read(&path)
            .unwrap_or_else(|err| panic!("cannot read {}: {err}", path.to_string_lossy()));
        let outcome = target(&bytes);
        println!("{}: {outcome:?}", path.to_string_lossy());
    }
}
