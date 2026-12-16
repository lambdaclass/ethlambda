//! Replays every committed seed in `fuzz/corpus/<target>/` through its
//! target, on stable Rust: the same functions the libFuzzer binaries call, so
//! a crash found and fixed once stays fixed.
//!
//! Each corpus must be non-empty, and at least one of its seeds must reach
//! [`Outcome::Deep`]: a corpus that only ever exercises the first rejection
//! would pass without testing the property its target checks.

use std::path::{Path, PathBuf};

use ethlambda_fuzz::{Outcome, TARGETS};

fn corpus_dir(target: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("corpus")
        .join(target)
}

fn replay(target: &str) {
    let (_, run) = TARGETS
        .into_iter()
        .find(|(name, _)| *name == target)
        .unwrap_or_else(|| panic!("{target} is not a target"));
    let dir = corpus_dir(target);
    let mut seeds: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|err| panic!("{}: {err}", dir.display()))
        .map(|entry| entry.expect("a readable directory entry").path())
        .filter(|path| path.is_file())
        .collect();
    seeds.sort();
    assert!(!seeds.is_empty(), "{}: no seeds", dir.display());

    let mut deep = 0;
    for seed in &seeds {
        let bytes = std::fs::read(seed).unwrap_or_else(|err| panic!("{}: {err}", seed.display()));
        if run(&bytes) == Outcome::Deep {
            deep += 1;
        }
    }
    assert!(
        deep > 0,
        "{target}: none of its {} seeds reaches past the first rejection",
        seeds.len()
    );
}

#[test]
fn every_target_has_a_corpus() {
    for (target, _) in TARGETS {
        assert!(
            corpus_dir(target).is_dir(),
            "{target} has no corpus directory"
        );
    }
}

#[test]
fn ssz_roundtrip() {
    replay("ssz_roundtrip");
}

#[test]
fn p2p_gossip_decode() {
    replay("p2p_gossip_decode");
}

#[test]
fn p2p_reqresp_decode() {
    replay("p2p_reqresp_decode");
}

#[test]
fn rpc_parsers() {
    replay("rpc_parsers");
}

#[test]
fn stf_block_fuzz() {
    replay("stf_block_fuzz");
}

#[test]
fn stf_forkchoice_diff() {
    replay("stf_forkchoice_diff");
}

#[test]
fn light_client_proofs() {
    replay("light_client_proofs");
}

#[test]
fn light_client_ranking() {
    replay("light_client_ranking");
}

#[test]
fn rewards_diff() {
    replay("rewards_diff");
}
