//! libFuzzer entry point for [`ethlambda_fuzz::fuzz_stf_forkchoice_diff`]. Without
//! `--cfg fuzzing` (any build but `cargo fuzz`'s) it replays the files named on
//! its command line instead, so a crash reproduces on stable Rust.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethlambda_fuzz::fuzz_stf_forkchoice_diff(data);
});

#[cfg(not(fuzzing))]
fn main() {
    ethlambda_fuzz::replay_files(ethlambda_fuzz::fuzz_stf_forkchoice_diff);
}
