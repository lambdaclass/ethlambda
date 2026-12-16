//! libFuzzer entry point for [`ethlambda_fuzz::fuzz_light_client_ranking`]. Without
//! `--cfg fuzzing` (any build but `cargo fuzz`'s) it replays the files named on
//! its command line instead, so a crash reproduces on stable Rust.
#![cfg_attr(fuzzing, no_main)]

#[cfg(fuzzing)]
libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    ethlambda_fuzz::fuzz_light_client_ranking(data);
});

#[cfg(not(fuzzing))]
fn main() {
    ethlambda_fuzz::replay_files(ethlambda_fuzz::fuzz_light_client_ranking);
}
