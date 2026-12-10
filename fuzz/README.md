# ethlambda fuzzing

Fuzz and differential-fuzz targets for the inputs ethlambda takes from peers,
API clients and checkpoint providers, and for the consensus rules it runs on
them.

`fuzz/` is its own Cargo workspace with its own `Cargo.lock`, like
`tooling/event-monitor`. A root `cargo build` or `cargo test` never compiles
it, and nothing here touches the root lockfile.

## Running

### Corpus replay (stable Rust)

Every committed seed, through every target, plus the harness's own checks:

```bash
cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast
```

Expected output, after the build:

```text
running 7 tests
test every_target_has_a_corpus ... ok
test p2p_gossip_decode ... ok
test p2p_reqresp_decode ... ok
test rpc_parsers ... ok
test ssz_roundtrip ... ok
test stf_block_fuzz ... ok
test stf_forkchoice_diff ... ok

test result: ok. 7 passed; 0 failed; 0 ignored; ...
```

The library's own unit tests (7, for the harness's helpers and the gossip
target's size bounds and dispatch) run before it,
and the `generate_corpus` test binary reports `1 ignored`: it is the seed
generator (see [Seed corpus](#seed-corpus)).

### Coverage-guided fuzzing (nightly, libFuzzer)

Needs [`cargo-fuzz`](https://github.com/rust-fuzz/cargo-fuzz)
(`cargo install cargo-fuzz --locked --version 0.13.1`) and a nightly
toolchain. From the repository root:

```bash
cargo +nightly-2026-11-30 fuzz run --fuzz-dir fuzz stf_forkchoice_diff \
  -- -max_total_time=60 -max_len=131072
```

With no corpus argument libFuzzer reads `fuzz/corpus/<target>/` and writes
every new input it finds back into it. To keep the committed corpus as it is,
name a scratch directory first; libFuzzer writes only to the first:

```bash
mkdir -p /tmp/corpus/ssz_roundtrip
cargo +nightly-2026-11-30 fuzz run --fuzz-dir fuzz ssz_roundtrip \
  /tmp/corpus/ssz_roundtrip fuzz/corpus/ssz_roundtrip \
  -- -max_total_time=60 -max_len=131072
```

A run that finds nothing ends with a line like
`Done 465998 runs in 61 second(s)`. A crash stops the run, prints the panic,
and saves the input under `fuzz/artifacts/<target>/` (ignored by git).

### Reproducing a crash

Every target binary replays files on stable Rust when built without
`cargo fuzz`, so a crash reproduces without nightly or libFuzzer:

```bash
cargo run --locked --manifest-path fuzz/Cargo.toml --profile release-fast \
  --bin ssz_roundtrip -- fuzz/artifacts/ssz_roundtrip/crash-<hash>
```

It prints each file's outcome (`Shallow` or `Deep`) or the panic. Once the bug
is fixed, copy the input into `fuzz/corpus/<target>/` so the replay keeps it
fixed.

## The targets

| Target | What it feeds | What must hold |
|---|---|---|
| `ssz_roundtrip` | SSZ bytes of 32 container kinds, phase0 through gloas: blocks and states per fork, data column sidecars, attestations, slashings, exits, credential changes, envelopes, bids, proposer preferences, sync committee messages, `Status`, `MetaData` | Bytes that decode are the value's canonical encoding: re-encoding gives the input back, decoding again gives the same value and merkle root |
| `p2p_gossip_decode` | A gossip payload (raw snappy or not) on any beacon topic, bounded and decompressed as the gossip handler does (`beacon::size_bounds::gossip_payload_bound`, `decompress_message_within`), through `ethlambda_p2p::beacon::decode` | No panic; the slot readers the handler routes by (`block_slot`, `aggregate_slot`, `attester_slashing_slot`) agree with the full decode, and a block decodes at its slot's fork |
| `p2p_reqresp_decode` | `Status`/`MetaData`/`Ping`/`Goodbye` and request bodies; whole block, data column and envelope response streams through the node's chunk reader (`ethlambda_p2p::beacon::encoding::decode_*_response`: result byte, fork-digest context, varint length, snappy frames) | Bodies re-encode to their bytes; whatever a response stream yields, the node's writer writes back to a stream that reads to the same items, less those over the writer's own cut (`MAX_PAYLOAD_SIZE - 1024`, which it skips; the reader takes up to `MAX_PAYLOAD_SIZE`) |
| `rpc_parsers` | The shared `ethlambda-types` Beacon API request containers, as the JSON bodies of its submission endpoints (single and array), and the public `ethlambda-validator` keymanager and DTO parsers: builder preferences and config, keymanager requests, keystores, `validator_definitions.yml`, hex and `Uint64` parameters, the graffiti file, HTTP dates. Not `ethlambda-rpc`'s own block/state ID, epoch or query parsing, which is private | No panic; a parsed value survives JSON and SSZ round trips; an accepted `Uint64` is its canonical decimal |
| `stf_block_fuzz` | A production-assembled electra or fulu block, up to 32 slots ahead of its minimal-preset pre-state, then edited: header, RANDAO, eth1 vote, payload and withdrawals, execution requests, sync aggregate, operations (some honestly signed) | No panic and no overflow; a block that applies unvalidated, once sealed with its post-state root and signed, applies validated to the same root |
| `stf_forkchoice_diff` | Part A: a fuzzed altair-to-fulu state. Part B: a fuzzed block tree over a fulu anchor with votes, equivocators, a moved justified checkpoint and a proposer boost | A: the one-pass participation accounting equals `helpers::participation_reference` bit for bit. B: `get_head_node` and `compute_head` pick the head this harness's own transcription of the specification's `get_head` picks, and `compute_weights` matches its `get_weight` |

## Architecture

```text
fuzz_targets/<target>.rs   libFuzzer entry point (cargo fuzz), or a file replayer (stable)
        │
        ▼
src/lib.rs                 fuzz_<target>(&[u8]) -> Outcome, plain stable Rust
src/<target>.rs            one module per target
src/input.rs               fuzzer bytes -> structured choices
        ▲
        │
tests/corpus_replay.rs     every seed in corpus/<target>/ through fuzz_<target>
tests/generate_corpus.rs   writes corpus/ (ignored test)
```

- Each target is a function of its bytes, so libFuzzer and the replay test
  run the same code, and a crash is a plain function call to debug.
- The binaries are `#![cfg_attr(fuzzing, no_main)]`, and `libfuzzer-sys` is a
  `cfg(fuzzing)` dependency: `cargo fuzz` passes `--cfg fuzzing`, and no other
  build does. So `cargo fuzz run <target>` needs no feature flag, and a stable
  `cargo test`/`cargo clippy --all-targets` never compiles libFuzzer.
- A target returns `Outcome::Shallow` (refused early) or `Outcome::Deep`
  (reached the property it checks). libFuzzer ignores it; the replay requires
  every corpus to reach `Deep` at least once, so a corpus cannot pass by only
  exercising the first rejection.

## Design decisions

- **One preset, minimal.** The beacon preset is chosen once per process, and
  the replay runs every target in one process. Minimal keeps states small
  enough to clone per input (16 validators for the state transition, 4 to 64
  for the differential target). Decoders reading the fork off a slot get a
  config with every fork scheduled, one epoch apart (`every_fork_config`).
- **Production code where it is public, the harness where it is not.** The
  gossip target bounds and decompresses a payload with the gossip handler's
  own functions, which `ethlambda-p2p` makes public for it:
  `beacon::size_bounds::gossip_payload_bound` (gloas's type-specific bounds,
  at the fork of the topic's digest) and `decompress_message_within` (that
  bound or `MAX_PAYLOAD_SIZE`, checked against the length snappy declares
  before allocating). A raw payload is held to the same bound, so no decoder
  sees a payload the node refuses before decoding. The `Codec` request path
  lives in a private module of `ethlambda-p2p`, so the request bodies are fed
  after their framing. The response path is the node's own, framing
  included. `ethlambda-rpc`'s
  handlers and parameter parsers are private too (block and state IDs in its
  `shared` module, epochs and query strings in the `beacon` handlers), so
  `rpc_parsers` does not reach them. It feeds what they deserialize into: the shared
  `ethlambda-types` Beacon API request containers, with the same `serde_json`
  call, plus the `ethlambda-validator` keymanager and DTO parsers, which are
  public.
- **Valid starting points.** Signature checks are never switched off, so a
  random block dies at its RANDAO reveal. `stf_block_fuzz` starts from the
  node's own block producer (`block_production::assemble_block`) and signs
  what it edits where it can (attestations, slashings), so the success paths
  run. Gloas is left out: its block is built around a builder's bid, which the
  producer does not model.
- **References that read like the specification.** Part B's oracle
  transcribes consensus-specs' phase0 fork choice
  ([phase0 fork choice](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/phase0/fork-choice.md),
  a file of `ethereum/consensus-specs`, not of this repository) at the pinned
  release, v1.7.0-beta.5 (`filter_block_tree`, `get_voting_source`,
  `get_weight`, `get_head`, and `calculate_committee_fraction` behind the
  proposer score, which counts active unslashed balance only) over the
  generated scenario, reading nothing the store wrote. The finalized checkpoint stays at the
  anchor, so `correct_finalized` always holds.
- **Overflow checks on.** The harness's `release-fast` profile matches the
  root's except for `overflow-checks = true`, as `cargo fuzz` builds, so a seed
  that wraps silently in the replay cannot crash under libFuzzer instead.
- **`test-utils` on `ethlambda-state-transition`.** For the test state
  builder and for `helpers::participation_reference`, whose `cfg` includes the
  feature so the oracle exists in a `cargo fuzz build -O` too. Release builds
  of the node never enable it.

## Seed corpus

`corpus/<target>/` holds 5 to 7 small seeds per target (about 24 KB in
all): valid encodings across forks (a phase0 and a fulu state among them;
the fulu one is over 10 KB, and libFuzzer's default input cap is only the
largest seed, at least 4096 bytes, so the runs here pass `-max_len=131072`
to leave room to grow), block and
data column sidecar response streams written by the node's own writers, edge
cases (empty input, truncated containers, a snappy length bomb, a 2^32
varint length prefix, an unknown topic), and for the state transition,
blocks that apply, cross epoch boundaries and the fulu upgrade, and carry
valid attestations and slashings. The execution payload envelope stream has
no seed: a gloas envelope needs a whole gloas payload, so libFuzzer has to
find that arm on its own. Regenerate with:

```bash
cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast \
  --test generate_corpus -- --ignored
```

The generator checks every seed reaches the outcome its name promises before
writing it.

## CI

`.github/workflows/fuzz.yml`:

- `corpus-replay`, on pushes to `main` and pull requests touching the harness,
  the crates it fuzzes or the root build configuration (`Cargo.toml`,
  `.cargo/config.toml`, `rust-toolchain.toml`), and on dispatch: format,
  clippy and the corpus replay, on stable.
- `continuous-fuzz`, weekly (Sunday 03:00 UTC) and on dispatch (`target`,
  `duration_seconds` up to 1800): every selected target under libFuzzer on a
  pinned nightly with `-max_len=131072`, a summary table in the job summary,
  crash inputs uploaded as `fuzz-artifacts-<run id>-<attempt>` and the grown
  corpus as `fuzz-corpus-<run id>-<attempt>`.
- Runs of one pull request share a concurrency group, and a newer push
  cancels the older run; every other run (push, schedule, dispatch) is its
  own group, so two dispatches on `main` never cancel each other.

## References

- [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) and the
  [Rust Fuzz Book](https://rust-fuzz.github.io/book/)
- [libFuzzer options](https://llvm.org/docs/LibFuzzer.html#options)
- [consensus-specs fork choice](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/phase0/fork-choice.md)
- [consensus-specs p2p interface](https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/p2p-interface.md)
  (req/resp framing, gossip encoding)
- [SSZ specification](https://github.com/ethereum/consensus-specs/blob/master/ssz/simple-serialize.md)
