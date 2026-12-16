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
running 10 tests
test every_target_has_a_corpus ... ok
test light_client_proofs ... ok
test light_client_ranking ... ok
test p2p_gossip_decode ... ok
test p2p_reqresp_decode ... ok
test rewards_diff ... ok
test rpc_parsers ... ok
test ssz_roundtrip ... ok
test stf_block_fuzz ... ok
test stf_forkchoice_diff ... ok

test result: ok. 10 passed; 0 failed; 0 ignored; ...
```

The library's own unit tests (9, for the harness's helpers, the gossip
target's size bounds and dispatch, the light client reference's numbering of
fields, and the epochs `rewards_diff` builds) run before it, and the `generate_corpus` test binary reports
`1 ignored`: it is the seed generator (see [Seed corpus](#seed-corpus)).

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
| `ssz_roundtrip` | SSZ bytes of 37 container kinds, phase0 through gloas: blocks and states per fork, data column sidecars, attestations, slashings, exits, credential changes, envelopes, bids, proposer preferences, sync committee messages, `Status`, `MetaData`, the five light client containers from altair on; and whole SSZ `light_client/updates` responses | Bytes that decode are the value's canonical encoding: re-encoding gives the input back, decoding again gives the same value and merkle root. Light client data also survives the Beacon API's JSON, decoded as its own fork. A response splits into the chunks a reading of the Beacon API's framing finds, and no others, and they frame back to it |
| `p2p_gossip_decode` | A gossip payload (raw snappy or not) on any beacon topic, bounded and decompressed as the gossip handler does (`beacon::size_bounds::gossip_payload_bound`, `decompress_message_within`), through `ethlambda_p2p::beacon::decode` | No panic; the slot readers (`block_slot`, `aggregate_slot`, `attester_slashing_slot`) agree with the full decode; a block decodes at its slot's fork, and in the container of the topic's fork as that fork's |
| `p2p_reqresp_decode` | `Status`/`MetaData`/`Ping`/`Goodbye` and request bodies; whole block, data column and envelope response streams through the node's chunk reader (`ethlambda_p2p::beacon::encoding::decode_*_response`: result byte, fork-digest context, varint length, snappy frames) | Bodies re-encode to their bytes; whatever a response stream yields, the node's writer writes back to a stream that reads to the same items, less those over the writer's own cut (`MAX_PAYLOAD_SIZE - 1024`, which it skips; the reader takes up to `MAX_PAYLOAD_SIZE`) |
| `rpc_parsers` | The shared `ethlambda-types` Beacon API request containers, as the JSON bodies of its submission endpoints (single and array); the public `ethlambda-validator` keymanager and DTO parsers: builder preferences and config, keymanager requests, keystores, `validator_definitions.yml`, hex and `Uint64` parameters, the graffiti file, HTTP dates; and, through `ethlambda_rpc::fuzzing`, the parsers `ethlambda-rpc`'s handlers keep to themselves: the rewards routes' validator filter, strict unsigned integers, the light client updates query, `Accept` and `Content-Type` negotiation. Not its block and state IDs or epochs | No panic; a parsed value survives JSON and SSZ round trips; an accepted `Uint64` is its canonical decimal; each of `ethlambda-rpc`'s parsers answers what a reading of the API's rules does, with the status the API gives a refusal, so a list naming any validator never asks for all of them, and every canonical decimal is taken (and leading zeros, as in `01`) |
| `stf_block_fuzz` | A production-assembled electra or fulu block, up to 32 slots ahead of its minimal-preset pre-state, then edited: header, RANDAO, eth1 vote, payload and withdrawals, execution requests, sync aggregate, operations (some honestly signed) | No panic and no overflow; a block that applies unvalidated, once sealed with its post-state root and signed, applies validated to the same root |
| `light_client_proofs` | The branches light client data proves with, of fuzzed altair-to-gloas states, blocks and bootstraps, brought forward to every later fork's schema (gloas's execution block hash and zero padding included), then one change to one of them: a byte of a sibling or the leaf, a node fewer, nonzero padding, more zeros in front, a bit of the generalized index | Every root, generalized index and branch is the one of a tree this harness hashes itself from the containers' field roots, whose root has to be the SSZ library's; a branch verifies, a light client store starts from an upgraded bootstrap, and the node's verifier agrees with the harness's on every change, refusing a changed byte, a missing node and nonzero padding |
| `light_client_ranking` | Three updates of altair, electra and gloas, then three known only by the facts kept beside stored ones, with the minimal committee (two thirds is 22 of 32) and mainnet's (342 of 512), slots at either end of sync committee periods; and a fuzzed tree of blocks whose head moves between branches, followed by the node's collector | `is_better_update` (and the order of `UpdateRank`) is the specification's `is_better_update`, transcribed here, for every pair, irreflexive, asymmetric and transitive; after every head move each period's stored best update is the best of the canonical chain, reorgs to worse ones included |
| `rewards_diff` | A fuzzed state at the last slot of an epoch of any of the eight forks (not yet active, exited, slashed, withdrawable and fractional-balance validators, scores near zero and from a long leak, finality on both sides of the inactivity leak), and fuzzed altair-to-gloas blocks, some the first of their fork: late, wrong and repeated votes, double proposals, overlapping double votes, sync committee members holding several seats | Attestation rewards per component, phase0's inclusion rewards per proposer, block rewards per kind and sync committee rewards equal `ethlambda-state-transition`'s reference (`rewards::reference`, which its own tests use too), ideal rewards are what a perfect voter got, the state transition moves every balance by exactly the sum (a balance that runs out aside), and a phase0 block is refused as unsupported |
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
  for the fork choice and participation target, 12 to 68 for an epoch's
  rewards and 64 for a block's). Decoders reading the fork off a slot get a
  config with every fork scheduled, one epoch apart (`every_fork_config`).
- **Production code where it is public, the harness where it is not.** The
  gossip target bounds and decompresses a payload with the gossip handler's
  own functions, which `ethlambda-p2p` makes public for it:
  `beacon::size_bounds::gossip_payload_bound` (every topic's bound at the
  fork of its digest, `None` for a topic that fork does not have) and
  `decompress_message_within` (the compressed bytes held to
  `max_compressed_len(MAX_PAYLOAD_SIZE)`, then that bound checked against the
  length snappy declares, both before allocating). A raw payload is held to
  the same bound, so no decoder sees a payload the node refuses for its size.
  A topic with no bound, which the node refuses outright, is still decoded
  under `MAX_PAYLOAD_SIZE`, so the decoders meet those inputs too. The
  `Codec` request path
  lives in a private module of `ethlambda-p2p`, so the request bodies are fed
  after their framing. The response path is the node's own, framing
  included. `ethlambda-rpc`'s handlers are private too. Most of their bodies
  deserialize into the shared `ethlambda-types` containers, which
  `rpc_parsers` feeds with the same `serde_json` call, beside the
  `ethlambda-validator` keymanager and DTO parsers, which are public. The
  parsers the handlers keep to themselves are reached through
  `ethlambda_rpc::fuzzing`, a module only its `fuzzing` feature compiles,
  which this crate turns on and no build of the node does: each function in it
  calls the parser a route runs and answers in a type of its own. Block and
  state IDs and epochs are left out, in `ethlambda-rpc`'s `shared` module and
  its handlers. The SSZ framing of a light client updates response is one
  codec in `ethlambda-types`, which the endpoint writes with and
  `ssz_roundtrip` reads with.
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
  anchor, so `correct_finalized` always holds. `light_client_ranking`
  transcribes `is_better_update` from the
  [altair light client sync protocol](https://github.com/ethereum/consensus-specs/blob/v1.7.0-beta.5/specs/altair/light-client/sync-protocol.md#is_better_update)
  the same way, and `light_client_proofs` merkleizes the containers itself
  (EIP-7495's progressive ones included) instead of reading the node's
  extractor.
- **One reference, shared with the crate's own tests.** `rewards_diff`'s is
  `ethlambda_state_transition::beacon::rewards::reference`, which the crate's
  unit tests use too, so the two cannot drift apart. It takes nothing from the
  accounting it checks but the shape of its reports. The target varies what
  those tests hold fixed: the registry, the votes and the finality.
- **Overflow checks on.** The harness's `release-fast` profile matches the
  root's except for `overflow-checks = true`, as `cargo fuzz` builds, so a seed
  that wraps silently in the replay cannot crash under libFuzzer instead.
- **`test-utils` on `ethlambda-state-transition`.** For the test state
  builder and for the references, `helpers::participation_reference` and
  `rewards::reference`, whose `cfg`s include the feature so the oracles exist
  in a `cargo fuzz build -O` too. Release builds
  of the node never enable it.

## Seed corpus

`corpus/<target>/` holds 5 to 33 small seeds per target (109, about 63 KB in
all): valid encodings across forks (a phase0 and a fulu state among them;
the fulu one is over 10 KB, and libFuzzer's default input cap is only the
largest seed, at least 4096 bytes, so the runs here pass `-max_len=131072`
to leave room to grow), block and data column sidecar response streams
written by the node's own writers, light client data of most forks and a
response of two of them, edge cases (empty input, truncated containers, a
snappy length bomb, a 2^32 varint length prefix, an unknown topic, chunk
lengths of zero and `u64::MAX`, one chunk too many), validator filters and
query strings the Beacon API takes and refuses, and for the state
transition, blocks that apply, cross epoch boundaries and the fulu upgrade,
and carry valid attestations and slashings. The targets that build their own
scenes (`light_client_proofs`, `light_client_ranking`, `rewards_diff` and the
fork choice and participation one) get filler bytes after a prefix that picks
the part and the fork, so that each part and most forks run once; the reorg
seeds are the first filler whose tree has one that leaves a period a worse
best update. The execution payload envelope stream has no seed: a gloas
envelope needs a whole gloas payload, so libFuzzer has to find that arm on
its own. Regenerate with:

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
