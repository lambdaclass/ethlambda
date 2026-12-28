# Development Guide

This page is the contributor's reference: where the code lives, the `make`
targets the workflow runs on, the conventions the code follows, how the tests
are organised, and the dependency rules a change must not break. What a running
node does is described in the rest of the book; this page links there rather
than repeating it.

- **Main branch:** `main`
- **Rust:** 1.97.1, edition 2024 (`rust-toolchain.toml`)
- **Two protocols, one binary:** `ethlambda beacon` follows the Ethereum Beacon
  Chain, and `ethlambda node` runs Lean consensus. They share the startup path,
  the networking stack and the storage layer, not their consensus rules (see
  [Architecture](./architecture.md) and the [command line](./cli.md)).

## Codebase structure

The workspace has 16 crates:

```text
bin/ethlambda/              # Entry point, CLI, orchestration
  ├─ src/main.rs            # run_node: one entry point for both chains
  ├─ src/cli.rs             # Options { common, network: Lean | Mainnet }
  ├─ src/command.rs         # Sub-command dispatch + default-subcommand injection
  ├─ src/beacon.rs          # Beacon wire params derived from a resolved network: epoch, fork digest
  ├─ src/checkpoint_sync.rs # Checkpoint sync for both chains (lean's /lean/v0/..., beacon's Beacon API)
  ├─ src/network/           # --network resolution: built-in name vs. directory of published files
  │   └─ built_in.rs        # Built-in chains (mainnet, sepolia, hoodi, plataberget) and their genesis constants
  ├─ assets/{mainnet,sepolia,hoodi,plataberget}/  # config.yaml + bootstrap_nodes.yaml, each publisher's files
  ├─ tests/fixtures/networks/mainnet/genesis.ssz  # Mainnet genesis state, test-only
  └─ src/version.rs         # Build-time version info (vergen-git2)
crates/
  blockchain/               # Chain actor (GenServer pattern)
    ├─ src/lib.rs           # BlockChain actor, tick events, validator duties
    ├─ src/store.rs         # Fork choice store, block/attestation processing
    ├─ src/block_builder.rs # Block assembly (pre-built at the previous slot's interval 4)
    ├─ src/aggregation.rs   # Interval-2 signature aggregation worker
    ├─ src/reaggregate.rs   # Re-aggregation of block-borne votes on import
    ├─ src/light_client.rs  # Beacon light client collector: canonical bootstraps, best and latest updates
    ├─ src/sync_status.rs   # Sync-gate tracker (suppresses duties while syncing)
    ├─ src/key_manager.rs   # Validator key management and signing
    ├─ src/metrics.rs       # Blockchain-level Prometheus metrics
    ├─ fork_choice/         # [crate] LMD GHOST implementation (3SF-mini)
    └─ state_transition/    # [crate] Lean STF, plus the Beacon Chain STF under src/beacon/
        ├─ src/justified_slots_ops.rs  # Relative-index helpers for justified_slots
        └─ src/metrics.rs   # State transition timing + counters
  common/
    ├─ types/               # Core types: lean's (State, Block, Attestation, Checkpoint) and the Beacon Chain's
    ├─ crypto/              # XMSS sign/verify + aggregation (leanVM wrapper), BLS wrapper
    ├─ ssz-tree/            # Persistent Merkle tree (List/Vector) behind the beacon registry and balances
    ├─ metrics/             # Prometheus re-exports, TimingGuard, gather utilities
    ├─ telemetry/           # ClickHouse block_events rows (opt-in)
    └─ test-fixtures/       # Spec-fixture loading (a production dependency of rpc's Hive test driver)
  net/
    ├─ api/                 # Actor protocol traits wiring BlockChain <-> P2P, plus the shared sync-gate thresholds (sync.rs)
    ├─ engine/              # Engine API client: JSON-RPC over HTTP
    ├─ p2p/                 # libp2p: gossipsub + req/resp (Status, BlocksByRoot, BlocksByRange, gloas envelopes), discv5
    │   ├─ src/gossipsub/   # Topic encoding, message handling
    │   ├─ src/req_resp/    # Request/response codec and handlers
    │   └─ src/metrics.rs   # Peer connection/disconnection tracking
    └─ rpc/                 # Axum HTTP: API server + metrics server (independent ports)
  storage/                  # RocksDB backend (`rocksdb` feature), in-memory for tests
    └─ src/api/             # StorageBackend trait + Table enum
  validator/                # Beacon Chain validator client (`ethlambda validator`)
```

## Development workflow

### Before committing

```bash
make fmt     # cargo fmt --all
make lint    # clippy with -D warnings, plus inert-paths-check, prost-limit-check and git-deps-check
make test    # test-consensus + test-node
```

`make lint` runs clippy over the whole workspace several times, because one pass
cannot see everything: once with `--all-targets`; once naming the lean
spec-test targets, which are `test = false` (see [Test
categories](#test-categories)) and so skipped by `--all-targets`; and once
over `ethlambda-storage` alone, with its `rocksdb` feature off (see
[RocksDB is a feature](#rocksdb-is-a-feature)).

### The test halves

`make test` is two halves, which CI runs as two jobs so they build and run in
parallel:

- **`test-consensus`**: the crates named in `CONSENSUS_CRATES` in the
  `Makefile` (types, fork choice, state transition, blockchain, crypto,
  ssz-tree).
- **`test-node`**: the workspace minus `CONSENSUS_CRATES`, plus the validator client's EIP-3076 interchange vectors. Because it is
  defined as "everything else", a crate added later cannot silently go
  untested. It includes the benchmark smoke test
  (`bin/ethlambda/tests/benchmark_smoke.rs`), which drives the built binary.

The split was first forced by a runner's disk, which no longer binds; it stays because the halves build in parallel. Keep them roughly
even by build weight; the boundary means nothing else. Run one half directly
when iterating on it.

Tests run under the `release-fast` profile (`cargo test --profile
release-fast`): release-grade optimisation, which signature verification and
aggregation need to avoid stack overflows, without LTO, with parallel codegen,
incremental builds and line-tables-only debuginfo, so rebuilds are much faster
than `--release`. Artifacts land in `target/release-fast/`, apart from
`cargo build --release`'s.

```bash
cargo test --workspace --profile release-fast                     # every workspace test
cargo test -p ethlambda-storage --features rocksdb --profile release-fast
```

The Beacon Chain spec tests are separate targets with their own fixture
download; see [Running the tests](./beacon_stf.md#running-the-tests) in the
state transition chapter.

### Common operations

| Command | What it does |
| --- | --- |
| `rm -rf leanSpec && make leanSpec/fixtures` | Download the latest released leanSpec test fixtures |
| `make consensus-spec-tests` | Download the pinned consensus-specs fixtures (`CONSENSUS_SPEC_TESTS_CONFIGS` narrows it to one preset) |
| `make cryptography-specs` | Download the pinned BLS and KZG vectors |
| `make test-beacon` | Beacon Chain spec tests, both presets (`test-beacon-mainnet`, `test-beacon-minimal` for one) |
| `make test-beacon-altered` | Check that the Beacon Chain spec runners fail when a vector's expected result is changed |
| `make update UPDATE_ARGS="-p <crate>"` | Bump dependencies under the 14-day publish-age cooldown (nightly resolver) |
| `make cooldown-check` | Fail if a lockfile pins crates younger than the cooldown (same check as CI) |
| `make git-deps-check` | Fail if cargo reads a git dependency's crate differently on its own than `Cargo.lock` records it (part of `make lint`) |
| `make docker-build` | Build the Docker image (`DOCKER_TAG=local`) |
| `make run-devnet` | Run a local lean devnet with lean-quickstart |
| `make bench` | Benchmark block building offline (see [Benchmarking](./benchmarking.md)) |
| `make docs` / `make docs-serve` | Build this book under `./book`, or serve it with live reload (`make docs-deps` installs mdbook and the link checker) |

The cooldown is cargo's nightly-only `min-publish-age`, configured in
`.cargo/config.toml`. Only `make update` resolves under it: stable `cargo add`
or a plain `cargo update` ignore it and can pin a crate published days ago,
which is what `make cooldown-check` (and CI's `cooldown` job) catches. Git
dependencies have no publish age and are refreshed without any cooldown, so
review their lockfile rev changes by hand.

### Local devnets

`make run-devnet` builds the image, clones lean-quickstart at the branch the
`Makefile` pins (`LEAN_QUICKSTART_REPO`, `LEAN_QUICKSTART_BRANCH`), generates the
genesis keys with the image under test so they match its leanVM revision, and
starts every node, dumping logs to `devnet.log`. Two repository skills cover
longer-running work: `.claude/skills/devnet-runner/SKILL.md` for running a local
multi-client devnet (node roster, image tags, pause/unpause instability testing)
and `.claude/skills/devnet-log-review/SKILL.md` for analysing the dumped logs.

The kurtosis + assertoor battery, which runs `ethlambda beacon` and
`ethlambda validator` next to lighthouse on every push to `main`, is described in
`tooling/kurtosis-assertoor/README.md`. [Era Replay](./era_replay.md) replays real
mainnet, Sepolia and Hoodi blocks through the beacon state transition.

## Docs-only changes skip CI

`ci.yml`'s `detect-changes` job skips every CI job for a pull request or merge
group whose changed files are all documentation or repository metadata. The
list of such *inert* paths lives in `.github/actions/detect-changes/action.yml`:

```text
docs/**  theme/**  book.toml  **/*.md  LICENSE-*  **/.gitignore  .claude/**
```

The skip rests on one invariant: **nothing in a build or a test reads those
paths.** `docs/`, `theme/` and `book.toml` are the mdBook site, which its own
workflow (`pr-main_mdbook.yml`) builds and link-checks. A crate that starts to
read one of the paths must take that path off the list in the same change, or
every later change to the file merges untested. The ways a crate can start
reading one:

- a `#![doc = include_str!("../README.md")]`, or any other `include_str!` or
  `include_bytes!` of an inert path;
- a test that loads a `.md` fixture, or anything else under an inert path, at
  run time;
- a `build.rs` that reads one, or names it in `cargo:rerun-if-changed`. The only
  build script today, `bin/ethlambda/build.rs`, reads git and `Cargo.lock`
  only.

`make inert-paths-check`, which `make lint` and CI's Lint job run, enforces the
compile-time half. It scans every tracked `.rs` file (`git ls-files`, so a crate
outside `crates/` and `bin/` is covered too, and an empty listing fails rather
than passes) and fails on an `include_str!`/`include_bytes!` naming an inert
path. It reads the macro line and the two after it, so rustfmt's split form,
with the path on the line after `include_str!(`, is caught. The pattern is
deliberately unanchored (`docs/` anywhere in a path fails, even
`fixtures/docs/x.ssz`): a false positive fails loudly, where a narrower pattern
could miss the real thing, so widen the list rather than anchoring it, and keep
it in step with the action's list.

What gets past the check, and therefore has to be caught in review:

- a path assembled further from the macro (a long `concat!`, a `macro_rules!`
  argument);
- a path read by a build script;
- a file opened at run time.

## Testing

### Test categories

1. **Unit tests**, embedded in the source files.
2. **Lean spec tests**, from leanSpec's fixtures under `leanSpec/fixtures/consensus/`:
   - `crates/blockchain/tests/forkchoice_spectests.rs`, which imports blocks
     through `on_block_without_verification` (via `spec_test_runner`);
   - `crates/blockchain/tests/signature_spectests.rs`, which uses `on_block`, and
     so always verifies;
   - `crates/blockchain/state_transition/tests/stf_spectests.rs` (state
     transition) and `crates/common/types/tests/ssz_spectests.rs`.

   All four targets are currently `test = false`, so `cargo test` skips them:
   the released leanSpec fixtures still carry the old leanVM key format and fail
   to decode. Run one on demand with
   `cargo test --profile release-fast --test <name>` (add `-- --test-threads=1`
   to run it sequentially). `make lint` names them explicitly so they keep
   compiling.
3. **Beacon Chain spec tests**, from the pinned consensus-specs release, behind
   the `beacon-spec-tests` feature (see [Running the
   tests](./beacon_stf.md#running-the-tests)), and a run of them with altered
   vectors that must fail ([Proving the runners can
   fail](./beacon_stf.md#proving-the-runners-can-fail)).
4. **Slow crypto tests**, the leanVM proving and aggregation tests in
   `ethlambda-crypto`, are `#[ignore]`d; run them with `-- --ignored`.
5. **Crash tests**, `crates/storage/tests/crash.rs`: a beacon directory cut at
   every commit, and one whose writer is killed (feature `rocksdb`, Unix), must
   reopen and continue (see [Crash tests](./data_storage.md#crash-tests)). A
   failed kill run prints the `CRASH_TEST_SEED` that repeats its delays, though
   not the exact commit each kill lands on.

Signature checks are never switched off, in the node or in a test: no cargo
feature, flag or thread-local may skip them, since feature unification or one
mistaken call could carry the skip into a production build. Lean fork choice
tests reach the logic under test through a separate entry point that does not
verify (`on_block_without_verification`, documented as test-only), not through
a switch on the one that does; the Beacon Chain side of the rule is spelled out
in [Beacon Chain state transition](./beacon_stf.md).

## Patterns and idioms

### Conversions

Prefer the `From`/`Into` traits over custom `from_x`/`to_x` methods, so call
sites can use `.into()`:

```rust
impl From<u8> for ResponseCode { fn from(code: u8) -> Self { Self(code) } }
impl From<ResponseCode> for u8 { fn from(code: ResponseCode) -> Self { code.0 } }

let code: ResponseCode = byte.into();
let byte: u8 = code.into();
```

### Ownership for large structures

Take large values by value rather than by reference, so a function that stores
one does not clone it internally (a single XMSS signature is `SIGNATURE_SIZE`,
1,208 bytes, and a signed block carries aggregated proofs on top). A caller that
still needs its copy clones at the call site, where the cost is visible:

```rust
pub fn insert_signed_block(&mut self, root: H256, signed_block: SignedBlock) { ... }

store.insert_signed_block(block_root, signed_block.clone());
```

### Formatting

Extract long arguments into local variables so rustfmt can keep the call on one
line:

```rust
// Instead of:
batch.put_batch(Table::X, vec![(key, value)]).expect("msg");

// Prefer:
let entries = vec![(key, value)];
batch.put_batch(Table::X, entries).expect("msg");
```

### Error handling

Use `inspect` and `inspect_err` when a result only needs a side effect (logging,
a metric), and `if let Err`/`match` only when the error changes control flow:

```rust
// Side effect only:
result.inspect_err(|err| warn!(%err, "Operation failed"));

// Side effects on both branches:
operation()
    .inspect(|_| metrics::inc_success())
    .inspect_err(|_| metrics::inc_failed());

// Extract a long expression first, so the chain formats cleanly:
let response = Response::success(ResponsePayload::BlocksByRoot(blocks));
server.swarm.behaviour_mut().req_resp.send_response(channel, response)
    .inspect_err(|err| warn!(%peer, ?err, "Failed to send response"));
```

Avoid `if let Err(err) = result { warn!(...) }` for a side effect alone, and an
`if let Err ... else ...` that only bumps a success or failure metric. Keep
`if let Err` or `match` for an early return, and use `map_err` plus `?` when the
error has to become another type:

```rust
if let Err(err) = operation() {
    error!(%err, "Fatal error");
    return false;
}

let result = operation().map_err(|err| CustomError::from(err))?;
```

### Metrics

Metrics go through the `ethlambda-metrics` crate, which re-exports the
prometheus types (`IntGauge`, `IntCounter`, `Histogram`, ...) and provides
`TimingGuard` and `gather_default_metrics()`; use `ethlambda_metrics::*` rather
than depending on prometheus directly. Register with a `LazyLock`, either at
module scope (preferred for the state transition's metrics) or inside the
function that updates the metric (the blockchain crate's style):

```rust
static LEAN_STATE_TRANSITION_TIME_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!("metric_name", "Description", vec![...]).unwrap()
});

pub fn update_head_slot(slot: u64) {
    static LEAN_HEAD_SLOT: LazyLock<IntGauge> = LazyLock::new(|| {
        register_int_gauge!("lean_head_slot", "Latest slot").unwrap()
    });
    LEAN_HEAD_SLOT.set(slot.try_into().unwrap());
}
```

Time a section with the RAII guard, which observes the duration when it drops:

```rust
let _timing = metrics::time_state_transition();
```

Most node metrics start with `lean_` (`lean_head_slot`,
`lean_state_transition_time_seconds`), Beacon Chain ones included. The prefix is
historical: ethlambda began as a Lean consensus client. Don't add it to new
metrics. If other clients already export the same figure, use their name, as the
`gossipsub_topic_msg_*` counters do. Existing metrics keep the prefix, since
dashboards and alerts query them by name.

The validator client's metrics use `ethlambda_validator_`
(`ethlambda_validator_validators_slashed`). The full list is in
[Metrics](./metrics.md).

### Logging

Use tracing's shorthand for fields named after a variable, and a named
expression otherwise:

```rust
let slot = block.slot;
let proposer = block.proposer_index;
info!(
    %slot,                                   // not `slot = %slot`
    proposer,                                // not `proposer = proposer`
    block_root = %ShortRoot(&block_root.0),
    "Block imported"
);
```

Order fields from temporal to identity to identifiers to context to metadata:

```rust
// Blocks
info!(%slot, proposer, block_root = ..., parent_root = ..., attestation_count, "...");
// Attestations
info!(%slot, validator, target_slot, target_root = ..., source_slot, source_root = ..., "...");
// Consensus events
info!(finalized_slot, finalized_root = ..., previous_finalized, justified_slot, "...");
// Peer events
info!(%peer_id, %direction, peer_count, our_finalized_slot, our_head_slot, "...");
```

Display roots with `ethlambda_types::ShortRoot`, which prints the first 4 bytes
as 8 hex characters, so every log line truncates them the same way.

### Relative indexing (`justified_slots`)

The lean state's `justified_slots` bitlist is bounded by indexing it relative to
the finalized slot: `actual_slot = finalized_slot + 1 + relative_index`. Go
through the helpers in
`crates/blockchain/state_transition/src/justified_slots_ops.rs` rather than
indexing it directly; see [3SF-mini](./3sf_mini.md) for when the window shifts.

## Lean genesis configuration

`ethlambda node --genesis` reads a `config.yaml` in the format the other Lean
clients (ream, zeam) use, with no extra state fields:

```yaml
GENESIS_TIME: 1770407233
MILLISECONDS_PER_SLOT: 4000  # optional, defaults to DEFAULT_MILLISECONDS_PER_SLOT
GENESIS_VALIDATORS:
  - attestation_pubkey: "cd323f232b34ab26d6db7402c886e74ca81cfd3a..."  # XMSS pubkeys, hex, PUBLIC_KEY_SIZE bytes
    proposal_pubkey: "b7b0f72e24801b02bda64073cb4de6699a416b37..."
```

- Validator indices are assigned sequentially (0, 1, 2, ...) in list order.
- Every other genesis state field (checkpoints, `justified_slots`, ...) starts at
  its zero or empty default.
- `MILLISECONDS_PER_SLOT` must be a multiple of `INTERVALS_PER_SLOT` and at least
  `MIN_MILLISECONDS_PER_SLOT`, which equals the 4-second default: the key slows
  a network down, it does not speed one up, because timings fixed in
  milliseconds (`EARLY_AGGREGATION_WINDOW`) are sized for the spec cadence.
  The value is persisted in the database's `Metadata["config"]`, and a resume
  under a different value is refused, since slot numbers in such a directory
  mean something else. Other clients ignore the key and stay at their
  compile-time 4 seconds, so it only takes effect on an all-ethlambda network.

The validator keys themselves come from [`ethlambda keygen`](./keygen.md).

## Dependencies and build guardrails

### Pinned dependencies

- **`leanvm`**: XMSS signatures and recursive aggregation, taken from leanVM's
  facade crate (which re-exports `xmss`, `rec_aggregation` and its `rand`) and
  pinned to one `main` revision. `zk_alloc`, used by tests that read the prover
  arena's accounting, must stay at the same revision, or it is a different
  crate instance with different statics. See [Lean cryptography](./architecture.md#lean-cryptography)
  for what a revision change invalidates.
- **`libssz`, `libssz-derive`, `libssz-types`, `libssz-merkle`**: the SSZ encoder
  and the merkleizer behind every `hash_tree_root`. All four are git
  dependencies on `lambdaclass/libssz`, pinned by `rev` rather than tracking
  `main`, because the Beacon Chain containers need mutable element access that
  no published release has: `DerefMut`/`IndexMut` on `SszList`
  (lambdaclass/libssz#33), the same on `ProgressiveList` for gloas's progressive
  state lists (#37). The pinned revision also has libssz's own SHA-256 kernels
  (#43, #94), which hash several pairs of nodes at a time (four with the CPU's
  SHA-256 instructions, sixteen with AVX-512) and which `ethlambda-ssz-tree`
  hashes the state's lists with. It must also carry #93: without it, hashing a
  single pair is about 90 times slower in our `x86-64-v3` builds on Zen 2. A
  routine `cargo update` must not be able to move the code that decides every
  state root, hence the `rev`. They are git dependencies rather than a
  `[patch.crates-io]` override because nothing outside this workspace depends
  on libssz, so there is no second copy to unify, and because the Shadow build
  appends its own `[patch.crates-io]` table (`shadow/cargo-patch.toml`) to the
  workspace manifest, which a second table would collide with. Return them to a
  crates.io version once a release carries #33, #37, #43, #93 and #94.
- **`ethrex`**: one pin for its three crates, which p2p's discovery runs on; see
  [Peer discovery](./discovery.md).
- **`rusqlite`**: the validator client's slashing-protection record
  (`crate::slashing_protection::database`; its layout and what a crash leaves
  are in [`slashing-protection`](./cli.md#slashing-protection)). It keeps the
  `bundled` feature, which compiles SQLite into the binary, so the version and
  the durability behaviour the record relies on are the same on every platform
  and image.
- **`spawned-concurrency`**: the actor (GenServer) framework behind the chain
  and P2P actors.
- **`libp2p`**: the upstream crates.io release.
- **`vergen-git2`**: build-time git commit and branch, embedded by
  `bin/ethlambda/build.rs`.

### Beacon crypto on every binary

`blst` and `c-kzg` are on the lean binary's dependency path too:
`ethlambda-blockchain`, `ethlambda-rpc` and `ethlambda-test-fixtures` all depend
on the state transition crate, whose `beacon` module is not feature-gated. That
is the cost of one crate holding both chains' rules.

### Heap profiling stays out of the node's graph

The node only dumps jemalloc's raw heap profile (`tikv-jemalloc-ctl`, served on
`/debug/jemalloc/heap` with `--enable-heap-profiling`); `tooling/heap-profile`, a workspace of its own like
`tooling/event-monitor`, converts dumps to pprof or a flamegraph offline. The
converter cannot live in the node: `jemalloc_pprof`'s `pprof_util` enables
prost's `no-recursion-limit`, and Cargo unifies features, so it would lift the
nesting limit of every prost decoder in the binary, libp2p's handshake and
protocol decoders included.

`make prost-limit-check` (part of `make lint`, and run by CI) fails if anything
in the root workspace's widest feature graph enables prost's
`no-recursion-limit` or serde_json's `unbounded_depth` (the Beacon API and the
checkpoint-sync and engine clients parse JSON from the network).
`bin/ethlambda/tests/protobuf_nesting.rs` pins prost's default limit in the
binary's feature set as the behavioural half of the same check. A new dependency
that trips it needs the same treatment, kept out of the node, not an exception.

### Git dependencies read as locked

`cargo install --locked` resolves twice in one process. When a git dependency's
repository has a nested workspace, and a crate under it that belongs to the
outer one, cargo can read that crate at one workspace's version the first time
and at the other's the second, and the install fails. A build resolves once, so
nothing else notices. `make git-deps-check` (part of `make lint`, and run by CI)
reads each git dependency's crate on its own and compares it with what
`Cargo.lock` records. A crate it reports needs its fix in the dependency's
repository; until the pin carries that fix, list it in the script's `KNOWN`,
which fails once the entry is no longer needed.

### RocksDB is a feature

The persistent backend sits behind `ethlambda-storage`'s `rocksdb` feature,
which is off by default, so the crates that only store through
`InMemoryBackend` (the state transition, the chain actor, the consensus test
half, both beacon spec-test builds) skip its C++ build; `bin/ethlambda` turns it
on. A plain `cargo test -p ethlambda-storage` therefore leaves the backend's own
tests out: add `--features rocksdb`, or run them through the workspace
(`make test-node`), where the binary turns the feature on. `make lint` lints the
storage crate alone with the feature off, so a test that silently needs it
fails there rather than only in a standalone run.

## Resources

- **Lean specification:** [leanSpec](https://github.com/leanEthereum/leanSpec),
  the Python reference implementation; fork logic lives under
  `src/lean_spec/spec/forks/<fork>/` (for example `forks/lstar/`).
- **Lean devnets:** [lean-quickstart](https://github.com/blockblaz/lean-quickstart).
- **Releases:** `RELEASE.md` in the repository root documents the release
  process.
- **Other Lean clients:** listed under [Related projects](./introduction.md#related-projects).
