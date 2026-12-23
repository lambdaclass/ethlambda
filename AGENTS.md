# ethlambda Agent Guide

A minimalist Ethereum client in Rust. One binary runs the **Beacon Chain** (`ethlambda beacon`), **Lean consensus** (`ethlambda node`, the default subcommand) and a Beacon validator client (`ethlambda validator`). The mdBook in `docs/` is the source of truth; this file keeps only repo-wide rules. Main branch: `main`. Toolchain pinned in `rust-toolchain.toml`; edition 2024 (`Cargo.toml`).

## Working here

- **Search docs by symbol.** The larger pages run to thousands of lines and name code in backticks: `grep -rn 'get_admitted_block' docs/`, then read that section.
- **Keep docs current.** Behaviour changes update their `docs/` page in the same PR. A new invariant goes in a comment at its definition and in the docs; add it here only if distant code can break it unnoticed. Nothing checks docs against code.
- **Large files:** several sources (e.g. `crates/storage/src/store.rs`) run to many thousands of lines; search, then read by line range.
- **`make lint` is the compile check.** Plain `cargo check`/`clippy` misses `include-ethrex` code, the `test = false` Lean spec tests and `ethlambda-storage` without `rocksdb`. `beacon-spec-tests` targets compile only under `make test-beacon*`.
- **Dependencies:** `make update UPDATE_ARGS="-p <crate>"`, then `make cooldown-check`; plain `cargo update` / stable `cargo add` bypass the 14-day cooldown. Justify new crates in the PR.
- **Commits must be signed.** See `CONTRIBUTING.md`.

## Commands

```bash
make fmt                                       # cargo fmt --all
make lint                                      # clippy -D warnings, several feature sets + inert-paths-check + prost-limit-check
cargo test -p <crate> --profile release-fast   # while iterating (storage backend: --features rocksdb)
make test                                      # test-consensus + test-node + test-ethrex; downloads fixtures
make test-beacon                               # Beacon spec tests, both presets; downloads fixtures
make docs                                      # mdBook; checks links only after `make docs-deps`
```

Tests need `--profile release-fast`: unoptimised signature verification and aggregation overflow the stack.

## Critical invariants

- **Never switch off signature verification.** No feature, flag or thread-local may skip BLS or XMSS checks, even in tests; split the logic from the signature checks instead.
- **`preset-minimal` is unit-test-only.** Keep it out of the binary's graph; Cargo unifies features.
- **Keep decoder nesting limits.** Nothing in the root workspace may enable `prost/no-recursion-limit` or `serde_json/unbounded_depth` (e.g. `jemalloc_pprof`). If `make prost-limit-check` fails, move the dependency out like `tooling/heap-profile`; never add an exception.
- **Per-fork dispatch names every variant.** A match over `ForkName`, `BeaconState` or `SignedBeaconBlock` that handles each fork gives `Lean` its own arm (`lean_fork_unreachable` / `lean_state_unreachable` / `lean_block_unreachable`), never `_`, so a new fork fails to compile there.
- **Serve only imported blocks.** Resolve caller-supplied roots with `Store::get_admitted_block`; `get_signed_block` also returns parked blocks.
- **Gloas is not the last fork here.** This branch follows heze and PQ (`ForkName::Pq`, the specification's Izar), so ask `fork.has_payload_envelopes()` for "gloas or later" and use the family accessors (`gloas_family()`, `.payload()`, `.message()`); `== ForkName::Gloas` or an `if let ...::Gloas(..)` silently skips them.
- **Every leanXMSS signature takes its leaf from `pq::reserve_leaves`.** A reused leaf breaks the key; add no way to sign that skips it.
- **EIP-8560** (`Store::eip_8560_applies`): attester slashings are disabled from gloas until Izar. The spec tests run with it on; do not turn it off there.
- **No DB migrations.** A `DB_VERSION` bump strands every data directory; prefer additive `Metadata` rows (`CONFIG_ROWS`).
- **Iterate beacon state lists.** Use `iter_validators()`, `iter_balances()`, `ParticipationRef::iter`, `iter_cow`/`try_update_each`; `validator(i)` in a loop is a tree descent per element.
- **Builds and tests never read inert paths** (`docs/**`, `**/*.md`, `.claude/**`, ...; list in `.github/actions/detect-changes/action.yml`), since CI skips PRs touching only those. `make inert-paths-check` sees only `include_str!`/`include_bytes!`, so a change adding a run-time or `build.rs` read takes that path off the list.
- **Pinned dependencies** (`leanvm`, `libssz*`, `ethrex`): read `docs/development.md#pinned-dependencies` first.

## Conventions

- **Simplicity** (`CONTRIBUTING.md`): concrete types before traits, no new macros without a strong case, concurrency stays in the actors, fewer lines over abstraction. Comments say why, not what.
- **Conversions:** `From`/`Into`, not `from_x`/`to_x`.
- **Ownership:** take large values (`SignedBlock`) by value, so callers clone where the cost shows.
- **Errors:** `.inspect()`/`.inspect_err()` for side effects; `if let Err`/`match` only to change control flow; `.map_err(...)?` to convert.
- **Metrics:** `ethlambda_metrics` re-exports, not `prometheus`; register in a `std::sync::LazyLock`; time with `TimingGuard`. Prefixes `lean_` (node), `ethlambda_validator_` (validator).
- **Logging:** `tracing` shorthand (`%slot`, `proposer`); fields temporal → identity → identifiers → context → metadata; roots via `ethlambda_types::ShortRoot`.

## Where things live

Full layout: `docs/development.md#codebase-structure`. Non-obvious:

- Beacon STF and Beacon fork choice: `crates/blockchain/state_transition/src/beacon/`.
- Beacon containers and presets: `crates/common/types/src/beacon/`.
- `crates/validator/` is the **Beacon** validator client; Lean duties run in the `blockchain` actor.
- `crates/net/api/`: actor protocols between the chain actor and P2P.

## Docs map (`docs/` unless noted)

| When changing | Read |
| --- | --- |
| Actors, startup, Lean crypto/aggregation | `architecture.md`, `slots_and_intervals.md` |
| Lean finality, fork choice | `3sf_mini.md`, `lmd_ghost.md` |
| Beacon types, presets, STF, fork choice, Gloas, Heze, PQ (Izar), FCR | `beacon_stf.md` |
| Gossip, req/resp, scoring, columns, custody | `beacon_wire.md` |
| Discovery, ENR, connection limits | `discovery.md` |
| Engine API, embedded ethrex | `beacon_engine.md`, `ethrex.md` |
| CLI, networks, validator client, `keygen` | `cli.md`, `keygen.md` |
| HTTP APIs, fork choice visualization | `rpc.md`, `fork_choice_visualization.md` |
| Storage, pruning, `DB_VERSION` | `data_storage.md` |
| Checkpoint sync, metrics, telemetry, benchmarks, era replay | `checkpoint_sync.md`, `metrics.md`, `telemetry.md`, `benchmarking.md`, `era_replay.md` |
| Build, tests, dependency rules | `development.md` |
| Spec departures | `spec_deviations.md` |
| PRs, commits, releases | `CONTRIBUTING.md`, `RELEASE.md` |
| Devnets | `.claude/skills/` |
