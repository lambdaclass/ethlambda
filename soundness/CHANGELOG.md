# Soundness changelog

What each milestone changed and the evidence run for it. Only commands that
were run, with the counts they printed, are recorded here.

## Foundation + Beacon API resource bounds, light client and rewards

### Foundation

- `soundness/` is a standalone Cargo workspace (like `fuzz/`): serde and toml
  only, its own `Cargo.lock` seeded from the root one, no ethlambda crate
  depended on, nothing in any shipped binary. Its lockfile joins `fuzz/`'s in
  `make check-cargo-lock`, `make update-cargo-lock` and `make cooldown-check`.
- `invariants.toml` registers every invariant: id, milestone, chain, status,
  title, summary, covered files, tests (by crate, test binary and full name),
  `min_executed` and planted patches. `chain` is required and says whose code
  the invariant holds for: `beacon` (`ethlambda beacon`, the Beacon Chain),
  `lean` (`ethlambda node`, Lean consensus) or `shared` (code both run, or a
  rule each chain's own path enforces); the registry crate parses it as an
  enum, so a missing or unknown value fails every check. Eight Beacon
  invariants are registered, all enforced: five in S0 (`API-001` to
  `API-004`, `LC-003`) and three in S2 (`LC-001`, `LC-002`, `REW-001`), with
  nine planted patches between them.
- `tests/drift_guard.rs` holds the registry to the tree: covered paths match
  tracked files, every named test resolves to an enabled `#[test]` or
  `#[tokio::test]` in a file of its crate whose module path the name starts
  with (no `#[ignore]`, `#[cfg]` or `#[cfg_attr]` on it), every patch is
  registered by exactly one invariant, names it and one of its tests, and
  still applies; and every tracked Rust file holds exactly the `unsafe` tokens
  `unsafe_baseline.toml` reviews (14 files, 29 tokens, counted by a lexer that
  skips comments, strings, raw strings, byte and C strings, character literals
  and raw identifiers).
- `scripts/check_lock_parity.py` requires every crate `soundness/` and `fuzz/`
  share with the root to resolve to the root's version, source and checksum,
  allows a path package only for a root workspace member (read from the root
  `Cargo.toml`) or the standalone workspace's own package, and requires
  `soundness/Cargo.lock` to contain neither `prost` nor `serde_json`.
- `verify.sh` runs every gate in one command; `planted/run.sh` runs the
  planted-bug kill matrix in a disposable worktree of HEAD, counts a patch as
  killed only when every test its invariant names ran and the expected one
  failed, stops if that worktree does not reset clean, and removes only its
  own worktree. The soundness crate's tests and the fuzz corpus replay are
  held to exact lists of test names. `--full`, the run evidence is recorded
  from, refuses a working tree with any change, a skipped gate, or a planted
  run of another revision than HEAD. It checks the tree when it starts and
  again when it ends, counting every untracked file whatever
  `status.showUntrackedFiles` says, and fails if HEAD moved.
- `soundness-registry check-roadmap` holds `ROADMAP.md`'s registry table to
  the registry on id, milestone, chain (written Beacon, Lean or Shared there)
  and status, and refuses a row with a column missing; `check-changelog` holds
  this file's S0 table to the registry on id and chain, every enforced S0
  invariant once.

### S0 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `API-001` | Beacon | `[start_period, start_period + count)` has no bound but `count`, and its end wraps for a start near `u64::MAX`: one request could read and encode every period held, or answer for the wrong ones | At most 128 consecutive periods from the earliest one held in the range, the range's end compared without computing it |
| `API-002` | Beacon | A filter resolved to indices cannot tell "everyone" from "nobody the state holds", and answering the latter with the former turns one unknown id into a registry-wide response | Whether everyone is asked for is decided from the filter as sent, before anything is resolved; unknown ids get no row, malformed ones a `400` before any work |
| `API-003` | Beacon | A permit held by the response's stream is released when the stream ends, while the connection can still hold chunks of the body it stood for | The permit is owned by the allocation every chunk slices, so the last chunk dropped releases it, and a client hanging up releases nothing the encoding still uses |
| `API-004` | Beacon | A cache that removes one entry per insertion grows past its budget when one insertion needs several removed, and a weight added unchecked can wrap below the budget | Entries are removed until the new one fits, weights are added with overflow checked and are at least one, and a value too heavy to keep is refused before anything is removed; followers of a shared flight are bounded per key and in total |
| `LC-003` | Beacon | The latest light client updates are asked for by every light client following the head, and re-encoding one per request is CPU and allocation the chain already paid for | The bytes are encoded once, when the update is published, and every response shares that allocation: no storage read, no hashing, no serialization |

### S2 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `LC-001` | Beacon | Every fork moves the fields a light client branch proves (Electra's state gained a level, Gloas replaced the execution payload header and renumbered its body), so a branch built or checked at another fork's index proves the wrong field or nothing | Branches are extracted and verified at the fork's own generalized indices, Altair through Gloas, and an upgraded header's normalization padding must be zero |
| `LC-002` | Beacon | A ranking with a misordered or reversed tiebreaker keeps the wrong best update of a period, and one that is not strict replaces an update with an equal one | `is_better_update` orders updates by every rule of the specification in turn, strictly, and prefers older attested and signature slots last |
| `REW-001` | Beacon | Rewards reported from a fast path drift from what blocks credit: rounding once per block instead of once per attestation, or counting a validator with several sync committee seats once | Block, attestation and sync committee rewards equal independent per-component calculations in every fork, rounded per attestation and summed per seat |

### Evidence

`./soundness/verify.sh --full` on clean commit
`a4b68e21df5a66162d4af83969bf798142bb3988`: 0 skipped gates,
`All selected gates passed`.

- `make lint` passed: inert paths, decoder nesting limits, clippy,
  `cargo fmt --check` and `make check-cargo-lock`. The `soundness/` fmt
  and clippy checks (`-D warnings`) passed.
- `soundness/` tests: 13 of 13 passed, 0 failed. The unsafe baseline
  covers 14 files, 29 tokens.
- `soundness/scripts/check_lock_parity.py` passed:
  `soundness/Cargo.lock` has 17 shared crates, `fuzz/Cargo.lock` has 634.
- The `soundness/` feature graph preserves decoder nesting limits.
  All 35 Beacon spec-ref annotations resolve in
  `consensus-specs v1.7.0-beta.5`.
- `soundness-registry check-roadmap soundness/ROADMAP.md` passed
  (8 invariants); `soundness-registry check-changelog soundness/CHANGELOG.md S0`
  passed (5 enforced S0 invariants).
- Registered invariant tests (`--exact`): 9 passed across 8 enforced
  invariants (`API-001` to `API-004`, `LC-001` to `LC-003`, `REW-001`).
- Fuzz corpus replay on the stable toolchain: 10 of 10 passed,
  covering all 9 targets and the corpus completeness check.
- `soundness/planted/run.sh` on `a4b68e21`: 9 of 9 KILLED,
  including both `REW-001` patches. The `API-003` patch reported
  2 ran, 1 failed; each other patch reported 1 ran, 1 failed.

Additional checks on the same code:

- `python3 .github/scripts/check_openapi.py` passed: Beacon API
  `v5.0.0-beta.0`, 86/86 paths (94 operations); Keymanager API
  `v1.2.0-alpha.0`, 7/7 paths (19 operations).
- `cargo deny --locked check` in the root, `fuzz/` and `soundness/`:
  advisories ok, bans ok, licenses ok, sources ok.
- `consensus-spec-tests v1.7.0-beta.5`: 54,150 passed for `minimal`,
  including 11 `light_client_collection` cases through
  `LightClientCollector` and `Store`; 9,246 passed for `mainnet`,
  0 failed.
- `tooling/rpc_bench` tests: 124 passed, 0 failed.
