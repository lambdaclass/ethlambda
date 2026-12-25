# Soundness checks

This directory holds the invariants ethlambda claims about its own behaviour,
the tests that check each one, and the planted bugs that prove those tests
can fail. It is a standalone Cargo workspace (like `fuzz/`): a root
`cargo build` or `cargo test` never compiles it, it depends on no ethlambda
crate, and it ships in no binary.

## Running it

```bash
./soundness/verify.sh               # every gate (the default, --full)
./soundness/verify.sh --structural  # lint, drift guard, lockfiles, roadmap, spec refs
./soundness/verify.sh --invariants  # every registered test, by exact name
./soundness/verify.sh --planted     # the planted-bug kill matrix
```

Each mode fails at the first gate that fails and ends with a summary of the
gates it passed. A full run is what evidence is recorded from, so it refuses a
working tree with any change, a skipped gate, or a `SOUNDNESS_PLANTED_REV`
other than HEAD, and fails if HEAD moves during the run or the tree has any
change when it ends. Both tree checks count every untracked file, whatever
git's `status.showUntrackedFiles` says. What it checks, in order:

| Gate | What it runs | What failing means |
|---|---|---|
| `make lint` | inert-paths check, decoder nesting-limit check, the four clippy passes | the root workspace's own lint is red |
| `soundness/` fmt and clippy | `cargo fmt --check`, `cargo clippy -D warnings` on this crate | |
| `soundness/` tests | the drift guard and this crate's unit tests, which must be exactly the tests `verify.sh` lists | the registry no longer describes the tree, or a test stopped compiling or was added unlisted |
| Lockfile parity | `scripts/check_lock_parity.py` | `soundness/` or `fuzz/` resolves a shared crate differently from the root, or holds a path package that is neither a root workspace member nor its own |
| Feature graph | `cargo tree -e features` on this crate | this crate lifts prost's or serde_json's nesting limit |
| Roadmap sync | `soundness-registry check-roadmap` | `ROADMAP.md`'s registry table disagrees with `invariants.toml` |
| Changelog sync | `soundness-registry check-changelog CHANGELOG.md S0 S1 S2` | one of `CHANGELOG.md`'s milestone tables misses an enforced invariant of its milestone, names another, or gives one another chain, or a milestone with enforced invariants is not checked |
| Spec refs | `.github/scripts/check_specrefs.py` | a `spec-ref:` anchor no longer resolves (`SKIP_SPEC_REFS=1` skips it, reported as skipped, outside `--full` only) |
| Invariant tests | `cargo test -p <crate> <target> -- --exact <names>` per group | a registered test is missing, filtered out or failing |
| Fuzz corpus replay | `cargo test --manifest-path fuzz/Cargo.toml --test corpus_replay`, exactly the tests `verify.sh` lists | a committed fuzz seed regressed |
| Planted bugs | `planted/run.sh` | a planted bug survived its tests |

Tests run under the root's `release-fast` profile, which signature
verification needs. `CARGO_TARGET_DIR` is honoured, except by the planted
bugs, which build in a target directory of their own (`planted/README.md`);
`SOUNDNESS_TEST_TIMEOUT` (seconds) bounds each test run where `timeout`
exists.

## The registry

`invariants.toml` is the source of truth. Each `[[invariant]]` has an `id`
(`AREA-NNN`), a `milestone`, a `chain`, a `status`, a `title` and `summary`,
the files it `covers`, the `tests` that check it (grouped by crate and test
binary, named by full path), a `min_executed` floor, and its
`planted_patches`. A test group's `target` is `lib` for the unit tests of the
crate's library, `bin:<name>` for those of its binary `<name>` (a crate with
no library, such as `ethlambda`), or `test:<name>` for `tests/<name>.rs`. A
name is ASCII letters, digits, `_` and `-`, not starting with `-`.

`chain` is required and is one of `"beacon"` (`ethlambda beacon`, the Beacon
Chain), `"lean"` (`ethlambda node`, Lean consensus) or `"shared"` (code both
run, or a rule each chain's own path enforces). An entry without it, or with
any other value, does not parse, so every check below fails on it.

`ethlib_refs` is optional: the definitions and theorems in EthLib, a Lean model
of the protocol kept in a repository of its own, that state what the invariant
rests on, each as `<path>.lean#<symbol>`. The drift guard checks their shape and
nothing more, since no EthLib checkout is needed to run anything here.

`status = "planned"` describes an invariant not yet checked. `status =
"enforced"` must name at least one test and one planted patch, and is held to
them:

- `tests/drift_guard.rs` checks, from the sources alone, that every covered
  path matches a tracked file, that every test name resolves to a `#[test]` or
  `#[tokio::test]` function in a file of its target whose module path the name
  starts with, inside exactly the inline modules the rest of it gives, with
  no `#[ignore]`, `#[cfg]` or `#[cfg_attr]` on it, that a
  `lib` or `bin:<name>` target is one the crate's `Cargo.toml` and tracked
  files define (looking for its tests only in the files its root's `mod`
  declarations reach, so a library's modules are not those of a binary beside
  it), and that every patch in `planted/patches/` is registered by exactly one
  invariant,
  names that invariant and one of its tests, and still applies
  (`git apply --check`).
- `verify.sh --invariants` runs every group with `--exact` and requires it to
  run exactly as many tests as it names, all passing. A test whose module is
  disabled, or whose name drifted, runs zero times and fails this.
- `planted/run.sh` requires every patch to make its expected test fail.

Each test lives in the crate whose code it checks, under `#[cfg(test)]`, so it
can reach private items without widening any production API.

The registry table in `ROADMAP.md` lists every invariant with its milestone,
chain (written `Beacon`, `Lean` or `Shared` there) and status;
`soundness-registry check-roadmap` fails when the two disagree on any of them.

## Planted bugs

A test that cannot fail checks nothing. Each enforced invariant has at least
one patch in `planted/patches/` that re-introduces the bug class the invariant
rules out, touching only covered production code. `planted/run.sh` applies
each one in a disposable `git worktree` of HEAD (never the developer's tree),
runs the invariant's tests, and counts the patch as killed only if the build
succeeded, every one of those tests ran, and the test the patch's `# Expect:`
line names failed. See `planted/README.md`.

## The `unsafe` baseline

`unsafe_baseline.toml` lists every tracked Rust file holding the `unsafe`
keyword, with how many times and why. The drift guard counts the keyword with
a small lexer that skips comments, strings, raw strings, byte and C strings,
character literals and raw identifiers, and fails on any file whose count
differs. A new `unsafe` therefore needs a reviewed baseline entry in the same
change.

## Layout

```text
soundness/
├── Cargo.toml, Cargo.lock      standalone workspace; serde and toml only
├── invariants.toml             the registry
├── unsafe_baseline.toml        reviewed `unsafe`, per file
├── verify.sh                   the single runner
├── src/lib.rs                  registry types, glob matching, library and binary targets, the `unsafe` lexer
├── src/main.rs                 soundness-registry: plan, patches, check-roadmap, check-changelog, unsafe-scan
├── tests/drift_guard.rs        holds the registry to the tree
├── scripts/lib.sh              shell helpers shared by verify.sh and planted/run.sh
├── scripts/bench_planted.py    times planted/run.sh on a seeded sample of patches
├── scripts/check_lock_parity.py
├── planted/run.sh              the kill matrix
├── planted/patches/*.patch     one or more per enforced invariant
├── ROADMAP.md                  milestones and the registry table
└── CHANGELOG.md                what each milestone changed, with the evidence run for it
```

## Adding an invariant

1. Add an `[[invariant]]` with `status = "planned"`, and its row in
   `ROADMAP.md`'s registry table.
2. Fix the code; add tests next to it that fail without the fix.
3. Write a patch that undoes the fix in the smallest way that still compiles,
   with the `# Planted bug:`, `# Invariant:` and `# Expect:` header lines (see
   `planted/README.md`), and check by hand that the expected test fails with it
   applied.
4. Set `status = "enforced"`, list the tests, `min_executed` and the patch, and
   update the roadmap row.
5. Run `./soundness/verify.sh` and record what it printed in `CHANGELOG.md`.
