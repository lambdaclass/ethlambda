# Planted bugs

Each patch in `patches/` re-introduces the bug class one enforced invariant
rules out, in the smallest change to covered production code that still
compiles. `run.sh` proves the invariant's tests catch it.

## Running

```bash
soundness/planted/run.sh                      # every registered patch
soundness/planted/run.sh api-004-*.patch      # only the ones named (file names)
```

The run works in a disposable `git worktree` of HEAD (or
`$SOUNDNESS_PLANTED_REV`) under `$TMPDIR`, removed on exit; the developer's
tree is never touched, so commit before running. It first runs every
registered test of every enforced invariant by exact name and requires all of
them to pass, each group running exactly the tests it names. Then, per patch:
apply it, run the tests of the invariant it names, classify, and reset the
worktree; a worktree that does not reset clean stops the run. Only that
worktree is removed at the end; other worktrees of the repository are left
alone.

| Result | Meaning |
|---|---|
| `KILLED` | it built, tests ran, and the `# Expect:` test failed |
| `SURVIVED` | every test passed with the bug in place |
| `WRONG-TEST` | tests failed, but not the expected one |
| `TESTS-MISSING` | fewer of the invariant's tests ran than it names (a patch that makes a test disappear is not a kill) |
| `NO-TESTS` | nothing ran (a name drifted, a module is disabled) |
| `BUILD-FAILED` | the patch no longer compiles |
| `APPLY-FAILED` | the patch's context moved |
| `TIMEOUT` | a test run outlived `SOUNDNESS_TEST_TIMEOUT` (default 1800 s) |

It prints the kill matrix and exits non-zero unless every patch was killed.
`SOUNDNESS_LOG_DIR` keeps every run's log.

The run builds in a target directory of its own, never the checkout's:
`$SOUNDNESS_PLANTED_TARGET_DIR`, or else the checkout's target directory
(`$CARGO_TARGET_DIR`, or `target/`) with `-planted` appended, so `target/`
becomes `target-planted/`. One that resolves to the checkout's own target
directory (through a symlink, `.` or `..`) is refused. Cargo keys a workspace
crate by its path inside the workspace, not by the checkout it was built from.
A patched build left in the checkout's own `target/` would therefore be taken
as fresh by its next `cargo test` there, whose sources are older, and that
test would run the planted bug. The planted directory is kept between runs, so
dependencies are built once; the worktree's own crates are rebuilt per patch.

Each patch's files are touched after the patch is applied and again after
the worktree is reset, a second after the write before, so their next build
sees them as changed even on a filesystem with one-second file times: cargo
takes a source no newer than its last build as unchanged.

## Writing a patch

A patch is a `git diff` of production code, with a header before the first
`diff --git` line (`git apply` ignores it):

```text
# Planted bug: <what the patch breaks, in one line>
# Invariant: <id from invariants.toml>
# Expect: <full name of one of that invariant's tests, which must fail>
diff --git a/crates/... b/crates/...
...
```

Keep each to one small hunk where possible: later changes to the same file
are less likely to move its context. The drift guard checks every patch still
applies (`git apply --check`), names a registered invariant and one of its
tests, and is registered by exactly one invariant.

Check a new patch by hand before registering it: apply it, run the expected
test, see it fail, and revert.
