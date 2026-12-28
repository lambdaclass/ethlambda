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
registered test of every enforced invariant (of the named patches' invariants
only, when patches are named) by exact name and requires all of them to pass,
each group running exactly the tests it names. Then, per patch:
apply it, run the tests of the invariant it names, classify, and reset the
worktree; a worktree that does not reset clean stops the run. Only the run's
own worktrees are removed at the end; others of the repository are left alone.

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
test would run the planted bug. The planted directory is kept between runs and
holds builds of unpatched commits only, which it records in `planted/sources`:
the next run rebuilds just the crates whose files changed since. Without a
complete record, or with other build settings, it deletes them and builds
everything. A lock lets one run at a time use the directory; the system drops
it when the run ends, killed or not.

Builds use a `planted` profile that `run.sh` defines on cargo's command line:
`release-fast` without ThinLTO (`lto = "off"`; `lto = false` still runs it
within a crate) and with the workspace's crates at opt-level 1 and split into
256 codegen units rather than 16. Rebuilding the patched crate is nearly all of
a run, and these make a one-line change recompile less, and faster.
Dependencies keep opt-level 3. The debug assertions and the overflow checks are
`release-fast`'s. `verify.sh --invariants` runs the same tests under
`release-fast` itself.

## Workers

`SOUNDNESS_PLANTED_JOBS` workers share the patches out, by default a third of
the CPUs, from 1 to 4. Each has its own worktree and target directory. The
target directory is a copy-on-write clone of the baseline's, beside it
(`target-planted.XXXXXX`, removed on exit) and made anew for each patch, so no
patched build reaches the next patch, and no crate is rebuilt only to undo one.
Only rustc's incremental cache, which it checks by content, is carried over:
each worker's first patch in a crate is slower than the rest. Where the filesystem cannot clone (neither APFS nor a
Linux filesystem with reflinks), one worker runs in the planted directory
itself, whose builds the next run then does not reuse. `CARGO_BUILD_JOBS`,
unless set, divides the CPUs among the workers.

A test can fail only because the machine is busy, and in this run a failing
test counts as a kill. So with more than one worker, each first runs the
baseline again while the others do the same, and no patch is judged unless all
of them are green. The opposite can happen too: a test that catches its bug
only when threads overlap may miss it on a busy machine, which fails the run
(`SURVIVED` or `WRONG-TEST`). In either case, or when memory is short, run with
`SOUNDNESS_PLANTED_JOBS=1`.

## Timing a change to the runner

```bash
soundness/scripts/bench_planted.py --prepare   # once: builds each baseline
soundness/scripts/bench_planted.py --seed 1    # under 5 minutes
```

It times `run.sh` under the original settings (`before`) and the current ones
(`after`) on a sample of patches that `--seed` picks, the same for the same
seed. See its `--help`.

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
