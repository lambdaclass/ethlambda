# Soundness checks

This directory holds the invariants ethlambda claims about its own behaviour,
the tests that check each one, and the planted bugs that prove those tests
can fail. It is a standalone Cargo workspace (like `fuzz/`): a root
`cargo build` or `cargo test` never compiles it, it depends on no ethlambda
crate, and it ships in no binary.

## Running it

```bash
ETHLIB_ROOT=../EthLib ./soundness/verify.sh  # every gate (the default, --full)
./soundness/verify.sh --structural  # lint, drift guard, lockfiles, roadmap, EthLib, spec refs
ETHLIB_ROOT=../EthLib ./soundness/verify.sh --structural  # also against an EthLib checkout
./soundness/verify.sh --invariants  # every registered test, by exact name
./soundness/verify.sh --planted     # the planted-bug kill matrix
```

Each mode fails at the first gate that fails and ends with a summary of the
gates it passed. A full run is what evidence is recorded from, so it refuses a
working tree with any change, a skipped gate, `ETHLIB_ROOT` unset (so the
EthLib checkout checks always run), `ETHLIB_ALLOW_COMMIT_MISMATCH=1`, a
`SOUNDNESS_PLANTED_REV` other than HEAD, or `SOUNDNESS_PLANTED_CARGO_ARGS`
set, and fails if HEAD moves during the
run, if any gate is reported as not run, or if the tree has any change when
it ends. Both tree checks count every untracked file, whatever git's
`status.showUntrackedFiles` says. Every Python check runs with `-B` and
`PYTHONDONTWRITEBYTECODE=1`, so none leaves a `__pycache__` for that last
check to find. The Python checks need Python 3.11 or later (the EthLib script
reads its manifest with `tomllib`): `--structural` and `--full` check
`python3` for it before any gate, and are the only modes that read
`ETHLIB_ROOT`, so a stale one does not stop `--invariants` or `--planted`.
`verify.sh` and `planted/run.sh` first unset the caller's `GIT_DIR`,
`GIT_WORK_TREE` and the other git variables that select another repository,
configuration or template (the list the EthLib checks remove), so the
checkout they check is always the one they are in. What it checks, in
order:

| Gate | What it runs | What failing means |
|---|---|---|
| `make lint` | inert-paths check, decoder nesting-limit check, the four clippy passes | the root workspace's own lint is red |
| `soundness/` fmt and clippy | `cargo fmt --check`, `cargo clippy -D warnings` on this crate | |
| `soundness/` tests | the drift guard and this crate's unit tests, which must be exactly the tests `verify.sh` lists | the registry no longer describes the tree, or a test stopped compiling or was added unlisted |
| Lockfile parity | `scripts/check_lock_parity.py` | `soundness/` or `fuzz/` resolves a shared crate differently from the root, or holds a path package that is neither a root workspace member nor its own |
| Feature graph | `cargo tree -e features` on this crate | this crate lifts prost's or serde_json's nesting limit |
| Roadmap sync | `soundness-registry check-roadmap` | `ROADMAP.md`'s registry table disagrees with `invariants.toml` |
| Changelog sync | `soundness-registry check-changelog CHANGELOG.md S0 S1 S2` | one of `CHANGELOG.md`'s milestone tables misses an enforced invariant of its milestone, names another, or gives one another chain, or a milestone with enforced invariants is not checked |
| EthLib references and vectors | `scripts/test_check_ethlib_diff.py`, `scripts/check_ethlib_diff.py`; with `ETHLIB_ROOT` also `soundness-registry check-ethlib --ethlib-root "$ETHLIB_ROOT"` and the script's `--ethlib-root` | the script's own tests fail, or not exactly as many ran as `verify.sh` names, none skipped; a vector in `ethlib_vectors.txt` breaks the file's schema (an unknown component or field, a repeated or missing one, not exactly one answer, a value out of its form, more update participants than the preset's sync committee seats) or its coverage (a component without vectors, a light client fork or execution gindex constant without exactly one row, a preset without update ranking vectors), disagrees with the transliterated EthLib definitions, or names a reason for a difference that is not defined, does not fit its inputs, or comes with an `ethlambda_` answer equal to EthLib's; with a checkout, the manifest is malformed (checked before anything in the checkout is read), its `HEAD` is not the pinned commit (`ETHLIB_ALLOW_COMMIT_MISMATCH=1` warns instead), a file read is not a regular file reached through no symbolic link and byte for byte its blob at the pinned commit, a reference does not name one declaration of its kind not marked private, a file read for Lean text holds `sorry`, `axiom`, `native_decide` or another word that takes what Lean's kernel did not check outside its comments and literal text, or syntax the scan does not read as Lean does, a transliterated definition, ordering instance or pinned value changed or cannot be read, or EthLib's own anchor vectors disagree. Without `ETHLIB_ROOT` that half is reported as not run: `--structural` still passes, and `--full` refuses to start |
| Spec refs | `.github/scripts/check_specrefs.py` | a `spec-ref:` anchor no longer resolves (`SKIP_SPEC_REFS=1` skips it, reported as skipped, outside `--full` only) |
| Invariant tests | `cargo test -p <crate> <target> -- --exact <names>` per group, then the update ranking vector test under `--features preset-minimal` | a registered test is missing, filtered out or failing, or the minimal preset's ranking vectors fail |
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
rests on, each as `<path>.lean#<symbol>`. See "EthLib" below.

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

## EthLib

`ethlib_manifest.toml` lists every EthLib reference the registry makes, once,
with the EthLib commit they were all read at (`ethlib_commit`), the Lean
command that declares each (`kind`), whether it is a rule (`role = "spec"`, any
definition) or a theorem EthLib proves (`role = "proof"`), the invariants that
name it, and a sentence saying what it states. Three checks hold it:

- The drift guard, offline: the manifest and the registry list the same
  references under the same invariants, a theorem is a proof and anything else
  a spec, and the commit is a full one.
- `soundness-registry check-ethlib --ethlib-root <EthLib checkout>`, a
  source-level check of declarations, visibility and `sorry`/`axiom`; it does
  not run Lean, so it proves nothing about what Lean's kernel accepts. The
  manifest is checked against the registry, and every reference's path
  (relative, of plain components, with no control character) and the pinned
  commit are checked, before anything in the checkout is read. The checkout's
  `HEAD` is `ethlib_commit`, and every referenced file is byte for byte its
  blob there, compared directly so that git's index flags (`assume-unchanged`,
  `skip-worktree`) cannot hide an edit and an untracked file fails. The commit
  has to hold the path as a regular file (not a symbolic link, submodule or
  tree), and the copy on disk has to be a regular file of the blob's size
  reached through no symbolic link below the root (a link to a copy of the
  right bytes fails, and a FIFO is refused without being waited on), read no
  further than one byte past that size. Each component below the root is
  opened from its parent's descriptor (`openat` with `O_NOFOLLOW`), so a
  directory swapped for a link is refused by the open itself, with no window
  between a check and the open. Git runs with the caller's repository and
  configuration overrides (`GIT_DIR`, `GIT_WORK_TREE`, `GIT_CONFIG_*`,
  `GIT_TEMPLATE_DIR`, `GIT_DEFAULT_HASH` and the rest) removed.
  `--allow-commit-mismatch` turns only the `HEAD` check into a warning. In
  that text each symbol names exactly one declaration of the
  file (namespaces and sections followed, `end A.B` closing one scope per
  component, a suffix of the full name that is ambiguous refused) of the
  manifest's kind that is not marked private, and no referenced file holds a
  word by which Lean 4.36 takes what its kernel did not check outside its
  comments and literal text: an unproved step (`sorry`, `sorryAx`, `admit`,
  and `stop`, which is `repeat sorry`), an assumption (`axiom`, and the
  tactics that take compiled code's answer as one: `native_decide`,
  `decide`'s `native` option, `bv_decide`, `bv_decide?` and `bv_check`, with
  the axioms `ofReduceBool`, `ofReduceNat` and `trustCompiler` of earlier
  versions, which 4.36 does not define) or a
  `debug.` option that puts `sorry` for a proof or skips the kernel
  (`byAsSorry`, `proofAsSorry`, `terminalTacticsAsSorry`, `skipKernelTC`). A
  word is refused whatever it names, so a variable called `stop` is too. The
  `{...}` of an interpolated string after `s!`, `m!` or `f!` is code, so it
  hides nothing, with whitespace or comments between the prefix and its string
  too, and after the `..` or `...` of a range (`a.s!` is a field, and its
  string a plain one). A backquote before the prefix makes a name literal
  (`` `s! `` is the `Lean.Name` `s!`), so the string after it is a plain
  one. `panic!` takes a term and `logInfo`, `logWarning` and
  `logError` are functions, so their strings are plain ones, as Lean reads
  them; a `"{"` there opens nothing. Syntax the scan does not read as Lean
  does refuses the file outright, with or without a `sorry` in it, rather
  than being parsed: an escaped identifier (any `«` or `»` in code), and
  every other form Lean 4.36, its `Lean` library and Lake read an
  interpolated string after: `dbg_trace`, `println!`, `throwError`,
  `throwErrorAt`, `throwNamedError`, `throwNamedErrorAt`, `logNamedError`,
  `logNamedErrorAt`, `logNamedWarning`, `logNamedWarningAt`, `reportIssue!`,
  `reportDbgIssue!`, `reportEMatchIssue!` and `v!` as whole identifiers, and
  `trace[`, `Macro.trace[` and `trace_goal[` glued to their `[`, with
  `logNamedInfo`, which Lean 4.36 does not define, refused all the same. Three
  more are refused because Lean reads the longest token first, and which
  tokens there are depends on what a file imports and declares: a `--`, `/-`,
  character literal or raw string right after anything but whitespace, a
  comment or a literal, which may be the end of the token before it (`//-1`
  is `//` and `-1`, `<--1` is `<-` and `-1`, `xs[i]'h` starts with `xs[i]'`),
  so `x--y` and `(/- c -/ x)` are refused too; a name glued to a number,
  which Lean reads as two tokens (`0x1sorry`), with every number but a
  decimal or `0x` one; and a name right after a `#`, since Lean ends a
  command's token where it does whatever is glued to it (`#eval1axiom` is
  `#eval`, `1` and `axiom`) and a `grind` anchor at its last hexadecimal digit
  (`#ab12sorry` is `#ab12` and `sorry`). That refuses every `#` command, and
  `0#w`, which `0#(w)` spells too; the literals `#[1, 2]`, `#v[1, 2]` and
  `0#256` are read. An exponent right after a number's point counts as a name
  glued to a number: Lean takes it with the number and ends that at its last digit, so
  `1.e5sorry` is `1.e5` and `sorry`. `x1.e5` is a field and is read as one;
  `a.1.e5`, a field too, is refused all the same. After such a `--` or `/-`
  the scan reads on as code, so it hides nothing. Three other forms refuse the
  file. One is a doc comment
  (`/--` or `/-!`) whose text starts with `--` or `/-`, after whitespace or
  not: Lean 4.35 skips that as a comment of its own before it reads the text
  and 4.36 does not, so the comment `/-- -- /-` opens ends at another `-/` in
  each. Another is `#exit`, after which Lean reads nothing more of the file and
  still exits 0, so a declaration there does not exist. The last is an
  interpolating form right after a number's point (`1.s!"{x}"`): Lean refuses
  it after a decimal number, and the scan would otherwise take it for a field,
  as in `a.s!`. No file the checks read at the pin holds any of these.
  `check_ethlib_diff.py` reads Lean text by the same rules and refuses the
  same words and syntax in every file it reads a definition or a value from,
  the seven that no reference names included.
  User-defined or imported
  macros taking `interpolatedStr` (a `syntax` or `macro` in the file itself
  or in a library it imports) are unknown to this source-level scanner,
  which reads their strings as plain text, and so are tokens declared there
  that hold a `"` or end in a letter (after `infixl " →r " => f`, `→rsorry`
  is `→r` and `sorry` to Lean, and `→` and `rsorry` to the scan) and syntax
  declared there that takes a `hexnum`, whose digits have no `0x`, not glued to
  a `#` (after `syntax "t " hexnum term : term`, `t ab12sorry` is `t`, `ab12`
  and `sorry` to Lean, and `t` and `ab12sorry` to the scan). A
  `partial def` is not refused: Lean checks no termination for it and keeps its
  value opaque, so nothing false follows from it, but no theorem can rest on what
  it computes. No referenced file declares one at the pin. Identifiers are
  Lean's (`isIdFirst`, then `isIdRest`, Lean 4.36's ranges), so `℘dbg_trace`,
  `xtrace[a]` and `a.dbg_trace` are other names, `trace [x] "{"` is `trace`
  applied to a list and a plain string, and the `sorry` in `!sorry` is
  found.
  EthLib's files are modules, so a declaration is public inside a
  `public section` unless it says `private` (on its own line, the
  declaration's, or after a `set_option ... in` or `open ... in` prefix), or
  anywhere when it says `public`. The files are read as text, each command
  starting its own line as EthLib lays them out; what they import is not
  read.
- The differential vectors. `ethlib_vectors.txt` pins inputs to pure protocol
  functions (custody groups and columns, sampling, update ranking, light client
  generalized indices, the `eth2` and `nfd` entries a node writes, when a peer
  may be dropped for its fork entries) with EthLib's answers. Tests in
  `ethlambda-state-transition` and `ethlambda-p2p`, registered under `DA-003`,
  `LC-001`, `LC-002` and `PEER-002`, require ethlambda's own functions to give
  the same answers.
  `scripts/check_ethlib_diff.py` requires EthLib's definitions to: it
  evaluates a transliteration of each one, written from the Lean text at the
  pinned commit. It does not run Lean. With `--ethlib-root` it fingerprints
  every transliterated declaration, and the `LT` and `LE` instances of
  `Fork` (whose constructor order `Fork`'s own fingerprint holds), and reads
  back every configuration, preset and constant value it hardcodes, failing
  when EthLib changed one or when it cannot evaluate one (a value it cannot
  read is never taken from elsewhere), and replays the consensus-specs
  custody vectors EthLib's own suite holds EthLib to. A declaration ends at
  the next code in column 0 outside its brackets only when that code starts a
  Lean command; code there that starts none (`|> f`, `+ 1`,
  `termination_by`) is more of the declaration in Lean, so the declaration
  is refused rather than cut short. A value is read only as a bounded literal
  (at most 256 characters and 64 numbers and operators, no power with an
  exponent above 128 or step at or above 2^128, a 64-bit value below 2^64),
  and a subtraction below zero, where Lean's `Nat` and `UInt64` disagree, is
  refused. A configuration or preset field is read at its record's own level
  only, so a record nested in one of the values sets nothing for it, and a
  field the record leaves out is taken from `mainnet` only when the record's
  base is `mainnet` alone; any other base is refused. Every entry at that
  level has to be `NAME := VALUE`, its text before the `:=` one plain field
  name and something after it, checked before any field is read or taken
  from `mainnet`: a field named alone (`{ mainnet with X }`, which Lean reads
  as `X := X`, a value from scope), `1 := 9` (by position), `nested[0] := 9`,
  `Y :=` with no value and a bracket group standing alone as an entry
  (`{ mainnet with (0) }`) each refuse the declaration, and so does an empty
  entry (a separator right after the `with` or another separator,
  `{ mainnet with , Y := 1 }`; one trailing separator is Lean's and is
  read). An entry holding the other form's separator at its own level refuses
  the declaration too: in a record, any `;` outside a bracket group
  (`{ mainnet with X := 9, Y := 1; }`, one in its base and, fail-closed, a
  value's `by exact 1; done`), while `(by exact 1; done)` is accepted, and in a
  `where` structure, any `,`. Brackets are paired by kind, so one closed by another kind's
  (`{ mainnet with Y := 1 ]`) refuses the declaration. A file holding syntax
  `check-ethlib` refuses as not read as Lean does is refused here too, before any declaration in it is looked for. A value is the rest of its entry, up to the declaration's
  separator or the next entry, a bracket group included, so `8 (1)` is not
  read as `8`. Entries are split as Lean's `sepByIndent` splits them (at the
  declaration's own separator, a record's `,` or a `where` structure's `;`,
  or at a line in the first entry's column), and a left-hand side runs
  across line breaks as Lean reads one, so `nested.` above `X := 9` sets
  `nested.X`, not `X`, and so does a name on a line indented further (a
  binder): either refuses the declaration, and a line indented less than the
  first entry does too. Each anchor case's `meta.yaml` is read as a strict
  block mapping (`key: value` with a blank after the colon, continuations
  indented with spaces, values trimmed of spaces and tabs alone, so
  `55\u00a0` is no number, lines broken only at `\r\n`, `\n` or `\r`, and any
  other control character but a tab, or a line or paragraph separator,
  refused),
  and a vector that
  breaks the file's schema is reported as such, never read for the anchor
  match. Every file and directory it reads there is bound to the pinned
  commit as `check-ethlib`'s are, under the same `--allow-commit-mismatch`,
  after the manifest (parsed as TOML, every field of every reference checked
  for its type and value, no reference listed twice) and every path it reads
  are validated.
  `scripts/test_check_ethlib_diff.py` holds the script to what it refuses, and
  `verify.sh` counts its tests, so one dropped or skipped fails the gate.
  Both sides read `ethlib_vectors.txt` alike (lines broken at `\n` alone, a
  `\r` before it dropped, words separated by spaces and tabs alone, any other
  control character refused; the script decodes the file's bytes, with no
  newline translation, so a lone `\r` is refused rather than read as `\n`) and under one schema (each component's
  fields, which are required, their values' form, exactly one answer, the
  preset's sync committee seats) and require its coverage (every component,
  each light client fork and execution gindex constant once, update ranking
  vectors for both presets); the update ranking test runs under both
  presets in `verify.sh --invariants`. A vector both sides accept is one on
  which each side's answers match the row: on most rows that is one answer
  both give, and on the five rows the file documents as differences it is
  each side's own answer, both recorded with a reason. Such a row records
  `refinement` where EthLib's answer is a permission ethlambda declines
  (`mayDisconnect`; ethlambda may only keep a peer EthLib lets go, never the
  reverse), or `divergence` where ethlambda computes another value.
  `ethlib_vectors.txt` defines each reason a row may give and the inputs it
  covers; the script and the Rust tests refuse a reason not defined there,
  one that does not fit its row, an `ethlambda_` answer equal to EthLib's,
  and an `ethlambda_` field the file does not define for the row's
  component.

When EthLib moves: check out the new commit and run `python3
soundness/scripts/check_ethlib_diff.py --ethlib-root <checkout> --fingerprints`,
which prints the fingerprints at the checkout's `HEAD` (each file read is its
blob there). Read every changed declaration, then update `ethlib_commit`, the
transliteration, its pinned values, the fingerprints and the vectors together,
and run `check-ethlib` and the script against the new pin.
`--allow-commit-mismatch` does not preview a new commit: it accepts a checkout
at another commit only when every file read is still the pinned commit's blob,
which the checkout has to hold.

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
├── Cargo.toml, Cargo.lock      standalone workspace; serde and toml, and libc on Unix (`openat`)
├── invariants.toml             the registry
├── ethlib_manifest.toml        the EthLib references, pinned to a commit
├── ethlib_vectors.txt          differential vectors: inputs and EthLib's answers
├── unsafe_baseline.toml        reviewed `unsafe`, per file
├── verify.sh                   the single runner
├── src/lib.rs                  registry types, glob matching, library and binary targets, the `unsafe` lexer, the EthLib checks
├── src/main.rs                 soundness-registry: plan, patches, check-roadmap, check-changelog, unsafe-scan, check-ethlib
├── tests/drift_guard.rs        holds the registry to the tree
├── scripts/lib.sh              shell helpers shared by verify.sh and planted/run.sh
├── scripts/bench_planted.py    times planted/run.sh on a seeded sample of patches
├── scripts/check_lock_parity.py
├── scripts/check_ethlib_diff.py   EthLib's side of the differential vectors
├── scripts/test_check_ethlib_diff.py   what that script refuses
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
