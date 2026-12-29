# Soundness changelog

What each milestone changed and the evidence run for it. Only commands that
were run, with the counts they printed, are recorded here.

## S0, S1, S2 — what a peer owes as it leaves, and reads that end early

`STORE-006`, `DA-009` and `NET-009` join S2: 79 enforced invariants, 17 in S0, 10
in S1 and 52 in S2. Their rows are in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards". `SYNC-004`,
`PEER-009`, `DA-004`, `NET-008`, `API-011` and `FC-003` are extended:

- `SYNC-004`: a peer that takes its claim back with a batch asked of it unanswered
  is failed for the batch as it leaves. Its answer was dropped with nothing held
  against it, and alone in the session it ended the session and its request with
  it, so two peers could take every batch in turn and claim a new head a slot
  later. That goes for a held head from below the batch, one past the clock,
  another fork digest, a claim lowered below the session's cursor and a disconnect.
- `SYNC-004`: a peer whose claimed block this node imports from the batch's end or
  above leaves with nothing held against it, and what still comes of the batch, an
  empty answer or a failure included, only has it asked for again. An empty answer
  was judged before its sender was looked for in the session, and failed it.
- `SYNC-004`: a request that fails after its peer left the session has its batch
  asked at once of a peer still in it, on either chain, as a late answer has. The
  session sat idle until the next `Status`.
- `PEER-009`: a column on a parent from before finality is excused as a finality
  disagreement only when its header's signature verifies against a recent state.
  It was excused on its parent alone, so anybody could make one up.
- `DA-004`: columns that go back to waiting after a peer took the ask for them and
  failed it wait on from where they were.
- `NET-008`: an envelope answer, by root or by range, is held to the number asked
  for, as block and column answers are.
- `API-011`: a published block's, blinded block's or envelope's body is read under a
  permit that stays with it until it is decoded.
- `FC-003`: the envelope route waits for a block fork choice admitted, not for any
  with a post-state, which a block an `INVALID` verdict evicted keeps: its envelope
  was published.

31 tests, 44 patches. Eleven patches are refreshed, ten for the lines around them and
one for the `Result` the block index now returns, their mutations unchanged. The
matches over `ForkName`, `BeaconState` or
`SignedBeaconBlock` that caught the remaining forks in a binding, or in `Some(_)`,
name them too.

### Evidence

- The 31 tests registered for `SYNC-004`, the 7 for `PEER-009`, the 32 for
  `DA-004`, the 10 for `NET-008`, the 13 for `API-011`, the 11 for `FC-003`, the 10
  for `STORE-006`, the one for `DA-009` and the 9 for `NET-009` pass by exact name.
- 34 of 34 planted patches of `SYNC-004`, 8 of 8 of `PEER-009`, 26 of 26 of
  `DA-004`, 8 of 8 of `NET-008`, 13 of 13 of `API-011`, 10 of 10 of `FC-003`, 12 of
  12 of `STORE-006`, 3 of 3 of `DA-009` and 9 of 9 of `NET-009` are killed.

### Remaining limitations

- `./soundness/verify.sh --full` has not been recorded with all 79 in the
  registry.
- `SYNC-004`: an honest peer whose connection drops with a batch out, or whose
  chain moves to a lower head this node holds, sits out one cooldown.
- `SYNC-004`: what a departed peer still answers is not looked at, so an invalid
  answer from one that left clean is held against nobody.
- `SYNC-004`: a request that fails while its peer is still in the session leaves the
  session idle until the next `Status`, whoever else is in it.
- `FC-003`: an envelope whose own payload the execution client refused is still
  published: its block stays in fork choice, and gossip has no rule against it.
- `PEER-009`: with no recent state cached, a column on a parent from before
  finality is ignored, whatever its signature.
- `API-011`: a caller that sends a body slowly holds its place for up to 10 s, and
  four of them on the block routes hold back another block for that long.
- `STORE-006` covers the scans of the live chain, a block's columns and the
  unrealized justifications, and the point reads of the first and the last. Any
  other point read that fails still panics where it did.
- `NET-009`: an era file is written to disk for as long as its host sends it, if the
  host declares no length, within the 30 minutes one attempt may take.

## S1, S2 — what a range answer proves, and whose fault a column is

`SYNC-004`, `PEER-009` and `DA-004` are extended. No invariant changed status,
milestone or chain.

- `SYNC-004`: a batch asked for from above the session's cursor is held to a link
  below it whatever is on record for its sender, and one whose sender has left
  the session is dropped and asked for again. An empty answer or a failure from a
  session that has ended moves no later one, on beacon as on lean.
- `SYNC-004`: a block another peer delivers in slots answered empty fails nobody
  until it is imported. Before, one block with a forged signature failed every
  honest peer that had reported a real run of missed slots.
- `SYNC-004`: a peer that disconnects or turns up on another fork digest with its
  empty answers unsettled is failed for them, and its cooldown outlives the
  connection.
- `SYNC-004`: a claim whose block is imported from inside the gap is settled at the
  next publish below a higher claim too.
- `SYNC-004`: the stall window an empty answer gets leaves out the time the session
  waited on other peers' answers or on this node's own import.
- `PEER-009`: a column refused because its branch conflicts with this node's
  finalized checkpoint is held against nobody.
- `DA-004`: an ask for the last of a block's waiting columns that reaches nobody
  does not start its wait over.

12 tests, 16 patches. Eleven patches are refreshed for the lines around them, their
mutations unchanged but for `sync-004-contradicted-peer-not-failed`, which now
leaves out the failure that follows the import. Outside the tests and the fuzz
targets, the matches that caught the remaining variants of `ForkName`,
`BeaconState` or `SignedBeaconBlock` with `_` name them, so a new fork fails to
compile there.

### Evidence

- The 25 tests registered for `SYNC-004`, the 5 for `PEER-009` and the 31 for
  `DA-004` pass by exact name.
- 24 of 24 planted patches of `SYNC-004`, 6 of 6 of `PEER-009`, 25 of 25 of
  `DA-004` and 4 of 4 of `SYNC-006` are killed.

### Remaining limitations

- `./soundness/verify.sh --full` has not been recorded with these in the registry.
- `SYNC-004`: a valid block of a branch the chain left, delivered from inside a gap,
  counts against the peers that follow the chain and answered the gap empty.
- `SYNC-004`: a peer that answers nothing at all and disconnects is not failed for
  the batch it took, as before.
- `SYNC-004`: a beacon batch held back until its columns have known custodians
  counts towards the stall window of the peer it would go to.

## S1, S2 — range sync, columns, metrics and gloas proposals

`SYNC-005` to `SYNC-008`, `VC-001`, `GOSSIP-006`, `GOSSIP-007`, `PEER-009`,
`API-013`, `API-014`, `CFG-002` and `MET-001` join S2: 76 enforced invariants, 17
in S0, 10 in S1 and 49 in S2. Their rows are in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".
`SYNC-004`, `PEER-009` and `DA-004` are extended:

- `SYNC-004`: a peer cannot leave a range session with its empty answers
  unsettled by naming a block this node holds at a slot above them. The block's
  own slot decides, in a `Status` and when a claimed head is found imported.
  Two tests, two patches.
- `PEER-009`: a peer held back for an invalid column sets off no lookup from the
  other peers by reconnecting and saying what it keeps. One test, one patch.
- `DA-004`: an ask that reaches nobody for some of a block's columns keeps the
  others waiting, from when they were first remembered. One test, two patches.

`sync-004-claim-taken-back-unpunished` and `da-004-one-request-per-block` are
refreshed for the lines around them, their mutations unchanged.

### Remaining limitations

- `./soundness/verify.sh --full` has not been recorded with all 76 in the
  registry.

## S2 — range sync across empty spans

`SYNC-004` joins S2, which makes 64 enforced invariants, 37 in S2. Its row is in
the `S2 invariants` table under "Foundation, S0 network and Beacon API bounds, S2
light client and rewards".

- Range sync passes a run of missed slots of any length, on both chains, and the
  honest peers that serve it keep their standing.
- An empty answer is believed of nobody but its sender, and ends in a failure
  unless that peer's own next blocks bear it out.

13 tests, eight patches. `net-007-padded-beacon-range-answer-taken` is refreshed
for the lines around it, its mutation unchanged.

### Evidence

- The 13 tests registered for `SYNC-004` pass, with every other test of
  `ethlambda-p2p` (1073 passed, 2 ignored).
- Each of its 8 planted patches, applied by hand, fails its expected test, and
  so does the refreshed `NET-007` one.
- `./soundness/verify.sh --structural` passes.
- `./soundness/verify.sh --full` has not been recorded with `SYNC-004` in the
  registry.

### Remaining limitations

- A gap is asked of each peer in the session in turn, one batch at a time.
- A peer whose blocks above the gap build on a branch this node has none of is
  failed, as it was before; that branch is left to the parent lookups of gossiped
  blocks.
- The tests drive whole sessions against a chain actor stand-in, not a network
  with a run of missed slots.

## S2 — flat participation lists

`SSZ-001` joins S2, which now has 36 enforced invariants of 63. Its row is in the
`S2 invariants` table under "Foundation, S0 network and Beacon API bounds, S2
light client and rewards".

- Epoch participation is kept in flat pages, in every fork from Altair on. Their
  roots and encodings are held to those of the tree lists and of `libssz`'s own.
- `ethlib_manifest.toml` lists two more references, 77 of 18 invariants.

15 tests, seven patches. The property tests of random operations run beside them but
are not registered, since the drift guard does not find a test `proptest!` writes.

### Evidence

- The 15 tests registered for `SSZ-001`, in `ethlambda-ssz-tree` and
  `ethlambda-types`, pass by exact name.
- Each of its 7 planted patches, applied by hand, fails its expected test.
- `./soundness/verify.sh --full` has not been recorded with `SSZ-001` in the
  registry.

## EthLib references and differential vectors

`ethlib_refs` are checked against EthLib itself now, not only for their shape,
and four invariants hold ethlambda's pure functions to EthLib's definitions on
pinned vectors. No invariant changed status, milestone or chain, so the
milestone tables below stand as they are. See the README's "EthLib" section.

- `ethlib_manifest.toml` lists the 75 references 17 invariants make, 48
  definitions and 27 theorems, pinned to EthLib `762332b7`, with each one's
  kind, role, invariants and statement. `LC-001`, `LC-002`, `REW-001`,
  `DA-001`, `DA-002`, `API-001` and `API-002` name references for the first
  time; `PEER-002` names three more. `DA-004` and `SYNC-002`, new in the
  registry, already named theirs. The drift guard holds the manifest and
  the registry to each other in both directions, and refuses a reference path
  that is absolute, has an empty, `.` or `..` component, or holds a control
  character or a backslash.
- `soundness-registry check-ethlib --ethlib-root <path>` is a source-level
  check of declarations, visibility and `sorry`/`axiom`, not a Lean
  elaboration. A manifest that disagrees with the registry, a malformed
  reference or a malformed pinned commit stops it before anything in the
  checkout is read. The checkout's `HEAD` has to be the pinned commit, and
  every referenced file has to be held by that commit as a regular file (not
  a symbolic link, submodule or tree), and be on disk a regular file reached
  through no symbolic link below the root, of the blob's size, read no further
  than one byte past it, and byte for byte the blob, compared directly and
  read past any `git replace`. So neither an edit hidden by git's index flags,
  a replaced commit, an untracked file, a link to a copy of the right bytes,
  nor a FIFO (refused without being waited on) gets past. Each component
  below the root is opened from its parent's descriptor (`openat` with
  `O_NOFOLLOW`, the one `unsafe` in the soundness crate), so a directory
  swapped for a link is refused by the open itself. Each symbol has to
  name one declaration of its kind not marked private, with a `private` or an
  attribute list on the lines before the keyword, or behind a `set_option ...
  in` or `open ... in` prefix, counted, and scopes closed one per component
  (`end A.B` closes two), and no referenced file may hold a word by which Lean
  4.36 takes what its kernel did not check outside its comments and literal
  text: `sorry`, `sorryAx`, `admit`, `stop` (`repeat sorry`), `axiom`,
  `native_decide`, `native` (`decide +native`), `bv_decide`, `bv_decide?`,
  `bv_check` and the options `debug.skipKernelTC`, `debug.byAsSorry`,
  `debug.proofAsSorry` and `debug.terminalTacticsAsSorry`, and the axioms
  `ofReduceBool`, `ofReduceNat` and `trustCompiler` of earlier versions, which
  4.36 does not define; an interpolated
  string's `{...}` after `s!`, `m!` or `f!` is code, with whitespace or
  comments between the prefix and its string or a range's `..` or `...` before
  it too, while `panic!`'s and
  `logInfo`'s strings, and a string after a name literal (`` `s! ``), are
  plain ones, as in Lean. Syntax the scan does not
  read as Lean does refuses the file, with or without a `sorry` in it,
  rather than being parsed: an escaped identifier (any `«` or `»` in code),
  and every other form Lean 4.36, its `Lean` library and Lake read an
  interpolated string after (`dbg_trace`, `println!`, `throwError`,
  `throwErrorAt`, `throwNamedError`, `throwNamedErrorAt`, `logNamedError`,
  `logNamedErrorAt`, `logNamedWarning`, `logNamedWarningAt`,
  `reportIssue!`, `reportDbgIssue!`, `reportEMatchIssue!` and `v!` as whole
  identifiers, and `trace[`, `Macro.trace[` and `trace_goal[` glued to their
  `[`, with `logNamedInfo`, which Lean 4.36 does not define, refused all the
  same), a `--`, `/-`, character literal or raw string right after anything
  but whitespace, a comment or a literal, which Lean may read as the end of
  the token before it (`{x : Int //-1 < x}`, `\/-1`, `x <--1`, `xs[i]'h'`),
  a name glued to a number, two tokens to Lean (`iterate 0x1sorry`), an
  exponent right after a number's point, which Lean takes with the number, so
  that `1.e5axiom` is `1.e5` and `axiom`, a name right after a `#`, which Lean
  may end sooner (`#eval1axiom` is `#eval`, `1` and `axiom`), but in `#v[`, a
  doc comment whose text starts with `--` or `/-` (`/-- -- /-`), which may end
  elsewhere in Lean 4.35 than in 4.36, `#exit`, after which Lean reads nothing more, and an interpolating
  form right after a number's point (`1.s!"{x}"`); no file the checks read at
  the pin uses any. A comment takes the character
  after its `/-`, so `/-/-/` is a whole one, a character literal is one of
  Lean's, and no identifier reaches back into a literal (`'a's!"{x}"`).
  Identifiers follow Lean 4.36's `isIdFirst` and
  `isIdRest`, so `℘dbg_trace`, `xtrace[a]` and `a.dbg_trace` are other
  names, `trace [x] "{"` is `trace` applied to a list and a plain string,
  and `!sorry` holds `sorry`. Git
  runs with the caller's repository and configuration overrides (`GIT_DIR`,
  `GIT_WORK_TREE`, `GIT_CONFIG_*`, `GIT_TEMPLATE_DIR`, `GIT_DEFAULT_HASH` and
  the rest) removed, and `verify.sh` and `planted/run.sh` unset the same
  list before their first git command.
  `--allow-commit-mismatch` turns the `HEAD` check alone into a warning.
- `ethlib_vectors.txt` pins 127 vectors with EthLib's answers. Five new tests
  hold ethlambda to them: one under `DA-003` (which now covers
  `beacon/das.rs`), `LC-001` and `LC-002` each, two under `PEER-002` (which now
  covers `beacon/fork_schedule.rs`); each invariant's `min_executed` rises by
  as many (`PEER-002` 14 to 16, `DA-003` 25 to 26, `LC-001` and `LC-002` 1
  to 2). A planted patch in `beacon/fork_schedule.rs` (the `eth2` entry skips
  blob-parameter forks) and one in `beacon/das.rs` (the custody walk hashes a
  big-endian node id) each fail that file's vector test, so there are 445
  patches in all: 75 of S0, 119 of S1 (`PEER-002` 11, `DA-003` 18) and 251 of
  S2. The Rust parser they share and the script read the file alike
  (lines broken at `\n` alone, a `\r` before it dropped, words separated by
  spaces and tabs alone, any other control character refused, the script
  decoding the bytes with no newline translation) and hold every
  line of it to one schema (each component's fields and which are required; an
  unknown component, an unknown or repeated field, an `ethlambda_` field the
  file does not define among them, refused; exactly one whole answer; each
  value's form; no more update participants than the row's preset has sync
  committee seats) and require its coverage (every component, each light
  client fork's state gindices and each execution gindex constant once,
  update rankings under both presets). `verify.sh --invariants` runs the
  update ranking test under the minimal preset too; only `--structural` and
  `--full` read `ETHLIB_ROOT`, and those two check for Python 3.11 or later
  before any gate. `scripts/check_ethlib_diff.py` holds a transliteration of
  the EthLib definitions to the same vectors; it does not run Lean. Given a
  checkout, it validates the manifest (as TOML, every field of every
  reference checked for its type and value, no reference listed twice) and
  every path it reads first, fingerprints the 36 declarations
  transliterated (`FAR_FUTURE_EPOCH`, `Fork.consensus` and `Fork` among them)
  and `Fork`'s `LT` and `LE` instances, reads back the 15 configuration,
  preset and constant values the transliteration hardcodes, failing on one it
  cannot evaluate, or on a field a declaration names other than as
  `FIELD := VALUE` at the start of an entry with the whole value on one
  line, rather than taking mainnet's (entries split as Lean's `sepByIndent`
  splits them, a left-hand side read across line breaks, so `nested.` above
  `X := 9` refuses the declaration rather than setting `X`), and replays the
  consensus-specs custody vectors EthLib's own suite holds EthLib to, each
  case's `meta.yaml` read as a strict block mapping (a blank after each
  key's colon, continuations indented with spaces, values trimmed of spaces
  and tabs alone, lines broken only at `\r\n`, `\n` or `\r`, and any other control
  character but a tab, or a line or paragraph separator, refused), every
  file and directory bound to the pinned commit as `check-ethlib`'s are. A
  pinned row that breaks the vectors file's schema is reported as such, never
  read for the anchor match. A value is the rest of its entry, up to the
  declaration's separator or the next entry, a bracket group included, so one
  continued on the next line, or followed by `(1)`, is refused rather than
  read as its first part, and is evaluated only as a
  bounded literal (256 characters, 64 tokens, no exponent above 128 on a base
  above 1, no step at or above 2^128, a 64-bit value below 2^64, no
  subtraction below zero). A declaration runs to the next code in column 0
  outside the brackets it opened, so a comment or a field in column 0 inside
  `{ mainnet with ... }` hides none of the overrides after it, and that code
  has to start a Lean command: a column-0 continuation (`|> f`, `+ 1`,
  `termination_by`, a bare `deriving`) refuses the declaration rather than
  cutting it short. A configuration or preset is read only when it is a
  `where` structure or a record whose closing brace ends it, checked before
  any field is, so a record passed through a function (`|> f` after it, or `f`
  before it) is refused for the fields it sets as much as for those it takes
  from mainnet, and only a record that is `{ mainnet with ... }` takes
  mainnet's values, read under the same rule. A field is read at the record's
  own level only: a record nested in one of its values sets nothing for it,
  and the field has to start an entry there, so a `let` binding it inside
  another value is refused. A field left out is taken from mainnet only when
  the record's base is `mainnet` alone; any other base is refused. Every
  entry at the record's own level has to be `NAME := VALUE`, its text before
  the `:=` one plain field name and something after it, checked before any
  field is read or taken from mainnet: a field named alone (`{ mainnet with
  X }`, Lean's `X := X`), `1 := 9` (by position), `nested[0] := 9`, `Y :=`
  with no value, or a bracket group standing alone as an entry (`{ mainnet
  with (0) }`, an entry from its first character to its last, bracket groups
  included) refuses the declaration, and so does an entry whose left-hand
  side Lean reads across a line break (`nested.` above `X := 9`, or a name on
  a line indented further, a binder), a line indented less than the first
  entry, or an empty entry (a separator right after the `with` or another
  separator, `{ mainnet with , Y := 1 }`; one trailing separator is Lean's
  and is read). An entry holding the other form's separator at its own level refuses
  the declaration too: in a record, any `;` outside a bracket group
  (`{ mainnet with X := 9, Y := 1; }`, one in its base and, fail-closed, a
  value's `by exact 1; done`), while `(by exact 1; done)` is accepted, and in a
  `where` structure, any `,`. Brackets are paired by kind, so one closed by another kind's
  (`{ mainnet with Y := 1 ]`) refuses the declaration. A file holding an escaped identifier or an interpolating form
  `check-ethlib` refuses is refused before any declaration in it is looked
  for, so no fingerprint or value is read from it, and so is one holding any
  other syntax or word `check-ethlib` refuses: seven of the 14 files the
  script reads are named by no reference, so `check-ethlib` does not look for
  a `sorry` in them. A string
  or character literal is read as text where it stands, only its contents
  blanked: a brace, comma
  or field inside one is not code, and one before or after the record or after
  a value, on its line or alone on the next (in column 0 too), is refused, not
  read as nothing. `scripts/test_check_ethlib_diff.py` holds the script to
  what it refuses, and `verify.sh` fails unless all 91 of its tests ran, none
  skipped.

### Differential results

On 122 of the 127 vectors ethlambda and EthLib give one answer, the one the
row records. The five others record each side's own answer and a reason
`ethlib_vectors.txt` defines together with the inputs it covers, and each side
is held to its own recorded answer. The script and the Rust tests refuse a
reason the file does not define, one that does not fit its row's inputs
(`also_admitted` for a peer on this node's own digest, and `no_fork_ahead` for
peers on two digests or with identical entries, among them), an `ethlambda_`
answer equal to EthLib's, and an `ethlambda_` field the file does not define
for the row's component.

| Row | Inputs | EthLib | ethlambda | Why |
|---|---|---|---|---|
| `may_disconnect` `other_digest_admitted_beside_this_one` | the peer's record is on digest `0x05060708`, which this node admits beside its own `0x01020304`, as it does for its neighbour across a fork boundary | may disconnect | admits the peer | `refinement=also_admitted`. phase0 `p2p-interface.md`: "Clients SHOULD connect to peers with `fork_digest`, `next_fork_version`, and `next_fork_epoch` that match local values". ethlambda departs from that SHOULD around a boundary on purpose; once connected, a `Status` on another digest still sends the peer away (`PEER-002`) |
| `may_disconnect` `neither_side_has_a_fork_ahead_at_the_last_epoch` | both on digest `0x01020304`, both next fork epochs `FAR_FUTURE_EPOCH`, `nfd` absent here and `0x00000000` there, at epoch `2^64 - 1` | may disconnect | schedules no recheck at `FAR_FUTURE_EPOCH` | `refinement=no_fork_ahead`. fulu `p2p-interface.md`: on an `nfd` mismatch "the node MUST NOT disconnect before the fork boundary, but it MAY disconnect at/after the fork boundary"; there is no boundary to reach |
| `enr_fork_id` `gloas_unscheduled_at_the_last_epoch` | forks at 1 to 5 and Fulu at 10, Gloas unscheduled, a BPO at 12, epoch `2^64 - 1` | next fork Gloas | next fork Fulu | `divergence=unreachable_epoch`. EthLib follows `compute_fork_version(FAR_FUTURE_EPOCH)` literally, which names an unscheduled Gloas; ethlambda names the fork in force. An epoch no clock reaches |
| `enr_fork_id` `fulu_unscheduled_at_the_last_epoch` | forks at 1 to 5, Fulu and Gloas unscheduled, epoch `2^64 - 1` | next fork Gloas, `nfd` zero | next fork Electra, no `nfd` | `divergence=unreachable_epoch`, the same |
| `enr_fork_id` `gloas_without_fulu_after_gloas` | forks at 1 to 5, Fulu unscheduled, Gloas at 20, epoch 25 | `nfd` zero | no `nfd` | `divergence=fulu_unscheduled`. fulu `p2p-interface.md` makes `nfd` mandatory "once `FULU_FORK_EPOCH` is assigned any value other than `FAR_FUTURE_EPOCH`" and forbids it nowhere before. EthLib's `writesFuluEntries` writes it from Fulu's version on, ethlambda once Fulu is scheduled; on this schedule out of fork order both conform, an implementation difference |

None of the five is an ethlambda bug: two are permissions ethlambda declines,
two lie at an epoch no clock reaches, and one is an implementation difference
the specification leaves open, on a schedule out of fork order.

A `may_disconnect` row's `ethlambda` is the admission filter's decision by the
epoch: it refuses the record, or the fork recheck it schedules is due. The
test checks that decision; it does not show a connected peer's transport
being closed.

### Evidence

The last full run is of the clean commit
`197fd1878bb63ff44d5fbf483ac94e9fdfefe561`, whose tree is
`cb36f89b02b3ef81375edfc185b0ab18ab5d9efb` and parent is `24437336`. The working
tree was clean before and after the run. It does not cover the two patches
planted for the vector tests of `PEER-002` and `DA-003`, nor the glued text and
further words the scan of Lean text refuses now: "Checks since the full run"
has what was run for those. That commit's change now sits on `33c93fdc`, which
adds nine commits the run did not include, counted here against the 34
invariants it ran:

- #1169 (the era replay, its docs, two workflows and one built-in network
  file), #1168 (the release workflow and `RELEASE.md`) and #878 (`ssz-tree`'s
  write buffers, inner-node hashes and leaves, the epoch write-back that uses
  them, and the era replay's report) change no file they cover.
- #1161 (EIP-8560 and consensus-specs v1.7.1) adds `FC-001` with its twelve
  patches and changes 21 files that 18 of them cover.
- #1171 (the removal of the embedded ethrex execution client) changes no file
  they cover. It drops a clippy pass from `make lint` and moves `soundness/`
  from `toml` `0.8.23` to `1.1.3`, the parser that reads the registry, the
  EthLib manifest, the `unsafe` baseline and each crate's `Cargo.toml`.
- #1175 (the batch for v3.0.0) adds `DA-004`, `EVENT-001`, `STORE-003` and
  `SYNC-002` with their 50 patches, changes 20 files that 28 of them cover,
  rewrites six patches of `FC-001`, `NET-004` and `PEER-006` to plant the same
  bugs in the changed code, and has the drift guard find a registered test by
  its module.
- #1170 changes no file: its tree is the one #1175 left. #1196 (`libssz` at
  `70102bd6`) changes no file they cover, though that crate decides every
  `hash_tree_root`.
- #1199 (consensus-specs v1.7.3, dependency updates and the hardening the
  sections below describe) adds 23 invariants with their 101 patches, takes
  `FC-001` to 27 tests and 15 patches, changes 40 files that 26 of them cover,
  and rewrites ten patches of `API-007`, `CFG-001`, `CPU-001`, `DA-003`,
  `FC-001`, `GOSSIP-001`, `PEER-002` and `STATE-001` to plant the same bugs in
  the changed code.

#1175 names three EthLib references. `DA-004` rests on
`isValidDataColumnSidecarsByRootResponse`, which `DA-003` and `NET-004` already
named, and `SYNC-002` on `processSlot` and `processBlockHeader`; the manifest
lists all three. It changes no vector, fingerprint or pinned value, and none of
the seven files outside `soundness/` that this change edits. Near the functions
the vector tests call, it makes `fork_at_slot` in `light_client.rs` visible to
the crate, and in `ethlambda-types` it changes `Config::genesis_time_ms`, which
saturates now, how three sizes in `preset.rs` are written, with the same values,
and the SSZ code of the shared types.

#1199 names no EthLib reference, so the manifest stays at 75, and it changes no
vector, fingerprint or pinned value. It changes one of those seven files,
`discovery/admission.rs`, where a record is refused now when it names no address
to dial on the kind of network the filter is for. The fork-entry test's filter
is a private network's and its records name a loopback address, which such a
network dials, so its answers still turn on the fork entries alone. In
`ethlambda-types` it adds `ATTESTER_SLASHINGS_DISABLED_EPOCH` to `Config`, which
none of the functions the vector tests call reads.

`ETHLIB_ROOT=<EthLib at 762332b7> ./soundness/verify.sh --full` exited 0 in
`7371` s: 13 of 13 gates passed, none skipped or not run. It is the first full
run recorded with all 34 invariants before `FC-001`, the seven the sections from
"S2 — outbound request cap" to "S2 — Sync contribution submissions" add among
them.

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 38 of 38 passed (30 unit, 8 drift guard) |
| Lockfile parity | pass: `soundness/` shares 18 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 34 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 8 and 12 enforced invariants |
| EthLib references and vectors | pass: the reference and vector checks below, and 81 of 81 tests in `test_check_ethlib_diff.py` |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 338 passed, by exact name, in 51 groups: 79 of S0 in 23, 126 of S1 in 10, 133 of S2 in 18 |
| Update ranking vectors, minimal preset | 1 of 1 passed |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 277 of 277 killed, 57 of S0, 90 of S1, 130 of S2, every test of each invariant run for each patch (baseline: the same 338 tests passed in the disposable worktree first) |

`soundness-registry check-ethlib` checked 73 references (46 definitions, 27
theorems) of 15 invariants in 30 files, each byte for byte its blob at the
pinned commit.

`check_ethlib_diff.py` checked 127 vectors: 9 `custody_columns`, 20
`custody_groups`, 18 `enr_fork_id`, 4 `gindex_constant`, 16 `may_disconnect`, 7
`sampling`, 7 `state_gindices` and 46 `update_ranking`. 38 of 38 fingerprints
matched (36 declarations and `Fork`'s `LT` and `LE` instances), as did 15 of 15
constants, and 32 consensus-specs custody vectors were replayed.

The four invariants the vectors are registered under (Tests: the invariant's
registered tests, all of them run for each of its patches):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `PEER-002` | S1 | 16 | 10 | 10 |
| `DA-003` | S1 | 26 | 17 | 17 |
| `LC-001` | S2 | 2 | 1 | 1 |
| `LC-002` | S2 | 2 | 1 | 1 |

#### Checks since the full run

No full run with all 62 invariants and 445 patches is recorded yet.

On the clean commit `2a67d72c8325d96d481ffe8a882baf61d7fb035c`, parent
`5d285785`, on `b79007b0` with 34 invariants and 279 patches:

- `ETHLIB_ROOT=<EthLib at 762332b7> ./soundness/verify.sh --structural` exited
  0: 9 of 9 gates passed, none skipped or not run. 42 of 42 `soundness/` tests
  passed (34 unit, 8 drift guard) and 85 of 85 in
  `test_check_ethlib_diff.py`; `check-ethlib` and `check_ethlib_diff.py`
  printed the counts above, so no file they read at the pin holds anything the
  scan now refuses.
- `soundness/planted/run.sh` with the two new patches named: the baseline's
  338 registered tests passed, then 2 of 2 patches were killed (Ran: the
  invariant's registered tests; Failed: those the patch fails).

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `da-003-custody-walk-hashes-a-big-endian-id.patch` | DA-003 | KILLED | 26 | 1 | `beacon::das::tests::custody_matches_the_pinned_ethlib_vectors` |
| `peer-002-eth2-entry-skips-blob-parameter-forks.patch` | PEER-002 | KILLED | 16 | 1 | `beacon::fork_schedule::tests::enr_fork_entries_match_the_pinned_ethlib_vectors` |

- Lean 4.36.0 compiles each of these with a `sorry` in it, and the scan as it
  was before reported none: `def t : {x : Int //-1 < x} := by sorry`,
  `theorem t : 1 = 2 := /-/-/ sorry`, `#[5][0]'"' + " + sorry + "".length`
  (given a `Coe` from `String` to the bound's proof) and `theorem t : 1 = 2 :=
  by iterate 0x1sorry`.
- Both scans were compared with Lean 4.36.0's own lexer (`tokenFn`,
  `whitespace`, `finishCommentBlock` and `interpolatedStrFn`, with the tokens
  of `Lean` and `Std`) on 150,000 texts put together at random from operators,
  delimiters and these words. Of those, Lean read 74,027. The scans agreed
  with each other on all 74,027 and refused 19,188 of them; the remaining
  54,839 were compared against Lean, with 0 misreads: on each the scans blanked
  exactly Lean's comments and literals, and they found the forbidden word in
  each of the 6,774 that hold one. The comparison is not in the repository.

On the clean commit `3e87e60bc820435648262bd30ce833056fe62da3`, the same change
on `61feea24` with 35 invariants and 291 patches:

- `ETHLIB_ROOT=<EthLib at 762332b7> ./soundness/verify.sh --structural` exited
  0: 9 of 9 gates passed, none skipped or not run, with the same test,
  reference, vector and fingerprint counts. The roadmap matches 35 invariants
  and the milestone tables 14, 8 and 13 enforced ones.
- The five EthLib vector tests pass, mainnet preset, and so do the 11 tests of
  the vectors' parser and the 13 others of `beacon::light_client`, which #1161
  changes.
- The two patches were not run again: #1161 changes no file that `PEER-002` or
  `DA-003` covers.

For the refusals added after that commit (a doc comment that starts with a
comment marker, `#exit`, an interpolating form after a number's point,
`ofReduceBool`, `ofReduceNat` and `trustCompiler`, and every forbidden word in
the files the script reads):

- `cargo test --manifest-path soundness/Cargo.toml` passed 45 of 45 tests (37
  unit, 8 drift guard), and `test_check_ethlib_diff.py` 89 of 89. Against
  EthLib at `762332b7`, `check-ethlib` and `check_ethlib_diff.py` printed the
  counts above.
- Lean 4.35.0 compiles `/-- -- /-`, `-/`, `theorem t : 1 = 2 := sorry` and
  `-- -/`, each on its own line, with the `sorry`, and so it does with `/-!`
  or with the `-- /-` on the next line; so do 4.31.0 and 4.32.2. Lean 4.36.0,
  EthLib's version, reads all of it as one comment, as the scans do, so there
  the refusal closes no gap.
- Lean 4.36.0 exits 0 on a file whose text after an `#exit` is no Lean at all,
  so a reference could have named a declaration there. It refuses
  `1.s!"{x}"` and `1.dbg_trace "{x}"`, as 4.31.0, 4.32.2 and 4.35.0 do.

For the refusal of an exponent right after a number's point, added next, with
#878 below it:

- `cargo test --manifest-path soundness/Cargo.toml` passed 46 of 46 tests (38
  unit, 8 drift guard), and `test_check_ethlib_diff.py` 90 of 90. With the new
  check disabled, in the crate and then in the script, the new test alone
  fails. Against EthLib at `762332b7`, `check-ethlib` and
  `check_ethlib_diff.py` printed the counts above.
- Lean 4.36.0 exits 0 on `def x : Float := 1.e5axiom bad : 1 = 2`, and with
  `1.E5`, `1.e5_0`, `1_0.e5` or `0.e5` for the number, and the scan as it was
  before reported none of them. It compiles the `sorry` in
  `1.e5s!"{(sorry : Nat)}"` where a macro takes two terms in a row, and refuses
  it as an argument, which needs a space before it. It refuses `1.e_5axiom`
  and `1.axiom`, and reads `0x1.e5axiom`, `1.5.e5axiom` and `a.2.e5axiom` as
  fields.
- Both scans were compared with Lean 4.36.0's own lexer (`whitespace` and
  `tokenFn`, with the tokens of `Lean`) on `sorry` and `axiom` after every text
  of one to five of the characters `01xboeE._+-!`, 542,904 texts. The scans
  agreed with each other on all of them, and refused the text or found the word
  in each of the 133,098 where Lean reads it as a token. The scan as it was
  before missed 160, all with an exponent right after a number's point. The
  comparison is not in the repository.

For the refusal of a name right after a `#`, added last, on `44fe639b`:

- `cargo test --manifest-path soundness/Cargo.toml` passed 47 of 47 tests (39
  unit, 8 drift guard), and `test_check_ethlib_diff.py` 91 of 91. With the new
  check disabled, or without its exception for `#v[`, in the crate and then in
  the script, the new test alone fails. Against EthLib at `762332b7`,
  `check-ethlib` and `check_ethlib_diff.py` printed the counts above, and no
  file of the 30 and 14 they read is refused.
- Lean 4.36.0 exits 0 on `#eval1.e5axiom bad : 1 = 2`,
  `#eval1axiom bad : 1 = 2`, `#whereaxiom bad : 1 = 2` and
  `#versionaxiom bad : 1 = 2`, and the scan as it was before reported none of
  them. Of the 503 tokens of `Lean` and `Lake`, only those that start with `#`
  end in a name after a character no name holds.
- Both scans were compared with Lean 4.36.0's own lexer (`whitespace` and
  `tokenFn`, and `hexnumFn` after a `#`) on `sorry` and `axiom` after each of
  the 503 tokens, with 5 texts before and 17 between, and after a `#` and every
  text of one to four of the characters `evab10x_.[`, 107,514 texts. The scans agreed
  with each other on all of them, and refused the text or found the word in each
  of the 43,830 where Lean reads it as a token, not counting texts that open a
  doc comment, whose body the comparison does not read as one. The scan as it
  was before missed 2,806, all with a name after a `#`. The comparison is not in
  the repository.

On `33c93fdc`, with 62 invariants, 572 registered tests and 445 patches, on
macOS, on a clean tree that differs from the tree
`7adf079789ffa652607569a74d0510357fab8c7d` in this file alone:

- 65 of 65 `soundness/` tests passed (57 unit, 8 drift guard, which finds each
  of the 445 patches registered once and applying), and 91 of 91 in
  `test_check_ethlib_diff.py`. `soundness/` fmt and clippy, lockfile parity
  (`soundness/` shares 14 crates with the root, `fuzz/` 641), the feature
  graph, roadmap sync (62 invariants), changelog sync (17, 10 and 35 enforced
  invariants) and the spec refs (35 `spec-ref:` annotations resolve in
  consensus-specs v1.7.3) pass.
- Against EthLib at `762332b7`, `check-ethlib` checked 75 references (48
  definitions, 27 theorems) of 17 invariants in 32 files, and
  `check_ethlib_diff.py` 127 vectors, with 38 of 38 fingerprints and 15 of 15
  constants matched and 32 custody vectors replayed.
- The five EthLib vector tests pass, and the update ranking one under the
  minimal preset too. So do the 245 registered tests of `ethlambda-p2p` and the
  84 of `ethlambda-state-transition`, by exact name, and every other test of
  those two libraries that is not ignored: 1,063 and 951 in all.
- With the two patches planted for the vector tests applied together by hand,
  `custody_matches_the_pinned_ethlib_vectors` and
  `enr_fork_entries_match_the_pinned_ethlib_vectors` fail, and the three other
  vector tests pass. With both taken out again, all five pass.
- Of `make lint`, its three checks that are not clippy passes were run, and
  clippy on those two crates alone. The registered tests of the other crates,
  the fuzz corpus replay and `planted/run.sh` were not run.

### Remaining limitations

- The vectors' EthLib side is a transliteration, not a Lean evaluation. Its
  fingerprints and constant checks fail when EthLib changes what it was
  written from, and the anchor replay ties its custody functions to EthLib's
  own vectors; the ranking and fork-entry rules have no such anchor and rest
  on the transliteration being read right.
- The update ranking vectors start at what the ranking reads of an update
  (`RankedFacts`), not at an update: `RankedFacts::of` is outside them. The
  `nfd` vectors compare which epoch's digest is named, not the digest bytes.
- `check-ethlib` and the script read Lean as text, by EthLib's layout (each
  command starting its own line, and for the script a declaration ending at
  the next command in column 0 outside its brackets), not by elaborating it:
  they say nothing about what Lean's kernel accepts, and `check-ethlib` scans
  the referenced files, not what they import, for `sorry` and `axiom`. A
  `set_option`, `open` or other prefix split over lines before its `in` is
  not followed as one. Only `s!`, `m!` and `f!` strings are read as
  interpolated; the other forms Lean 4.36 defines one for, and escaped
  identifiers, refuse the file rather than being parsed, so a file that
  starts using one fails the checks until the scan learns it. A form defined
  outside Lean 4.36's own sources (a `syntax` or `macro` taking
  `interpolatedStr`, in the file itself or in a library it imports, such as
  Mathlib or Batteries) is not known to the scan: its string is read as a
  plain one. Nor is a token declared there that holds a `"` or ends in a
  letter: after `infixl " →r " => f`, the `sorry` of `→rsorry` is not found.
  Nor is syntax declared there that takes a `hexnum`, whose digits have no
  `0x`, not glued to a `#`: after `syntax "t " hexnum term : term`, Lean 4.36.0
  reads `t ab12sorry` as `t`, `ab12` and `sorry`, and the scan as `t` and
  `ab12sorry`. Lean's own syntax takes one only in a `grind` anchor, glued to
  its `#`, which refuses the file.
- The scan refuses more than Lean does: `x--y`, `(/- c -/ x)`, `('a')`, `1e5`,
  `1.e5`, `a.1.e5`, `0#w`, every `#` command (`#eval 1`, `#check x`), a doc
  comment that starts with a row of dashes
  (`/------ a ------/`) and a variable named `stop` or `native` refuse a file,
  though none of them leaves anything unproved.
- A `partial def` refuses nothing. Lean checks no termination for it and keeps
  its value opaque, so nothing false follows from it, but no theorem can rest
  on what it computes. No referenced file declares one at the pin.
- `check-ethlib` reads the checkout only on Unix, where `openat` and
  `O_NOFOLLOW` let it refuse a symbolic link; on any other target it reads no
  file.
- `--allow-commit-mismatch` needs the pinned commit's objects in the
  checkout, since every file is compared with its blob there.

## S2 — refused branches, gossip bounds, restart repair and corrupt rows

`FC-003`, `FC-004`, `FC-005`, `GOSSIP-002`, `DA-005`, `STORE-004` and `STORE-005`
join S2, which now has 35 enforced invariants of 62. Their rows are in the
`S2 invariants` table under "Foundation, S0 network and Beacon API bounds, S2
light client and rewards".

- An `INVALID` verdict that reaches finalized history takes the unfinalized part
  of its branch, and all of it.
- A block parked for its parent, or evicted by a verdict, is served to nobody,
  and an evicted one is not imported again, built on or judged against.
- No optimistic block is reported as fast confirmed.
- A column's parent, or a preference's dependent block, costs a bounded advance
  and no pass over the live index, whoever signed for it.
- A forged slot costs a gloas block's columns one by-root request.
- A restart takes every branch without states out of fork choice.
- A corrupt state delta, or block row named by an envelope request, is an error.

45 tests, 34 patches.

### Evidence

At `9db0e05d` (tree `e8c4624e`):

- `./soundness/planted/run.sh`, given the 34 patches and the 65 earlier ones that
  touch a file this change does, killed 99 of 99, each with its expected
  test, after a baseline of 496 registered tests passed.
- `make test-consensus` and `make test-node` pass: 6,177 tests, 0 failed, 110
  ignored.
- The drift guard finds every one of the 373 planted patches registered once
  and applying, and the roadmap and changelog tables match the 46 invariants.
- `gossip-001-invalidation-leaves-stale-ancestry-cache.patch` and
  `state-001-column-proposer-advanced-outside-the-single-flight.patch` were
  refreshed for the lines around them, planting the same bugs.

| Patch | Expected failure |
|---|---|
| `fc-005-gloas-zero-hash-answers-the-finalized-payload.patch` | `beacon_payloads::tests::a_zero_latest_valid_hash_condemns_every_payload_above_the_finalized_block` |
| `fc-005-hash-below-finality-answers-the-finalized-block.patch` | `beacon::fork_choice::tests::a_latest_valid_hash_below_finality_condemns_only_what_is_above_it` |
| `fc-005-zero-hash-answers-the-finalized-block.patch` | `beacon::fork_choice::tests::a_zero_latest_valid_hash_evicts_the_branch_above_the_finalized_block` |
| `fc-003-blocks-held-on-an-evicted-parent-kept.patch` | `tests::a_verdict_that_evicts_blocks_drops_what_was_held_on_them` |
| `fc-003-child-of-an-evicted-block-imported.patch` | `tests::an_evicted_block_is_not_imported_again_and_takes_no_child` |
| `fc-003-column-of-an-evicted-block-judged.patch` | `beacon_envelope::tests::an_evicted_gloas_blocks_envelope_is_dropped` |
| `fc-003-evicted-blocks-envelope-judged.patch` | `beacon_envelope::tests::an_evicted_gloas_blocks_envelope_is_dropped` |
| `fc-003-finalized-block-read-as-evicted.patch` | `store::tests::beacon_api_index::a_block_is_evicted_only_with_its_state_kept_and_above_finality` |
| `fc-003-parked-block-served-by-root.patch` | `store::tests::beacon_api_index::a_by_root_answer_leaves_out_parked_and_refused_blocks` |
| `fc-003-parked-lean-block-served-over-http.patch` | `tests::blocks::a_block_never_imported_is_not_served` |
| `fc-003-refused-block-still-admitted.patch` | `store::tests::beacon_api_index::a_by_root_answer_leaves_out_parked_and_refused_blocks` |
| `fc-003-refused-payload-hides-its-gloas-block.patch` | `store::tests::beacon_api_index::a_gloas_block_whose_own_payload_was_refused_is_still_admitted` |
| `fc-004-epoch-start-confirms-an-optimistic-block.patch` | `beacon::fast_confirmation::tests::an_epoch_start_does_not_confirm_an_optimistic_justified_block` |
| `fc-004-restored-root-dropped-while-optimistic.patch` | `beacon::fast_confirmation::tests::a_restored_root_is_reported_only_once_its_block_is_validated` |
| `fc-004-restored-root-reported-while-optimistic.patch` | `beacon::fast_confirmation::tests::a_restored_root_is_reported_only_once_its_block_is_validated` |
| `gossip-002-column-parent-advanced-without-bound.patch` | `beacon::gossip::column::tests::only_the_head_is_advanced_past_the_epoch_bound` |
| `gossip-002-dependent-root-scans-the-live-chain.patch` | `beacon::gossip::proposer_preferences::tests::a_dependent_root_is_judged_without_reading_the_live_blocks_before_its_slot` |
| `gossip-002-dependent-state-advanced-without-bound.patch` | `beacon::gossip::proposer_preferences::tests::a_dependent_state_is_advanced_no_more_epochs_than_the_bound` |
| `gossip-002-head-held-to-the-column-bound.patch` | `beacon::gossip::column::tests::only_the_head_is_advanced_past_the_epoch_bound` |
| `gossip-002-parent-advanced-before-its-ancestry.patch` | `beacon::gossip::column::tests::a_parent_off_the_finalized_chain_is_never_advanced` |
| `gossip-002-parent-below-finality-state-read.patch` | `beacon::gossip::column::tests::a_parent_below_finality_is_refused_before_its_state_is_read` |
| `da-005-held-blocks-slot-not-asked.patch` | `beacon_columns::tests::a_held_blocks_own_slot_takes_its_root_back_from_a_forged_one` |
| `da-005-turned-away-columns-forgotten.patch` | `beacon_columns::tests::columns_that_lost_to_a_forged_slot_are_asked_for_when_the_block_imports` |
| `da-005-wrong-slot-rows-left-on-disk.patch` | `beacon_columns::tests::a_held_blocks_own_slot_takes_its_root_back_from_a_forged_one` |
| `store-004-block-leading-to-a-state-removed.patch` | `store::tests::repair_head_keeps_a_stateless_block_that_leads_to_a_state` |
| `store-004-healthy-head-skips-the-repair.patch` | `store::tests::repair_head_drops_stateless_branches_beside_a_healthy_head` |
| `store-004-summary-rows-kept.patch` | `store::tests::repair_head_unindexes_the_blocks_it_hops_over` |
| `store-005-corrupt-parent-block-ends-the-writer.patch` | `store::tests::a_state_over_a_corrupt_parent_block_row_is_written_whole` |
| `store-005-corrupt-parent-delta-ends-the-writer.patch` | `store::tests::a_state_over_a_corrupt_parent_delta_is_written_whole` |
| `store-005-delta-cycle-followed.patch` | `store::tests::a_state_delta_not_based_on_an_earlier_block_is_an_error` |
| `store-005-delta-run-unbounded.patch` | `store::tests::a_run_of_state_deltas_longer_than_an_interval_is_an_error` |
| `store-005-envelope-plan-panics-on-a-corrupt-block-row.patch` | `req_resp::envelopes::tests::by_root_naming_a_corrupt_block_row_is_refused_not_a_panic` |
| `store-005-short-frame-panics.patch` | `store::tests::a_truncated_state_delta_is_an_error` |
| `store-005-target-length-allocated-as-read.patch` | `beacon_state_delta::tests::a_target_length_no_state_has_is_refused_before_it_is_allocated` |

### Remaining limitations

- `FC-005`: when the justified block is on the refused branch, no head can be
  computed on another one until justification moves. The refused head stays the
  recorded one and reads as optimistic. That was so before this change too.
- `FC-003`: a gloas block evicted for the payload it builds on keeps its own
  envelope row, which an envelope request by root is still answered with.
- `GOSSIP-002`: any validator can still have the head advanced once for each epoch
  between it and the clock, one advancement per epoch and at most four at once,
  until a block lands.
- `STORE-005`: a frame's slot is not compared with its row's, and the lean block
  reassembly still panics on a row that does not decode.
- The RocksDB backend opens a directory holding a column family of a newer build.
  Its test needs the `rocksdb` feature, which this runner does not build with, so
  it is run by `make test-node` and not registered here.
- `./soundness/verify.sh --full` has not been recorded with all 62 in the
  registry; the last full run is the one at `197fd187` above.

## S2 — envelopes, lagging heads, block answers and nodes without an engine

`DA-006`, `DA-007`, `GOSSIP-003`, `GOSSIP-004`, `NET-007` and `API-012` join S2.
Their rows are in the `S2 invariants` table under "Foundation, S0 network and
Beacon API bounds, S2 light client and rewards". 19 tests, 24 patches.

- `cpu-001-slashing-keys-on-the-global-pool` was rewritten against the call it
  removes, which now takes the clock. What it plants, and the test it must fail,
  are unchanged.
- The payload attestation pool's tests signed under a state whose `fork` was all
  zeros on a gloas schedule. Their state now names the version the schedule
  gives, which is what a validator client signs under.

### Evidence

- `./soundness/verify.sh --structural` passes its eight gates, and
  `./soundness/verify.sh --invariants` runs 470 registered tests by exact name,
  all passing.
- The Beacon spec vectors pass on both presets with the fixture-driven unit
  tests on: 7,928 mainnet and 54,238 minimal cases, 505 and 507 of them gossip
  ones.
- `./soundness/planted/run.sh`, given the 24 patches, the rewritten one, and the
  three `NET-003` ones on the by-root path lean now shares, killed 28 of 28:

| Patch | Invariant | Result | Tests run | Failed | Expected failure |
|---|---|---|---|---|---|
| `api-012-block-produced-on-a-bid-without-an-execution-client.patch` | API-012 | KILLED | 2 | 1 | `beacon::gloas_proposal::tests::producing_without_an_execution_client_is_a_503` |
| `api-012-contribution-served-without-an-execution-client.patch` | API-012 | KILLED | 2 | 1 | `beacon::sync_committee::tests::a_contribution_without_an_execution_client_is_a_503` |
| `cpu-001-slashing-keys-on-the-global-pool.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::gossip::operations::tests::an_attester_slashing_is_checked_while_rayons_global_pool_is_busy` |
| `da-006-envelope-parked-on-its-signature-alone.patch` | DA-006 | KILLED | 2 | 2 | `beacon_envelope::tests::a_builders_second_envelope_does_not_take_the_parking_slot` |
| `da-006-unanswered-rule-refuses-the-envelope.patch` | DA-006 | KILLED | 2 | 1 | `beacon_envelope::tests::the_finalized_blocks_own_envelope_parks_and_an_altered_one_does_not` |
| `da-007-parked-blocks-columns-served.patch` | DA-007 | KILLED | 1 | 1 | `store::tests::a_root_answer_leaves_out_the_columns_of_parked_and_refused_blocks` |
| `da-007-refused-blocks-columns-served.patch` | DA-007 | KILLED | 1 | 1 | `store::tests::a_root_answer_leaves_out_the_columns_of_parked_and_refused_blocks` |
| `gossip-003-head-at-the-clock-ignores.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::operations::tests::a_validator_newer_than_a_lagging_head_is_ignored_and_rejected_at_the_head` |
| `gossip-003-lagging-head-rejects.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::operations::tests::a_validator_newer_than_a_lagging_head_is_ignored_and_rejected_at_the_head` |
| `gossip-003-payload-vote-under-the-heads-fork.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::payload_attestation::tests::a_vote_is_judged_under_the_schedules_fork_when_the_heads_is_behind` |
| `gossip-003-payload-voter-looked-up-before-its-committee.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::payload_attestation::tests::a_vote_no_window_answers_is_ignored_even_from_an_unknown_validator` |
| `gossip-003-slashed-validator-excused.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::operations::tests::a_lagging_head_still_rejects_what_no_later_state_accepts` |
| `gossip-003-slashing-under-a-fork-to-come.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::operations::tests::a_slashing_over_a_fork_still_to_come_is_judged_under_the_current_one` |
| `gossip-003-slashing-under-the-heads-fork.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::operations::tests::a_slashing_is_judged_under_the_new_fork_before_the_head_reaches_it` |
| `gossip-003-sync-aggregator-looked-up-before-its-committee.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::sync_committee::tests::a_period_the_head_cannot_answer_is_ignored_even_from_an_unknown_validator` |
| `gossip-003-sync-voter-looked-up-before-its-committee.patch` | GOSSIP-003 | KILLED | 7 | 1 | `beacon::gossip::sync_committee::tests::a_period_the_head_cannot_answer_is_ignored_even_from_an_unknown_validator` |
| `gossip-004-misshapen-sidecar-goes-on-to-the-store.patch` | GOSSIP-004 | KILLED | 1 | 1 | `beacon::gossip::column::tests::a_misshapen_gloas_sidecar_is_rejected_before_the_store_is_read` |
| `gossip-004-missing-proof-taken.patch` | GOSSIP-004 | KILLED | 1 | 1 | `beacon::gossip::column::tests::a_misshapen_gloas_sidecar_is_rejected_before_the_store_is_read` |
| `net-003-by-root-answer-hashed-on-the-actor.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_beacon_by_root_answer_is_hashed_off_the_calling_thread` |
| `net-003-by-root-hashing-unbounded.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::by_root_answers_are_hashed_under_a_bounded_number_of_permits` |
| `net-003-stale-by-root-answer-taken.patch` | NET-003 | KILLED | 9 | 3 | `req_resp::handlers::tests::a_by_root_answer_is_taken_only_while_its_request_is_in_flight` |
| `net-007-by-root-count-not-checked.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::a_by_root_answer_of_more_than_one_block_is_a_failed_attempt` |
| `net-007-ended-lean-sessions-batch-counted.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::a_checked_lean_batch_counts_only_for_the_session_that_sent_it` |
| `net-007-lean-range-answer-hashed-on-the-actor.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::lean_block_answers_are_hashed_off_the_actor` |
| `net-007-lean-range-chain-not-checked.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::a_lean_range_answer_that_is_not_one_chain_is_refused` |
| `net-007-padded-beacon-range-answer-taken.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::a_padded_beacon_range_answer_fails_its_batch` |
| `net-007-range-count-not-checked.patch` | NET-007 | KILLED | 6 | 1 | `req_resp::handlers::tests::a_block_range_answer_its_request_does_not_allow_is_refused` |
| `net-007-range-window-not-checked.patch` | NET-007 | KILLED | 6 | 2 | `req_resp::handlers::tests::a_block_range_answer_its_request_does_not_allow_is_refused` |

### Remaining limitations

- An envelope whose sampled columns are all stored is applied without being held.
  On a node without an execution client nothing there refuses a payload that does
  not hash to its block hash (`DA-006`).
- A node holding a block for some of its sampled columns serves none of the ones
  it has by root until the block is imported, where the specification has it
  serve each as soon as it passes the gossip rules (`DA-007`).
- With the head behind the clock, a forged operation naming a validator the head
  does not know is ignored, and its sender is not penalized (`GOSSIP-003`).
- `./soundness/verify.sh --full` was not run with these six in the registry: the
  other planted patches were checked to apply, not run again.

## S2 — gossip byte counters

`NET-006` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- `/metrics` serves gossip traffic in bytes by topic kind, read from
  gossipsub's own counters, which count only the topics this node joined.

3 tests, three patches.

### Evidence

- The 3 tests registered for `NET-006`, in `ethlambda-p2p`, pass by exact name.
- Each of its 3 planted patches, applied by hand, fails its expected test.
- `./soundness/verify.sh --full` has not been recorded with `NET-006` in the
  registry.

## S2 — era downloads resumed

`ERA-001` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- A stalled or dropped era download gets up to 10 attempts in all, each from where
  the last stopped. A part that is not the rest of the file is refused.

7 tests, six patches.

### Evidence

- The 7 tests registered for `ERA-001`, in `ethlambda`, pass by exact name.
- Each of its 6 planted patches, applied by hand, fails its expected test.
- `./soundness/verify.sh --full` has not been recorded with `ERA-001` in the
  registry.

## S2 — payload attestations verified once

`FC-002` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- The chain actor counts a payload attestation message without verifying its
  signature again. Gossip and the Beacon API, its only two senders, each verify
  it before they hand it over.

5 tests, four patches.

### Evidence

- The 5 tests registered for `FC-002`, in `ethlambda-blockchain`,
  `ethlambda-state-transition`, `ethlambda-p2p` and `ethlambda-rpc`, pass by exact name.
- Each of its 4 planted patches, applied by hand, fails its expected test.
- `./soundness/verify.sh --full` has not been recorded with `FC-002` in the
  registry.

## S0, S1, S2 — bounds on peers, API clients and checkpoint servers

`NET-008`, `DA-008` and `API-011` join S0, `PEER-008` joins S1, and
`GOSSIP-005`, `API-010` and `SYNC-003` join S2: 62 enforced invariants, 17 in
S0, 10 in S1 and 35 in S2. Their rows are in the `S0 invariants`, `S1
invariants` and `S2 invariants` tables below.

- Three planted patches are refreshed for the lines around them, their
  mutation unchanged: `api-007-proposer-preferences-body-skips-utf8-check`,
  `da-003-error-chunk-read-as-an-empty-answer` and
  `peer-002-next-fork-disagreement-refused`.

### Evidence

- `./soundness/verify.sh --structural` passes: every one of the 443 planted
  patches is registered once and still applies, the roadmap matches the 62
  invariants, and the changelog's tables match the 17, 10 and 35 of S0, S1 and
  S2.
- `./soundness/verify.sh --invariants` passes: 487 registered tests by exact
  name, 36 of them these seven invariants'.
- `./soundness/planted/run.sh`, given their 31 patches, the three refreshed ones
  and the 31 earlier ones in the files whose handlers, writers or gates changed
  around them: 65 of 65 killed, each with its expected test, after a baseline of
  the 487 registered tests passed.
- The fuzz corpus replay passes, 10 of 10. Every other test of `ethlambda-p2p`,
  `ethlambda-rpc`, `ethlambda-blockchain`, `ethlambda-engine`,
  `ethlambda-types` and `ethlambda` passes too.
- `./soundness/verify.sh --full` has not been recorded with all 62 in the
  registry; the last full run is the one at `197fd187` above.

### Remaining limitations

- `NET-008`: the budgets count SSZ bytes, and an answer is held decoded, which
  can be several times larger: an empty transaction is a 4-byte offset in SSZ
  and a 24-byte `Vec` decoded. A block answer that ends exactly at the budget is
  taken for cut, which costs one more request. A column answer cut at its budget
  leaves the rest to the by-root path, block by block, which a node custodying
  every column would notice on a range near the maximum blob count.
- `DA-008`: a flood that fills the 512 held verdicts or the 512 places costs
  honest columns arriving in that moment their gossip path, and they are fetched
  by root instead. Column and gloas topics still carry no score parameters
  (`beacon::scoring`), so gossipsub does not charge the peers that send the
  flood.
- `PEER-008` judges what discovery offers to dial. Bootnodes, inbound
  connections and the discv5 packets the pinned ethrex discovery sends are not
  covered. A network loaded from a directory is held to a devnet's rule even
  when it is a public one.
- `API-011`: only registrations take their permit before the body is read; the
  other routes named buffer it first, up to their body limit.
- `SYNC-003`: the total timeout is set on the client and not exercised by a
  test, which would have to run for its half hour.

## S1, S2 — four invariants enforced together

`DA-004` (S1), `EVENT-001`, `STORE-003` and `SYNC-002` (S2) are described one by
one in the four sections below. This is the evidence for the registry that holds
all of them: 39 enforced invariants, 14 in S0, 9 in S1 and 16 in S2.

- Lean prunes its states behind the finalized checkpoint the justified block's
  state records, so `finality_never_prunes_the_genesis_block_or_state`
  (`STORE-001`) moves the justified checkpoint along with the finalized one.
  Left behind, it would keep the prune under test from running.

### Evidence

- `./soundness/planted/run.sh`, given the 50 patches of the four invariants, the
  17 of `DA-003`, the 7 `net-004-column-root-*` ones, the 3 of `STORE-001`,
  `fc-001-speculation-skips-the-check` and the two of `PEER-006` refreshed for
  the lines around them (`peer-006-counted-before-its-status`,
  `peer-006-counted-under-a-past-digest`): 80 of 80 killed, each with its
  expected test, after a baseline of 451 registered tests passed.
- `./soundness/verify.sh --structural` passes: every one of the 339 planted
  patches is registered once and still applies, the roadmap matches the 39
  invariants, and the changelog's tables match the 14, 9 and 16 of S0, S1 and
  S2.
- `./soundness/verify.sh --full` has not been recorded with all 39 in the
  registry; the last full run is the one at `197fd187` above.

## S1 — combined column requests

`DA-004` joins S1. Its row is in the `S1 invariants` table under "S1 — peer
lifecycle, connection admission and custody fairness".

- What one step asks of one custodian, for however many blocks, goes out as one
  `DataColumnsByRoot` request, where it was one request per block. The
  once-a-slot re-ask of held blocks and envelopes, a replay's re-ask of its
  contested keys, and the retries due after one backoff are each one message to
  the P2P actor.
- A request names each block once, 128 blocks and 128 sidecars at most. Asks of
  one step about one block are merged before they are planned, and a column
  named twice is asked for once.
- An answer is judged whole, then split by block before it is checked. A
  refused answer, a failure, an error response or a timeout fails every block
  the request named, and otherwise each block is settled on its own share.
- A request that never went out is undone: its columns, the lookup's one ask
  beyond a peer's custody and the peer's turn. A lookup left with nothing on
  the wire ends.
- Three `NET-004` patches (`column-root-answer-filtered-before-it-is-judged`,
  `column-root-other-block-taken`, `column-root-refused-answer-spares-its-sender`)
  were rewritten against the code that judges an answer about several blocks.
  What each plants, and the test it must fail, are unchanged.

### Evidence

- The 29 tests registered for `DA-004` pass by exact name.
- `./soundness/planted/run.sh` on its 22 patches, the 17 of `DA-003` and the 7
  `net-004-column-root-*` ones, the 3 rewritten ones included: 46 of 46
  killed.
- Two `PEER-003` tests, `a_disconnect_that_comes_late_spares_the_peer_that_came_back`
  and `a_request_that_comes_late_is_not_sent_to_the_peer_that_came_back`, fail
  now and then on macOS, before this change as after it: each dials a loopback
  peer again right after a close, the dial can fail with `Address already in
  use`, and nothing in the test dials once more. A planted run whose baseline
  meets it stops there and has to be started again; it was, for this one.

### Remaining limitations

- `DA-004`: a retry due after its lookup's checks finish goes out on its own,
  since each block's checks finish on their own, so blocks answered together
  are not always asked again together. A peer that answers one block of a
  request and never the rest is held to it only by the strikes of `DA-003`. The
  bound on sidecars is this node's own, well under the specification's: it
  keeps an answer within one response timeout, and nothing measures whether a
  slow peer still meets it.

## S2 — heads announced before `forkchoiceUpdated` answers

`EVENT-001` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- A head whose payload the execution client already answered `VALID` for is
  announced before `forkchoiceUpdated` is sent, provided no payload below it,
  nor the finalized block's record, is still waiting for a verdict. Any other
  head waits for the answer, as every head did before.
- `head_v2` is sent again when a gloas head announced with its payload loses it,
  and not only when the payload arrives.

7 tests, four patches.

### Evidence

- The 7 tests registered for `EVENT-001`, all in `ethlambda-blockchain`, pass by
  exact name.
- `soundness/planted/run.sh`, given the four `EVENT-001` patches, killed 4 of 4,
  each with its expected test:

| Patch | Expected failure |
|---|---|
| `event-001-announced-with-ancestors-undecided.patch` | `events::tests::a_head_is_validated_only_with_nothing_below_it_undecided` |
| `event-001-announced-without-a-verdict.patch` | `tests::a_head_without_a_valid_verdict_waits_for_forkchoice_updated` |
| `event-001-lost-payload-not-reported.patch` | `events::tests::a_full_head_that_lost_its_payload_is_reported_empty` |
| `event-001-validated-head-waits.patch` | `tests::a_validated_head_is_announced_before_forkchoice_updated_answers` |

## S2 — known blocks found without a disk read

`STORE-003` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- Import asks whether it already holds a block's post-state by slot and root, so
  a new block is answered from the state tables' keys. The block's own row,
  keyed by root alone, is read only when a state row exists.

4 tests, three patches.

### Evidence

- The 4 tests registered for `STORE-003`, all in `ethlambda-storage`, pass by
  exact name.
- `soundness/planted/run.sh`, given the three `STORE-003` patches and
  `fc-001-speculation-skips-the-check.patch`, killed 4 of 4, each with its
  expected test:

| Patch | Expected failure |
|---|---|
| `store-003-block-row-not-consulted.patch` | `store::tests::has_state_at_finds_a_stored_state_only_at_its_blocks_slot` |
| `store-003-block-row-read-first.patch` | `store::tests::has_state_at_never_looks_up_the_block_row_of_an_absent_state` |
| `store-003-write-buffer-not-consulted.patch` | `store::tests::has_state_at_agrees_with_has_state` |

- `fc-001-speculation-skips-the-check.patch` was refreshed for the lines around
  it, planting the same bug.

## S2 — Anchor pairing and finalized state export

`SYNC-002` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- Checkpoint sync's `verify_beacon_anchor_pairing` read the header's
  `state_root` whenever it was not zero, and filled a zero one in with the
  state's own root, whatever the two slots. It now follows the slots. At the
  block's own slot the root is recomputed from the state with that field
  zeroed, so a block's authentic root cached in the header no longer vouches
  for a state whose other fields were changed. Past it the historical root is
  used unchanged and a zero one is refused. A header ahead of its state is
  refused here too, not only by `verify_beacon_checkpoint_state`, which runs
  before it.
- `get_forkchoice_store` already recomputed the root at the block's own slot,
  but took a state past its block with a zero header root, and a header ahead
  of its state, as long as the block committed to that same header. Both are a
  `SpecAssert` naming the condition.
- Both checks refused every pair whose forks differ. When the slots from a
  fork's activation epoch on are empty, the finalized state has been upgraded
  and its latest block is still on the older fork, so a node could not
  checkpoint-sync there. `verify_anchor_forks`, which both now call, accepts
  such a pair when the state is past the block, its fork is the later one, and
  the schedule gives each slot the fork found there. The anchor's fork-choice
  records follow the block's fork, not the state's.
- `get_forkchoice_store` panicked on a lean state with a lean block. A lean
  state or block is a `SpecAssert` there, and an `AnchorForkMismatch` in
  checkpoint sync.
- `get_forkchoice_store` wrote the anchor in seven commits, eight for a gloas
  one, the state's on the writer thread, and panicked when one failed, so a
  crash or a full disk could leave metadata naming a head with no block or
  state. `Store::init_beacon_anchor` writes everything in one batch, the delete
  of a diff an earlier chain left under the anchor state's key included, and a
  write the backend refuses is `Error::Storage`, which startup reports as
  `CheckpointSyncError::AnchorWrite` rather than as a mismatched pair.
- `get_forkchoice_store` saturated a clock that does not fit in milliseconds,
  and `Config::genesis_time_ms` wrapped a genesis that does not (or panicked,
  where overflow checks are on). Both are an `ArithmeticOverflow`, returned
  before anything is written, and `genesis_time_ms` saturates. Startup reports
  it as `CheckpointSyncError::AnchorClockOverflow`, naming what overflowed.
- `GET /lean/v0/states/finalized` zeroed `latest_block_header.state_root`
  whatever the state's slot. Past the block's slot that root is part of the
  state, so what was served merkleized to another root than the state's. It is
  cleared only when `state.slot == state.latest_block_header.slot`. A state
  whose header is ahead of it, or that is past its block with a zero root, is a
  `500`.
- The same route panicked when the store held no state for the finalized
  checkpoint, failed to read the checkpoint or the state, or held a state that
  is not lean's. The first is a `404`, the others a `500`, logged.
- `anchor_pair_is_consistent`, which holds a lean anchor to its block in
  checkpoint sync, in the Hive test driver and in `Store::get_forkchoice_store`,
  did not look at the state's slot. A state past its block whose header never got
  the block's root paired with a block that committed to the advanced state. It
  requires `state.slot == block.slot`.
- Rebuilding a lean state from its diffs trusted the rows. `base_root` links
  that form a cycle were followed until memory ran out, a diff whose slot did
  not advance, or was far ahead, panicked, and one naming an older ancestor than
  its block's parent, or another slot than its block's, rebuilt a state the
  chain never had. `reconstruct_state` reads each block's header once and
  requires it to hash to the root it is kept under, a diff to have its slot and
  its `parent_root`, a snapshot under a diff to have its slot, each hop to go
  down in slot, and none to be more than `HISTORICAL_ROOTS_LIMIT` slots before
  the target. The first of those alone refuses a cycle, and a header damaged in a
  field no diff repeats, such as its `body_root`. It keeps the slot and base root
  of the diffs before the target's, not their justification fields.
  `state_diff::reconstruct` returns an error for a slot that does not advance
  and for a history longer than the limit, before growing it. They are
  `Error::CorruptState`, as is a header on the way that does not decode.
- A lean snapshot was taken for its block's state whatever block it was of, read
  directly or as the base of a diff, so another block's stored under the
  finalized block's key was served as the finalized state, and an older block's
  state advanced to the base's slot gave a history the chain never had.
  `rebuild_state`, before the state is cached or returned, and
  `reconstruct_state` both require every field of the snapshot's
  `latest_block_header` to be the header stored for the block, a zero
  `state_root` at the block's own slot aside, and are `Error::CorruptState`
  otherwise. With no diff over it the state can be past its block, as an anchor
  state can, but not with a zero root, and never before it. A lean header that
  does not decode is `Error::CorruptState` there too, no longer a failed read, and
  so is one that does not hash to its root.
- A lean snapshot read back with a zero `state_root` in its header at its block's
  own slot was handed on like that. The next child's diff is based on the root
  that header hashes to, which was then not the block's, and the state writer
  panicked on the child's history. The snapshot now has to hash to the
  `state_root` of the header stored for its block, and gets it before it is cached
  or returned. No block with a state has a zero `state_root`, so a snapshot under
  a stored header with one is `Error::CorruptState`. The export clears the root
  again at the block's own slot, so what is served is unchanged.
- A diff under such a header was still rebuilt and served. It is
  `Error::CorruptState` too, for the target and for every block on the way to the
  snapshot. The header alone is not refused: one of a block waiting for its
  parent is what a peer sent, and an error there would reach the attestation
  checks, which expect a target's state to read, where `None` is a vote refused.
- The state writer panicked on the first child of a lean state past its own
  block. The child's history grows from that block's slot, and
  `StateDiff::from_states` measures it from the state's. `plan_lean_state_write`
  writes that child as a snapshot with no diff.
- A test group's `target` may be `bin:<name>`, for the unit tests of a binary
  target: `ethlambda` has no library, so its tests could not be registered.
  The registry crate refuses a `bin:` or `test:` name that is empty, starts
  with `-`, or holds anything but ASCII letters, digits, `_` and `-`. The drift
  guard finds the binary's crate root from the crate's `Cargo.toml` as cargo
  does, a `path` spelled `./src/main.rs` included, and refuses one that is not
  there or that leaves the package. It looks for the tests only in the files the
  root's `mod` declarations reach, so a test in a library's module beside the
  binary, which `--bin` never runs, does not count as the binary's. The shell
  that runs a group passes its arguments as an array, quoted.
- A `lib` target is found the same way, from the `[lib]` table or `src/lib.rs`,
  and refused for a package with no library. It used to stand for every file
  under `src`, so a `lib` group on `ethlambda`, or one naming a test in the
  package's binary or in a file no module declares, passed the guard.
- The walk along `mod` declarations passes over the tokens of a macro, so
  `stringify!(mod name;)` declares nothing, and takes the `path` of an inline
  module for the directory its own modules are in. A module named by a raw
  identifier has its files under the bare name, and in its tests' names keeps the
  `r#` only in front of one of Rust 2024's strict or reserved keywords, as the
  test harness prints them. Two files that would each define one binary are
  refused for that binary alone.
- The guard looks for a registered test among the same tokens, in the inline
  modules its name gives and no others. It used to read lines, so a `mod` and a
  `#[test]` function inside a `stringify!` or a string literal of several lines
  passed for a test, and it asked for the modules and the function apart, so a
  test in a sibling module, or in a module of the same names nested otherwise,
  passed for one that was gone.
- Both walks take a `mod` for one only where a module's items are, so a module in
  the body of a function neither declares a file nor holds a registered test,
  and a `#[path]` on it is not the next module's. Both pass over an attribute
  whole, `#[...]` or `#![...]`, so a `mod` or a `#[test]` function among the
  tokens of a `cfg_attr` is not one either.

Fifty-four tests, twenty-one patches.

### Remaining limitations

- Past its block's slot an anchor state is tied to the block by its header
  alone: the block commits to its own post-state, not to the state some empty
  slots later, so nothing here checks the advanced state's other fields. They
  rest on the checkpoint provider, as the choice of anchor does
  (`docs/checkpoint_sync.md`, "Trust model").
- `Store::init_store` on lean takes an anchor state to be at its block's own
  slot, and recomputes the header's `state_root` from the state whatever its
  slot. `anchor_pair_is_consistent` refuses any other state before it gets
  there, but `Store::from_anchor_state`, which the node calls with a genesis
  state, has no block to ask about: a state past its block panics there on its
  historical root, and with a zero root has the advanced state's own filled in.
  Lean's finalized state is its finalized block's post-state, at that slot.
- A lean state read back is hashed against its block's `state_root` only when it
  is a snapshot whose header has a zero one. A snapshot with the root filled in,
  or a diff, that is damaged in a field its block's header does not repeat (a
  checkpoint, the justification fields) and still decodes is taken as it is.
- The beacon walk back to a snapshot (`reconstruct_beacon_state_bytes`,
  `nearest_snapshot_root`) follows its frames' `base_root` links without asking
  that they go down in slot, so rows damaged into a cycle would still be
  followed for ever there.
- `GET /lean/v0/blocks/finalized` and `GET /lean/v0/checkpoints/justified`
  still expect their checkpoint to read, and the first a lean block, and panic
  otherwise.
- `GET /eth/v2/debug/beacon/states/{state_id}`, the route beacon checkpoint
  sync reads, is not covered here: it exports every state through
  `BeaconState::to_canonical`, which clears the root on the same condition.

## S2 — attester slashings disabled

`FC-001` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- `Store::eip_8560_applies(epoch)` is the one place that says whether EIP-8560
  applies: enforcement is on, and the epoch is at or past the network's
  `ATTESTER_SLASHINGS_DISABLED_EPOCH`, in fulu or later. Blocks ask it with their
  own slot's epoch, a blinded one before the builder sees it.
- `gossip::operations::attester_slashings_disabled` is the one reading of the
  clock for a slashing outside a block, shared by the p2p actor, the topic's
  checks and the Beacon API. It allows `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, as
  the specification's `is_future_epoch` does. The p2p actor and the Beacon API
  read it when a slashing arrives and again when its checks finish.
- The pinned specification is v1.7.3, whose fork choice and gossip vectors
  include EIP-8560's own, and the spec test harnesses run with enforcement on.

27 tests, fifteen patches.

### Evidence

- The 27 tests registered for `FC-001` pass by exact name:
  `ethlambda-state-transition` 16, `ethlambda-blockchain` 2, `ethlambda-p2p` 3
  and `ethlambda-rpc` 6.
- Each of its 15 planted patches, applied by hand, fails its expected test:

| Patch | Expected failure |
|---|---|
| `fc-001-applies-from-the-gloas-fork.patch` | `beacon::gossip::block::tests::eip_8560_rejects_a_fulu_block_from_its_epoch` |
| `fc-001-blinded-block-skips-the-rule.patch` | `beacon::blinded_blocks::gossip_rule_tests::eip_8560_refuses_a_blinded_block_carrying_an_attester_slashing` |
| `fc-001-block-gossip-accepts-attester-slashing.patch` | `beacon::gossip::block::tests::eip_8560_rejects_a_gloas_block_carrying_an_attester_slashing` |
| `fc-001-fulu-block-gossip-accepts-attester-slashing.patch` | `beacon::gossip::block::tests::eip_8560_rejects_a_fulu_block_from_its_epoch` |
| `fc-001-gossip-clock-disparity-dropped.patch` | `beacon::gossip::operations::tests::eip_8560_starts_a_clock_disparity_before_the_fork` |
| `fc-001-import-accepts-attester-slashing.patch` | `beacon::fork_choice::tests::eip_8560::a_gloas_block_carrying_an_attester_slashing_fails_until_enforcement_is_off` |
| `fc-001-late-gossip-verdict-accepted.patch` | `beacon::verdict::tests::eip_8560_ignores_an_attester_slashing_accepted_after_it_applies` |
| `fc-001-opt-out-ignored.patch` | `beacon::fork_choice::tests::eip_8560::a_gloas_block_carrying_an_attester_slashing_fails_until_enforcement_is_off` |
| `fc-001-pre-genesis-read-as-gloas.patch` | `beacon::gossip::operations::tests::eip_8560_does_not_apply_before_genesis` |
| `fc-001-proposal-packs-attester-slashings.patch` | `beacon::proposal::tests::eip_8560_keeps_pooled_attester_slashings_out_of_a_gloas_block` |
| `fc-001-speculation-skips-the-check.patch` | `beacon::fork_choice::tests::eip_8560::a_gloas_block_carrying_an_attester_slashing_fails_until_enforcement_is_off` |
| `fc-001-submission-checked-across-the-fork.patch` | `beacon::operations::tests::eip_8560_refuses_an_attester_slashing_checked_across_the_fork` |
| `fc-001-submission-not-refused.patch` | `beacon::operations::tests::eip_8560_refuses_a_submitted_attester_slashing_before_any_other_check` |
| `fc-001-topic-read-before-the-rule.patch` | `gossipsub::handler::tests::eip_8560_ignores_the_attester_slashing_topic_before_reading_it` |
| `fc-001-wire-slashing-reaches-fork-choice.patch` | `tests::a_wire_attester_slashing_is_not_applied_while_eip_8560_applies` |

- The `soundness/` tests pass, 13 of 13: every one of the 289 planted patches
  is registered once and still applies, none of the earlier 277 rewritten.
- `soundness-registry check-roadmap`: 35 invariants match; `check-changelog`
  for S0, S1 and S2: the tables match the registry's 14, 8 and 13 enforced
  invariants.
- The v1.7.1 beacon spec vectors with enforcement on: 7,928 mainnet and 54,238
  minimal cases passed, 0 failed.
- `./soundness/verify.sh --full` has not been recorded with `FC-001` in the
  registry; the last full run is the one at `197fd187` above.

### Remaining limitations

- `FC-001`: the specification ends the rule at `IZAR_FORK_EPOCH`. This build
  models no izar, so nothing here checks that end. The `--disable-eip-8560`
  flag is checked as parsed and through the store's setting, not by a test
  that starts a node with it. `produceBlockV4`'s gloas path is covered through
  the function it takes its operations from.

## S2 — outbound request cap

`NET-005` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- Every outbound request goes through the swarm adapter, which keeps at most
  two open per peer and beacon protocol and holds the rest in a queue per peer
  and protocol. The queue is bounded in time (a request's own response
  timeout) and in number (`MAX_WAITING_PER_LANE`, 256); a request past either
  bound is failed back as `Timeout`, so its caller retries as it does on the
  wire's own timeouts.
- A request about a stay that waited too long is failed back naming a
  connection the stay still holds. One whose stay ended first is failed as
  `ConnectionClosed`, however long it had waited.
- Four `PEER-003` patches and one `PEER-002` patch were rewritten against the
  code as it is now. What each plants, and the test it must fail, are
  unchanged.

### Evidence

- The 17 tests registered for `NET-005` pass by exact name.
- Each of its 11 patches, applied alone, builds and fails the test its
  `# Expect:` line names, and so does each of the 5 rewritten ones.
- The `soundness/` tests pass, 13 of 13: every one of the 277 planted patches
  is registered once and still applies.
- `./soundness/verify.sh --full` with `NET-005` in the registry is the run at
  `197fd187` above.

### Remaining limitations

- `NET-005`: the cap counts what this node has open by its own reckoning. A
  request libp2p has timed out here frees its place at once, while the peer may
  still be working on it. A data column lookup replaced after 8 s leaves its
  requests to run out their own 10 s, so for that overlap both lookups' requests
  count against the same peer's two places and its queue. The task that owns the
  swarm is covered through the functions it calls, not by a test that fills a
  queue through a running swarm.

## S2 — Gloas schedule defaults

`CFG-001` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- `Config::mainnet()` schedules gloas at epoch 505600, with a
  `GAS_LIMIT_SCHEDULE` entry of 200M there. It is also what a key a
  `config.yaml` omits falls back to, so `GLOAS_FORK_EPOCH` and
  `GAS_LIMIT_SCHEDULE` have defaults of their own: `FAR_FUTURE_EPOCH` and an
  empty schedule.
- `Config::lean()` is built over `Config::mainnet()` and sets both itself. The
  registered test now checks its gloas epoch beside its gas limit schedule.
- The validator client sets gloas to `FAR_FUTURE_EPOCH` when a beacon node's
  spec does not name its epoch, rather than keeping its preset's, and refuses
  an epoch served without its version.
- `/eth/v1/config/spec` reports the stored gas limit schedule, an empty one as
  an empty list.

Five tests, four patches.

### Evidence

`verify.sh --full` has not been run with all 33 invariants: full verification
is pending. These were run on this change:

- The five registered tests by exact name (`cargo test --locked --profile
  release-fast -p <crate> --lib -- --exact <names>`): `ethlambda-types` 2,
  `ethlambda-validator` 1 and `ethlambda-rpc` 2 passed, 0 failed.
- Each patch applied by hand and its expected test run by exact name: 4 of 4
  built and failed that test.

| Patch | Expected failure |
|---|---|
| `cfg-001-absent-gloas-epoch-inherits-mainnet.patch` | `beacon::config::tests::an_absent_gloas_schedule_is_unscheduled_not_mainnets` |
| `cfg-001-absent-gas-schedule-inherits-mainnet.patch` | `beacon::config::tests::an_absent_gloas_schedule_is_unscheduled_not_mainnets` |
| `cfg-001-lean-inherits-mainnet-gas-schedule.patch` | `beacon::config::tests::an_absent_gloas_schedule_is_unscheduled_not_mainnets` |
| `cfg-001-validator-spec-inherits-mainnet-gloas.patch` | `beacon_node::dto::tests::gloas_is_optional_but_its_epoch_needs_its_version` |

- The `soundness/` tests: 13 passed, 0 failed (6 drift guard, 7 unit).
- `soundness-registry check-roadmap`: 33 invariants match; `check-changelog`
  for S0, S1 and S2: the tables match the registry's 14, 8 and 11 enforced
  invariants.

## S2 — the genesis block and state outlive finality

`STORE-001` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards",
and its limits under that section's "Remaining limitations".

- `STORE-001`: `Store::prune_finalized_states` deleted `States` and
  `StateDiffs` from slot 0 on its first call, so a directory anchored at
  genesis lost its genesis state as soon as finality passed the first
  snapshot interval, and the Beacon API answered `states/genesis` with a 404
  (seen on a local orb-devnet-1 run). Every prune now starts at slot 1 at
  the earliest. The genesis block was never pruned (headers and bodies are
  kept, and lean's slot-0 block, which has no proof row, is read with an
  empty proof); the invariant now holds both to it. The prune also refuses
  an empty range (a cut at or below its start, slot 1 at the earliest), so
  nothing is flushed for or reported as pruned when there is nothing to
  delete. The invariant's other half, that a directory anchored at a
  checkpoint never answers `genesis` with its anchor, is held by the Beacon
  API's existing `genesis` block and state id tests, now registered, and a
  patch that resolves `genesis` to the anchor. Five tests, three patches.

### Evidence

`verify.sh --full` has not been run with all 32 invariants: full verification
is pending. The runs below are on a base older than `API-006` to `API-009`,
`NET-004`, `PEER-007` and `GOSSIP-001`, with 25 invariants registered.

#### `STORE-001`, at `c4efaad6`

All results are for the commit `c4efaad6c9f4abffec3b8fa544f14253b7701279`,
which registers the three checkpoint-anchor tests and the third patch.

`soundness/planted/run.sh store-001-genesis-block-proof-not-synthesized.patch
store-001-state-prune-deletes-slot-zero.patch
store-001-checkpoint-anchor-answered-as-genesis.patch` ran a green baseline of
194 registered tests by exact name, the five `STORE-001` tests among them
(`ethlambda-storage` lib 1 of 1, `ethlambda-rpc` lib 4 of 4), killed all three
`STORE-001` patches with their expected test, and exited 0:

| Patch | Ran | Failed | Expected failure |
|---|---|---|---|
| `store-001-checkpoint-anchor-answered-as-genesis.patch` | 5 | 1 | `shared::block_id::tests::genesis_is_refused_on_a_checkpoint_synced_store` |
| `store-001-genesis-block-proof-not-synthesized.patch` | 5 | 1 | `store::tests::finality_never_prunes_the_genesis_block_or_state` |
| `store-001-state-prune-deletes-slot-zero.patch` | 5 | 2 | `store::tests::finality_never_prunes_the_genesis_block_or_state` |

On the same commit, the `soundness/` tests passed (7 unit, 6 drift guard),
and `soundness-registry check-roadmap` (25 invariants) and `check-changelog`
for S0, S1 and S2 (14, 7 and 4 enforced invariants) passed. The other
invariants' patches were not run; `verify.sh --full` was not run.

#### `STORE-001`, at `7185dcaa`

All results are for the commit `7185dcaa35e595f39dbf5ef7c25b8dfb5eb4b606`.

`./soundness/verify.sh --full` passed every gate before the planted run:
`make lint`, `soundness/` fmt and clippy, 13 of 13 `soundness/` tests,
lockfile parity, the feature graph, roadmap and changelog sync, 35 spec refs,
191 invariant tests by exact name, 10 of 10 fuzz corpus cases, and a green
planted baseline of the same 191 tests. Both `STORE-001` tests ran and passed
in it (`ethlambda-storage` lib and `ethlambda-rpc` lib, one each), and both
`STORE-001` patches were killed by their expected test:

| Patch | Ran | Failed | Expected failure |
|---|---|---|---|
| `store-001-genesis-block-proof-not-synthesized.patch` | 2 | 1 | `store::tests::finality_never_prunes_the_genesis_block_or_state` |
| `store-001-state-prune-deletes-slot-zero.patch` | 2 | 2 | `store::tests::finality_never_prunes_the_genesis_block_or_state` |

The run killed 142 of 143 patches and exited 1. The one left was
`state-001-each-caller-advances-alone.patch`, `WRONG-TEST`: two `STATE-001`
tests failed, but not the expected
`store::tests::a_checkpoint_state_is_advanced_once_however_many_ask`. Docker
builds and a local devnet were loading the machine during that run. Rerun
alone on an idle machine (`soundness/planted/run.sh
state-001-each-caller-advances-alone.patch`), the patch was `KILLED`, with
3 of 15 tests failing, the expected one among them. Timing is the likely
cause: the expected test catches the patch only when its concurrent callers
overlap, which a loaded machine may not give it. This change does not touch
the code that test covers.

## S2 — Vote finality ancestry past the `block_roots` window

`GOSSIP-001` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards";
its limits are below.

- The attestation and aggregate rule "[IGNORE] the finalized checkpoint is an
  ancestor of the voted block" read the finalized block off the vote state's
  `block_roots` alone, so once finality lagged the votes by more than
  `SLOTS_PER_HISTORICAL_ROOT` slots (8,192 on mainnet, 64 on minimal) every
  vote was ignored as `ancestry_unknown`: not forwarded, pooled or packed.
  Past that window it is answered from the vote state's own finalized and
  justified checkpoints, compared whole, then by the specification's walk,
  whose conflicting answer is an IGNORE. The genesis placeholder (epoch 0,
  zero root) stands for the store's genesis anchor only as the state's
  finalized record, and only while the store is finalized at epoch 0.
- That walk (`gossip::finalized_ancestry`, which block and column gossip take
  too) built `Store::block_index`, a scan of every `LiveChain` row, on every
  call, so in a long non-finality each repeated copy of a validly signed vote
  for a block past the window, whose state does not name the store's
  finalized checkpoint, paid a whole scan. It now goes down the parent links
  by point reads in one read view (`Store::live_chain_ancestor`), and ends on
  a parent link that does not go down in slot or a row that does not decode,
  answering unknown. Its settled answers are cached per finalized checkpoint
  and block root (`Store::settled_finalized_ancestry`, at most 4,096, shared
  by every clone of the store), never an unknown one; every `LiveChain`
  delete or standalone row write forgets them, and a walk a delete overlapped
  keeps nothing.
- Seventeen tests, six patches. Of the fourteen state-transition tests, five
  are new, six came with the fallback, and three are the older
  `finalized_ancestry` tests, which now run through the new walk; the three
  storage tests are new. The block and column
  fixtures that wrote a `LiveChain` row with no block behind it, which
  production never writes and a walk by slot cannot place, now store the
  block too.

### Evidence

`verify.sh --full` has not been run with all 31 invariants: full verification
is pending.

### Remaining limitations

- `GOSSIP-001`: the cache bounds repeated questions, not distinct ones. The
  first question about a block far past a stalled finalized checkpoint walks
  one hop per block between them, two point reads each, and a root evicted
  from the 4,096 kept, or forgotten by a `LiveChain` delete (every finality
  advance prunes), is walked again. An unknown answer is never kept, so a
  vote whose walk falls off above the finalized block walks again each time;
  in production that walk ends at once, since the rows a late `INVALID`
  removes are the invalidated block's and its descendants', the vote block's
  own included.

## S1 — the MetaData sequence number across restarts

`PEER-007` joins S1. Its row is in the `S1 invariants` table under "S1 — peer
lifecycle, connection admission and custody fairness".

- A beacon start serves `MetaData` `seq_number` one past the number its data
  directory recorded (`Metadata` row `p2p_metadata_seq_number`), 0 with no
  row, staying at `u64::MAX` with a warning rather than wrapping. `P2P::spawn`
  resumes and records it first, before discovery or the swarm starts, and
  every bump (digest switch, `syncnets` change, validator custody raise)
  records the new number before it is served.
- The start fails closed: a row that cannot be read or does not decode, or a
  failed startup write, is `SpawnError::MetadataSeqNumber`, and the row is left
  as it was. Taking an unreadable row for nothing recorded would serve 0 and
  write it over the row, so every later start would begin low too.
- `Store::raise_p2p_metadata_seq_number` (was `set_p2p_metadata_seq_number`)
  never lowers the row and refuses to write over one that does not decode.
- 15 tests (3 in `ethlambda-storage`, 12 in `ethlambda-p2p`) and 9 planted
  patches.

### Evidence

`verify.sh --full` has not been run with all 30 invariants: full verification
is pending.

## S2 — Envelope blobs sent back as cached

`API-009` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards",
and its limits are below.

- `API-009`: since PR 1142, `POST /eth/v1/beacon/execution_payload_envelopes`
  takes the blobs and cell proofs a body sends back as this node's own
  production cached them from the cache, their proofs not verified again, and
  verifies any others. Five tests and three patches: the cache taken whatever
  the body sent, the proofs left out of the comparison, and the caller's
  blobs gossiped with their proofs unverified. Two of the tests predate the
  invariant (`an_envelope_with_blobs_gossips_every_column_and_verifies_only_blobs_in_the_body`
  and `blobs_sent_back_as_cached_are_not_verified_again_and_others_are`, the
  latter now on a shared fixture); three are new: other proofs under the
  cached blob, the `(slot, block_root)` key, and lists one blob or one proof
  longer or shorter than the cached ones.

### Evidence

`verify.sh --full` has not been run with all 29 invariants: full verification
is pending.

### Remaining limitations

- The `(slot, block_root)` key is checked by
  `cached_blobs_are_taken_only_for_their_own_slot_and_block_root`, which a
  lookup by either half alone fails, but no planted patch loosens it.
- Cached blobs and proofs, and a body equal to them, are gossiped on the
  execution client's word: a blobs bundle with a proof that does not fit gets
  columns gossiped that peers refuse. This node's own copy of each column is
  still verified, KZG proofs included, before it is stored. That trust
  predates `API-009`, which bounds what may claim it.

## S2 — Sync contribution submissions

`API-008` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards",
and its limits are below.

- `API-008`: `contribution_and_proofs` answers a valid contribution refused
  for covered bits alone as a success that publishes nothing, when the cover
  is one the network has or one admitted earlier in the same request
  (`SyncCommitteePool::covered_by_broadcast`, over
  `SeenSyncContributions::covered_except`). Covered only by other requests'
  submissions no peer has yet, it stays `covered_bits`. Eight tests and
  seven patches: the reason the cover is matched on, the event stream, a
  forged copy, a copy still being published, a copy no peer took sent again,
  a cover from the same request, and a cover no peer has yet. The refusal of
  a second contribution from an admitted aggregator, PR 1117's rule and
  unchanged here, has no patch: the pool's unbroadcast arm and the seen cache
  each enforce it, so no one small change undoes it.
  `covered_masks_succeed_seen_aggregators_fail_and_incomparable_masks_are_admitted`
  checks it.

### Evidence

`verify.sh --full` has not been run with all 28 invariants: full verification
is pending.

The rule, its eight tests and its seven patches were last run in full at
`ff43833971ab705c60b612ba227cf40fbf3a7957`, on a base older than the
Keymanager, validator API and req/resp response invariants below. The
invariant was registered there as `API-006`, an id the Keymanager invariant
holds now, and its patches were named `api-006-*`; the patches here differ from those only in their
names and the id in their headers. At that commit `./soundness/verify.sh --full` exited 0 with no gate
skipped, for the 25 invariants registered there: 197 invariant tests passed
by exact name and 148 of 148 planted patches were killed, these seven among
them (Ran: tests of the invariant run with the patch applied; Failed: how
many of them failed):

| Patch | Result | Ran | Failed | Expected failure |
|---|---|---:|---:|---|
| `api-008-covered-submission-refused.patch` | KILLED | 8 | 6 | `beacon::sync_committee::tests::gossip_and_the_api_admit_a_contribution_exactly_once` |
| `api-008-covered-submission-reported.patch` | KILLED | 8 | 1 | `beacon::sync_committee::tests::only_a_published_contribution_is_reported_on_the_event_stream` |
| `api-008-forged-copy-covered.patch` | KILLED | 8 | 2 | `beacon::sync_committee::tests::a_copy_after_an_admitted_contribution_is_seen_even_with_a_bad_signature` |
| `api-008-in-flight-copy-published-again.patch` | KILLED | 8 | 1 | `beacon::sync_committee::tests::a_copy_of_a_contribution_still_being_published_fails_as_covered` |
| `api-008-same-request-cover-ignored.patch` | KILLED | 8 | 2 | `beacon::sync_committee::tests::covered_masks_succeed_seen_aggregators_fail_and_incomparable_masks_are_admitted` |
| `api-008-unbroadcast-cover-counted.patch` | KILLED | 8 | 2 | `beacon::sync_committee::tests::a_contribution_covered_only_by_an_unbroadcast_one_fails_until_a_peer_has_it` |
| `api-008-unsent-copy-not-published-again.patch` | KILLED | 8 | 4 | `beacon::sync_committee::tests::a_contribution_no_peer_got_is_published_on_retry` |

### Remaining limitations

- A covered success says the network has the contribution's bits, not that
  this item went out: a client is not told its own signature was not
  published. A success for an item covered by one earlier in its request
  stands even when that one's publish fails, whose failure is in the same
  answer.
- `POST /eth/v1/beacon/pool/sync_committees` still answers a message already
  seen as `already_seen`, a failure, where Lighthouse answers success. It is
  not part of `API-008`.

## S2 — Req/resp sidecar and envelope response bounds

`NET-004` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- A `DataColumnSidecarsByRange` answer was filtered to the slots and columns
  asked for, and whatever was left went to the checks, in any order and with
  no bound but `MAX_REQUEST_DATA_COLUMN_SIDECARS`, past which the wire reader
  fails the response. It is judged whole first, and dropped if it holds more
  sidecars than the requested columns of the requested slots, one at a slot or
  column nobody asked for, two out of `(slot, column_index)` order (a repeat
  included), two of one slot that are not of one block, or a gloas one naming
  the block of an earlier slot.
- Two fulu sidecars are of one block when their signed headers are equal: every
  field and the signature. Comparing them hashes nothing on the P2P actor.
  Two gloas sidecars are when they name one block root. A gloas sidecar names
  that root and its slot side by side, so one block could be named at two
  slots, and a column of it handed to the checks twice. The roots of the
  earlier slots' blocks are kept to tell; a fulu one is a header hash, computed
  only in an answer that goes on into gloas, once a block.
- `DataColumnSidecarsByRange` requests sort their columns and name each once,
  since a peer may answer in the order it was asked. They relied on the custody
  set being computed that way before.
- A `DataColumnSidecarsByRoot` answer had its unrequested sidecars dropped and
  the rest checked, repeats included, so a padded or repeating answer settled
  its request like any other. It is judged as received: more sidecars than
  columns asked for, a column or a block nobody asked for, or a column sent
  twice fails the request, and the lookup asks another peer.
- An `ExecutionPayloadEnvelopesByRoot` answer is held to one envelope per root
  asked, each of a block asked for and none twice, or it spends an attempt of
  the lookup. Unrequested envelopes were dropped before, and a repeated one was
  checked and forwarded again.
- An `ExecutionPayloadEnvelopesByRange` answer was cut to its span and sorted.
  It is held to one envelope per requested slot and to `MAX_REQUEST_PAYLOADS`,
  each at a slot asked for, in strictly ascending slot order. Any other answer
  is settled as an empty one: nothing is forwarded, range sync goes on, and the
  envelopes are asked for by root.
- The wire reader (`req_resp/encoding.rs`) fails the whole response on a chunk
  past a protocol's count ceiling, with nothing it read kept, while an envelope
  response that reaches the byte budget ends there and returns the envelopes
  already decoded.
- `BeaconBlocksByRange` answered a window whose `start_slot + count` is past
  `u64::MAX` with nothing, and `DataColumnSidecarsByRange` never served slot
  `u64::MAX`, since its planner took the slot after the window's last and that
  one has none after it.
  Both serve what they hold up to `u64::MAX`, itself included, as
  `ExecutionPayloadEnvelopesByRange` already did, and lean's `blocks_by_range`
  does too (`NET-002`). `Store::canonical_data_column_sidecars` takes the last
  slot of its window, as the block and envelope planners do. A chain that does
  not schedule gloas, or schedules it at an epoch that starts past `u64::MAX`,
  no longer reads that slot as a gloas one, whose columns are withheld unless
  its payload is on the canonical chain.
- The client's response checks walk neighbouring items without indexing or
  `unreachable!`.
- A range answer that leaves out some of a block's requested columns, or whose
  neighbouring envelopes do not build on one another, is still taken.
  `docs/spec_deviations.md` says why.
- `DA-002`'s summary spoke of two copies of a column within one answer. A
  peer's answer that holds two is refused before the checks now, so it speaks
  of the sidecars handed to the checks together. Its tests and patches are
  unchanged.

Twenty-two tests, forty-one patches; `NET-002` gains one of each.

### Evidence

#### All 27 invariants, at `1b39b5cf`

All results are for the clean commit `1b39b5cfb964e1bbf170cc9e19742fb207d2f9db`,
whose tree is `9f7f8df9e86ac8672341ab472713c731e96e22c8`: any commit with
that tree holds the same files. Its `target/` was warm, from builds against
the same `Cargo.lock`, and so was the planted run's `target-planted/`, from
earlier planted runs against the same `Cargo.lock`.

`./soundness/verify.sh --full` exited 0 in `5085` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 27 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 7 and 6 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 261 passed, by exact name, in 38 groups: 79 of S0 in 23, 108 of S1 in 7, 74 of S2 in 8 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 234 of 234 killed, 57 of S0, 81 of S1, 96 of S2, every test of each invariant run for each patch (baseline: the same 261 tests passed in the disposable worktree first) |

Kills by invariant (Tests: the invariant's registered tests, all of them run
for each of its patches):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `NET-001` | S0 | 2 | 1 | 1 |
| `NET-002` | S0 | 14 | 8 | 8 |
| `NET-003` | S0 | 9 | 8 | 8 |
| `CPU-001` | S0 | 5 | 4 | 4 |
| `STATE-001` | S0 | 15 | 8 | 8 |
| `SYNC-001` | S0 | 10 | 8 | 8 |
| `DA-001` | S0 | 6 | 6 | 6 |
| `DA-002` | S0 | 8 | 6 | 6 |
| `API-001` | S0 | 1 | 1 | 1 |
| `API-002` | S0 | 1 | 1 | 1 |
| `API-003` | S0 | 2 | 1 | 1 |
| `API-004` | S0 | 1 | 1 | 1 |
| `API-005` | S0 | 4 | 3 | 3 |
| `LC-003` | S0 | 1 | 1 | 1 |
| `PEER-001` | S1 | 6 | 6 | 6 |
| `PEER-002` | S1 | 14 | 10 | 10 |
| `PEER-003` | S1 | 28 | 23 | 23 |
| `PEER-004` | S1 | 17 | 12 | 12 |
| `PEER-005` | S1 | 9 | 8 | 8 |
| `PEER-006` | S1 | 9 | 5 | 5 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |
| `API-006` | S2 | 11 | 11 | 11 |
| `API-007` | S2 | 38 | 40 | 40 |
| `NET-004` | S2 | 22 | 41 | 41 |

The rows of the kill matrix for `NET-004`, and for the patch `NET-002` gained
(Ran: tests of the invariant run with the patch applied; Failed: how many of
them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `net-002-lean-range-past-the-last-slot-answered-empty.patch` | NET-002 | KILLED | 14 | 1 | `req_resp::handlers::tests::a_lean_block_range_running_past_the_last_slot_serves_up_to_it` |
| `net-004-block-range-end-wraps.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_block_range_running_past_the_last_slot_serves_up_to_it` |
| `net-004-column-range-ceiling-not-applied.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_is_bounded_by_the_request_ceiling` |
| `net-004-column-range-columns-out-of-order-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_is_bounded_ordered_and_one_block_per_slot` |
| `net-004-column-range-count-not-checked.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_range_answer_is_bounded_ordered_and_one_block_per_slot` |
| `net-004-column-range-end-wraps.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_column_range_running_past_the_last_slot_serves_up_to_it` |
| `net-004-column-range-fulu-root-named-in-gloas-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_has_each_block_at_one_slot` |
| `net-004-column-range-gloas-start-past-the-last-slot-saturates.patch` | NET-004 | KILLED | 22 | 1 | `store::tests::a_column_range_ending_at_the_last_slot_serves_it` |
| `net-004-column-range-header-body-root-not-compared.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::sidecars_of_one_slot_share_their_whole_signed_header` |
| `net-004-column-range-header-signature-not-compared.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::sidecars_of_one_slot_share_their_whole_signed_header` |
| `net-004-column-range-last-slot-read-as-gloas.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_column_range_running_past_the_last_slot_serves_up_to_it` |
| `net-004-column-range-plan-leaves-out-its-last-slot.patch` | NET-004 | KILLED | 22 | 2 | `store::tests::a_column_range_ending_at_the_last_slot_serves_it` |
| `net-004-column-range-refused-answer-checked.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_that_breaks_its_bounds_is_never_checked` |
| `net-004-column-range-repeated-sidecar-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_range_answer_is_bounded_ordered_and_one_block_per_slot` |
| `net-004-column-range-request-repeats-a-column.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_request_names_its_columns_ascending_and_once` |
| `net-004-column-range-request-unsorted.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_request_names_its_columns_ascending_and_once` |
| `net-004-column-range-same-root-across-slots-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_has_each_block_at_one_slot` |
| `net-004-column-range-slots-out-of-order-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_range_answer_is_bounded_ordered_and_one_block_per_slot` |
| `net-004-column-range-two-blocks-in-one-slot-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_range_answer_is_bounded_ordered_and_one_block_per_slot` |
| `net-004-column-range-unrequested-column-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_range_answer_is_held_to_the_slots_and_columns_asked_for` |
| `net-004-column-range-unrequested-slot-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_range_answer_is_held_to_the_slots_and_columns_asked_for` |
| `net-004-column-root-answer-filtered-before-it-is-judged.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_root_answer_padded_with_unrequested_columns_fails_its_request` |
| `net-004-column-root-ceiling-not-applied.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_root_answer_names_each_requested_column_once` |
| `net-004-column-root-count-not-checked.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::handlers::tests::a_root_answer_names_each_requested_column_once` |
| `net-004-column-root-other-block-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_root_answer_padded_with_unrequested_columns_fails_its_request` |
| `net-004-column-root-refused-answer-spares-its-sender.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_root_answer_that_repeats_a_column_fails_its_request` |
| `net-004-column-root-repeated-column-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_root_answer_that_repeats_a_column_fails_its_request` |
| `net-004-column-root-unrequested-column-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::handlers::tests::a_root_answer_padded_with_unrequested_columns_fails_its_request` |
| `net-004-envelope-range-ceiling-not-applied.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_range_answer_is_bounded_and_strictly_ascending` |
| `net-004-envelope-range-count-not-checked.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_range_answer_is_bounded_and_strictly_ascending` |
| `net-004-envelope-range-end-wraps.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelopes::tests::by_range_serves_a_window_running_past_the_last_slot_up_to_it` |
| `net-004-envelope-range-refusal-holds-range-sync.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_refused_range_answer_forwards_nothing_and_releases_range_sync` |
| `net-004-envelope-range-refused-answer-forwarded.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_refused_range_answer_forwards_nothing_and_releases_range_sync` |
| `net-004-envelope-range-repeated-slot-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_range_answer_is_bounded_and_strictly_ascending` |
| `net-004-envelope-range-same-root-across-slots-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_range_answer_names_each_block_at_one_slot` |
| `net-004-envelope-range-slots-out-of-order-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::envelope_client::tests::a_range_answer_is_bounded_and_strictly_ascending` |
| `net-004-envelope-range-sorted-before-it-is-judged.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_refused_range_answer_forwards_nothing_and_releases_range_sync` |
| `net-004-envelope-range-unrequested-slot-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::envelope_client::tests::a_range_answer_is_held_to_the_slots_asked_for` |
| `net-004-envelope-root-answer-filtered-before-it-is-judged.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_by_root_answer_with_more_than_was_asked_is_refused` |
| `net-004-envelope-root-count-not-checked.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_by_root_answer_names_each_requested_block_once` |
| `net-004-envelope-root-repeated-block-taken.patch` | NET-004 | KILLED | 22 | 1 | `req_resp::envelope_client::tests::a_by_root_answer_names_each_requested_block_once` |
| `net-004-envelope-root-unrequested-block-taken.patch` | NET-004 | KILLED | 22 | 2 | `req_resp::envelope_client::tests::a_by_root_answer_names_each_requested_block_once` |

The changed crates' own tests, the planted bugs nearest the change and the
format and lint checks at `1b39b5cf`, each exit 0:

- `cargo test --locked --profile release-fast -p ethlambda-p2p --lib`:
  973 passed, 0 failed, 1 ignored.
- `cargo test --locked --profile release-fast -p ethlambda-storage --lib`:
  384 passed, 0 failed, 2 ignored.
- `./soundness/planted/run.sh` on `NET-004`'s patches: 41 of 41 killed; on
  `NET-002`'s and `NET-003`'s: 16 of 16.
- `cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast
  --test corpus_replay`: 10 passed, 0 failed.
- `cargo fmt --all -- --check`, `./soundness/verify.sh --structural`, and
  `cargo clippy --locked -p ethlambda-p2p -p ethlambda-storage --all-targets
  -- -D warnings`.

## S2 — Beacon validator and Gloas API conformance

`API-007` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- `POST /eth/v1/validator/duties/attester/{epoch}` and `.../duties/ptc/{epoch}`
  answered an index the head state's registry does not hold with no duty.
  Both answer it with a JSON `400` (`unknown validator index`), as sync duties
  and liveness already did; the PTC route judges it before a pre-gloas epoch
  is answered empty.
- The validator routes that answer a JSON body (proposer, attester, sync and
  PTC duties, liveness and the two selection routes) answer an `Accept` that
  refuses JSON with a `406`. Committee subscriptions and
  `prepare_beacon_proposer` answer a `200` with no body, and serve any
  `Accept`. `GET /eth/v1/validator/attestation_data` answers the SSZ
  `AttestationData` on `Accept: application/octet-stream`, tagged
  `Eth-Consensus-Version` with the slot's fork, and a `406` only for an
  `Accept` refusing both.
- The JSON `POST`s among them check `Content-Type` on the headers before the
  body is read: another type is a JSON `415` however long the body, never the
  `413` that reading it answers first. A malformed body, or one of the wrong
  shape, is a JSON `400`, never a bare-text `415` or `422`.
- Those bodies, and a JSON body of
  `POST /eth/v1/beacon/pool/payload_attestations` or
  `POST /eth/v1/validator/proposer_preferences`, are read as UTF-8 text before
  they are parsed. `serde_json` reading bytes skips a member the request does
  not define without checking that it is UTF-8, so a committee subscription,
  a proposer preparation, a payload attestation or signed proposer
  preferences beside such a member was joined, recorded, pooled or cached and
  published, and answered `200`. Each is a JSON `400` that does not quote the
  bytes and changes nothing. The index lists of the duty and liveness routes
  hold strings only, which `serde_json` checks, so they already refused such
  a body; they read through the same path.
- Committee subscription and proposer preparation entries are read from JSON
  objects only (an entry written as an array of its members, or naming one
  twice, is a `400`), and every number in them as a quoted unsigned decimal,
  so `"+0"` and `" 1 "` are refused, as a signed path epoch or body index is.
- `attestation_data`, `payload_attestation_data`, the payload attestation
  pool listing, `states/{state_id}/ptc` and the proposer preferences listing
  read their query through `query_u64` and `query_scalar`: a missing
  required `slot`, or a value named twice, empty, padded or signed (`%2B1`,
  a `+` once decoded), is a JSON `400`. They read it with Rust's `u64` parser
  before, which takes a leading `+`.
- `POST /eth/v1/validator/beacon_committee_subscriptions` recorded the
  known validators of a request and joined the subnet of every aggregator's
  entry, an unknown validator's included. An index the head state's registry
  does not hold is a JSON `400` for the whole request, judged before anything
  is recorded or joined; `prepare_beacon_proposer` still skips one, as its
  specification requires.
- Both media checks are route layers of each method's own handler, never a
  layer over the whole method router: such a layer also wraps the router's
  answer to a method it does not serve, and would turn a `GET` of a `POST`
  route under `Accept: text/plain` into a `406`. A method a route does not
  serve stays a `405`, whatever `Accept` and `Content-Type` say.
- An `Accept` media range's `q` was read as an `f32`: one that did not parse
  (`q=abc`) fell back to weight `1` (or to a later `q` that did), one out of
  range (`q=2`) was clamped into it, and a signed one (`q=+0.5`) was read as
  if unsigned. A weight is read as RFC 9110 writes a `qvalue`; one written any
  other way weighs its range `0`, a refusal of the types it names.
- `Accept` was split at every `,` and `;`, so a type written inside a quoted
  value was read as a range. Ranges and their parameters are split only
  outside a quoted string (RFC 9110, 5.6.4, a backslash escaping the
  character after it inside one), so the malformed weight's `0` does not
  turn a quoted parameter value holding `;q=` into a spurious `406`:
  `application/json;profile="a;q=x", */*;q=0.5` still accepts JSON. A range
  whose quoted string is left open, which takes in the rest of the header,
  weighs `0`.
- A request naming `Content-Type` on more than one field line was judged by
  its first line alone. It is a `415` on every route choosing JSON or SSZ by
  `Content-Type` and on every JSON `POST` of the validator routes.
- A JSON body of the payload attestation or proposer preferences submission
  was read through the containers' derived `Deserialize`, which takes an
  entry, its `data` or its `message` as an array of its members, a number
  with a sign or padding, and a root, signature or fee recipient without its
  `0x`. Both are read through strict JSON forms of their entries: objects
  only, quoted unsigned decimals, and `0x` and the exact number of hex digits
  for every root, signature and fee recipient, as `prepare_beacon_proposer`'s
  fee recipient is. Every object these routes read as one refuses a member
  named twice, whether it defines the member or not; before, a repeated
  member it does not define was skipped.
- `POST /eth/v1/beacon/pool/payload_attestations` took any number of
  messages. More than `PTC_SIZE`, the SSZ list's bound, is a `400` in either
  encoding, before the pool or the ledger is read.
- `POST /eth/v1/validator/proposer_preferences` took a request without
  `Eth-Consensus-Version`, which its specification requires; that is a
  `400`. Preferences whose publish the network actor did not take stayed in
  the market, so the same preferences sent again were answered `200` and
  never published. They are taken back out (only if the market still holds
  that very message, so preferences gossip recorded under the same slot and
  dependent root first stay), and the retry is published.
- Preferences are recorded in the market before their publish is handed to
  the network actor, which reads them there. A request for the identical
  preferences arriving during that handoff found them held and answered
  `200`, even when the handoff then failed and they were never published.
  Requests submitting preferences under one `(proposal_slot,
  dependent_root)` take turns at recording and handing them over, and a
  request checks whether an entry is already held only once another's turn
  at its key has published it or taken it back (a failed handoff, or a
  panic), waiting at most two seconds before that entry fails with a
  message to retry.
  Validation runs outside the turns. The router the node serves carries the
  turn table, which the route requires.
- `POST /eth/v1/beacon/pool/payload_attestations` and
  `POST /eth/v1/validator/proposer_preferences` read their body before they
  judged a header, so a body past the 2 MiB limit was a `413` whatever its
  `Content-Type` or `Eth-Consensus-Version` said. A layer of each `POST`
  judges `Eth-Consensus-Version` (a JSON `400`) and then `Content-Type` (a
  JSON `415`) before any of the body is read; the `GET` on the pool path is
  served as before and another method is a `405`.
- The payload attestation pool's lock, poisoned by a panic elsewhere, was
  `expect`ed, so every later vote submission and pool listing panicked. It is
  taken over: the pool's changes leave it sound wherever they are cut short.
- Every test router of the four route modules carries its own
  `RpcAdmission`, so no test shares the process-wide fallback gates with
  another one running beside it.

Thirty-eight tests, forty patches.

### Evidence

#### All 26 invariants, at `cbd4ce53`

All results are for the clean commit `cbd4ce53f1e3d7d07dc4266966e8d749543f1b52`,
whose tree is `da97ab1cb32889eda107b694ba514692b08aba86`: any commit with
that tree holds the same files. Its `target/` was warm, from builds against
the same `Cargo.lock`, and so was the planted run's `target-planted/`, from
earlier planted runs against the same `Cargo.lock`.

`./soundness/verify.sh --full` exited 0 in `4232` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 26 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 7 and 5 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 238 passed, by exact name, in 36 groups: 78 of S0 in 23, 108 of S1 in 7, 52 of S2 in 6 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 192 of 192 killed, 56 of S0, 81 of S1, 55 of S2, every test of each invariant run for each patch (baseline: the same 238 tests passed in the disposable worktree first) |

Kills by invariant (Tests: the invariant's registered tests, all of them run
for each of its patches):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `NET-001` | S0 | 2 | 1 | 1 |
| `NET-002` | S0 | 13 | 7 | 7 |
| `NET-003` | S0 | 9 | 8 | 8 |
| `CPU-001` | S0 | 5 | 4 | 4 |
| `STATE-001` | S0 | 15 | 8 | 8 |
| `SYNC-001` | S0 | 10 | 8 | 8 |
| `DA-001` | S0 | 6 | 6 | 6 |
| `DA-002` | S0 | 8 | 6 | 6 |
| `API-001` | S0 | 1 | 1 | 1 |
| `API-002` | S0 | 1 | 1 | 1 |
| `API-003` | S0 | 2 | 1 | 1 |
| `API-004` | S0 | 1 | 1 | 1 |
| `API-005` | S0 | 4 | 3 | 3 |
| `LC-003` | S0 | 1 | 1 | 1 |
| `PEER-001` | S1 | 6 | 6 | 6 |
| `PEER-002` | S1 | 14 | 10 | 10 |
| `PEER-003` | S1 | 28 | 23 | 23 |
| `PEER-004` | S1 | 17 | 12 | 12 |
| `PEER-005` | S1 | 9 | 8 | 8 |
| `PEER-006` | S1 | 9 | 5 | 5 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |
| `API-006` | S2 | 11 | 11 | 11 |
| `API-007` | S2 | 38 | 40 | 40 |

The `API-007` rows of the kill matrix (Ran: tests of the invariant run with
the patch applied; Failed: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `api-007-accept-malformed-weight-accepts.patch` | API-007 | KILLED | 38 | 2 | `shared::content::tests::a_malformed_weight_refuses_its_range` |
| `api-007-accept-open-quote-weighs-one.patch` | API-007 | KILLED | 38 | 1 | `shared::content::tests::delimiters_inside_a_quoted_string_split_nothing` |
| `api-007-accept-splits-inside-quoted-strings.patch` | API-007 | KILLED | 38 | 1 | `shared::content::tests::delimiters_inside_a_quoted_string_split_nothing` |
| `api-007-attestation-data-query-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::the_attestation_data_query_is_strict` |
| `api-007-attestation-data-skips-ssz.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::attestation_data_is_served_as_ssz_when_asked` |
| `api-007-attester-duties-ignores-unknown-index.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::an_unknown_validator_index_is_a_400` |
| `api-007-beacon-router-without-turn-table.patch` | API-007 | KILLED | 38 | 1 | `beacon::proposer_preferences::tests::the_beacon_api_router_carries_the_turn_table` |
| `api-007-body-encoding-reads-first-content-type.patch` | API-007 | KILLED | 38 | 3 | `beacon::ptc::tests::a_content_type_named_twice_is_a_415_and_pools_nothing` |
| `api-007-fee-recipient-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::a_repeated_member_or_a_loose_fee_recipient_changes_nothing` |
| `api-007-gloas-preferences-message-accepts-array.patch` | API-007 | KILLED | 38 | 1 | `beacon::proposer_preferences::tests::preferences_are_read_from_strict_json_only` |
| `api-007-gloas-ptc-query-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::gloas_states::tests::a_ptc_slot_is_one_unsigned_decimal` |
| `api-007-gloas-vote-data-accepts-array.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::a_vote_is_read_from_strict_json_only` |
| `api-007-gloas-vote-number-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::a_vote_is_read_from_strict_json_only` |
| `api-007-json-content-type-reads-first-line.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::a_content_type_named_twice_is_a_415` |
| `api-007-json-object-skips-repeated-unknown-member.patch` | API-007 | KILLED | 38 | 3 | `beacon::validator::tests::a_repeated_member_or_a_loose_fee_recipient_changes_nothing` |
| `api-007-payload-attestation-data-query-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::the_data_slot_is_one_unsigned_decimal` |
| `api-007-preferences-removed-whatever-is-held.patch` | API-007 | KILLED | 38 | 1 | `beacon::builder_market::tests::preferences_are_removed_only_when_the_same_message_is_held` |
| `api-007-proposer-preferences-body-skips-utf8-check.patch` | API-007 | KILLED | 38 | 2 | `beacon::proposer_preferences::tests::a_body_that_is_not_utf8_is_refused_before_any_entry_is_judged` |
| `api-007-proposer-preferences-failed-publish-cached.patch` | API-007 | KILLED | 38 | 4 | `beacon::proposer_preferences::tests::a_failed_publish_is_not_cached_and_the_retry_goes_out` |
| `api-007-proposer-preferences-headers-read-after-body.patch` | API-007 | KILLED | 38 | 2 | `beacon::proposer_preferences::tests::the_headers_are_judged_before_an_oversized_body` |
| `api-007-proposer-preferences-query-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::proposer_preferences::tests::each_filter_is_named_once_and_slot_is_unsigned` |
| `api-007-proposer-preferences-refusal-skips-turn-timeout.patch` | API-007 | KILLED | 38 | 1 | `beacon::proposer_preferences::tests::a_refused_entry_whose_key_a_turn_holds_past_the_wait_is_told_to_retry` |
| `api-007-proposer-preferences-turn-does-not-wait.patch` | API-007 | KILLED | 38 | 2 | `beacon::proposer_preferences::tests::a_request_racing_a_failing_publish_of_the_same_preferences_fails_too` |
| `api-007-proposer-preferences-version-optional.patch` | API-007 | KILLED | 38 | 2 | `beacon::proposer_preferences::tests::the_consensus_version_is_required` |
| `api-007-ptc-duties-ignores-unknown-index.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::an_unknown_validator_index_is_a_400_whatever_the_epoch` |
| `api-007-ptc-pool-body-skips-utf8-check.patch` | API-007 | KILLED | 38 | 2 | `beacon::ptc::tests::a_vote_body_that_is_not_utf8_is_refused_and_pools_nothing` |
| `api-007-ptc-pool-headers-read-after-body.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::the_vote_headers_are_judged_before_an_oversized_body` |
| `api-007-ptc-pool-lock-panics-when-poisoned.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::a_poisoned_pool_lock_is_taken_over` |
| `api-007-ptc-pool-query-not-strict.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::the_pool_slot_filter_is_one_unsigned_decimal` |
| `api-007-ptc-pool-unbounded.patch` | API-007 | KILLED | 38 | 1 | `beacon::ptc::tests::more_votes_than_ptc_size_are_refused_whole` |
| `api-007-selection-accept-not-checked.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::an_accept_refusing_json_is_a_406` |
| `api-007-strict-hex-takes-unprefixed.patch` | API-007 | KILLED | 38 | 3 | `beacon::validator::tests::a_repeated_member_or_a_loose_fee_recipient_changes_nothing` |
| `api-007-subscription-unknown-index-not-refused.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::an_unknown_subscription_index_refuses_the_whole_request` |
| `api-007-validator-accept-not-checked.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::an_accept_refusing_json_is_a_406` |
| `api-007-validator-body-skips-utf8-check.patch` | API-007 | KILLED | 38 | 3 | `beacon::validator::tests::an_entry_body_that_is_not_utf8_is_refused_and_changes_nothing` |
| `api-007-validator-content-type-not-checked.patch` | API-007 | KILLED | 38 | 2 | `beacon::validator::tests::a_body_that_is_not_json_is_a_415` |
| `api-007-validator-entry-accepts-array.patch` | API-007 | KILLED | 38 | 4 | `beacon::validator::tests::subscription_and_preparation_entries_are_objects_of_unsigned_decimals` |
| `api-007-validator-entry-number-not-strict.patch` | API-007 | KILLED | 38 | 3 | `beacon::validator::tests::subscription_and_preparation_entries_are_objects_of_unsigned_decimals` |
| `api-007-validator-json-answer-wraps-405.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::a_method_a_route_does_not_serve_is_a_405_whatever_the_media_types` |
| `api-007-validator-no-body-route-checks-accept.patch` | API-007 | KILLED | 38 | 1 | `beacon::validator::tests::a_route_answering_no_body_ignores_accept` |

The changed crates' own tests and the format and lint checks at `cbd4ce53`,
each exit 0:

- `cargo test --locked --profile release-fast -p ethlambda-rpc --lib`:
  1,034 passed, 0 failed, 4 ignored.
- `cargo test --locked --profile release-fast -p ethlambda-state-transition --lib`:
  870 passed, 0 failed, 19 ignored.
- `cargo fmt --all -- --check`, `./soundness/verify.sh --structural`, and
  `cargo clippy --locked -p ethlambda-rpc -p ethlambda-state-transition
  --all-targets -- -D warnings`.

## S2 — Keymanager key request validation

`API-006` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- `POST` and `DELETE /eth/v1/remotekeys` check every pubkey against the
  Keymanager API's `^0x[a-fA-F0-9]{96}$` before the definitions lock is
  taken, and refuse the whole request with a JSON `400` when one does not
  match, the store and the definitions file left as they were. A delete
  naming a held remote key and a malformed one used to delete the held key
  and answer `200`; an import imported its well-formed keys and answered each
  malformed one with an error status. The tests send each malformed request
  twice, the second time while they hold the definitions lock, so a check
  made after the lock is taken fails them within half a second.
- `ImportRequest`, `ImportRemoteKey` and the delete body are read only from
  JSON objects, members they do not define ignored. Both delete routes read
  `keystores::DeletePubkeysRequest`, also exported as
  `DeleteKeystoresRequest` and as `DeleteRequest`, the name the parser fuzz
  targets read a delete body by.
- A `url` that is present must be a string: `null`, a number, an array or an
  object is refused, where `null` used to fall back to `--web3signer-url`. An
  omitted `url` still uses it.
- `POST` and `DELETE` on `/eth/v1/keystores` and `/eth/v1/remotekeys` read
  their body through `keystores::Utf8Json`, which refuses a body that is not
  UTF-8 with a JSON `400`. `axum::Json` parses the bytes, and `serde_json`
  skips a member the request does not define without checking its bytes, so
  a request with valid keys and such a member used to import or delete them.
  Any other body is answered as `axum::Json` answers it: a missing or
  non-JSON `Content-Type` and a body past the limit are still a JSON `400`.
- `POST /eth/v1/validator/{pubkey}/feerecipient`, `/graffiti` and
  `/gas_limit` read their body through `keystores::Utf8Json` too: each used
  to set its value from a request whose ignored member was not UTF-8.
  `/builder_config` reads its body as a `serde_json::Value`, which checks
  every string it reads, so it already refused such a body with a JSON `400`;
  it reads through `Utf8Json` as well, so every keymanager route with a JSON
  body reads it the same way and answers such a body with the same message.

Eleven tests, eleven patches.

### Evidence

#### All 25 invariants, at `8b71cb90`

All results are for the clean commit `8b71cb90a73f8791607873fb4d45484c125ee8f0`,
whose tree is `4df3638a994f8cb5349bac854e1e74ff6bb948aa`: any commit with
that tree holds the same files. Its `target/` was warm, from builds against
the same `Cargo.lock`, and so was the planted run's `target-planted/`, from a
run of `API-006`'s eleven patches at the same commit.

`./soundness/verify.sh --full` exited 0 in `3171` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 25 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 7 and 4 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 200 passed, by exact name, in 34 groups: 78 of S0 in 23, 108 of S1 in 7, 14 of S2 in 4 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 152 of 152 killed, 56 of S0, 81 of S1 and 15 of S2, every test of each invariant run for each patch (baseline: the same 200 tests passed in the disposable worktree first) |

Kills by invariant (Tests: the invariant's registered tests, all of them run
for each of its patches):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `NET-001` | S0 | 2 | 1 | 1 |
| `NET-002` | S0 | 13 | 7 | 7 |
| `NET-003` | S0 | 9 | 8 | 8 |
| `CPU-001` | S0 | 5 | 4 | 4 |
| `STATE-001` | S0 | 15 | 8 | 8 |
| `SYNC-001` | S0 | 10 | 8 | 8 |
| `DA-001` | S0 | 6 | 6 | 6 |
| `DA-002` | S0 | 8 | 6 | 6 |
| `API-001` | S0 | 1 | 1 | 1 |
| `API-002` | S0 | 1 | 1 | 1 |
| `API-003` | S0 | 2 | 1 | 1 |
| `API-004` | S0 | 1 | 1 | 1 |
| `API-005` | S0 | 4 | 3 | 3 |
| `LC-003` | S0 | 1 | 1 | 1 |
| `PEER-001` | S1 | 6 | 6 | 6 |
| `PEER-002` | S1 | 14 | 10 | 10 |
| `PEER-003` | S1 | 28 | 23 | 23 |
| `PEER-004` | S1 | 17 | 12 | 12 |
| `PEER-005` | S1 | 9 | 8 | 8 |
| `PEER-006` | S1 | 9 | 5 | 5 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |
| `API-006` | S2 | 11 | 11 | 11 |

The `API-006` rows of the kill matrix (Ran: tests of the invariant run with
the patch applied; Failed: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `api-006-delete-body-accepts-array.patch` | API-006 | KILLED | 11 | 3 | `http_api::keystores::tests::every_name_of_the_delete_body_reads_only_an_object` |
| `api-006-json-skips-utf8-check.patch` | API-006 | KILLED | 11 | 4 | `http_api::remotekeys::tests::a_body_that_is_not_utf8_is_refused_whole` |
| `api-006-keystores-delete-skips-utf8-check.patch` | API-006 | KILLED | 11 | 1 | `http_api::keystores::tests::a_body_that_is_not_utf8_is_a_bad_request_that_changes_nothing` |
| `api-006-proposer-skips-utf8-check.patch` | API-006 | KILLED | 11 | 1 | `http_api::proposer::tests::a_body_that_is_not_utf8_is_refused_without_changing_settings` |
| `api-006-remotekeys-body-accepts-array.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::a_body_that_is_not_an_object_is_refused` |
| `api-006-remotekeys-delete-checks-after-lock.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::a_delete_naming_a_malformed_pubkey_is_refused_whole` |
| `api-006-remotekeys-delete-skips-precheck.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::a_delete_naming_a_malformed_pubkey_is_refused_whole` |
| `api-006-remotekeys-delete-skips-utf8-check.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::a_body_that_is_not_utf8_is_refused_whole` |
| `api-006-remotekeys-import-checks-after-lock.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::an_import_naming_a_malformed_pubkey_is_refused_whole` |
| `api-006-remotekeys-import-skips-precheck.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::an_import_naming_a_malformed_pubkey_is_refused_whole` |
| `api-006-remotekeys-url-null-falls-back.patch` | API-006 | KILLED | 11 | 1 | `http_api::remotekeys::tests::a_url_that_is_present_must_be_a_string` |

The changed crate's own tests and the format check at `8b71cb90`, each exit 0:

- `cargo test --locked --profile release-fast -p ethlambda-validator`:
  1,124 passed, 0 failed, 2 ignored, all of them lib tests; the doc tests
  ran none. The crate's `interchange_vectors` target is `test = false`, so it
  is not run here.
- `cargo fmt --all -- --check`.

## S0 — PTC duties lookahead and shared checkpoint advances

`API-005` joins S0, and `STATE-001` now covers the Beacon API's duty and
attestation data advances and the chain actor's epoch precompute. Both rows
are in the `S0 invariants` table under "Foundation, S0 network and Beacon API
bounds, S2 light client and rewards", and their limits under its "Remaining
limitations".

- `STATE-001`: `Store::advance_checkpoint_state_shared` shares the gossip
  checks' map of advancements, so an advancement of one `(epoch, root)` is
  joined by every caller, gossip or not, whoever started it. Gossip's cap is
  unchanged (`MAX_CHECKPOINT_ADVANCES`, 4); the shared callers are never
  refused for it, and an advancement they start counts under it while it
  runs. The epoch precompute worker hashes a state it joined, as it hashes
  one it advanced, and reports to the chain actor however it ends: one that
  panics reports a failure, which frees the actor's one worker slot for the
  next epoch. Five new tests, four new patches.
- `API-005`: PTC duties past the head state's window advance to
  `max(epoch - MIN_SEED_LOOKAHEAD, gloas_fork_epoch)` rather than to `epoch`,
  and both PTC handlers that did blocking work outside `RpcAdmission` now run
  under it, the duties' request body parsed under the duty gate too. Four
  tests, three patches.

### Evidence

#### All 24 invariants, at `0d0af9cc`

All results are for the clean commit `0d0af9cc14b22b79a9dc22e7c3c400da52799f57`.
Its `target/` was warm, from builds against the same `Cargo.lock`; the
planted run's `target-planted/` started empty.

`./soundness/verify.sh --full` exited 0 in `2941` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 24 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 7 and 3 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 189 passed, by exact name, in 33 groups: 78 of S0 in 23, 108 of S1 in 7, 3 of S2 in 3 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 141 of 141 killed, 56 of S0, 81 of S1 and 4 of S2, every test of each invariant run for each patch (baseline: the same 189 tests passed in the disposable worktree first) |

Kills by invariant (Tests: the invariant's registered tests, all of them run
for each of its patches):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `NET-001` | S0 | 2 | 1 | 1 |
| `NET-002` | S0 | 13 | 7 | 7 |
| `NET-003` | S0 | 9 | 8 | 8 |
| `CPU-001` | S0 | 5 | 4 | 4 |
| `STATE-001` | S0 | 15 | 8 | 8 |
| `SYNC-001` | S0 | 10 | 8 | 8 |
| `DA-001` | S0 | 6 | 6 | 6 |
| `DA-002` | S0 | 8 | 6 | 6 |
| `API-001` | S0 | 1 | 1 | 1 |
| `API-002` | S0 | 1 | 1 | 1 |
| `API-003` | S0 | 2 | 1 | 1 |
| `API-004` | S0 | 1 | 1 | 1 |
| `API-005` | S0 | 4 | 3 | 3 |
| `LC-003` | S0 | 1 | 1 | 1 |
| `PEER-001` | S1 | 6 | 6 | 6 |
| `PEER-002` | S1 | 14 | 10 | 10 |
| `PEER-003` | S1 | 28 | 23 | 23 |
| `PEER-004` | S1 | 17 | 12 | 12 |
| `PEER-005` | S1 | 9 | 8 | 8 |
| `PEER-006` | S1 | 9 | 5 | 5 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |

The `STATE-001` and `API-005` rows of the kill matrix (Ran: tests of the
invariant run with the patch applied; Failed: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `api-005-ptc-advances-to-requested-epoch.patch` | API-005 | KILLED | 4 | 2 | `beacon::ptc::tests::next_epoch_duties_advance_only_to_the_lookahead_boundary` |
| `api-005-ptc-bypasses-duty-gate.patch` | API-005 | KILLED | 4 | 1 | `beacon::ptc::tests::ptc_duties_are_admitted_through_the_duty_gate` |
| `api-005-ptc-pool-bypasses-admission.patch` | API-005 | KILLED | 4 | 1 | `beacon::ptc::tests::the_pool_listing_is_admitted_through_the_medium_response_gate` |
| `state-001-column-proposer-advanced-outside-the-single-flight.patch` | STATE-001 | KILLED | 15 | 3 | `beacon::gossip::column::tests::past_the_lookahead_the_parent_is_advanced_through_the_stores_single_flight` |
| `state-001-each-caller-advances-alone.patch` | STATE-001 | KILLED | 15 | 3 | `store::tests::a_checkpoint_state_is_advanced_once_however_many_ask` |
| `state-001-gossip-advances-outside-the-single-flight.patch` | STATE-001 | KILLED | 15 | 1 | `beacon::gossip::proposer_preferences::tests::checkpoint_states_advance_through_the_stores_single_flight` |
| `state-001-panicked-advance-released-by-its-first-caller.patch` | STATE-001 | KILLED | 15 | 1 | `store::tests::a_leaders_panic_keeps_the_single_flight_and_the_cap_for_its_waiters` |
| `state-001-panicked-precompute-never-reports.patch` | STATE-001 | KILLED | 15 | 1 | `epoch_precompute::tests::a_panicking_precompute_worker_still_reports_and_frees_the_next_epoch` |
| `state-001-precompute-advances-outside-the-single-flight.patch` | STATE-001 | KILLED | 15 | 1 | `epoch_precompute::tests::the_precompute_advances_through_the_stores_single_flight` |
| `state-001-rpc-advances-outside-the-single-flight.patch` | STATE-001 | KILLED | 15 | 1 | `beacon::validator::tests::a_duty_state_advance_joins_the_stores_single_flight` |
| `state-001-shared-advance-refused-at-the-gossip-cap.patch` | STATE-001 | KILLED | 15 | 1 | `store::tests::a_shared_checkpoint_advance_is_not_refused_when_gossip_fills_the_cap` |

The Makefile's two test halves at `0d0af9cc`:

- `make test-consensus`: exit 0 in `48` s; 1,897 passed, 0 failed, 89
  ignored, over 20 test binaries (doc tests included).
- `make test-node`: exit 0 in `230` s; 3,703 passed, 0 failed, 13 ignored,
  over 27 test binaries (doc tests included).

The changed crates' own tests and lints at `0d0af9cc`, each exit 0:

- `cargo test --locked --profile release-fast -p <crate> --lib`:
  `ethlambda-storage` 372 passed (2 ignored), `ethlambda-state-transition`
  844 (19 ignored), `ethlambda-blockchain` 536 (46 ignored), `ethlambda-rpc`
  939 (4 ignored), 0 failed.
- `cargo clippy --locked --workspace --all-targets -- -D warnings` and
  `cargo fmt --all -- --check`.

## S1 — peer lifecycle, connection admission and custody fairness

### Registry

- `ethlib_refs` (optional) names the definitions and theorems in EthLib, a Lean
  model of the protocol, that state what an invariant rests on. The drift guard
  checks each is shaped `<path>.lean#<symbol>` and named once; no EthLib
  checkout is needed, so whether the symbol exists is not checked.
- `soundness-registry check-changelog` takes every milestone to check and fails
  when one with enforced invariants is not among them. `verify.sh` gives it S0,
  S1 and S2.

### S1 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `PEER-001` | Shared | The beacon swarm limited dials in flight and established connections but not inbound ones still in their handshake, so a host that opened connections and finished none held sockets and key exchanges without limit. The lean swarm ran `unlimited_connections()`: no limit of any kind. | Both swarms bound every state a connection is in. Inbound handshakes: 64 on beacon, 32 on lean. Dials in flight: 200 and 64. Two connections a peer. Beacon's established limits are unchanged; lean's follow `--discovery.target-peers` up to 512, 90% of it inbound at most, rounded down (180 of 200, none of 1), outbound bounded by the total alone, so a static bootnode list longer than the reserve is still dialed whole. Discovery's lookups and the dial loop measure a lean table against that total, so a target past 512 is met at 512. A target of 0 holds nobody. Checked on the swarm each chain builds at targets 0, 7 and 200; over a loopback connection, that a refused peer leaves no gossipsub peer, no request-handler connection and no held handshake; and on the whole behaviour, that one refused for its prefix leaves none either. |
| `PEER-002` | Beacon | A `Status` naming a digest this node did not hold was logged and counted, and the peer stayed connected. The check was against the digests this node holds, which its own timer moves, so a peer that had not upgraded passed for two epochs after a boundary. `goodbye/1` was registered inbound only. | `judge_status_digest` judges every `Status` by the schedule at the wall clock, across regular and blob-parameter forks. Another digest withdraws the peer's head claim and coverage, counts one `lean_beacon_status_digest_mismatch_total`, sends one `Goodbye` with reason 2, and closes every connection when that stream ends or after 500 ms, checked every 250 ms. The digest a boundary less than 500 ms ago retired is neither accepted nor closed but asked for again. A peer on its way out is not taken back by a later `Status`, and is asked for no columns. `goodbye/1` is `Full` on beacon and unregistered on lean, and a peer's own `Goodbye` is answered with its reason as the one `uint64` chunk the specification has, where the stream used to be closed with nothing on it. This node's own `Status` names the wall clock's digest, whatever digest its topics are on. A record that differs in `next_fork_version`, `next_fork_epoch` or `nfd` on the same digest is admitted and the peer asked for its `Status` at the earlier boundary, a bootnode by the ENR it was configured with, with discovery on or off; crossing a boundary asks everyone 4 s later, and a peer that owes one from before it has 25 s to give it. |
| `PEER-003` | Shared | The swarm's idle timeout was `u64::MAX` seconds and nothing else timed a peer out, so one that connected and said nothing kept its slot for good. Beacon sent no `Ping`. | 25 s from a peer's first connection for a `Status` this node accepts, in whichever direction, the `status/1` retry included. One that arrives later is turned away, whether or not the close has begun. A probe round comes 45, 60 and 75 s after the last answer, whatever became of the one before and on lean beside a refresh still out, and a close comes at 90 s, so a close for silence follows three probe rounds. A first `Status` lost with one transport while another stays is asked for again at once. Only a success answer, over a connection the peer still holds, restarts the wait. A close stands once it has begun, since its disconnect goes to the swarm at that moment: neither an answer nor a `Status` takes it back, and nothing said during it counts. A `Status`, an answer or a failure from before a reconnect touches nothing of the peer that came back, a disconnect names the connections it is for, and a probe, a `Status` request or a `Goodbye` goes out only while one of the connections it was meant for is still open, so none queued behind a reconnect reaches the peer that came back. `lean_peers_closed_total` counts each close once, when it begins, and a peer closed for silence that then shows it is on another network is told why and counted once. Time the process was suspended closes nobody unasked. A lean `Status` is refused when the finality it names is past its own head, at its head's slot under another root, or at a slot this node finalized with another block, when it finalizes the zero root anywhere but slot 0, when its head is the zero root at any slot, or when its head at slot 0 is not this chain's genesis block. The idle timeout is 120 s. |
| `PEER-004` | Shared | `DialError::Denied` was mapped to `DialOutcome::Unreachable` and produces no swarm event. A discovered candidate it hit was dropped, with its slot in discovery's cycle spent. A bootnode it hit, at startup or on redial, was never dialed again, since the redial timer is set from events. All dials shared one budget, and outbound peers were counted by the direction each first connected in, so the loop could chase slots that were taken. | The budget is partitioned (160 ordinary, 24 targeted, 16 bootnode on beacon; 48, 8, 8 on lean), each dial charged by connection id until its own terminal event. A refusal is `DialOutcome::Denied` with its cause, counted in `lean_dials_denied_total{class,cause}` under the class the dial was submitted in, a bootnode the crawl dialed included; one made only once the connection is up, which the swarm reports as a failed dial, is recognized by its `DialError::Denied` and handled the same way, its class looked up by the dial's connection id, so the refusal of an earlier dial handled after the peer was dialed again is counted as its own and leaves the later dial its class. A candidate is held and tried again after 1 s, doubling, six times at most; a bootnode without end, at most 12 s apart, with discovery on or off. Bootnodes are dialed by the actor rather than as the swarm is built. Outbound slots are counted on open connections, nothing is dialed when none is free, and starts are 20 ms apart at least, bootnodes' included and measured from the last dial that did start, so two timers firing late do not dial together. |
| `PEER-005` | Shared | Nothing tied connections to the host behind them, so one host, or one IPv6 /64 with as many addresses as it liked, could fill the peer table. Beacon's gossipsub scoring penalized loopback like any other address. | Per IPv4 address and per IPv6 /64, over both transports: 4 inbound handshakes, 2 dials, 8 peers, 8 inbound, 4 outbound and 12 connections. IPv4-mapped addresses count as IPv4. Each connection owns its places by id and gives them back on failure, on a later behaviour's refusal, on close and when it moves; a move onto a full prefix closes the connection, and a prefix holding nothing is forgotten. On a configured bootnode's address one of the 2 dials is kept for the bootnode, since anyone can publish records naming that address; the bootnode's own dial takes that place and leaves the other to anyone, whichever goes first. Loopback is exempt here and, as `127.0.0.1`, `::ffff:127.0.0.1` and `::1`, whitelisted in beacon's IP colocation penalty. |
| `PEER-006` | Beacon | The subnet hunt and the ranking counted a peer on every subnet its `attnets` named, in its record or its `MetaData`, whether or not it had joined any, so three peers claiming every subnet ended the search. | Coverage is the topics gossipsub reports each peer joining and leaving, kept per peer and digest, and counted only for peers whose last accepted `Status` is on the digest asked about, which is the wall clock's and not the one this node's topics are on. Attestation, sync committee and column subnets are kept apart, a topic name is accepted only in its one spelling, for a subnet that exists, under a scheduled digest, and a switch counts what was joined under the new digest ahead of it. The target stays 3. Lean has only records to go by and is unchanged. |
| `PEER-007` | Beacon | Every start of `ethlambda beacon` served `MetaData` `seq_number` 0, below the number Prysm peers held from before the restart, and Prysm disconnects a node after five such pings (one Prysm node did so about 650 times in 3 hours on a devnet). The first fix recorded the number, but read an unreadable or corrupt record as nothing recorded, served 0 and wrote it over the record, so every later start began low too. | The number is recorded in the `Metadata` row `p2p_metadata_seq_number`. A start serves 0 with no row and one past the row otherwise, staying at `u64::MAX` with a warning rather than wrapping, and `P2P::spawn` resumes and records it before discovery or the swarm starts. A digest switch, a `syncnets` change and a validator custody raise record their bump before it is served; a failed runtime write is logged and the number served anyway. `Store::raise_p2p_metadata_seq_number` never lowers the row and never writes over one that does not decode. A row that cannot be read or does not decode, or a failed startup write, is `SpawnError::MetadataSeqNumber`: the node does not start, and the row is left as it was. |
| `DA-003` | Beacon | Custodians with the same load were ordered by peer id, so one of them was asked for every block, and a peer could grind an id to be it. A custodian that kept answering with nothing was asked first again for the next block. The dial loop counted every peer whose custody group count covered a column, so ten claiming all 128 ended the search with nobody to ask. | The custodian asked longest ago goes first, reconnecting or not, ties broken by a hash keyed per process and block; within a lookup one not asked yet goes before one that missed a column, and one whose `Status` starts after the block goes behind the others. A `Status` is taken at its word about where its columns start, past its head and the current slot too, as this node's own lies after its custody grew across a restart: an empty answer for an earlier block is not held against it, and it is asked for one after the others. The same goes for a peer whose custody is not known, asked for a column no known custodian covers: one whose `Status` starts after the block, or after the first slot of a range, is asked only when no other such peer can be. Three distinct blocks answered empty within 120 s put that column of that peer behind the others for 60 s, the only custodian still being asked. Both the empty answers and the cooldown outlive the connection, at most 4,096 of each. An answer counts only from a known custodian, over a held connection, for the current lookup, for a block older than the previous slot that its `Status` claims to serve, and not when it ended in an error chunk, which now makes a column or envelope answer an error as it does a block answer. A custodian counts towards the target of 10 with a `Status` on this fork, the column's topic joined or the column delivered during this stay, by root or by range and whichever of its transports the answer came over, and neither a cooldown on it nor a disconnect under way, nor a start past the next slot: a peer whose `Status` names the last slot there is serves nothing to come, and would otherwise fill a target for good. A `metadata/3` answer replaces the record's count and a record never replaces it. |
| `DA-004` | Beacon | Each block's columns were asked for in requests of their own, so with several blocks held one custodian got a request per block every slot, past the two it takes at once. Asking for them together would have let one block's column answer for another's, since the checks report by column index alone. | One request a custodian for every block of a step, each block named once, 128 blocks and 128 sidecars at most, a larger ask on its own. Requests of one step for one block are merged before it is planned, and a column named twice is asked for once. The answer is judged whole, so a sidecar of a block or column not asked for, a repeat or one too many fails every block named, and is then split by block, each share checked and settled on its own: a block the checks refuse leaves the others as they were, and one left out is an empty answer of its own, a strike like any other. A failure, a timeout or an error response fails every block named whose lookup still waits on it. Blocks settled together are asked again together after the same backoff, and one whose lookup ended or was replaced is passed over. A request that never went out leaves its columns, its ask beyond custody and its peer's turn as they were, ends a lookup with nothing else on the wire, and touches no lookup that came after. An ask that reaches nobody for some of a block's columns keeps the others waiting, and restarts no wait, the last column's included. |
| `PEER-008` | Shared | Admission took a discovered record's address as it was, so anyone could sign one naming this host's loopback, its private network or a cloud metadata service and have the node dial it, and loopback is exempt from the per-prefix limits. A record naming `0.0.0.0` was dialed too, which Linux connects to the host itself. | On a built-in network only publicly routable addresses are dialed, by the classifier the builder URL check uses (now `ethlambda_types::ip`), which judges an IPv4 address mapped into IPv6 as itself. A network loaded from a directory and lean refuse only unspecified, multicast and broadcast addresses, since a devnet's peers live on loopback and private ones. A record with one good address is dialed at that one. |

### Evidence

#### All 23 invariants, at `1a38037a`

All results are for the clean merge commit `1a38037a497ad214258f62e109420c80b4fe5bc8`,
which carries S0, S1 and the enforced part of S2.

`./soundness/verify.sh --full` exited 0 in `2765` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 23 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 13, 7 and 3 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 180 passed, by exact name, in 30 groups: 69 of S0 in 20, 108 of S1 in 7, 3 of S2 in 3 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 134 of 134 killed, 49 of S0, 81 of S1 and 4 of S2, every test of each invariant run for each patch (baseline: the same 180 tests passed in the disposable worktree first) |

Kills by invariant (TESTS: the invariant's registered tests, all of them run
for each of its patches). Patch by patch, the tests run, the tests failed and
the expected failure are the same as in the matrices recorded at `9e5ee06c`
(the 81 S1 patches, below) and at `903bf770` (the other 53, in the next
section):

| Invariant | Milestone | Tests | Patches | Killed |
|---|---|---:|---:|---:|
| `NET-001` | S0 | 2 | 1 | 1 |
| `NET-002` | S0 | 13 | 7 | 7 |
| `NET-003` | S0 | 9 | 8 | 8 |
| `CPU-001` | S0 | 5 | 4 | 4 |
| `STATE-001` | S0 | 10 | 4 | 4 |
| `SYNC-001` | S0 | 10 | 8 | 8 |
| `DA-001` | S0 | 6 | 6 | 6 |
| `DA-002` | S0 | 8 | 6 | 6 |
| `API-001` | S0 | 1 | 1 | 1 |
| `API-002` | S0 | 1 | 1 | 1 |
| `API-003` | S0 | 2 | 1 | 1 |
| `API-004` | S0 | 1 | 1 | 1 |
| `LC-003` | S0 | 1 | 1 | 1 |
| `PEER-001` | S1 | 6 | 6 | 6 |
| `PEER-002` | S1 | 14 | 10 | 10 |
| `PEER-003` | S1 | 28 | 23 | 23 |
| `PEER-004` | S1 | 17 | 12 | 12 |
| `PEER-005` | S1 | 9 | 8 | 8 |
| `PEER-006` | S1 | 9 | 5 | 5 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |

The Makefile's two test halves at `1a38037a`:

- `make test-consensus`: exit 0 in `43` s; 1,894 passed, 0 failed, 89
  ignored, over 20 test binaries (doc tests included).
- `make test-node`: exit 0 in `156` s; 3,696 passed, 0 failed, 13 ignored,
  over 27 test binaries (doc tests included).

#### S1 and S0's network bounds, at `9e5ee06c`

Run before S0's Beacon API bounds and S2 were merged in. All results are for the
clean tree at `9e5ee06c`, starting from an empty target directory.

`./soundness/verify.sh --full` exited 0 in `2921` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 632, all identical |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 15 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0 and S1 tables match the registry's 8 and 7 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 171 passed, by exact name, in 22 groups. S1, 108 in 7: PEER-001 6, PEER-002 14, PEER-003 28, PEER-004 17, PEER-005 9, PEER-006 9, DA-003 25. S0, 63 in 15: NET-001 2, NET-002 13, NET-003 9, CPU-001 5, STATE-001 10, SYNC-001 10, DA-001 6, DA-002 8 |
| Fuzz corpus replay | 7 of 7 listed tests passed |
| Planted bugs | 125 of 125 killed, 81 of S1 and 44 of S0, every test of each invariant run for each patch (baseline: the same 171 tests passed in the disposable worktree first) |

S1 kill matrix (RAN: tests of the invariant run with the patch applied;
FAILED: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `da-003-by-root-guess-ignores-the-floor.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_peer_of_unknown_custody_that_starts_later_is_asked_only_for_want_of_another` |
| `da-003-claimed-custody-fills-the-target.patch` | DA-003 | KILLED | 25 | 1 | `discovery::dial::tests::a_custodian_counts_only_once_it_is_seen_to_serve` |
| `da-003-closing-custodian-counted.patch` | DA-003 | KILLED | 25 | 1 | `discovery::dial::tests::a_custodian_counts_only_once_it_is_seen_to_serve` |
| `da-003-cooling-custodian-never-asked.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_cooling_custodian_is_asked_last_and_still_asked_when_alone` |
| `da-003-credit-lost-with-one-transport.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_delivery_outlives_the_transport_it_came_over_but_not_the_stay` |
| `da-003-custodian-starting-in-the-future-counted.patch` | DA-003 | KILLED | 25 | 1 | `discovery::dial::tests::a_custodian_that_starts_in_the_future_fills_no_target` |
| `da-003-custodians-ordered-by-peer-id.patch` | DA-003 | KILLED | 25 | 2 | `req_resp::handlers::tests::equally_loaded_custodians_take_turns_across_blocks` |
| `da-003-empty-answer-at-the-tip-counts.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::only_a_custodian_that_had_the_column_is_held_to_an_empty_answer` |
| `da-003-envelope-error-chunk-read-as-a-short-answer.patch` | DA-003 | KILLED | 25 | 2 | `req_resp::codec::tests::a_column_or_envelope_answer_that_stops_on_an_error_chunk_reads_as_that_error` |
| `da-003-error-chunk-read-as-an-empty-answer.patch` | DA-003 | KILLED | 25 | 2 | `req_resp::handlers::tests::an_error_chunk_off_the_wire_is_neither_life_nor_an_empty_answer` |
| `da-003-range-delivery-not-credited.patch` | DA-003 | KILLED | 25 | 2 | `req_resp::handlers::tests::a_delivery_is_credited_to_the_stay_that_made_it` |
| `da-003-range-guess-ignores-the-floor.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_peer_of_unknown_custody_that_starts_later_is_asked_only_for_want_of_another` |
| `da-003-reconnect-sheds-a-cooldown.patch` | DA-003 | KILLED | 25 | 1 | `beacon::coverage::tests::a_delivery_ends_a_cooldown_and_a_reconnect_does_not` |
| `da-003-record-overrides-metadata.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_metadata_answer_replaces_the_record_and_is_not_replaced_by_it` |
| `da-003-slow-checks-credit-the-next-stay.patch` | DA-003 | KILLED | 25 | 2 | `req_resp::handlers::tests::a_delivery_is_credited_to_the_stay_that_made_it` |
| `da-003-start-after-the-head-ignored.patch` | DA-003 | KILLED | 25 | 1 | `req_resp::handlers::tests::a_floor_past_the_head_and_the_present_is_taken_at_its_word` |
| `da-003-strikes-kept-without-bound.patch` | DA-003 | KILLED | 25 | 1 | `beacon::coverage::tests::strikes_kept_past_a_connection_are_bounded` |
| `peer-001-beacon-handshakes-unbounded.patch` | PEER-001 | KILLED | 6 | 3 | `beacon::swarm::tests::pending_inbound_connections_are_bounded_and_each_end_frees_one` |
| `peer-001-lean-connections-unlimited.patch` | PEER-001 | KILLED | 6 | 2 | `tests::both_chains_bound_the_handshakes_they_hold` |
| `peer-001-lean-inbound-takes-every-slot.patch` | PEER-001 | KILLED | 6 | 1 | `admission_limits::tests::lean_connection_totals_follow_the_target_up_to_the_ceiling` |
| `peer-001-lean-target-past-the-ceiling-chased.patch` | PEER-001 | KILLED | 6 | 1 | `discovery::dial::tests::a_lean_target_past_the_ceiling_is_measured_against_the_ceiling` |
| `peer-001-limits-asked-after-the-request-handlers.patch` | PEER-001 | KILLED | 6 | 1 | `tests::a_refused_connection_leaves_nothing_behind` |
| `peer-001-prefix-limits-after-the-request-handlers.patch` | PEER-001 | KILLED | 6 | 1 | `tests::a_connection_past_its_prefixs_share_leaves_nothing_behind` |
| `peer-002-bootnode-record-not-read.patch` | PEER-002 | KILLED | 14 | 1 | `tests::a_bootnode_with_another_next_fork_is_asked_again_with_discovery_off` |
| `peer-002-digest-judged-by-this-nodes-own.patch` | PEER-002 | KILLED | 14 | 1 | `beacon::transition::tests::a_status_digest_is_judged_by_the_wall_clock_alone` |
| `peer-002-foreign-peer-left-connected.patch` | PEER-002 | KILLED | 14 | 4 | `req_resp::handlers::tests::a_status_from_another_network_is_told_why_once_and_closed` |
| `peer-002-goodbye-not-answered.patch` | PEER-002 | KILLED | 14 | 1 | `tests::only_beacon_nodes_say_goodbye` |
| `peer-002-goodbye-on-every-status.patch` | PEER-002 | KILLED | 14 | 2 | `req_resp::handlers::tests::a_status_from_another_network_is_told_why_once_and_closed` |
| `peer-002-goodbye-registered-inbound-only.patch` | PEER-002 | KILLED | 14 | 1 | `tests::only_beacon_nodes_say_goodbye` |
| `peer-002-next-fork-disagreement-refused.patch` | PEER-002 | KILLED | 14 | 1 | `discovery::admission::tests::a_disagreement_about_the_next_fork_waits_for_the_earlier_boundary` |
| `peer-002-own-status-on-a-retired-digest.patch` | PEER-002 | KILLED | 14 | 1 | `tests::a_late_digest_switch_is_not_advertised` |
| `peer-002-peer-sent-away-asked-for-columns.patch` | PEER-002 | KILLED | 14 | 1 | `req_resp::handlers::tests::a_peer_being_sent_away_is_not_taken_back_or_asked_for_columns` |
| `peer-002-peer-sent-away-taken-back.patch` | PEER-002 | KILLED | 14 | 2 | `req_resp::handlers::tests::a_peer_being_sent_away_is_not_taken_back_or_asked_for_columns` |
| `peer-003-answer-from-before-a-reconnect-counts.patch` | PEER-003 | KILLED | 28 | 2 | `peer_lifecycle::tests::a_reconnected_peer_starts_fresh_and_hears_nothing_from_before` |
| `peer-003-answer-takes-back-a-close-under-way.patch` | PEER-003 | KILLED | 28 | 3 | `peer_lifecycle::tests::a_close_once_begun_is_not_taken_back` |
| `peer-003-close-counted-for-every-disconnect.patch` | PEER-003 | KILLED | 28 | 3 | `peer_lifecycle::tests::a_close_is_counted_once_however_it_ends` |
| `peer-003-failure-from-before-a-reconnect-ends-the-handshake.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_status_from_before_a_reconnect_changes_nothing` |
| `peer-003-first-status-lost-with-its-transport-not-asked-again.patch` | PEER-003 | KILLED | 28 | 1 | `tests::a_probe_lost_with_its_transport_is_followed_by_another` |
| `peer-003-foreign-answer-begins-a-second-close.patch` | PEER-003 | KILLED | 28 | 3 | `peer_lifecycle::tests::a_foreign_answer_to_a_peer_closed_for_silence_is_one_close` |
| `peer-003-foreign-genesis-head-accepted.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_lean_status_is_judged_by_the_finality_both_sides_know` |
| `peer-003-goodbye-not-bound-to-its-stay.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::what_is_said_about_a_stay_is_bound_to_its_connections` |
| `peer-003-late-disconnect-closes-the-next-stay.patch` | PEER-003 | KILLED | 28 | 1 | `tests::a_disconnect_that_comes_late_spares_the_peer_that_came_back` |
| `peer-003-late-first-status-taken.patch` | PEER-003 | KILLED | 28 | 1 | `peer_lifecycle::tests::a_status_past_its_deadline_or_from_a_peer_sent_away_is_not_taken` |
| `peer-003-lean-finality-not-judged.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_lean_status_is_judged_by_the_finality_both_sides_know` |
| `peer-003-lean-probe-waits-for-a-refresh.patch` | PEER-003 | KILLED | 28 | 2 | `tests::a_lean_probe_goes_out_beside_a_status_already_out` |
| `peer-003-probe-out-stands-for-later-ones.patch` | PEER-003 | KILLED | 28 | 12 | `peer_lifecycle::tests::a_silent_peer_is_probed_three_times_and_closed_at_90_s` |
| `peer-003-refusal-counts-as-life.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::only_an_answer_over_a_held_connection_counts_as_life` |
| `peer-003-request-taken-to-the-next-stay.patch` | PEER-003 | KILLED | 28 | 2 | `swarm_adapter::tests::a_request_for_a_stay_that_ended_does_not_reach_the_next` |
| `peer-003-second-transport-restarts-the-deadline.patch` | PEER-003 | KILLED | 28 | 1 | `peer_lifecycle::tests::a_peer_with_no_status_is_closed_at_the_deadline_whatever_else_it_does` |
| `peer-003-silent-peer-never-closed.patch` | PEER-003 | KILLED | 28 | 10 | `peer_lifecycle::tests::a_silent_peer_is_probed_three_times_and_closed_at_90_s` |
| `peer-003-status-from-before-a-reconnect-acted-on.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_status_from_before_a_reconnect_changes_nothing` |
| `peer-003-status-lost-with-its-transport-waited-for.patch` | PEER-003 | KILLED | 28 | 1 | `tests::a_probe_lost_with_its_transport_is_followed_by_another` |
| `peer-003-status-taken-from-a-peer-closed-for-silence.patch` | PEER-003 | KILLED | 28 | 2 | `req_resp::handlers::tests::a_status_request_from_a_peer_closed_for_silence_is_not_taken` |
| `peer-003-stay-of-a-request-not-checked.patch` | PEER-003 | KILLED | 28 | 1 | `tests::a_request_that_comes_late_is_not_sent_to_the_peer_that_came_back` |
| `peer-003-zero-head-accepted-past-genesis.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_lean_status_is_judged_by_the_finality_both_sides_know` |
| `peer-003-zero-root-accepted-at-any-slot.patch` | PEER-003 | KILLED | 28 | 1 | `req_resp::handlers::tests::a_lean_status_is_judged_by_the_finality_both_sides_know` |
| `peer-004-bootnodes-not-dialed-at-startup.patch` | PEER-004 | KILLED | 17 | 1 | `tests::a_started_node_dials_its_bootnode_with_discovery_off` |
| `peer-004-denied-bootnode-forgotten.patch` | PEER-004 | KILLED | 17 | 1 | `discovery::dial::tests::every_bootnode_is_dialed_in_the_end_with_discovery_off` |
| `peer-004-denied-candidate-lost.patch` | PEER-004 | KILLED | 17 | 1 | `discovery::dial::tests::a_denied_candidate_is_dialed_again_after_its_back_off` |
| `peer-004-denied-dial-reads-as-unreachable.patch` | PEER-004 | KILLED | 17 | 1 | `swarm_adapter::tests::a_dial_is_charged_to_its_class_and_a_refusal_names_its_limit` |
| `peer-004-dial-classes-share-one-budget.patch` | PEER-004 | KILLED | 17 | 2 | `admission_limits::tests::a_dial_class_cannot_take_another_classes_slots` |
| `peer-004-dials-past-the-free-slots.patch` | PEER-004 | KILLED | 17 | 1 | `discovery::dial::tests::the_loop_dials_by_the_outbound_connections_open_now` |
| `peer-004-dials-unpaced.patch` | PEER-004 | KILLED | 17 | 2 | `discovery::dial::tests::dials_start_no_closer_together_than_the_floor` |
| `peer-004-late-bootnode-timers-dial-at-once.patch` | PEER-004 | KILLED | 17 | 1 | `discovery::dial::tests::late_bootnode_timers_still_dial_a_floor_apart` |
| `peer-004-late-refusal-loses-the-candidate.patch` | PEER-004 | KILLED | 17 | 2 | `discovery::dial::tests::a_dial_refused_once_its_connection_is_up_is_tried_again_after_its_back_off` |
| `peer-004-late-refusal-reads-as-a-failed-dial.patch` | PEER-004 | KILLED | 17 | 1 | `tests::a_refusal_reported_after_the_dial_went_out_is_not_a_failed_dial` |
| `peer-004-refusal-charged-to-a-bootnode-by-name.patch` | PEER-004 | KILLED | 17 | 2 | `discovery::dial::tests::a_late_refusal_is_counted_in_the_class_it_was_submitted_under` |
| `peer-004-refusal-takes-a-later-dials-class.patch` | PEER-004 | KILLED | 17 | 1 | `discovery::dial::tests::an_earlier_dials_end_leaves_a_later_dial_its_class` |
| `peer-005-bootnode-dial-takes-both-places.patch` | PEER-005 | KILLED | 9 | 1 | `admission_limits::tests::a_bootnodes_prefix_keeps_a_place_for_the_bootnode` |
| `peer-005-bootnode-place-not-kept.patch` | PEER-005 | KILLED | 9 | 1 | `admission_limits::tests::a_bootnodes_prefix_keeps_a_place_for_the_bootnode` |
| `peer-005-failed-dial-keeps-its-slot.patch` | PEER-005 | KILLED | 9 | 4 | `admission_limits::tests::every_ending_gives_back_what_the_connection_held` |
| `peer-005-ipv6-counted-by-host.patch` | PEER-005 | KILLED | 9 | 2 | `admission_limits::tests::an_address_counts_against_its_host_or_its_64` |
| `peer-005-loopback-scored-for-colocation.patch` | PEER-005 | KILLED | 9 | 1 | `beacon::scoring::tests::only_loopback_is_free_of_the_ip_colocation_penalty` |
| `peer-005-mapped-ipv4-counted-apart.patch` | PEER-005 | KILLED | 9 | 2 | `admission_limits::tests::an_address_counts_against_its_host_or_its_64` |
| `peer-005-mapped-loopback-scored-for-colocation.patch` | PEER-005 | KILLED | 9 | 1 | `beacon::scoring::tests::only_loopback_is_free_of_the_ip_colocation_penalty` |
| `peer-005-moved-connection-counted-where-it-was.patch` | PEER-005 | KILLED | 9 | 1 | `admission_limits::tests::a_connection_that_moves_is_counted_where_it_is_now` |
| `peer-006-claimed-subnets-counted.patch` | PEER-006 | KILLED | 9 | 3 | `discovery::subnets::tests::claimed_subnets_count_on_lean_and_not_on_beacon` |
| `peer-006-counted-before-its-status.patch` | PEER-006 | KILLED | 9 | 3 | `beacon::coverage::tests::a_peer_covers_nothing_until_its_status_is_on_the_digest` |
| `peer-006-counted-by-a-late-timers-digest.patch` | PEER-006 | KILLED | 9 | 1 | `tests::a_late_digest_switch_does_not_move_the_subnet_count` |
| `peer-006-counted-under-a-past-digest.patch` | PEER-006 | KILLED | 9 | 1 | `beacon::coverage::tests::a_digest_switch_counts_only_what_was_joined_under_the_new_digest` |
| `peer-006-departed-peer-still-covers.patch` | PEER-006 | KILLED | 9 | 1 | `discovery::dial::tests::a_departed_peer_leaves_no_coverage_or_custody_behind` |

The Makefile's two test halves at `9e5ee06c`:

- `make test-consensus`: exit 0 in `43` s; 1,833 passed, 0 failed, 88
  ignored, over 20 test binaries (doc tests included).
- `make test-node`: exit 0 in `220` s; 3,618 passed, 0 failed, 9 ignored, over
  27 test binaries.

### Remaining limitations

- `PEER-001`: a lean node with a target of 1 takes nobody inbound, so two nodes
  that each hold one connection meet only if one of them dials and the other has
  a higher target. A lean node without discovery now holds at most
  `--discovery.target-peers` connections (200 by default, 512 at most), where it
  held any number before. A handshake still costs its key exchange before any
  limit can judge the peer; the cap bounds how many run at once.
- `PEER-002`: a peer sent away may connect again at once, and is sent away again
  once its `Status` arrives. A fork boundary has this node ask every peer for its
  `Status` in one sweep, up to the peer count in small requests. A peer whose
  own `Status` request arrives more than 500 ms after a boundary still on the old
  digest is sent away, however soon it would have switched. A bootnode given as a
  multiaddr names no fork, so it is asked again only when this node crosses a
  boundary itself.
- `PEER-003`: the probes were exercised against this client's own answers, not
  against other lean clients; one that answered `Status` only once would be
  closed. The idle timeout itself has no test: it needs 120 s of real time, and
  libp2p offers no way to read it back. A peer that answers its probes and
  nothing else stays, which is a question of what it serves, not of liveness.
- `PEER-002`, `PEER-003`, `PEER-004`: the 25 s deadline, the 90 s close, the
  second within which a peer told `Goodbye` is closed and the 20 ms between dials
  are kept by this node's actor, as it hands each command to the swarm, which is
  what the tests measure. How long a command then waits in the swarm adapter's
  queue, and how long the transport takes to finish closing, a TCP `FIN` exchange
  among it, come on top and are not bounded here. A request bound to a stay is
  judged as the swarm adapter takes it: one that passed just before its last
  connection closed fails with that connection.
- `PEER-003`: a probe is handed to the swarm adapter with the connections of its
  stay. When those close while the probe is still queued there, the adapter drops
  it, and the round still counts towards the close at 90 s, so a peer that stays
  over a transport opened meanwhile can be closed with fewer than three probes
  on the wire.
- `PEER-003`: an answer is matched to the connection it came over, so one read
  off a connection that closes before it is handled counts for nothing even when
  the peer stays on another. The column credit of a range answer is tested at
  each end, the checks' report and the credit it leads to, and not across the
  actor's mailbox between them.
- `PEER-004`: dials already in flight are not held against the free outbound
  slots, so near the target more may connect than there is room for, and the
  swarm refuses the extra ones once they do. Those are tried again after their
  back-off. Most dials to a public network never connect, and waiting each one out
  would take minutes per slot.
- `PEER-004`: the end of an earlier dial to a peer still drops what its record
  said (subnets, custody count, the epoch to ask it again at), though a later
  dial to it is in flight. On beacon its `MetaData` answer brings the subnets and
  the custody count back once it connects. Lean has only the record to go by, so
  there the peer counts towards no subnet for that stay.
- `PEER-005`: private addresses are limited like public ones, so the nodes of a
  devnet that reach each other through one non-loopback address hold at most 8 of
  each other, 4 of them dialed. Peers behind one carrier NAT share its limit. A
  party holding many /64s is bounded only by the totals. Gossipsub's IP
  colocation penalty takes a list of addresses, not prefixes: `127.0.0.1`, `::1`
  and `::ffff:127.0.0.1` are exempt from it, and the rest of `127.0.0.0/8`, which
  the limits here exempt whole, is scored like any other address.
- `PEER-006`: sync committee and column subnets are recorded but only
  attestation subnets steer the subnet hunt; columns steer the dial loop through
  custody. A peer may join a topic and forward nothing, which is what mesh
  delivery scoring is for.
- `DA-003`: a custodian that answers with one column of many each time is never
  cooled down, since a short answer is allowed. One whose `Status` is `status/1`
  has not said where its columns start and is held to every past block. A peer
  that comes back under another id starts with a clean slate. A column or envelope
  answer that ends in an error chunk is dropped whole, the sidecars before the
  error with it, and asked for again. A `Status` is taken at its word about where
  a peer's columns start, so one that names a slot far off is never held to an
  empty answer before it: it is asked after the others and counts towards no
  target, and no more than that. A sidecar parked until its block's parent has a
  state, most often one of a range answer while the backlog before it still
  imports, is judged later with no word back to the ledger, so it is to nobody's
  credit as a custodian.
- No CI workflow runs the soundness gates (see `ROADMAP.md`, S4).

## Foundation, S0 network and Beacon API bounds, S2 light client and rewards

### Foundation

- `soundness/` is a standalone Cargo workspace (like `fuzz/`): serde and toml
  only, its own `Cargo.lock` seeded from the root one, no ethlambda crate
  depended on, nothing in any shipped binary. Its lockfile joins `fuzz/`'s in
  `make check-cargo-lock`, `make update-cargo-lock`, `make cooldown-check` and
  CI's cooldown job.
- `invariants.toml` registers every invariant: id, milestone, chain, status,
  title, summary, covered files, tests (by crate, test binary and full name),
  `min_executed` and planted patches. `chain` is required and says whose code
  the invariant holds for: `beacon` (`ethlambda beacon`, the Beacon Chain),
  `lean` (`ethlambda node`, Lean consensus) or `shared` (code both run, or a
  rule each chain's own path enforces); the registry crate parses it as an
  enum, so a missing or unknown value fails every check. Twenty-three
  invariants are enforced, with 134 planted patches between them: thirteen
  in S0 (the eight network bounds, `NET-001` to `NET-003`, `CPU-001`,
  `STATE-001`, `SYNC-001`, `DA-001` and `DA-002`, and the five Beacon API
  bounds, `API-001` to `API-004` and `LC-003`), seven in S1 (`PEER-001` to
  `PEER-006` and `DA-003`) and three in S2 (`LC-001`, `LC-002`, `REW-001`).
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
- The drift guard's attribute scanner reads past blank lines and comments
  between a test's attributes, so an `#[ignore]` above a blank line is seen.
- `soundness-registry check-roadmap` holds `ROADMAP.md`'s registry table to
  the registry on id, milestone, chain (written Beacon, Lean or Shared there)
  and status, and refuses a row with a column missing; `check-changelog` holds
  this file's S0, S1 and S2 tables to the registry on id and chain, every
  enforced invariant of each milestone once.

### S0 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `NET-001` | Shared | `max_control_message_size` was the frame bound (`MAX_COMPRESSED_PAYLOAD_SIZE`, 12,234,442 bytes), so one RPC could carry an IWANT of 556,111 20-byte ids, and the gossipsub release in use clones each cached message an IWANT names before checking the retransmission count. | The cap is `MAX_CONTROL_MESSAGE_SIZE` (1,048,576 bytes, 47,662 ids), on the swarm both chains build. It is sized from what honest peers send: go-libp2p-pubsub batches every topic's IHAVE of a heartbeat to a peer into one RPC and, from v0.17.0 on, splits it at 512 KiB of control, half the cap; before v0.17.0 it split only at its maximum message size, which Prysm v5.3.3 sets to the Ethereum gossip frame size (see the limitations). The tests pin the cap as the literal 1,048,576, and nine full IHAVEs batched across topics fit under it, ten do not. Computed from the protobuf encoding, a hello on every topic of five fork digests (1,019 topics, 58,659 bytes) plus one full single-topic IHAVE (5,000 ids, 110,073 bytes) take a sixth of it. On the wire, a hello more than 64 bytes over the cap is refused whole and one at least 64 bytes under it is heard, with the padding in one topic or spread over 64. |
| `NET-002` | Shared | Beacon block answers decoded up to `MAX_REQUEST_BLOCKS_DENEB` full blocks into a `Vec` on the p2p actor before writing any. Lean's `blocks_by_root` and `blocks_by_range` did the same with up to `MAX_REQUEST_BLOCKS` (1,024) reassembled blocks, read on the actor, and a lean by-root request could name one root over and over and have it read and sent once per mention. | Answers on both chains are plans of roots (a range from one snapshot of the canonical index, released before writing; a by-root list with each root once, at most its protocol's request cap); the codec reads one block at a time on the blocking pool, under eight reader permits both chains share, and writes its stored bytes (beacon: with its own slot's digest). A peer that stops reading after one chunk causes at most two block reads of eight, on either chain. A lean read that fails or panics ends the answer with a `SERVER_ERROR` chunk instead of taking the actor down. Every writer sends exactly the payloads the reader accepts (at most `MAX_PAYLOAD_SIZE` bytes of SSZ; it cut 1 KiB below that, silently leaving such a block out). A block answer read from a peer that stops on an error chunk is that error, on both chains, so range sync fails the batch rather than taking its unserved tail as empty slots. Every reader permit comes back whether the answer is written out, cut short by a failed or panicking read, or dropped mid-read. |
| `NET-003` | Shared | Gossip triage hashed a beacon block's message root on the p2p actor before its cheap checks; a beacon by-root answer's blocks were hashed on the actor; every gossiped lean block was merkleized on the actor for one field of a log line. Once a second call of the exported `request_beacon_block_by_root` superseded a fetch's request, the first request's late failure still spent the fetch's attempts, and the root-only retry it scheduled sent another request over the second (whose answer was then dropped as stale) or gave the fetch up. | Triage computes no root; the validation worker computes it once, before the stateful rules. A gossiped lean block reaches the chain actor with no root of any kind computed on the p2p actor, the chain actor computing it once on import. Beacon by-root answers are hashed on the blocking pool, at most 4 at once; an answer arriving with none free is not queued but asked for again 250 ms later, its peer never charged, free for 8 in a row and then spending one of the fetch's attempts. A completion is taken only while its request is still the fetch's request on the wire, and every by-root request is recorded as such, the exported `request_beacon_block_by_root`'s included. A failure or retry timer acts only for that request too: a superseded request's late failure spends no attempt and gives nothing up, and a retry scheduled after it sends nothing. |
| `CPU-001` | Beacon | Attester slashings drew from the 128-permit attestation pool and validated every signer key the cache did not hold yet (up to two attestations' worth, `MAX_VALIDATORS_PER_SLOT` each) on rayon's global pool. A Beacon API slashing whose request was dropped mid-check gave its gate permit back at once while its checks went on under a submission permit, so dropped requests could let more slashings into the submission permits than the gate admits. | A 2-permit pool of their own (`attester_slashing` metric label) and a dedicated two-thread rayon pool for the signature check, used by gossip and by the Beacon API's pool submissions alike. An API slashing enters a 2-permit `attester_slashing_jobs` gate before its `submission_jobs` permit, so one waiting for the pool holds none of the permits other submissions need, and the gate's permit moves into the checks with the submission permit, so both are held until the checks return however early the request is dropped. A pool that fails to start is started again by the next slashing instead of refusing every slashing until a restart. |
| `STATE-001` | Beacon | `cached_checkpoint_state` advanced a cached block state with `process_slots` on every miss, for every concurrent caller. The data column chain checks, past a parent state's lookahead, cloned it and ran `process_slots` to the sidecar's slot on every check, outside any single flight. The Beacon API's duty and attestation data requests advanced the head state through fork choice's `checkpoint_state` on a miss, and the epoch precompute advanced its own copy, both outside it: a validator client's next-epoch duties and attestation data arriving while the precompute ran each ran the same epoch transition beside it. | `Store::advance_checkpoint_state`: one advancement per `(epoch, root)` shared by every caller, at most 4 distinct keys at once, nothing remembered after an advancement ends (state, `None` or panic). Each entry counts the callers inside it: one whose leader panics with a waiter inside stays (and counts under the cap) for the waiter that takes over, so a third caller joins it rather than advancing beside it, and the entry goes with the last caller out. The column checks advance a parent from an earlier epoch to the slot's epoch start through it, and read the proposer there: from fulu out of that state's lookahead, before fulu by running it on to the slot within the epoch. Checked against the slot-by-slot answer at the first, a middle and the last slot of an epoch and in the next, for a fulu parent, a phase0 one, and an electra one across the fulu fork. With every advancement taken the column is dropped as overloaded, not remembered for the block's other columns. `state_for_epoch` (every duty and attestation data advance) and the epoch precompute go through `Store::advance_checkpoint_state_shared`, which takes part in the same advancements: it joins one of the key under way, a gossip check's included, and a gossip check joins one it started. Admitted already by their own gates, they are never refused for the cap; an advancement one of them starts counts under it while it runs, so gossip checks still start none past 4. Checked by holding an advancement open until the store counts the other caller inside it and seeing that caller wait for it and get its state, in each direction, and by gossip filling the cap while a shared caller still advances. A state the precompute worker joins is hashed before it reaches the chain actor, and the worker reports to the actor however it ends: a worker that panics mid-advance leaves the advancement to the caller waiting on it and reports a failure, which clears the actor's one worker slot, checked by a worker panicking with a caller inside its advancement and the next epoch's precompute then being started. |
| `SYNC-001` | Beacon | A parent fetched for pending children ran its full multi-slot state transition, advancing its parent's state to whatever slot it claimed, before validation. Range-synced and by-root blocks shared a source, and by-root redelivery could replace a pending block's source, letting contradicting children veto range-synced blocks. Child slot reads decoded whole rows and could panic on corruption; unreadable children were excluded from the veto's count. Failed parent-state reads let the transition run unchecked, and failed parent-state existence lookups panicked the chain actor. | A child at or below its parent's slot is dropped with its subtree; a parent this node fetched by root (`BlockSource::ByRoot`) that every waiting child contradicts is not processed, while a range-synced or gossiped one is never vetoed by its children, and keeps that source while it waits when a by-root answer carries it again; a child's slot is read without decoding its row, and an unreadable child is left out rather than stopping its parent's import, while also keeping a by-root answer from being refused; a block more than one slot past its parent is prechecked (slot, fixed proposer, known proposer, signature) against the parent's state first, and a parent state that fails to read, or whose existence cannot be looked up, refuses the block. |
| `DA-001` | Beacon | Fulu column prechecks read the parent's post-state (rebuilding it when cold) before checking the sidecar's own inclusion proof, and distinct cold parents were rebuilt all at once. | In the chain checks the inclusion proof is checked first, and cold parent states are rebuilt for column checks through `Store::get_state_rationed`, at most 2 distinct roots at once (a caller past that gets `Busy` at once and the column is dropped as overloaded). A rebuild that panics leaves no entry once its last caller is out, and a later miss joins the waiter that took over. A column this node built and the checks dropped as overloaded leaves its reconstruction open to retry rather than settled. The chain actor asks only whether a parked column's parent has a post-state (`has_state`), never rebuilding it on its own thread. |
| `DA-002` | Beacon | A fulu sidecar waiting for its parent parked under `(slot, block_root, index)` before KZG verification, so an altered copy could occupy the key. An unverified copy could hold the key unchallenged: no cached state could judge a fulu copy's forged signature, and signatureless gloas copies with the same key read as the same copy. Within one answer only the first copy of a column was judged. | Fulu sidecars waiting for their parent are KZG-verified (with the inclusion proof) before they are parked; an altered copy is refused. The checks report whether a parked copy's header signature was verified: a verified copy replaces an unverified one under its key, and a second unverified copy under another signature marks the key contested, its column asked for again by root when the held copy is replayed. Within one answer up to two distinct copies of a column are judged, so an altered first copy cannot keep a valid second one from being checked. Gloas copies, parked before their proofs are checked, are told apart by their hash tree root, so a second, different one marks the key contested too. |
| `API-001` | Beacon | `[start_period, start_period + count)` has no bound but `count`, and its end wraps for a start near `u64::MAX`: one request could read and encode every period held, or answer for the wrong ones | At most 128 consecutive periods from the earliest one held in the range, the range's end compared without computing it |
| `API-002` | Beacon | A filter resolved to indices cannot tell "everyone" from "nobody the state holds", and answering the latter with the former turns one unknown id into a registry-wide response | Whether everyone is asked for is decided from the filter as sent, before anything is resolved; unknown ids get no row, malformed ones a `400` before any work |
| `API-003` | Beacon | A permit held by the response's stream is released when the stream ends, while the connection can still hold chunks of the body it stood for | The permit is owned by the allocation every chunk slices, so the last chunk dropped releases it, and a client hanging up releases nothing the encoding still uses |
| `API-004` | Beacon | A cache that removes one entry per insertion grows past its budget when one insertion needs several removed, and a weight added unchecked can wrap below the budget | Entries are removed until the new one fits, weights are added with overflow checked and are at least one, and a value too heavy to keep is refused before anything is removed; followers of a shared flight are bounded per key and in total |
| `API-005` | Beacon | `POST /eth/v1/validator/duties/ptc/{epoch}` advanced a head outside the epoch's window to the requested epoch itself: for a head one epoch behind the clock asked for the clock's next epoch, two epoch transitions where one gives a state whose window covers it, under a key (`(epoch, head_root)`) that neither the epoch precompute nor the attestation data reads. It ran on an unbounded `spawn_blocking` task outside `RpcAdmission` and encoded its answer on the async worker; `GET /eth/v1/beacon/pool/payload_attestations` aggregated the pool the same way. | The head is advanced to `max(epoch - MIN_SEED_LOOKAHEAD, gloas_fork_epoch)`, the first epoch whose window covers `epoch`. Checked for the next epoch from a gloas head an epoch behind the clock, and for the fork epoch and the one after from a fulu head: the answer equals the assignments of a state advanced to the requested epoch, and no checkpoint state past the boundary is cached. The request body is parsed and the duties computed and encoded under `duty_jobs` (a `503` when it is full, a malformed body's too, answered when `jobs` is), and the pool listing is copied, aggregated and encoded under `jobs` and held under `medium_responses` until its last chunk is dropped (a `503` when `jobs` is full, and while a chunk of the listing before it is still held under the one medium permit; answered once that chunk is dropped). |
| `LC-003` | Beacon | The latest light client updates are asked for by every light client following the head, and re-encoding one per request is CPU and allocation the chain already paid for | The bytes are encoded once, when the update is published, and every response shares that allocation: no storage read, no hashing, no serialization |
| `NET-008` | Shared | The message id's decompression allocated and zeroed whatever length a snappy preamble declared, up to 10 MiB for a few bytes, for each of an RPC's 1000 messages, on the swarm task. Block and column answers were read to their protocol's ceiling with no byte limit, so a peer asked for one block could send 128 of 10 MiB (1,024 on lean). A peer could keep 32 streams open on each of six beacon fetch protocols and both its connections, and envelope rows were read and decoded on the connection's task. | A length over 22 times the data plus 64 bytes is refused before the allocation; the format's densest block is 64/3, so no valid one is, and no message id changes. The codec refuses an answer of more items than the request it wrote asked for, and stops reading at 128 MiB of blocks or 512 MiB of sidecars. A block batch cut there ends at its last block, on both chains, and the next one starts after it. 8 streams per beacon fetch protocol and connection; lean's stay at 32. Envelopes are read on the blocking pool under 8 permits every peer shares. |
| `DA-008` | Beacon | A gossiped column that found no free validation permit, and a queued gloas one the held verdicts had no room for, went on to the chain checks: one task each, holding its sidecar, waiting without a deadline for one of the 16 permits that by-root answers, range answers and rechecks wait for too. A gloas sidecar's block root is whatever its sender wrote, so any number of them queue. | Both are reported and dropped where they arrive. Gossip has 512 places in the queue for a check permit, given back when a sidecar's checks end; past them one is dropped unjudged, while answers to this node's requests and rechecks still wait their turn. A dropped column is asked for by root when its block needs it. |
| `API-011` | Shared | An envelope publish gave its permit back while it waited up to 4 s for its block, still holding the envelope, its blobs and an event subscription, so nothing bounded how many waited. Registrations were buffered and decoded on the async worker and then waited without limit for a raw semaphore, and proposer preferences were checked with no gate at all. The gloas payment queues, the builder registry, the pool's operation lists and a block's envelope were encoded through a JSON tree, on the async worker or with no memory permit. `GET /eth/v1/node/peers/{peer_id}` decoded base58 of any length, in time quadratic in it, and echoed it. The heap dump route was always mounted on the unauthenticated metrics port, freed its slot before its bytes were sent and answered with the error's text. | 8 places for envelope publishes in progress, each held to the answer. A registration takes one of 2 permits before its body is read, the body then having 10 s to arrive, and past a queue of 32 it is a `503` with the body unread. Preferences are decoded and checked under a submission permit. Those lists and envelopes are encoded on the blocking pool from their types and held under the medium gate until sent. A peer id over 96 characters is refused undecoded, any other decoded into a fixed buffer, and none echoed. `--enable-heap-profiling` mounts the dump route, whose slot is held until the bytes are sent and whose failures are logged, not answered. |

### S2 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `LC-001` | Beacon | Every fork moves the fields a light client branch proves (Electra's state gained a level, Gloas replaced the execution payload header and renumbered its body), so a branch built or checked at another fork's index proves the wrong field or nothing | Branches are extracted and verified at the fork's own generalized indices, Altair through Gloas, and an upgraded header's normalization padding must be zero |
| `LC-002` | Beacon | A ranking with a misordered or reversed tiebreaker keeps the wrong best update of a period, and one that is not strict replaces an update with an equal one | `is_better_update` orders updates by every rule of the specification in turn, strictly, and prefers older attested and signature slots last |
| `REW-001` | Beacon | Rewards reported from a fast path drift from what blocks credit: rounding once per block instead of once per attestation, or counting a validator with several sync committee seats once | Block, attestation and sync committee rewards equal independent per-component calculations in every fork, rounded per attestation and summed per seat |
| `API-006` | Beacon | `DELETE /eth/v1/remotekeys` read its body through a derived `Deserialize` and checked no pubkey before deleting, so a request naming a held remote key and a malformed one deleted the held key from memory and disk and answered `200`. `POST` judged each pubkey on its own, importing the well-formed ones beside a malformed one, and `parse_pubkey` took 96 hex digits without their `0x`. Both bodies, and each `remote_keys` entry, were also read from a JSON array by position, and an explicit `"url": null` was read as an absent `url`, which sends the key to `--web3signer-url`. On all four key routes (`POST` and `DELETE` on `/eth/v1/keystores` and `/eth/v1/remotekeys`) `axum::Json` parsed the body's bytes, and `serde_json` skips a member a request does not define without checking that it is UTF-8, so a request whose keys were valid and whose ignored member was not UTF-8 imported or deleted them. `POST` on the fee recipient, graffiti and gas limit routes read its body the same way, and set the value from such a request. | Both routes check every pubkey with `is_pubkey_text` (`^0x[a-fA-F0-9]{96}$`) before the definitions lock is taken, and refuse the whole request with a JSON `400` naming the first that does not match; the store and the definitions file are unchanged. Checked with a well-formed key beside six malformed spellings on import (`not-a-pubkey`, `0xnope`, the 96 digits without `0x`, `0X` before them, 98 digits, `0x` and 96 characters ending in `g`) and beside four on delete (`not-a-pubkey`, `0xnothex`, the digits without `0x`, the one ending in `g`), both keys held, each request sent once with the definitions lock free and again while the test holds it. `ImportRequest`, `ImportRemoteKey` and `keystores::DeletePubkeysRequest`, which both delete routes read under all three of its names, are read only from objects, members they do not define ignored: the same members by position in an array, `null` or a string is refused. A `url` that is present is read as a string, so `null`, a number, an array or an object is refused; an omitted one still means `--web3signer-url`. Past these checks each key gets its own status, so an unusable `url` (`ftp://signer`) is an error for that key alone. The four key routes and the four `POST` setting routes (fee recipient, graffiti, gas limit and builder config) read their body through `keystores::Utf8Json`: a body that is not UTF-8 is a JSON `400` that does not quote it and changes nothing, with the bytes in an ignored member at the top, in a `remote_keys` entry or nested deeper, or in a builder's `url`; each setting request is answered `202` once text takes the bytes' place. Any other body gets `axum::Json`'s answer, compared with it for eleven `Content-Type`s and seven bodies; a missing or non-JSON `Content-Type` and a body one byte past the limit stay a JSON `400` on each route. |
| `API-007` | Beacon | `POST /eth/v1/validator/duties/attester/{epoch}` and `.../duties/ptc/{epoch}` answered an index the head state's registry does not hold with no duty. The validator duty routes answered JSON to an `Accept` refusing it, read a body under any `Content-Type` (past the size limit, a `413` before any `415`), and took a committee subscription's or proposer preparation's members by position from an array and its numbers with a sign or padding; `attestation_data` served no SSZ. `serde_json` parsed the JSON bodies' bytes and skipped a member a request does not define without checking that it is UTF-8, so a committee subscription, a proposer preparation, a payload attestation or signed proposer preferences beside such a member took effect and was answered `200`. The `slot` and `committee_index` queries of `attestation_data`, and the `slot` queries of `payload_attestation_data`, the payload attestation pool listing, `states/{state_id}/ptc` and the proposer preferences listing, took a leading `+`, which Rust's `u64` parser accepts. `beacon_committee_subscriptions` joined an unknown aggregator's subnet. A `q` that did not parse as an `f32` fell back to weight `1` (or to a later `q` that did), and one out of range was clamped into it; a second `Content-Type` line went unread. The payload attestation and proposer preferences submissions read JSON through the containers' derived `Deserialize` (arrays for objects, signed or padded numbers, hex without `0x`), and every object skipped a repeated member it does not define; the pool took more than `PTC_SIZE` messages; the preferences route took no `Eth-Consensus-Version`, and cached preferences whose publish failed, so a retry was answered `200` unpublished; a poisoned pool lock made every later vote submission panic. | Both duty routes refuse an unknown index with a JSON `400`, the PTC route before a pre-gloas epoch is answered empty, and answer the registry's last validator. The routes answering JSON refuse an `Accept` without JSON with a `406`, before anything else; the two answering a `200` with no body serve `text/html` and `application/octet-stream` alike. `attestation_data` answers the SSZ `AttestationData` with `Eth-Consensus-Version` on `Accept: application/octet-stream`, the same data as its JSON. Every JSON `POST` answers `text/plain` with a JSON `415`, a 3 MiB body included, and a body that is not JSON, or JSON of another shape, with a JSON `400`. A body that is not UTF-8, its bytes in an ignored member at an entry's top level or nested deeper, is a JSON `400` that does not quote it, and nothing is joined, recorded, pooled, cached or published; with text in the bytes' place each body is read and answered as any other. Entries are read only from objects whose numbers are quoted unsigned decimals: `+1`, ` 1 `, a bare `1`, an array entry and a repeated member are each a `400`; a signed path epoch or body index is a `400` on every duty route. Each `slot` and `committee_index` query is one unsigned decimal named once: signed (`%2B`, a `+` once decoded), padded (a raw `+`, which decodes to a space), repeated, empty or missing where required, each is a JSON `400`. An unknown validator in a committee subscription, the aggregator's beside known entries, is a JSON `400`, and nothing is recorded or joined. Each media check is a layer of its method's route: a method a path does not serve is a `405` whatever `Accept` and `Content-Type` say, and both selection routes answer an `Accept` refusing JSON with a `406`. A `q` that is not a `qvalue` (`2`, `+1`, `1e0`, `abc`, a bare `q`) weighs `0`. `Content-Type` named on two lines, in either order or agreeing, is a `415`. Payload attestations and signed proposer preferences written with an array for an object, a signed, padded or bare number, a root, signature or fee recipient without `0x`, with another case of prefix or another length, or a member named twice (defined or not, at either level) are a JSON `400` before any entry is judged, and nothing is pooled, cached, claimed or published; so is a padded, unprefixed or wrong-length fee recipient of `prepare_beacon_proposer`. `PTC_SIZE + 1` valid votes are a `400` in JSON and SSZ alike, `PTC_SIZE` are taken. Preferences without `Eth-Consensus-Version` are a `400`, and preferences whose publish failed are not held, so the retry is published; the market takes back only that very message, never other preferences under its slot and dependent root. With the pool's lock poisoned, a vote is still pooled and published and the pool still listed. |
| `NET-004` | Beacon | Column and envelope answers were filtered to what was asked for, and an envelope range sorted, before anything judged them, so an answer past its request's count, padded with unrequested items, repeating one, out of order, mixing two blocks at one slot or naming one block at two was used for whatever was left of it. A column range request relied on the custody set being sorted for the order the answer must keep. `BeaconBlocksByRange` answered a window past `u64::MAX` with nothing, and `DataColumnSidecarsByRange` could not serve slot `u64::MAX` | An answer is judged whole, as received, before any of it is checked, forwarded or credited: its count against the request and the protocol's ceiling, every slot, column and root against those asked for, no item twice, and for a range strictly ascending order, one signed block per slot and one slot per block. A refused column range is dropped, a refused by-root answer fails its attempt so another peer is asked, and a refused envelope range releases range sync with nothing forwarded. A range request names its columns ascending and once each, and every range is served up to `u64::MAX`, itself included |
| `API-008` | Beacon | Since PR 1117, `contribution_and_proofs` submissions share gossip's seen caches, and a contribution whose bits an admitted one already held was refused as `covered_bits`. Lighthouse's validator client signs one contribution per subnet aggregator over the same aggregate and sends them in one request, so every one after the first failed. Answering every covered one as a success would also have answered for a cover no peer may ever get: another request's submission still being published, or one whose publish failed. | A contribution is published at most once, across gossip and any number of requests: a copy of one still being published is refused as covered, and one no peer took is published again when submitted again. A valid contribution refused for covered bits alone is a success that publishes nothing and is not reported on the event stream, when the cover is one the network has (admitted from gossip, or a submission a peer took) or one admitted earlier in the same request. Covered only by other requests' submissions no peer has yet, it stays a `covered_bits` failure, so its client can try another node. A forged copy and a second contribution from an aggregator already admitted stay refusals. |
| `API-009` | Beacon | Since PR 1142, blobs and proofs an envelope's body sends back as this node's own production cached them are gossiped from the cache with their cell proofs unverified, which took 0.5 to 1.2 s off each self-built envelope with blobs on orb-devnet-0. The exemption rests on where the cached ones came from, this node's execution client, so it must not reach what only the caller vouches for: a guard that took the cache whenever it held an entry for the block, or compared the blobs but not the proofs, answers a body nobody verified with a `202`, and one that stopped verifying the caller's blobs gossips columns their proofs do not back. | The cache is taken, proofs unverified, only for blobs and proofs equal in full, byte for byte, to what this node's production cached under the envelope's own `(slot, block_root)`. Blobs that differ, other proofs under the same blobs, one blob or one proof more or fewer, and a match only under another slot or block root are the caller's: their cell proofs are verified against the bid's commitments before anything is gossiped, and a body that fails is a `400` that publishes nothing. |
| `GOSSIP-001` | Beacon | The attestation and aggregate finalized-ancestry rule read the finalized block off the vote state's `block_roots` alone, so a finality lag past `SLOTS_PER_HISTORICAL_ROOT` slots ignored every vote; the block-tree walk that answers past it scanned every `LiveChain` row per call, once per repeated vote | Past the window, the vote state's own finalized or justified checkpoint answers when it equals the store's finalized one, epoch and root (the genesis placeholder only as the finalized record of a state whose store is finalized at epoch 0), else a walk by point reads down `LiveChain` whose conflicting answer is an IGNORE; it ends unknown on a link that does not go down in slot, and its settled answers are cached per finalized checkpoint and root (4,096), forgotten by every `LiveChain` delete and never kept across one |
| `STORE-001` | Shared | The finalized-state prune range-deleted from slot 0, so the genesis state went with the first finalized snapshot interval and the Beacon API's `genesis` state id answered 404 for the rest of the directory's life | The prune starts at slot 1 at the earliest. A genesis-anchored directory reads its genesis state and block back from a reopened store after finality has moved past several intervals, on lean through `prune_old_data` (the block proof prune running across slot 0 too) and on beacon through the `genesis` state and block ids. A directory anchored at a checkpoint answers the `genesis` block and state ids with a 404, never with its anchor |
| `CFG-001` | Shared | A key a `config.yaml` omits reads as mainnet's value, and `Config::lean()` is built over mainnet's. Once mainnet schedules gloas, a default left to that rule forks a network that never named gloas at mainnet's epoch, and gives one whose gloas is later than mainnet's, or unscheduled, a gas limit entry before its own gloas epoch, which `GasLimitSchedule::check` refuses at startup. The validator client's reading of a beacon node's spec starts from the same defaults. | An absent `GLOAS_FORK_EPOCH` is `FAR_FUTURE_EPOCH` and an absent `GAS_LIMIT_SCHEDULE` is empty, checked with a file naming neither, with gloas unscheduled by name and with gloas at epoch 600000, the last two passing the schedule's check. `Config::lean()` has gloas at `FAR_FUTURE_EPOCH` and an empty schedule. Mainnet's config decoded from SSZ has an empty schedule, which its encoding leaves out. A spec response without the gloas keys leaves gloas unscheduled in the validator client, and one with `GLOAS_FORK_EPOCH` but no `GLOAS_FORK_VERSION` is an error naming the missing key. `/eth/v1/config/spec` reports mainnet's entry with quoted values, and an empty schedule as `[]`. |
| `NET-005` | Shared | Requests went to libp2p as they were asked for, with no count of what a peer already had open. The specification allows two concurrent requests per protocol ID, and a responder may penalise a third: Lighthouse refuses it with `RateLimited` and lowers the requester's score until it disconnects and bans it. One data column lookup per held block, all to the same custodian, passes that limit in ordinary operation. | At most two requests open per peer and beacon protocol, versions counted together, on every path that asks; lean's protocols are uncapped. The rest wait oldest first, at most 256 per peer and protocol and no longer than the protocol's response timeout, and each ends exactly once under the id its caller was given. A place frees once per request, and only for a request of the present stay. |
| `FC-001` | Beacon | EIP-8560 disables attester slashings from an epoch each network sets (`ATTESTER_SLASHINGS_DISABLED_EPOCH`), and one reaches a node by eight paths: block import and its speculative transition, block gossip, the publish route, the blinded one, block production, the slashing topic, the Beacon API's pool route and the chain actor's own queue. A path that misses the rule imports, relays or proposes a block its peers refuse. A clock read without the gossip disparity, or before genesis, starts the rule at another moment than the network does. | From that epoch, in fulu or later, a block carrying an attester slashing is refused by import, speculation, gossip and both publish routes, judged by its own slot's epoch, and produced blocks carry none. A standalone slashing is ignored from `MAXIMUM_GOSSIP_CLOCK_DISPARITY` before it, never before genesis, without reaching the pool, a peer or fork choice. Earlier blocks, and a network whose config does not set the key, are unaffected, and `--disable-eip-8560` turns all of it off. |
| `SYNC-002` | Shared | `verify_beacon_anchor_pairing` trusted any non-zero `state_root` in the state's `latest_block_header` and filled a zero one in with the state's own root, whatever the slots, so a same-slot state with changed fields passed beside the genuine block when its header cached that block's root, and a state past its block with an unfilled header passed beside a block committing to it. `get_forkchoice_store` took a zero historical root, and a header ahead of its state, when the block committed to that header. Both refused the genuine pair of a fork's empty first slot, whose state is on the new fork and block on the old one, and `get_forkchoice_store` panicked on a lean pair. It wrote the anchor in seven commits or more, panicking when one failed, and saturated a clock past the millisecond range. `GET /lean/v0/states/finalized` zeroed the header's root whatever the state's slot, so a state past its block was served with its historical root gone, and panicked on a finalized state that was missing, unreadable or not lean's. The lean rebuild from diffs followed cyclic links for ever, rebuilt a state from a diff that names another base or slot than its block's header, and panicked on a slot that did not advance or outgrew the history's limit; another block's snapshot was served as the finalized block's state, or taken for the base of its diffs, a damaged block header was taken for the block's, and a snapshot with no root in its header was handed on without it, over which the state writer panicked on the next child, as it did on the first child of a state past its block. A state was rebuilt from a diff under a header with a zero `state_root`. `anchor_pair_is_consistent` paired a lean state past its block with a block committing to that state | Both beacon checks recompute the root at the block's own slot from the state with the field zeroed, use the historical root past it, and refuse a zero historical root (checked with a block committing to zero in both, and to the state's own root in the pairing check) and a header ahead of its state. A same-slot state caching its real root is accepted, and the store keeps the recomputed one. A phase0 block at the last slot of epoch 0 pairs with the altair state at the first of epoch 1 when the schedule activates altair there, and with none of three other schedules; a fulu block under a gloas state gets no gloas records; two forks at one slot, and a lean state or block, are refused. Times past `u64::MAX` milliseconds are refused with nothing written, up to the last that fits. The anchor goes in as one commit, holding row for row what the separate writers put down, and with the backend refusing the batch, the write to any one of its seven tables, the delete of a stale diff or the commit, the error is returned and the rows there before are there unchanged, with none added. The lean export clears the root only when `state.slot == state.latest_block_header.slot` and serves a state advanced by `process_slots` byte for byte as stored, its historical root distinct from its own; a missing finalized state is a `404`, and a checkpoint or state row that does not decode, a state that is not lean's, a header ahead of its state, a zero root past the block, a diff that skips its block's parent, one at another slot than its block's, a block at an impossible slot, a header whose `body_root` changed (the finalized block's or its parent's), a cycle of one or two and the sound snapshot of the block one slot later, or of a sibling at the same slot, are each a `500`, the last two on a second request too. A diff over an older block's state advanced to its base's slot is refused, and a snapshot whose header differs from the stored one in any one field is refused at and past the block's slot, as every snapshot is before it. A zero `state_root` is taken at that slot alone and in the state the block commits to, and a child is written and read back over such a snapshot. The child at slot 6 of a block at slot 3, over that block's state advanced to slot 4 and read from cold, is written as a snapshot with no diff, its own child at slot 7 as a diff, and both read back whole. A diff under a header with a zero `state_root` is refused, the target's own or its parent's, while the same header with no state row is a block with no state. What is refused is not cached. A lean state one slot before its block, or one or four past it, is not paired with a block that commits to it |
| `STORE-003` | Shared | Import asked whether it already held a block's post-state by looking up the block's row first, by root alone. For a new block no row exists, and finding that out read a data block from disk on every import. | The state tables are asked by slot and root, and a block with no state is answered without looking up its row. The answer is the same wherever a state can be, a state on disk counts only at its block's own slot, and a failed read is an error. |
| `EVENT-001` | Beacon | A head's events waited for the `forkchoiceUpdated` answer even when its payload was already `VALID`. Sent before the answer on that payload's verdict alone, they can report the head or the finalized block optimistic for good, or not optimistic when nothing vouched for it, and a gloas head whose payload was then refused stayed announced as full. | A head is announced early only when its payload is `VALID` on record and nothing else the store tracks, the finalized block's record included, is waiting for a verdict. Any other waits for the answer. A gloas head that gains or loses its payload gets another `head_v2`. |
| `FC-002` | Beacon | The chain actor verified the signature of every payload attestation again, a BLS verification per vote on the thread that imports blocks, though gossip and the Beacon API had each verified it. Dropping that check leaves the actor counting whatever a sender hands it. | Each sender hands over a vote only after its signature verified: gossip on `Accept` alone, the API after its own checks. The actor counts it with no second verification, and refuses one for another slot or from outside the committee. |
| `ERA-001` | Beacon | An era download that stalled or was cut short failed the whole replay. Resuming one can join parts of two files, or leave a gap or an overlap where the host sends another part than the one asked for. | A resumed request names the file its first bytes came from. A whole file sent instead replaces them, and a part is appended only when it runs from where the download stopped to the file's end. Attempts are bounded, and a file the host does not have is not asked for again. |
| `NET-006` | Shared | Gossipsub counts bytes per full topic name, and by default counts up to 50 topics this node never joined. A topic name is the sender's to write, so serving those counters as they are lets a peer add series and choose their labels. | Bytes are summed by topic kind under a fixed set of labels, a topic of no known kind has none, and only topics this node joined are counted. |
| `FC-005` | Beacon | An all-zero `latestValidHash` walked past every unfinalized block onto the finalized one, which keeps its cached payload hash and which no verdict removes. `invalidate_subtree` and `condemn_gloas_payload` then refused it and removed nothing, so a head the execution client had refused stayed the head for good. | Both walks stop above finality and answer the earliest block, or payload, there. The refused branch goes whole, the finalized block stays, and that the verdict reached it is logged as an error. |
| `FC-003` | Shared | Block answers to peers and the lean block routes read the block row, which a block parked for its parent has too. A beacon block an `INVALID` verdict removed from fork choice keeps its post-state and Beacon API summary, which import, gossip and `has_admitted_block` each read as "imported": it was served, its children were imported on it, what was waiting on it was released later, and the envelope route published its envelope. | Answers and routes go through `has_admitted_block`, which refuses a block whose verdict is `INVALID` unless it is a gloas block still in fork choice or finalized. `Store::is_evicted_block` tells an evicted block, import, gossip and the envelope path refuse it, the envelope route waits for an admitted block, and each evicting verdict drops what was held on what it evicted. |
| `FC-004` | Beacon | The epoch-start restart from the observed justified checkpoint and the root restored after a restart are the two ways a root is confirmed that never ask `is_one_confirmed`, the only place that looks at the execution client's verdict. | Neither root is reported while its block is optimistic. The restored one is kept until its verdict is in. |
| `GOSSIP-002` | Beacon | The column chain checks advanced a parent past its lookahead before asking whether it is on the finalized chain, with no bound on the epochs, for any header a validator signed, and read the state of a parent from before finality to refuse it. Proposer preferences, judged before their signature, scanned all of `LiveChain` and advanced their dependent state without bound. | A parent at or below finality is refused on its block row, one off the finalized chain before it is advanced, and one other than the head past 16 epochs is ignored. A dependent root is answered from the head's state or a seek past the dependent slot, and a dependent state advances at most four epochs. |
| `DA-005` | Beacon | A gloas root was held to the slot of the first sidecar parked for it, and that slot is the sender's word. One sidecar naming a wrong slot had every honest gossiped column of the block dropped. | The block's stored row decides once there is one, and what was parked under another slot is dropped. Until then the columns that lost are remembered and asked for by root when the block imports. |
| `STORE-004` | Shared | `repair_head` returned at once when the head had a state, and otherwise removed only the blocks between the head and the ancestor it rewound to. A stateless leaf on another branch stayed in `LiveChain`, where `get_head` fails on it, and hopped blocks kept the summaries that read as "imported". | Every live block above the finalized one with no state and no descendant with one goes, with its summary, slot and parent rows, in one batch with the head's move. Which have a state is read from keys alone. |
| `STORE-005` | Beacon | `unframe` sliced a stored frame unchecked, the walks to a snapshot followed whatever base it named, and its target length was allocated as read. `execution_payload_envelopes_of` expected every named block's row to give its slot, on the P2P actor. | Each is an error with its reason: a short frame, a base not earlier than its child, more deltas than an interval has slots, a target past 1 GiB. The state writer, whose thread died on a corrupt parent row, writes a snapshot instead. A corrupt block row fails the envelope plan, which is answered with a server error. |
| `DA-006` | Beacon | An envelope waiting for its columns was held on the builder's signature alone, one per block, and one that failed the gossip rules was logged as not seen and held all the same. A builder that won its bid could sign a second envelope over the same block hash, have it arrive first, and shut its own honest one, or its proposer's block, out until the columns came in. | It is now held only once it passed every check it is applied under and hashes to the bid's block hash, and a refused one leaves the place to the next. A rule that cannot be answered still refuses nothing, so the finalized block's own envelope is held as before |
| `DA-007` | Beacon | `data_column_sidecars_of` asked only for a block row, which a parked block has too, so a peer naming its root was served the columns of a block whose state transition had not run, and of one whose payload the execution client had refused. | Both are now passed over like a root this node does not hold |
| `GOSSIP-003` | Beacon | Slashings and payload attestations took their domain from the head state's `fork`, so past a fork boundary, and until a block of the new fork was imported, a valid one was a REJECT. So was any operation of a validator deposited or activated since the head, while the head was behind the clock, and a sync or payload vote whose committee the head could not name when it did not know the validator either. | The domain is now the one the head will have at the clock's epoch, and what only a later head can answer is an IGNORE |
| `GOSSIP-004` | Beacon | `cheap_checks_gloas` left a sidecar's shape to the stateful checks, so an empty or oversized one took a blocking-pool permit, a block read and, for an unknown block, a place in the queue. | The rules that need no bid now run inline |
| `NET-007` | Shared | No by-root handler refused an answer of more blocks than the one asked for, and both range handlers dropped the blocks outside the range and took the rest, so a peer could pad an answer with as many as the wire allows. Lean hashed its by-root and range answers on the P2P actor, and never checked that a range was one chain. | Answers are now refused whole, and lean's are checked on the blocking pool as beacon's are |
| `API-012` | Beacon | The sync contribution route asked only whether the block was optimistic, which none is on a node without an execution client, and `produceBlockV4` built on a pooled bid there. | Both answer `503` without an execution client, whatever bids the node holds; a malformed request is still a `400` |
| `GOSSIP-005` | Beacon | `join_aggregator_subnets` skipped a duty on a subnet the node already backbones, but votes are pooled only for the subnets recorded there, so an aggregator whose committee fell on one of the 2 backbone subnets of 64 found no votes of others to aggregate. | Every duty's subnet is recorded; only the topic's join, leave and move at a fork boundary skip a backbone subnet, which its digest's own topics carry. |
| `API-010` | Beacon | `produceBlockV3` built on whatever head it found, where `produceBlockV4` refuses an optimistic one, and the build started ahead of the slot did the same. All three calls that start a build took the `payloadId` of a `forkchoiceUpdated` answer without reading its status. | Both endpoints answer `503` on a head whose payload is not `VALID`, before anything is built or bid for, and no build starts ahead on one. The engine client hands back a build id only beside `VALID`, for V3 and V4. |
| `SYNC-003` | Shared | Checkpoint sync collected each response whole, whatever its length, with no bound but the read timeout, which every byte resets: a peer could send without end, or a byte now and then, and take startup's memory or its time. | Bodies are read chunk by chunk, up to 1 GiB for a state and `MAX_PAYLOAD_SIZE` for a block or an envelope, on both chains; a longer `Content-Length` is refused first. A request may take 30 minutes in all. Either failure moves on to the next URL. |
| `SSZ-001` | Beacon | Epoch participation moved from a tree of nodes to flat pages that keep their own hashes, and a root trusts every hash not marked stale. A write, an append or a rebase that misses a mark, or shares the wrong page, gives a wrong state root, and the node refuses valid blocks. | Every write and append marks its chunk, a rebase shares a page only when its values are equal, and random sequences of operations give the roots and encodings of the lists of nodes built from the same values, bounded and progressive. A list past its limit, a partial value and a nonzero default are refused. |
| `SYNC-004` | Shared | A range answer with no block failed its peer and moved nothing, so range sync never passed a batch-long run of missed slots, and the honest peers asked for it became suspects whose claims stopped counting. | An empty answer below the head its sender claims moves that peer's own next request alone. It is settled by the peer's next blocks, which must build on a block from before the slots, or else by a failure: another peer's block in the slots, once it imports, an empty answer at the claimed head, a claim taken back, the peer leaving, or a stall window with nothing to settle it, not counting the time spent on other peers. A head whose block this node has is judged by the block's slot, not the claimed one. A batch from above the cursor has to link below it whoever sent it, and one from a peer that has left is dropped and asked at once of another. |
| `SYNC-005` | Beacon | The genesis block was rebuilt with an empty body at every fork, but a gloas genesis block carries the state's own payload bid, so the node refused the genesis of a network that starts at gloas, Ephemery's among them. | The body follows the header's `body_root`: the state's bid, or empty where the header commits to an empty body. |
| `SYNC-006` | Beacon | Range sync fetched on while import fell behind. The chain actor holds 512 envelopes for blocks not yet imported and dropped the rest, and each was then asked for by root when its child came up. | The next batch waits while three handed over are not imported, judged by each batch's last block. |
| `VC-001` | Beacon | Outside distributed mode a subscription round sent every duty held, those whose slot had passed included. Nimbus answers the first one two slots old with a 400 and drops the entries after it, so a round sent mid-epoch, to a node just let back in or after a reorg, was lost whole or in part. | A round names the duties from the first slot still to be served on, and is not sent when none is left. |
| `GOSSIP-006` | Beacon | Gossipsub charges an invalid message only on a topic with score parameters, and the column topics had none. An invalid column, rejected at once or after its gloas block imported, cost its senders nothing, and this node has no other peer score to charge. | Every column subnet has parameters under every held digest, for invalid messages alone. An invalid column costs what an invalid message costs on any other scored topic; one block of them does not disconnect a peer, two do. |
| `PEER-009` | Beacon | A column the chain checks refused cost the peer that served it nothing beyond that one by-root lookup, and nothing at all by range, so it was as likely as any other to be asked next. | The peer is asked for no column for 30 minutes, reconnected or not. What it says it keeps sets off no lookup meanwhile. An ignored, parked or unjudged column is held against nobody, nor is one of a branch that conflicts with this node's finalized checkpoint. |
| `API-013` | Beacon | Both clients' versions were appended to the graffiti of every block, with no way to opt out. | `--disable-graffiti-client-versions` leaves the graffiti as the validator client sent it. Without the flag nothing changes. |
| `SYNC-007` | Beacon | The envelope check expected a block's own post-state. A checkpoint anchor whose epoch starts with an empty slot has a later one, so its envelope failed on the block root, the slot and the timestamp, and every block after the anchor waited for that payload for good. | The four fields that follow the slot are read from the state's latest block header. On a block's own post-state nothing changes. |
| `API-014` | Beacon | Only `prepare_beacon_proposer` and builder registrations had the node prepare for a proposer. The Beacon API deprecates the first from gloas on, so a validator client that sends signed preferences alone had every payload build started at its slot. | Preferences submitted to this node are marked in the builder market and register their proposer for that slot. |
| `CFG-002` | Shared | Both HTTP servers bound `--http-address`, so letting a Prometheus on another host scrape a node exposed the API, which trusts its callers, as well. | `--metrics-address` moves the metrics server alone. |
| `GOSSIP-007` | Beacon | A parent state that could not be read was read again, and failed again, once for every data column of a block: up to 128 times on one validation permit. | The first read that fails, whatever the error, drops the whole group; the next group reads again. |
| `SYNC-008` | Shared | A connected peer that once reported a head past the wall clock and then stopped answering stayed in the `future` count and the slow-clock majority for good. | Such a report ages out with the others. |
| `MET-001` | Shared | A node resuming a data directory reported head, justified and finalized slot 0 until its first tick ended. | The slot gauges are read from the store before the metrics server starts. |
| `STORE-006` | Shared | Eight scans dropped the rows a backend iterator failed on, so a failure partway gave the blocks before it as the whole live chain: fork choice lost branches, the equivocation check before a publish passed a slot it had not read, and a resume brought optimistic blocks back as validated ones, or forgot the payloads refused before it. A key or a value of the wrong length panicked its reader, and a block's own entry that did not read was taken for a missing one. | A scan returns the failure. The head, votes, invalidations and prunes wait for one that reads, the equivocation check is a `500`, and the resume fails. A row that does not decode is the same failure. |
| `DA-009` | Beacon | The record of blocks a reconstruction was tried for refused new blocks at 4,096 until finality moved, so after some 13.7 hours without it a supernode rebuilt nothing more. | A new block takes the place of the oldest one that ended for good, else of the oldest waiting for another try, never of one with a job. |
| `NET-009` | Shared | A remote signer's answer, a telemetry server's error and an execution client's answer were read to their end, whatever their length, and so were an era host's index page and a benchmark corpus's blocks and states. Their text went into errors and the log as it came, and a builder's kept its bidirectional marks and line separators. | Answers are read up to 16 KiB, 4 KiB and 128 MiB, an index page up to 16 MiB, a block and a state up to checkpoint sync's caps, and the text kept is cut short, on one line, control characters written out. |

### Evidence

Every invariant of this section was verified again, together with S1's, at
`1a38037a`; that run is recorded under S1 above.

The tree that merged S0's network bounds with its Beacon API bounds and S2, 16
enforced invariants, was verified at `903bf770`. Before that merge, the network
bounds and the Beacon API bounds were each verified on their own clean commit.

#### Merged tree, at `903bf770`

All results are for the clean merge commit `903bf770d58de233a0f7bc9912025a8fb9265700`.

`./soundness/verify.sh --full` exited 0 in `1383` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 634, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 23 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0 table matches the registry's 13 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 72 passed, by exact name, in 23 groups: NET-001 2, NET-002 13, NET-003 9, CPU-001 5, STATE-001 10, SYNC-001 10, DA-001 6, DA-002 8, API-001 1, API-002 1, API-003 2, API-004 1, LC-003 1, LC-001 1, LC-002 1, REW-001 1 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 53 of 53 killed, every test of each invariant run for each patch (baseline: the same 72 tests passed in the disposable worktree first) |

Kill matrix (RAN: tests of the invariant run with the patch applied;
FAILED: how many of them failed). The 44 network rows are the same, row by
row, as at `0c2fc8a6`, and the nine Beacon API rows as at `a4b68e21`:

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `api-001-updates-cap-129.patch` | API-001 | KILLED | 1 | 1 | `beacon::light_client::tests::updates_are_bounded_consecutive_and_overflow_safe` |
| `api-002-filter-empty-widens.patch` | API-002 | KILLED | 1 | 1 | `beacon::rewards::tests::invalid_filters_never_expand_to_the_registry` |
| `api-003-permit-dropped-early.patch` | API-003 | KILLED | 2 | 1 | `beacon::admission::tests::reward_body_owns_memory_until_the_final_retained_chunk_drops` |
| `api-004-lru-single-eviction.patch` | API-004 | KILLED | 1 | 1 | `beacon::coalesce::tests::reward_cache_never_exceeds_its_byte_or_entry_budget` |
| `cpu-001-api-slashing-without-its-own-gate.patch` | CPU-001 | KILLED | 5 | 2 | `beacon::operations::tests::an_attester_slashing_takes_its_own_gate_before_a_submission_permit` |
| `cpu-001-dropped-slashing-frees-its-gate.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::operations::tests::a_dropped_attester_slashing_keeps_its_gate_until_its_checks_return` |
| `cpu-001-slashing-keys-on-the-global-pool.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::gossip::operations::tests::an_attester_slashing_is_checked_while_rayons_global_pool_is_busy` |
| `cpu-001-slashings-share-the-attestation-pool.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::verdict::tests::an_attester_slashing_burst_leaves_block_and_attestation_permits_free` |
| `da-001-actor-rebuilds-a-cold-parent-state.patch` | DA-001 | KILLED | 6 | 1 | `beacon_columns::tests::a_cold_parent_state_is_not_rebuilt_on_the_actor_to_park_a_sidecar` |
| `da-001-cold-state-reads-unbounded.patch` | DA-001 | KILLED | 6 | 1 | `store::tests::rationed_state_reads_rebuild_a_bounded_number_of_distinct_roots_at_once` |
| `da-001-inclusion-proof-after-parent-state.patch` | DA-001 | KILLED | 6 | 1 | `beacon::gossip::column::tests::a_bad_inclusion_proof_is_refused_before_any_parent_state_read` |
| `da-001-overloaded-column-settles-reconstruction.patch` | DA-001 | KILLED | 6 | 1 | `beacon_blobs::tests::an_overloaded_column_leaves_the_attempt_to_be_retried` |
| `da-001-panicked-rebuild-entry-left-behind.patch` | DA-001 | KILLED | 6 | 1 | `state_writer::tests::a_rebuild_that_panics_alone_leaves_no_entry` |
| `da-001-panicked-rebuild-released-by-its-first-caller.patch` | DA-001 | KILLED | 6 | 1 | `state_writer::tests::a_miss_after_a_leaders_panic_joins_the_waiter_that_took_over` |
| `da-002-contested-copy-not-asked-again.patch` | DA-002 | KILLED | 8 | 2 | `beacon_columns::tests::a_contested_unverified_copy_has_its_column_asked_for_again_on_replay` |
| `da-002-fulu-column-parked-before-its-proofs.patch` | DA-002 | KILLED | 8 | 1 | `beacon::gossip::column::tests::an_altered_fulu_column_is_refused_before_it_can_take_a_parking_place` |
| `da-002-gloas-copies-read-as-one.patch` | DA-002 | KILLED | 8 | 1 | `beacon_columns::tests::a_second_different_gloas_copy_has_its_column_asked_for_again_on_replay` |
| `da-002-one-copy-per-column-judged.patch` | DA-002 | KILLED | 8 | 1 | `beacon::column_checks::tests::an_altered_first_copy_does_not_keep_out_a_valid_second_one` |
| `da-002-verified-copy-cannot-replace-a-parked-one.patch` | DA-002 | KILLED | 8 | 1 | `beacon_columns::tests::an_unverified_parked_copy_gives_way_to_a_verified_one` |
| `da-002-verified-header-parked-as-unverified.patch` | DA-002 | KILLED | 8 | 1 | `beacon::gossip::column::tests::only_checks_that_park_unverified_headers_park_one_no_state_can_check` |
| `lc-001-wrong-gloas-execution-index.patch` | LC-001 | KILLED | 1 | 1 | `beacon::light_client::tests::every_fork_branch_proves_only_its_committed_leaf` |
| `lc-002-reversed-attested-slot.patch` | LC-002 | KILLED | 1 | 1 | `beacon::light_client::tests::better_update_is_strict_and_obeys_every_tiebreaker` |
| `lc-003-reserialize-latest-json.patch` | LC-003 | KILLED | 1 | 1 | `beacon::light_client::tests::latest_hits_do_no_storage_hashing_or_encoding` |
| `net-001-control-cap-is-frame-bound.patch` | NET-001 | KILLED | 2 | 2 | `tests::a_hello_over_the_control_cap_is_refused_whole` |
| `net-002-block-answer-read-whole.patch` | NET-002 | KILLED | 13 | 3 | `req_resp::codec::tests::a_stored_block_answer_reads_one_block_ahead_of_a_stalled_peer` |
| `net-002-error-chunk-read-as-short-answer.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::codec::tests::a_block_answer_that_stops_on_an_error_chunk_reads_as_that_error` |
| `net-002-failed-block-read-keeps-its-permit.patch` | NET-002 | KILLED | 13 | 2 | `req_resp::codec::tests::a_block_answer_ending_on_a_failed_or_panicking_read_gives_every_permit_back` |
| `net-002-lean-block-answer-read-whole.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::codec::tests::a_stored_lean_block_answer_reads_one_block_ahead_of_a_stalled_peer` |
| `net-002-lean-by-root-answers-every-repeat.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::handlers::tests::a_lean_by_root_answer_names_a_repeated_root_once` |
| `net-002-lean-by-root-uncapped.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::handlers::tests::a_lean_by_root_answer_looks_at_no_more_than_max_request_blocks_roots` |
| `net-002-writer-cuts-below-the-readers-limit.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::encoding::tests::the_writer_sends_exactly_the_payloads_the_reader_accepts` |
| `net-003-by-root-answer-hashed-on-the-actor.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_beacon_by_root_answer_is_hashed_off_the_calling_thread` |
| `net-003-by-root-hashing-unbounded.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::by_root_answers_are_hashed_under_a_bounded_number_of_permits` |
| `net-003-exported-by-root-request-untracked.patch` | NET-003 | KILLED | 9 | 3 | `req_resp::handlers::tests::an_answer_to_the_exported_by_root_request_is_taken` |
| `net-003-lean-gossip-block-hashed-on-the-actor.patch` | NET-003 | KILLED | 9 | 1 | `gossipsub::handler::tests::a_lean_gossip_block_reaches_the_chain_with_no_root_computed_on_the_actor` |
| `net-003-stale-by-root-answer-taken.patch` | NET-003 | KILLED | 9 | 3 | `req_resp::handlers::tests::a_by_root_answer_is_taken_only_while_its_request_is_in_flight` |
| `net-003-stale-retry-supersedes-the-fetch.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_retry_scheduled_after_a_superseded_by_root_request_does_nothing` |
| `net-003-superseded-by-root-failure-spends-the-fetch.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_superseded_by_root_requests_failure_spends_and_cancels_nothing` |
| `net-003-triage-hashes-before-cheap-checks.patch` | NET-003 | KILLED | 9 | 1 | `gossipsub::handler::tests::triage_computes_no_block_root_on_the_actor` |
| `rew-001-per-block-attestation-division.patch` | REW-001 | KILLED | 1 | 1 | `beacon::rewards::tests::accounting_matches_reference_components_across_forks` |
| `rew-001-sync-seat-overwrite.patch` | REW-001 | KILLED | 1 | 1 | `beacon::rewards::tests::accounting_matches_reference_components_across_forks` |
| `state-001-column-proposer-advanced-outside-the-single-flight.patch` | STATE-001 | KILLED | 10 | 3 | `beacon::gossip::column::tests::past_the_lookahead_the_parent_is_advanced_through_the_stores_single_flight` |
| `state-001-each-caller-advances-alone.patch` | STATE-001 | KILLED | 10 | 2 | `store::tests::a_checkpoint_state_is_advanced_once_however_many_ask` |
| `state-001-gossip-advances-outside-the-single-flight.patch` | STATE-001 | KILLED | 10 | 1 | `beacon::gossip::proposer_preferences::tests::checkpoint_states_advance_through_the_stores_single_flight` |
| `state-001-panicked-advance-released-by-its-first-caller.patch` | STATE-001 | KILLED | 10 | 1 | `store::tests::a_leaders_panic_keeps_the_single_flight_and_the_cap_for_its_waiters` |
| `sync-001-by-root-redelivery-takes-over-the-source.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::a_by_root_redelivery_does_not_make_a_parked_range_block_vetoable` |
| `sync-001-child-slot-read-decodes-the-block.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::an_unreadable_pending_child_does_not_stop_its_parents_import` |
| `sync-001-children-never-contradict-a-parent.patch` | SYNC-001 | KILLED | 10 | 5 | `tests::a_fetched_parent_every_waiting_child_contradicts_is_refused_before_its_transition` |
| `sync-001-failed-parent-lookup-panics.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_failed_parent_state_lookup_refuses_the_block_instead_of_panicking` |
| `sync-001-no-precheck-before-multi-slot-transition.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_block_far_past_its_parent_is_prechecked_before_its_transition` |
| `sync-001-range-synced-parent-vetoed.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::a_range_synced_parent_is_not_vetoed_by_the_children_waiting_on_it` |
| `sync-001-unreadable-child-ignored-by-the-veto.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::an_unreadable_child_keeps_a_fetched_parent_from_being_vetoed` |
| `sync-001-unreadable-parent-state-falls-through.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_parent_state_that_fails_to_read_refuses_the_block_before_its_transition` |

The Makefile's two test halves at `903bf770`:

- `make test-consensus`: exit 0 in `46` s; 1,894 passed, 0 failed, 89
  ignored, over 20 test binaries (doc tests included).
- `make test-node`: exit 0 in `159` s; 3,597 passed, 0 failed, 13 ignored,
  over 27 test binaries (doc tests included).

#### Network bounds, at `0c2fc8a6`

All results are for the clean tree at `0c2fc8a6`.

`./soundness/verify.sh --full` exited 0 in `1051` s:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the four clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 13 of 13 listed tests passed (6 drift guard, 7 unit) |
| Lockfile parity | pass: `soundness/` shares 17 crates with the root, `fuzz/` 632, all identical; path packages only the 17 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 15 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0 table matches the registry's 8 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.0-beta.5 |
| Invariant tests | 63 passed, by exact name, in 15 groups: NET-001 2, NET-002 13, NET-003 9, CPU-001 5, STATE-001 10, SYNC-001 10, DA-001 6, DA-002 8 |
| Fuzz corpus replay | 7 of 7 listed tests passed |
| Planted bugs | 44 of 44 killed, every test of each invariant run for each patch (baseline: the same 63 tests passed in the disposable worktree first) |

Kill matrix (RAN: tests of the invariant run with the patch applied;
FAILED: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `cpu-001-api-slashing-without-its-own-gate.patch` | CPU-001 | KILLED | 5 | 2 | `beacon::operations::tests::an_attester_slashing_takes_its_own_gate_before_a_submission_permit` |
| `cpu-001-dropped-slashing-frees-its-gate.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::operations::tests::a_dropped_attester_slashing_keeps_its_gate_until_its_checks_return` |
| `cpu-001-slashing-keys-on-the-global-pool.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::gossip::operations::tests::an_attester_slashing_is_checked_while_rayons_global_pool_is_busy` |
| `cpu-001-slashings-share-the-attestation-pool.patch` | CPU-001 | KILLED | 5 | 1 | `beacon::verdict::tests::an_attester_slashing_burst_leaves_block_and_attestation_permits_free` |
| `da-001-actor-rebuilds-a-cold-parent-state.patch` | DA-001 | KILLED | 6 | 1 | `beacon_columns::tests::a_cold_parent_state_is_not_rebuilt_on_the_actor_to_park_a_sidecar` |
| `da-001-cold-state-reads-unbounded.patch` | DA-001 | KILLED | 6 | 1 | `store::tests::rationed_state_reads_rebuild_a_bounded_number_of_distinct_roots_at_once` |
| `da-001-inclusion-proof-after-parent-state.patch` | DA-001 | KILLED | 6 | 1 | `beacon::gossip::column::tests::a_bad_inclusion_proof_is_refused_before_any_parent_state_read` |
| `da-001-overloaded-column-settles-reconstruction.patch` | DA-001 | KILLED | 6 | 1 | `beacon_blobs::tests::an_overloaded_column_leaves_the_attempt_to_be_retried` |
| `da-001-panicked-rebuild-entry-left-behind.patch` | DA-001 | KILLED | 6 | 1 | `state_writer::tests::a_rebuild_that_panics_alone_leaves_no_entry` |
| `da-001-panicked-rebuild-released-by-its-first-caller.patch` | DA-001 | KILLED | 6 | 1 | `state_writer::tests::a_miss_after_a_leaders_panic_joins_the_waiter_that_took_over` |
| `da-002-contested-copy-not-asked-again.patch` | DA-002 | KILLED | 8 | 2 | `beacon_columns::tests::a_contested_unverified_copy_has_its_column_asked_for_again_on_replay` |
| `da-002-fulu-column-parked-before-its-proofs.patch` | DA-002 | KILLED | 8 | 1 | `beacon::gossip::column::tests::an_altered_fulu_column_is_refused_before_it_can_take_a_parking_place` |
| `da-002-gloas-copies-read-as-one.patch` | DA-002 | KILLED | 8 | 1 | `beacon_columns::tests::a_second_different_gloas_copy_has_its_column_asked_for_again_on_replay` |
| `da-002-one-copy-per-column-judged.patch` | DA-002 | KILLED | 8 | 1 | `beacon::column_checks::tests::an_altered_first_copy_does_not_keep_out_a_valid_second_one` |
| `da-002-verified-copy-cannot-replace-a-parked-one.patch` | DA-002 | KILLED | 8 | 1 | `beacon_columns::tests::an_unverified_parked_copy_gives_way_to_a_verified_one` |
| `da-002-verified-header-parked-as-unverified.patch` | DA-002 | KILLED | 8 | 1 | `beacon::gossip::column::tests::only_checks_that_park_unverified_headers_park_one_no_state_can_check` |
| `net-001-control-cap-is-frame-bound.patch` | NET-001 | KILLED | 2 | 2 | `tests::a_hello_over_the_control_cap_is_refused_whole` |
| `net-002-block-answer-read-whole.patch` | NET-002 | KILLED | 13 | 3 | `req_resp::codec::tests::a_stored_block_answer_reads_one_block_ahead_of_a_stalled_peer` |
| `net-002-error-chunk-read-as-short-answer.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::codec::tests::a_block_answer_that_stops_on_an_error_chunk_reads_as_that_error` |
| `net-002-failed-block-read-keeps-its-permit.patch` | NET-002 | KILLED | 13 | 2 | `req_resp::codec::tests::a_block_answer_ending_on_a_failed_or_panicking_read_gives_every_permit_back` |
| `net-002-lean-block-answer-read-whole.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::codec::tests::a_stored_lean_block_answer_reads_one_block_ahead_of_a_stalled_peer` |
| `net-002-lean-by-root-answers-every-repeat.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::handlers::tests::a_lean_by_root_answer_names_a_repeated_root_once` |
| `net-002-lean-by-root-uncapped.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::handlers::tests::a_lean_by_root_answer_looks_at_no_more_than_max_request_blocks_roots` |
| `net-002-writer-cuts-below-the-readers-limit.patch` | NET-002 | KILLED | 13 | 1 | `req_resp::encoding::tests::the_writer_sends_exactly_the_payloads_the_reader_accepts` |
| `net-003-by-root-answer-hashed-on-the-actor.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_beacon_by_root_answer_is_hashed_off_the_calling_thread` |
| `net-003-by-root-hashing-unbounded.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::by_root_answers_are_hashed_under_a_bounded_number_of_permits` |
| `net-003-exported-by-root-request-untracked.patch` | NET-003 | KILLED | 9 | 3 | `req_resp::handlers::tests::an_answer_to_the_exported_by_root_request_is_taken` |
| `net-003-lean-gossip-block-hashed-on-the-actor.patch` | NET-003 | KILLED | 9 | 1 | `gossipsub::handler::tests::a_lean_gossip_block_reaches_the_chain_with_no_root_computed_on_the_actor` |
| `net-003-stale-by-root-answer-taken.patch` | NET-003 | KILLED | 9 | 3 | `req_resp::handlers::tests::a_by_root_answer_is_taken_only_while_its_request_is_in_flight` |
| `net-003-stale-retry-supersedes-the-fetch.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_retry_scheduled_after_a_superseded_by_root_request_does_nothing` |
| `net-003-superseded-by-root-failure-spends-the-fetch.patch` | NET-003 | KILLED | 9 | 1 | `req_resp::handlers::tests::a_superseded_by_root_requests_failure_spends_and_cancels_nothing` |
| `net-003-triage-hashes-before-cheap-checks.patch` | NET-003 | KILLED | 9 | 1 | `gossipsub::handler::tests::triage_computes_no_block_root_on_the_actor` |
| `state-001-column-proposer-advanced-outside-the-single-flight.patch` | STATE-001 | KILLED | 10 | 3 | `beacon::gossip::column::tests::past_the_lookahead_the_parent_is_advanced_through_the_stores_single_flight` |
| `state-001-each-caller-advances-alone.patch` | STATE-001 | KILLED | 10 | 2 | `store::tests::a_checkpoint_state_is_advanced_once_however_many_ask` |
| `state-001-gossip-advances-outside-the-single-flight.patch` | STATE-001 | KILLED | 10 | 1 | `beacon::gossip::proposer_preferences::tests::checkpoint_states_advance_through_the_stores_single_flight` |
| `state-001-panicked-advance-released-by-its-first-caller.patch` | STATE-001 | KILLED | 10 | 1 | `store::tests::a_leaders_panic_keeps_the_single_flight_and_the_cap_for_its_waiters` |
| `sync-001-by-root-redelivery-takes-over-the-source.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::a_by_root_redelivery_does_not_make_a_parked_range_block_vetoable` |
| `sync-001-child-slot-read-decodes-the-block.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::an_unreadable_pending_child_does_not_stop_its_parents_import` |
| `sync-001-children-never-contradict-a-parent.patch` | SYNC-001 | KILLED | 10 | 5 | `tests::a_fetched_parent_every_waiting_child_contradicts_is_refused_before_its_transition` |
| `sync-001-failed-parent-lookup-panics.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_failed_parent_state_lookup_refuses_the_block_instead_of_panicking` |
| `sync-001-no-precheck-before-multi-slot-transition.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_block_far_past_its_parent_is_prechecked_before_its_transition` |
| `sync-001-range-synced-parent-vetoed.patch` | SYNC-001 | KILLED | 10 | 2 | `tests::a_range_synced_parent_is_not_vetoed_by_the_children_waiting_on_it` |
| `sync-001-unreadable-child-ignored-by-the-veto.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::an_unreadable_child_keeps_a_fetched_parent_from_being_vetoed` |
| `sync-001-unreadable-parent-state-falls-through.patch` | SYNC-001 | KILLED | 10 | 1 | `tests::a_parent_state_that_fails_to_read_refuses_the_block_before_its_transition` |

The Makefile's two test halves at `0c2fc8a6`:

- `make test-consensus`: exit 0 in `43` s; 1,833 passed, 0 failed, 88
  ignored, over 20 test binaries (doc tests included).
- `make test-node`: exit 0 in `211` s; 3,519 passed, 0 failed, 9 ignored, over
  27 test binaries.

#### Beacon API bounds, light client and rewards, at `a4b68e21`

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

### Remaining limitations

- `NET-001`: the cap bounds one RPC's IWANT to fewer than 48,000 ids; it does
  not remove the clone-before-check in the gossipsub release in use, and a
  peer can send many RPCs. A tighter bound on IWANT ids alone would need a
  decode step of our own in front of gossipsub's, or the check moved before
  the clone upstream; the cap cannot go lower without refusing honest
  go-libp2p-pubsub peers' batched IHAVEs. Prysm v5.3.3 runs a go-libp2p-pubsub
  older than v0.17.0 configured with the Ethereum gossip frame size, so it
  splits control only there: one of its heartbeats naming full IHAVEs (5,000
  ids, about 110 KB each) on more than nine topics at once would be refused.
- `NET-002`: the inbound side still holds a peer's whole decoded block answer
  (up to `MAX_REQUEST_BLOCKS_DENEB` beacon or `MAX_REQUEST_BLOCKS` lean
  blocks, no byte budget) until the stream ends, an S2 req/resp bound. A lean
  range answer still reads its window's index rows on the p2p actor, as a
  beacon one does. Lean's by-root request list is bounded at 1,024 by its own
  type, the same as `MAX_REQUEST_BLOCKS`, so the cap changes no answer;
  the dedup does. A block answer that stops on an error chunk is refused
  whole, the blocks before the error included, and fetched again.
- `NET-003`: a gossip block is still decoded on the p2p actor before its cheap
  checks; a beacon by-root answer's blocks are all hashed (off the actor)
  until one matches. These still merkleize blocks on the p2p actor, and are
  not covered by this invariant: a lean by-root answer's blocks until one
  matches the requested root (up to `MAX_REQUEST_BLOCKS` of them, peer-sent);
  every block of a lean by-range answer, each root computed to record the
  batch's highest; the
  last block of a beacon by-range answer that stops short of its window; and
  this node's own published block, on either chain, for its log line. A
  by-root answer turned away for want of a check permit costs a second
  request for the block; nine in a row cost the fetch an attempt (no peer is
  charged). The branch that does this has no test of its own: it needs an
  actor context the handler tests do not build. The failure and retry-timer
  bookkeeping it shares with every by-root fetch is split out and tested
  without one.
- `CPU-001`: blst's own thread pool still runs the pairing and the key sum of a
  large aggregate (384 points and up), shared with the rest of the node. A
  flood of slashings past the 2 permits is ignored as overloaded, honest ones
  included; they are re-gossiped and packed by other proposers.
- `STATE-001`: past 4 distinct keys being advanced, a gossip bid or preference
  needing another is ignored as state-unavailable, and a column whose slot is
  past its parent's lookahead is dropped as overloaded and fetched again
  later. Each `(epoch, parent)` such a column names becomes a checkpoint state
  in the store's 32-entry state cache, which it shares with block states, so a
  run of them can push block states out. A pre-fulu slot's proposer is still
  read by running a clone of the in-epoch state on to the slot, outside the
  single flight, at most an epoch of slots per check: only a sidecar at a slot
  no fulu block has takes that path. An advancement the Beacon API's duty
  requests or the epoch precompute start counts under the cap, so at an epoch
  boundary they can leave gossip checks for other keys ignored as overloaded
  until it ends; those callers are bounded only by their own gates (the duty
  gate, the attestation data flight's 4 computations, one precompute worker).
  The precompute worker and the actor's handling of its report are tested as
  the functions the actor runs, not through its mailbox, which needs an actor
  context. A precompute that joins another caller's advancement hashes the
  state after the wait, so its timer covers the wait and the hash; no test
  observes that hash, since only the tree's nodes record whether theirs are
  memoized.
- `API-005`: a head several epochs behind the clock still runs every epoch
  transition up to the lookahead boundary, as it must. The pool listing
  aggregates the pool again on every request; the gates bound how many run at
  once, not how often.
- `SYNC-001`: the precheck runs only for advances of more than one slot, and a
  validator's own valid signature on a block outside its parent's lookahead
  window passes it; a parent fetched by root and dropped for contradicting
  children is fetched again by the next child that names it. A block refused
  because its parent's state failed to read, or its existence could not be
  looked up, is lost for that delivery. The import path's other existence
  lookups (the block's own, and the two ancestor walks of a parked block)
  still expect their read to succeed.
- `DA-001`: past 2 distinct cold parents, columns are dropped as overloaded and
  fetched again later; a by-root lookup counts such a column as left out (an
  attempt spent, the peer not charged with anything invalid), as it does one
  dropped for a failed state read. Block import's own state reads are not
  bounded by this.
- `DA-002`: a fetched sidecar whose signature no cached state can judge can
  still hold its key with a forged signature until its parent imports and it
  is replayed; a verified copy displaces it at once, and an unverified one
  only marks the key for a fetch at replay. Within one answer a third distinct
  copy of a column is not judged. Gloas sidecars, whose commitments come from
  the block's bid, still park before their proofs are checked; telling their
  copies apart costs a hash tree root on the chain actor for every gloas
  sidecar handed to parking, computed before the already-parked check and the
  per-slot root bound, so repeats and sidecars that bound then drops pay it
  too.
- `STORE-001`: a directory whose genesis state an earlier build already
  pruned does not get it back; only a resync from genesis restores it. A
  directory anchored at a checkpoint has no genesis to keep.
- No CI workflow runs the soundness gates (see `ROADMAP.md`, S4).
