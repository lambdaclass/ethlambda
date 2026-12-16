# Soundness changelog

What each milestone changed and the evidence run for it. Only commands that
were run, with the counts they printed, are recorded here.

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
  enum, so a missing or unknown value fails every check. Sixteen
  invariants are enforced, with 53 planted patches between them: thirteen
  in S0 (the eight network bounds, `NET-001` to `NET-003`, `CPU-001`,
  `STATE-001`, `SYNC-001`, `DA-001` and `DA-002`, and the five Beacon API
  bounds, `API-001` to `API-004` and `LC-003`) and three in S2 (`LC-001`,
  `LC-002`, `REW-001`). The seven S1 invariants are planned.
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
  this file's S0 table to the registry on id and chain, every enforced S0
  invariant once.

### S0 invariants

| Id | Chain | Root cause | What holds now |
|---|---|---|---|
| `NET-001` | Shared | `max_control_message_size` was the frame bound (`MAX_COMPRESSED_PAYLOAD_SIZE`, 12,234,442 bytes), so one RPC could carry an IWANT of 556,111 20-byte ids, and the gossipsub release in use clones each cached message an IWANT names before checking the retransmission count. | The cap is `MAX_CONTROL_MESSAGE_SIZE` (1,048,576 bytes, 47,662 ids), on the swarm both chains build. It is sized from what honest peers send: go-libp2p-pubsub batches every topic's IHAVE of a heartbeat to a peer into one RPC and, from v0.17.0 on, splits it at 512 KiB of control, half the cap; before v0.17.0 it split only at its maximum message size, which Prysm v5.3.3 sets to the Ethereum gossip frame size (see the limitations). The tests pin the cap as the literal 1,048,576, and nine full IHAVEs batched across topics fit under it, ten do not. Computed from the protobuf encoding, a hello on every topic of five fork digests (1,019 topics, 58,659 bytes) plus one full single-topic IHAVE (5,000 ids, 110,073 bytes) take a sixth of it. On the wire, a hello more than 64 bytes over the cap is refused whole and one at least 64 bytes under it is heard, with the padding in one topic or spread over 64. |
| `NET-002` | Shared | Beacon block answers decoded up to `MAX_REQUEST_BLOCKS_DENEB` full blocks into a `Vec` on the p2p actor before writing any. Lean's `blocks_by_root` and `blocks_by_range` did the same with up to `MAX_REQUEST_BLOCKS` (1,024) reassembled blocks, read on the actor, and a lean by-root request could name one root over and over and have it read and sent once per mention. | Answers on both chains are plans of roots (a range from one snapshot of the canonical index, released before writing; a by-root list with each root once, at most its protocol's request cap); the codec reads one block at a time on the blocking pool, under eight reader permits both chains share, and writes its stored bytes (beacon: with its own slot's digest). A peer that stops reading after one chunk causes at most two block reads of eight, on either chain. A lean read that fails or panics ends the answer with a `SERVER_ERROR` chunk instead of taking the actor down. Every writer sends exactly the payloads the reader accepts (at most `MAX_PAYLOAD_SIZE` bytes of SSZ; it cut 1 KiB below that, silently leaving such a block out). A block answer read from a peer that stops on an error chunk is that error, on both chains, so range sync fails the batch rather than taking its unserved tail as empty slots. Every reader permit comes back whether the answer is written out, cut short by a failed or panicking read, or dropped mid-read. |
| `NET-003` | Shared | Gossip triage hashed a beacon block's message root on the p2p actor before its cheap checks; a beacon by-root answer's blocks were hashed on the actor; every gossiped lean block was merkleized on the actor for one field of a log line. Once a second call of the exported `request_beacon_block_by_root` superseded a fetch's request, the first request's late failure still spent the fetch's attempts, and the root-only retry it scheduled sent another request over the second (whose answer was then dropped as stale) or gave the fetch up. | Triage computes no root; the validation worker computes it once, before the stateful rules. A gossiped lean block reaches the chain actor with no root of any kind computed on the p2p actor, the chain actor computing it once on import. Beacon by-root answers are hashed on the blocking pool, at most 4 at once; an answer arriving with none free is not queued but asked for again 250 ms later, its peer never charged, free for 8 in a row and then spending one of the fetch's attempts. A completion is taken only while its request is still the fetch's request on the wire, and every by-root request is recorded as such, the exported `request_beacon_block_by_root`'s included. A failure or retry timer acts only for that request too: a superseded request's late failure spends no attempt and gives nothing up, and a retry scheduled after it sends nothing. |
| `CPU-001` | Beacon | Attester slashings drew from the 128-permit attestation pool and validated every signer key the cache did not hold yet (up to two attestations' worth, `MAX_VALIDATORS_PER_SLOT` each) on rayon's global pool. A Beacon API slashing whose request was dropped mid-check gave its gate permit back at once while its checks went on under a submission permit, so dropped requests could let more slashings into the submission permits than the gate admits. | A 2-permit pool of their own (`attester_slashing` metric label) and a dedicated two-thread rayon pool for the signature check, used by gossip and by the Beacon API's pool submissions alike. An API slashing enters a 2-permit `attester_slashing_jobs` gate before its `submission_jobs` permit, so one waiting for the pool holds none of the permits other submissions need, and the gate's permit moves into the checks with the submission permit, so both are held until the checks return however early the request is dropped. A pool that fails to start is started again by the next slashing instead of refusing every slashing until a restart. |
| `STATE-001` | Beacon | `cached_checkpoint_state` advanced a cached block state with `process_slots` on every miss, for every concurrent caller. The data column chain checks, past a parent state's lookahead, cloned it and ran `process_slots` to the sidecar's slot on every check, outside any single flight. | `Store::advance_checkpoint_state`: one advancement per `(epoch, root)` shared by every caller, at most 4 distinct keys at once, nothing remembered after an advancement ends (state, `None` or panic). Each entry counts the callers inside it: one whose leader panics with a waiter inside stays (and counts under the cap) for the waiter that takes over, so a third caller joins it rather than advancing beside it, and the entry goes with the last caller out. The column checks advance a parent from an earlier epoch to the slot's epoch start through it, and read the proposer there: from fulu out of that state's lookahead, before fulu by running it on to the slot within the epoch. Checked against the slot-by-slot answer at the first, a middle and the last slot of an epoch and in the next, for a fulu parent, a phase0 one, and an electra one across the fulu fork. With every advancement taken the column is dropped as overloaded, not remembered for the block's other columns. |
| `SYNC-001` | Beacon | A parent fetched for pending children ran its full multi-slot state transition, advancing its parent's state to whatever slot it claimed, before validation. Range-synced and by-root blocks shared a source, and by-root redelivery could replace a pending block's source, letting contradicting children veto range-synced blocks. Child slot reads decoded whole rows and could panic on corruption; unreadable children were excluded from the veto's count. Failed parent-state reads let the transition run unchecked, and failed parent-state existence lookups panicked the chain actor. | A child at or below its parent's slot is dropped with its subtree; a parent this node fetched by root (`BlockSource::ByRoot`) that every waiting child contradicts is not processed, while a range-synced or gossiped one is never vetoed by its children, and keeps that source while it waits when a by-root answer carries it again; a child's slot is read without decoding its row, and an unreadable child is left out rather than stopping its parent's import, while also keeping a by-root answer from being refused; a block more than one slot past its parent is prechecked (slot, fixed proposer, known proposer, signature) against the parent's state first, and a parent state that fails to read, or whose existence cannot be looked up, refuses the block. |
| `DA-001` | Beacon | Fulu column prechecks read the parent's post-state (rebuilding it when cold) before checking the sidecar's own inclusion proof, and distinct cold parents were rebuilt all at once. | In the chain checks the inclusion proof is checked first, and cold parent states are rebuilt for column checks through `Store::get_state_rationed`, at most 2 distinct roots at once (a caller past that gets `Busy` at once and the column is dropped as overloaded). A rebuild that panics leaves no entry once its last caller is out, and a later miss joins the waiter that took over. A column this node built and the checks dropped as overloaded leaves its reconstruction open to retry rather than settled. The chain actor asks only whether a parked column's parent has a post-state (`has_state`), never rebuilding it on its own thread. |
| `DA-002` | Beacon | A fulu sidecar waiting for its parent parked under `(slot, block_root, index)` before KZG verification, so an altered copy could occupy the key. An unverified copy could hold the key unchallenged: no cached state could judge a fulu copy's forged signature, and signatureless gloas copies with the same key read as the same copy. Within one answer only the first copy of a column was judged. | Fulu sidecars waiting for their parent are KZG-verified (with the inclusion proof) before they are parked; an altered copy is refused. The checks report whether a parked copy's header signature was verified: a verified copy replaces an unverified one under its key, and a second unverified copy under another signature marks the key contested, its column asked for again by root when the held copy is replayed. Within one answer up to two distinct copies of a column are judged, so an altered first copy cannot keep a valid second one from being checked. Gloas copies, parked before their proofs are checked, are told apart by their hash tree root, so a second, different one marks the key contested too. |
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

The merged tree, which carries all 16 enforced invariants, was verified at
`903bf770`. Before the merge, the network bounds and the Beacon API bounds were
each verified on their own clean commit.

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
  no fulu block has takes that path.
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
- No CI workflow runs the soundness gates (see `ROADMAP.md`, S4).
