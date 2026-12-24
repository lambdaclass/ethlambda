# Soundness changelog

What each milestone changed and the evidence run for it. Only commands that
were run, with the counts they printed, are recorded here.

## S2 — Weak subjectivity checkpoint enforcement and fail-closed beacon resume

`CONS-001` joins S2. Its row is in the `S2 invariants` table under
"Foundation, S0 network and Beacon API bounds, S2 light client and rewards".

- `beacon/weak_subjectivity.rs` computes the weak subjectivity period of
  consensus-specs v1.7.1: phase0's churn and top-up rule through deneb,
  electra's balance churn through fulu, and gloas' EIP-8061 weighted churn,
  every operation checked. Nothing computed it before, so a checkpoint provider
  could start a node from a state of any age. Checkpoint sync refuses an anchor
  past its period and asks the next provider. The clock is read again once the
  anchor is downloaded, and that read is the one that counts.
- An anchor ahead of the wall clock's slot is refused too. The specification's
  period check takes any later state, so a provider could hand over one from a
  slot no chain has reached.
- An anchor state with a balance no state transition leaves is refused before its
  block is asked for, and so are a justified and a head state on a resume and a
  network's genesis. Fork choice caps an effective balance by the state's fork and
  the validator's withdrawal credential, 32 ETH or, for a compounding one from
  electra on, 2,048, where it took anything up to 65,535, and sums balances
  exactly, where the total stopped at `u64::MAX`.
- Checkpoint sync read a provider's body to its end whatever its length. A state
  is read up to 1 GiB, and a block or an envelope up to the 10 MiB one takes on
  the wire. A longer one is refused by its `Content-Length`, or as soon as that
  many bytes have arrived, and the next provider is asked.
- `--weak-subjectivity-checkpoint <root>:<epoch>` names a checkpoint every
  start is held to. Checkpoint sync takes only that checkpoint's own state,
  which its root commits to byte for byte, and asks for it by the epoch's first
  slot, since a provider's finalized state is that checkpoint's for one epoch
  only. A provider that does not serve states by slot is asked for its finalized
  one. A resumed directory is judged on its finalized chain, its justified and
  unrealized checkpoints and its head, and a genesis on its block. Fork choice
  holds imports and the head to the checkpoint until finality reaches its epoch.
- Every block a pinned resume walks is hashed, so a row holding another block than
  its key names is corrupt rather than a link of the chain, and each link the
  block index gives is checked against the block's own. The walk covers the
  finalized chain down to the checkpoint and the anchor, the justified and
  unrealized checkpoints, wherever finality is, and the head computed again: one
  well-formed link of the index that is not the block's could otherwise put a
  head, or a checkpoint the next epoch's tick moves to, on the finalized chain.
- Each admitted block's header has a row of its own, 112 bytes with the block's
  root, in a new table, `beacon_block_headers`, written with the block and never
  pruned. A walk hashes that where it decoded and hashed the whole block, so every
  start walks its whole finalized chain and takes nothing an earlier one found on
  trust. A directory without the rows is walked by its whole blocks the first time
  and gets them. An older build cannot open a directory that has the table.
- A directory records its anchor block, and a pinned resume checks that the
  finalized chain has it there.
- The justified and head states of any resume are held to the blocks they are the
  post-states of. A state past its block's slot is refused, since its header then
  says nothing of its bytes: only the anchor's, of an unpinned directory synced
  past an empty slot, may be, one upgraded to a later fork than its block's
  included, and not with a zero state root in its header.
- An import admits its block to fork choice before its state is stored, so a hard
  stop could leave a block with no state on a branch the recorded head does not
  lead to. Fork choice picked it all the same: a pinned resume failed at every
  start, and an unpinned one ran on it. A resume takes every such block out of
  fork choice with its head repair. A state that is there and damaged still fails
  the start.
- A pinned directory is resumed however stale it is, with a checkpoint provider
  configured or not. It used to be given up for checkpoint sync past 450 slots,
  which then took only a state the provider had stopped serving.
- The one batch that creates a directory (`SYNC-002`) also holds the anchor
  block's header row and the record of which block the anchor is, and the test
  that refuses each of that batch's writes in turn refuses the header row's too.
- An import stored its block and then moved the checkpoints, in up to four more
  batches, and could still fail in between, which left the block visible with its
  checkpoints behind it. Everything that can refuse a block is settled before it
  is stored, and the block, its unrealized justification and the checkpoints it
  moves are one batch.
- The one batch of an import also marks a block the execution client has not
  vouched for, which went to disk after it: a stop in between reopened the block
  as validated. It holds a gloas block's timeliness too, which used to be written
  on its own after.
- Finality moved to a block the store did not hold, with a warning and no prune.
  It is refused. A checkpoint epoch whose first slot is past `u64::MAX` is an
  error where it is stored, and where a resume or an import reads one back,
  rather than a wrapped slot.
- A resume wrote its config and its head repair as it went, before it had read
  everything that could still fail it. It plans the repair, judges the directory
  the repair would leave, reads the head's state, and writes the config, the
  repair, the head and the canonical index in one batch.
- Opening a directory, repairing its head and working out the canonical index
  change panicked on a row that did not read or decode: the anchor slot, the
  config, the chain tag, the format version, or a block row on either walk. So
  did the readers of the store clock and of the justified, finalized and two
  unrealized checkpoints, which a resume, the head computation and block import
  all use. Each is an error now, with nothing written.
- A directory that had lost its config row alone was taken for a new one, and a
  fresh anchor was written over its chain. It is refused.
- A resume, whether or not a checkpoint is pinned, reads back what the running
  node needs first and mostly cannot report a damaged row of: the clock, the
  head and the checkpoints, the justified state, the block index and the custody
  rows. An import reads the clock, the head and the checkpoints back before it
  stores its block.
- A whole lean block under lean's tag decoded in a beacon directory and reached
  an `unreachable!` when fork choice's window was restored; a whole lean state
  did the same in the first beacon accessor that read it. Both are corrupt rows
  to a beacon directory's readers now.
- A justified state holding part of a balance increment, or more increments
  than a balance can have, tripped an assertion in the head computation. Only a
  damaged row or a checkpoint provider can supply one. It is an error.
- A `LiveChain` row, a state diff or a block row that names itself as its own
  parent or base left the walk over it with no end. The block index a resume and
  fork choice read, the diffs a beacon state is rebuilt from and the canonical
  index's walk must go down in slot at each step. That closes the limitation
  `SYNC-002` records of the beacon walk back to a snapshot.
- The state writer's thread died on a parent whose rows did not read, and every
  later import with it. It stores the state whole instead, which needs none of
  them.
- Finality moves only once the finalized block's own slot reads, since the
  prune that follows keeps from it. A row the prune cannot read leaves the
  prune for the next advance, logged.
- A start fails on a custody row that does not decode, on a custody count past the
  network's 128 groups, on a custody record of none or on half of one, rather than
  panic or guess, and a last confirmed root that does not decode reads as none
  kept.
- The chain actor read the block index for its head computation, and for the
  aggregates a tick or gossip brings it, through a reader that panics. A row that
  does not read back fails the one head computation, or drops the one aggregate.
  Nothing that follows a head computation runs on a failed one: no
  `forkchoiceUpdated`, no chain events, no Fast Confirmation Rule.
- `is_payload_verified` and `block_payload_status` panicked on a block row that
  does not decode. They return an error: gossip ignores the vote or block that
  asked, publishing a blinded block over such a parent is a `500`, and a block
  built on one is not held for its parent's envelope.
- Placing a gossiped or a published block on the finalized chain read the finalized
  checkpoint through a reader that panics, and a published one the block index and
  an ancestor's row too. A gossiped block or column over a block row or a
  `LiveChain` row that does not read back was held for its parent. Each is an
  ignored message or a `500` now. So is a vote too far past finality for its own
  state to place, which read that checkpoint the same way.
- A resume's head repair deletes `LiveChain` rows, so it forgets the finalized
  ancestry settled through them (`GOSSIP-001`), as every other such delete does.
- An envelope whose block's row did not read back was not stored, and the chain
  actor recorded and published its payload as verified all the same. It is
  dropped, with no verdict, no execution hash and no event. When it arrived is
  recorded before that, as for any envelope that passed every check.
- Not changed: a write that fails still stops the node, a resumed directory is
  not held to the period, and the other readers outside fork choice, block import
  and the start (most gossip rules and Beacon API routes, the Fast Confirmation
  Rule, the chain actor past its head computation) keep the accessors they had.
  So do two readers of the p2p actor outside gossip, which panic on a finalized
  checkpoint that does not read back: the req/resp `Status` it answers and sends
  (`beacon/handler.rs`) and the validator custody refresh
  (`beacon/validator_custody.rs`).
- Not recovered: the state writer can hold the states of the last three imported
  blocks, two queued and one being written, when a crash comes. If the unrealized
  justified checkpoint's block is one of them, the head repair takes that block out
  of fork choice, and a pinned restart, whose checkpoints must lead to the finalized
  block, is refused with nothing written.
- Not hashed: a resume decodes the finalized state and checks it against the
  network's genesis, but computes its root again only when it is the justified or
  the head state too.

One hundred and thirty-eight tests, across the state transition, the store, the
chain actor, the Beacon API and the binary, and one hundred and twenty-two
patches.

### Evidence

#### All 40 invariants, at `dd9908b6`

All results are for the clean commit `dd9908b6a83aef49b44d65b735cc570174095299`,
whose tree is `f1e6bfaa7efc2994e9496da97a769fb1bdb0b412`: any commit with
that tree holds the same files. Its `target/` held no earlier build. The
planted run's `target-planted/` was warm, from earlier planted runs against the
same `Cargo.lock`.

`./soundness/verify.sh --full` exited 0 in `13068` s, with no gate skipped:

| Gate | Result |
|---|---|
| `make lint` | pass: inert paths, decoder nesting limits, the 30 crates of git dependencies, the three clippy passes |
| `soundness/` fmt and clippy | pass |
| `soundness/` tests | 31 of 31 listed tests passed (6 drift guard, 25 unit) |
| Lockfile parity | pass: `soundness/` shares 13 crates with the root, `fuzz/` 641, all identical; path packages only the 16 workspace members and each workspace's own |
| Feature graph | pass: no `prost/no-recursion-limit`, no `serde_json/unbounded_depth` |
| Roadmap sync | pass: 40 invariants, on id, milestone, chain and status |
| Changelog sync | pass: the S0, S1 and S2 tables match the registry's 14, 9 and 17 enforced invariants |
| Spec refs | 35 `spec-ref:` annotations resolve in consensus-specs v1.7.1 |
| Invariant tests | 589 passed, by exact name, in 68 groups: 79 of S0 in 23, 152 of S1 in 11, 358 of S2 in 34 |
| Fuzz corpus replay | 10 of 10 listed tests passed |
| Planted bugs | 461 of 461 killed, 57 of S0, 112 of S1, 292 of S2, every test of each invariant run for each patch (baseline: the same 589 tests passed in the disposable worktree first) |

The run covers all 461 patches on top of `6c886e72`: those of `DA-004`,
`EVENT-001`, `STORE-003` and `SYNC-002`, and of `API-008`, `API-009`,
`PEER-007`, `GOSSIP-001`, `STORE-001`, `CFG-001`, `NET-005` and `FC-001`, among
them. The entries of those twelve, below, were written before a full run had
them.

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
| `PEER-007` | S1 | 15 | 9 | 9 |
| `DA-003` | S1 | 25 | 17 | 17 |
| `DA-004` | S1 | 29 | 22 | 22 |
| `LC-001` | S2 | 1 | 1 | 1 |
| `LC-002` | S2 | 1 | 1 | 1 |
| `REW-001` | S2 | 1 | 2 | 2 |
| `API-006` | S2 | 11 | 11 | 11 |
| `API-007` | S2 | 38 | 40 | 40 |
| `NET-004` | S2 | 22 | 41 | 41 |
| `API-008` | S2 | 8 | 7 | 7 |
| `API-009` | S2 | 5 | 3 | 3 |
| `GOSSIP-001` | S2 | 17 | 6 | 6 |
| `STORE-001` | S2 | 5 | 3 | 3 |
| `CFG-001` | S2 | 5 | 4 | 4 |
| `NET-005` | S2 | 17 | 11 | 11 |
| `FC-001` | S2 | 24 | 12 | 12 |
| `SYNC-002` | S2 | 54 | 21 | 21 |
| `STORE-003` | S2 | 4 | 3 | 3 |
| `EVENT-001` | S2 | 7 | 4 | 4 |
| `CONS-001` | S2 | 138 | 122 | 122 |

The `CONS-001` rows of the kill matrix (Ran: tests of the invariant run with
the patch applied; Failed: how many of them failed):

| Patch | Invariant | Result | Ran | Failed | Expected failure |
|---|---|---|---:|---:|---|
| `cons-001-advanced-state-with-no-state-root-taken.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_state_is_verified_against_the_root_of_its_block` |
| `cons-001-anchor-clock-written-after-the-anchor.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::the_anchor_reaches_the_store_in_one_batch` |
| `cons-001-anchor-without-its-header-row.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::one_batch::a_beacon_anchor_is_written_in_one_batch_or_not_at_all` |
| `cons-001-balance-churn-counted-once.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::weak_subjectivity::tests::electra_and_fulu_states_take_the_balance_churn_rule` |
| `cons-001-blinded-descent-index-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::blinded_blocks::tests::a_finalized_chain_that_does_not_read_back_is_an_internal_error` |
| `cons-001-block-identity-not-checked.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::damaged_rows::a_block_stored_under_anothers_root_does_not_verify` |
| `cons-001-canonical-index-block-row-panics.patch` | CONS-001 | KILLED | 138 | 3 | `tests::a_resume_whose_walks_meet_a_damaged_block_row_writes_nothing` |
| `cons-001-checkpoint-epoch-wraps.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::one_batch::a_checkpoint_epoch_with_no_first_slot_is_an_error` |
| `cons-001-checkpoint-root-not-held-to-its-state.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::weak_subjectivity::tests::a_state_that_is_not_the_checkpoints_is_an_error` |
| `cons-001-checkpoint-sync-declared-length-not-read.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::anchor_envelope_tests::a_body_past_the_limit_is_not_read_to_its_end` |
| `cons-001-checkpoint-sync-endless-body-read-whole.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::anchor_envelope_tests::an_oversized_response_fails_over_to_the_next_peer` |
| `cons-001-checkpoint-sync-freshness-not-read-again.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::anchor_envelope_tests::an_anchor_whose_period_ends_during_its_download_is_refused` |
| `cons-001-checkpoint-sync-future-anchor-taken.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::a_beacon_anchor_from_the_future_is_refused` |
| `cons-001-checkpoint-sync-impossible-balances-taken.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::anchor_envelope_tests::a_peer_serving_impossible_balances_is_skipped` |
| `cons-001-checkpoint-sync-other-root-taken.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::a_trusted_checkpoint_must_be_the_anchor_itself` |
| `cons-001-checkpoint-sync-pinned-state-asked-for-as-finalized.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::anchor_envelope_tests::a_trusted_checkpoint_is_asked_for_by_its_slot` |
| `cons-001-checkpoint-sync-provider-state-root-taken.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::tests::a_trusted_checkpoint_commits_to_the_whole_state` |
| `cons-001-checkpoint-sync-skipped-boundary-taken.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::a_skipped_boundary_slot_is_refused_under_a_trusted_checkpoint` |
| `cons-001-checkpoint-sync-stale-anchor-taken.patch` | CONS-001 | KILLED | 138 | 3 | `checkpoint_sync::tests::a_beacon_anchor_past_its_weak_subjectivity_period_is_stale` |
| `cons-001-cli-root-without-its-prefix-taken.patch` | CONS-001 | KILLED | 138 | 1 | `cli::tests::a_malformed_weak_subjectivity_checkpoint_is_a_usage_error` |
| `cons-001-cli-signed-epoch-taken.patch` | CONS-001 | KILLED | 138 | 1 | `cli::tests::a_malformed_weak_subjectivity_checkpoint_is_a_usage_error` |
| `cons-001-custody-count-unbounded.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::damaged_rows::a_custody_count_outside_the_networks_groups_is_corrupt` |
| `cons-001-custody-record-unbounded.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_the_node_could_not_run_on_writes_nothing` |
| `cons-001-damage-taken-for-a-state-never-stored.patch` | CONS-001 | KILLED | 138 | 3 | `store::tests::damaged_rows::blocks_the_state_writer_never_got_to_leave_fork_choice` |
| `cons-001-damaged-header-row-passed-over.patch` | CONS-001 | KILLED | 138 | 3 | `store::tests::damaged_rows::a_header_that_is_not_its_blocks_is_corrupt` |
| `cons-001-effective-balance-cap-ignores-the-credential.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::an_effective_balance_past_its_forks_cap_is_an_error` |
| `cons-001-effective-balance-cap-of-a-later-fork.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::fork_choice::tests::an_effective_balance_past_its_forks_cap_is_an_error` |
| `cons-001-failed-head-followed-up.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_head_computation_over_a_damaged_row_fails_without_a_panic` |
| `cons-001-finality-moves-over-an-unreadable-block.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::finality_over_a_damaged_row_moves_whole_or_not_at_all` |
| `cons-001-finality-moves-to-an-absent-block.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::one_batch::finality_never_moves_to_a_block_that_is_not_here` |
| `cons-001-fork-choice-clock-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_metadata_row_that_does_not_read_fails_the_head_and_the_import` |
| `cons-001-fork-choice-cold-block-panics.patch` | CONS-001 | KILLED | 138 | 4 | `beacon::fork_choice::tests::a_cold_row_that_does_not_read_back_fails_the_head_without_a_panic` |
| `cons-001-fork-choice-fallback-head-off-the-checkpoint.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::with_no_viable_leaf_the_justified_root_must_be_on_the_checkpoint_chain` |
| `cons-001-fork-choice-head-off-the-checkpoint.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::fork_choice::tests::a_resumed_store_never_reorgs_off_the_checkpoint` |
| `cons-001-fork-choice-import-into-the-gap.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_checkpoint_before_an_empty_first_slot_refuses_the_gap` |
| `cons-001-fork-choice-import-off-the-checkpoint.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::fork_choice::tests::a_checkpoint_ahead_of_the_head_holds_import_to_its_block` |
| `cons-001-fork-choice-import-writes-before-its-checkpoints-read.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_metadata_row_that_does_not_read_fails_the_head_and_the_import` |
| `cons-001-fork-choice-impossible-balance-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::an_impossible_effective_balance_fails_the_head_without_a_panic` |
| `cons-001-fresh-anchor-keeps-a-stale-diff.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::one_batch::a_fresh_anchor_replaces_the_one_before_it` |
| `cons-001-gloas-activation-churn-counted-whole.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::weak_subjectivity::tests::a_gloas_state_takes_the_weighted_churn_rule` |
| `cons-001-gloas-anchor-timeliness-in-a-second-batch.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_gloas_anchor_and_import_reach_the_store_in_one_batch_each` |
| `cons-001-gloas-import-timeliness-in-a-second-batch.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::one_batch::a_gloas_import_stores_its_timeliness_with_its_block` |
| `cons-001-gossip-ancestor-row-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::tests::a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored` |
| `cons-001-gossip-ancestry-index-panics.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::gossip::tests::a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored` |
| `cons-001-gossip-block-over-an-unreadable-chain-held.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::block::tests::a_block_over_a_chain_that_does_not_read_back_is_not_held_for_its_parent` |
| `cons-001-gossip-column-over-an-unreadable-chain-held.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::column::tests::a_sidecar_over_a_chain_that_does_not_read_back_is_not_held_for_its_parent` |
| `cons-001-gossip-finalized-row-panics.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::gossip::tests::a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored` |
| `cons-001-gossip-unreadable-chain-held-for-its-parent.patch` | CONS-001 | KILLED | 138 | 3 | `beacon::gossip::tests::a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored` |
| `cons-001-gossip-vote-block-row-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::tests::a_vote_for_a_block_that_does_not_read_back_is_ignored` |
| `cons-001-gossip-vote-finalized-row-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::tests::a_block_over_a_finalized_chain_that_does_not_read_back_is_ignored` |
| `cons-001-head-block-index-panics.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_head_computation_over_a_damaged_row_fails_without_a_panic` |
| `cons-001-head-repair-ancestor-panics.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::a_head_repair_over_a_damaged_block_row_is_an_error` |
| `cons-001-head-repair-recorded-head-panics.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_walks_meet_a_damaged_block_row_writes_nothing` |
| `cons-001-header-row-not-hashed.patch` | CONS-001 | KILLED | 138 | 3 | `store::tests::damaged_rows::a_header_that_is_not_its_blocks_is_corrupt` |
| `cons-001-held-aggregates-block-index-panics.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_head_computation_over_a_damaged_row_fails_without_a_panic` |
| `cons-001-import-checkpoint-moves-at-its-own-epoch.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::an_import_moves_its_checkpoints_as_its_steps_would_one_by_one` |
| `cons-001-import-checkpoints-in-a-second-batch.patch` | CONS-001 | KILLED | 138 | 6 | `store::tests::one_batch::an_imported_block_is_written_in_one_batch_with_its_checkpoints` |
| `cons-001-import-head-row-not-read-first.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::a_metadata_row_that_does_not_read_fails_the_head_and_the_import` |
| `cons-001-import-refused-once-its-block-is-stored.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::a_refused_import_leaves_no_block_behind` |
| `cons-001-import-without-its-header-row.patch` | CONS-001 | KILLED | 138 | 5 | `store::tests::one_batch::an_imported_block_is_written_in_one_batch_with_its_checkpoints` |
| `cons-001-lean-block-in-the-live-window-panics.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_over_a_lean_row_writes_nothing` |
| `cons-001-lean-block-row-decodes.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::a_lean_row_in_a_beacon_directory_is_corrupt` |
| `cons-001-lean-state-row-decodes.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_over_a_lean_row_writes_nothing` |
| `cons-001-live-chain-failed-read-skipped.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::a_live_chain_row_that_does_not_read_fails_the_scan` |
| `cons-001-live-chain-loop-taken.patch` | CONS-001 | KILLED | 138 | 4 | `store::tests::damaged_rows::a_live_chain_row_that_is_not_above_its_parent_fails_the_index` |
| `cons-001-missing-header-row-read-as-no-block.patch` | CONS-001 | KILLED | 138 | 3 | `store::tests::damaged_rows::a_block_stored_under_anothers_root_does_not_verify` |
| `cons-001-open-anchor-slot-panics.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_that_cannot_open_its_directory_writes_nothing` |
| `cons-001-open-config-panics.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::damaged_rows::a_damaged_metadata_row_fails_the_open` |
| `cons-001-open-first-read-panics.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_that_cannot_open_its_directory_writes_nothing` |
| `cons-001-open-lost-config-read-as-new.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_that_cannot_open_its_directory_writes_nothing` |
| `cons-001-optimistic-marker-in-a-second-batch.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::one_batch::an_optimistic_import_is_marked_in_the_batch_that_stores_it` |
| `cons-001-optimistic-marker-in-memory-alone.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::an_optimistic_import_reaches_the_store_in_one_batch` |
| `cons-001-optimistic-marker-over-a-verdict.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::one_batch::an_optimistic_import_is_marked_in_the_batch_that_stores_it` |
| `cons-001-payload-status-panics.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::a_payload_question_about_a_damaged_block_is_an_error` |
| `cons-001-period-ends-an-epoch-early.patch` | CONS-001 | KILLED | 138 | 4 | `beacon::weak_subjectivity::tests::the_period_ends_at_the_state_epoch_plus_the_period` |
| `cons-001-phase0-period-takes-the-smaller-term.patch` | CONS-001 | KILLED | 138 | 5 | `beacon::weak_subjectivity::tests::the_phase0_churn_branch_takes_the_larger_of_churn_and_top_ups` |
| `cons-001-pinned-resume-takes-an-advanced-anchor-state.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_state_is_past_its_blocks_slot_writes_nothing` |
| `cons-001-post-state-root-not-computed.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::a_state_is_verified_against_the_root_of_its_block` |
| `cons-001-published-block-finalized-row-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::blinded_blocks::tests::a_finalized_chain_that_does_not_read_back_is_an_internal_error` |
| `cons-001-published-block-over-an-unreadable-chain-held.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::gossip::block::tests::a_block_over_a_chain_that_does_not_read_back_is_not_held_for_its_parent` |
| `cons-001-published-block-parent-row-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::blinded_blocks::tests::a_parent_that_does_not_read_back_is_an_internal_error` |
| `cons-001-resume-ancestry-not-judged.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::tests::a_resumed_directory_must_lead_to_an_indexed_checkpoint` |
| `cons-001-resume-anchor-recorded-past-its-state-taken.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::tests::a_recorded_anchor_must_be_on_the_finalized_chain` |
| `cons-001-resume-any-state-may-be-past-its-block.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_resume_whose_state_is_past_its_blocks_slot_writes_nothing` |
| `cons-001-resume-block-index-read-only-when-pinned.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_resume_the_node_could_not_run_on_writes_nothing` |
| `cons-001-resume-chain-not-walked-to-a-recorded-anchor.patch` | CONS-001 | KILLED | 138 | 5 | `checkpoint_sync::tests::a_recorded_anchor_must_be_on_the_finalized_chain` |
| `cons-001-resume-checkpoint-epoch-not-checked.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_checkpoint_epoch_has_no_first_slot_writes_nothing` |
| `cons-001-resume-checkpoints-off-a-finalized-pins-chain-taken.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::fork_choice_checkpoints_off_the_finalized_chain_are_refused` |
| `cons-001-resume-checkpoints-off-the-finalized-chain-taken.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::fork_choice_checkpoints_off_the_finalized_chain_are_refused` |
| `cons-001-resume-committed-in-two-batches.patch` | CONS-001 | KILLED | 138 | 5 | `store::tests::beacon_api_index::a_resume_is_committed_in_one_batch_or_not_at_all` |
| `cons-001-resume-config-written-before-the-verdict.patch` | CONS-001 | KILLED | 138 | 19 | `tests::a_refused_held_resume_writes_neither_its_head_repair_nor_its_config` |
| `cons-001-resume-custody-rows-not-read-back.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_resume_the_node_could_not_run_on_writes_nothing` |
| `cons-001-resume-finalized-past-another-block-taken.patch` | CONS-001 | KILLED | 138 | 5 | `checkpoint_sync::tests::a_resumed_directory_confirms_the_checkpoint_on_its_finalized_chain` |
| `cons-001-resume-head-linked-by-the-index-alone-taken.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_held_resume_refuses_a_head_its_index_alone_puts_on_the_finalized_chain` |
| `cons-001-resume-head-off-the-checkpoint-taken.patch` | CONS-001 | KILLED | 138 | 13 | `checkpoint_sync::tests::a_resumed_directory_holds_an_unfinalized_checkpoint_it_does_not_contradict` |
| `cons-001-resume-headers-not-written.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_pinned_resume_writes_the_headers_an_older_build_did_not` |
| `cons-001-resume-impossible-balances-taken.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_resume_whose_state_is_not_its_blocks_writes_nothing` |
| `cons-001-resume-index-taken-over-its-blocks.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::tests::an_index_that_disagrees_with_its_blocks_is_unconfirmed` |
| `cons-001-resume-justified-state-not-read-back.patch` | CONS-001 | KILLED | 138 | 3 | `tests::a_resume_the_node_could_not_run_on_writes_nothing` |
| `cons-001-resume-metadata-not-read-back.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_clock_or_checkpoints_do_not_read_writes_nothing` |
| `cons-001-resume-misplaced-block-taken.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_over_a_misplaced_block_writes_nothing` |
| `cons-001-resume-recorded-anchor-taken-on-its-word.patch` | CONS-001 | KILLED | 138 | 1 | `checkpoint_sync::tests::a_recorded_anchor_must_be_on_the_finalized_chain` |
| `cons-001-resume-repair-keeps-settled-ancestry.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::blocks_the_state_writer_never_got_to_leave_fork_choice` |
| `cons-001-resume-skipped-boundary-anchor-taken.patch` | CONS-001 | KILLED | 138 | 5 | `checkpoint_sync::tests::a_directory_synced_from_a_skipped_boundary_is_refused_under_a_checkpoint` |
| `cons-001-resume-state-of-another-block-taken.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_state_is_not_its_blocks_writes_nothing` |
| `cons-001-resume-unrealized-checkpoints-not-judged.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::a_resumed_directory_holds_an_unfinalized_checkpoint_it_does_not_contradict` |
| `cons-001-resume-unrealized-finalized-not-held-to-finality.patch` | CONS-001 | KILLED | 138 | 2 | `checkpoint_sync::tests::fork_choice_checkpoints_off_the_finalized_chain_are_refused` |
| `cons-001-resumed-head-block-not-hashed.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_resume_over_a_misplaced_block_writes_nothing` |
| `cons-001-stale-pinned-directory-synced-over.patch` | CONS-001 | KILLED | 138 | 1 | `tests::a_stale_directory_under_a_checkpoint_resumes_beside_a_provider` |
| `cons-001-startup-custody-panics.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::tests::startup_custody_over_a_damaged_row_is_an_error` |
| `cons-001-state-before-its-blocks-slot-taken.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_state_is_verified_against_the_root_of_its_block` |
| `cons-001-state-past-its-blocks-slot-taken.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_whose_state_is_past_its_blocks_slot_writes_nothing` |
| `cons-001-state-writer-base-panics.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::a_state_whose_base_does_not_read_is_stored_whole` |
| `cons-001-stateless-blocks-beside-the-head-kept.patch` | CONS-001 | KILLED | 138 | 2 | `tests::a_resume_recovers_from_a_child_whose_state_was_never_stored` |
| `cons-001-stateless-justified-block-dropped.patch` | CONS-001 | KILLED | 138 | 1 | `store::tests::damaged_rows::blocks_the_state_writer_never_got_to_leave_fork_choice` |
| `cons-001-store-clock-panics.patch` | CONS-001 | KILLED | 138 | 2 | `store::tests::damaged_rows::a_damaged_fork_choice_row_is_an_error_to_its_reader` |
| `cons-001-store-unrealized-checkpoint-panics.patch` | CONS-001 | KILLED | 138 | 4 | `tests::a_resume_whose_clock_or_checkpoints_do_not_read_writes_nothing` |
| `cons-001-total-balance-saturates.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::fork_choice::tests::a_total_balance_past_u64_is_an_error` |
| `cons-001-total-balance-wraps.patch` | CONS-001 | KILLED | 138 | 1 | `beacon::weak_subjectivity::tests::a_period_that_cannot_be_computed_is_an_error` |
| `cons-001-truncated-state-diff-panics.patch` | CONS-001 | KILLED | 138 | 7 | `beacon_state_delta::tests::a_frame_shorter_than_its_header_does_not_unframe` |
| `cons-001-unstored-envelope-accepted-in-silence.patch` | CONS-001 | KILLED | 138 | 2 | `beacon::fork_choice::tests::an_envelope_whose_block_does_not_read_back_is_not_accepted` |
| `cons-001-unstored-envelope-taken-for-verified.patch` | CONS-001 | KILLED | 138 | 1 | `beacon_envelope::tests::an_envelope_that_cannot_be_stored_leaves_nothing_behind` |

`CONS-001`'s 138 tests are in five test binaries:
42 in `ethlambda-state-transition`'s library, 27 in `ethlambda-storage`'s, 2 in
`ethlambda-blockchain`'s, 2 in `ethlambda-rpc`'s and 65 in the `ethlambda` binary.

The changed crates' own tests, the specification's vectors and the format and
lint checks, run apart from `verify.sh` at `dd9908b6`, each exit 0:

- `cargo test --locked --profile release-fast` on `ethlambda-storage`,
  `ethlambda-state-transition`, `ethlambda-blockchain`, `ethlambda-p2p`,
  `ethlambda-rpc`, `ethlambda-validator` and `ethlambda`, unit and integration
  tests: 5,668 passed, 0 failed, 88 ignored. By unit test binary (passed, ignored):
  storage 442 and 2, state transition 960 and 19, blockchain 549 and 54,
  p2p 1,031 and 2, rpc 1,063 and 4, validator 1,164 and 2, the binary 439 and 5.
- The other crates of the workspace: 609 passed, 0 failed, 23 ignored.
- `cargo test --locked --profile release-fast -p ethlambda-state-transition
  --features preset-minimal --lib`: 960 passed, 0 failed, 19 ignored.
- The `beacon_spec_tests` runner over the consensus-specs v1.7.1 vectors:
  54,238 cases passed, 0 failed and 2,046 ignored in the minimal preset,
  7,928, 0 and 752 in mainnet's. With them, as
  `make test-beacon` runs them: 18 light client collection cases, and the unit
  tests of `ethlambda-blockchain` (603 passed, 0 ignored) and
  `ethlambda-state-transition` (975 and 4) with those that import the
  vectors' own blocks.
- `cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast
  --test corpus_replay`: 10 passed, 0 failed. `fuzz/` builds with no
  warning.
- `cargo fmt --all -- --check`, `make check-cargo-lock`,
  `cargo check --locked -p ethlambda`, `./soundness/verify.sh --structural`,
  `cargo clippy --locked --workspace --all-targets -- -D warnings` and
  `cargo clippy --locked --profile release-fast -p ethlambda-state-transition
  --features beacon-spec-tests --all-targets -- -D warnings`.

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
  registry; the last full run is the one at `1b39b5cf` below.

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

## S2 — attester slashings disabled from gloas

`FC-001` joins S2. Its row is in the `S2 invariants` table under "Foundation,
S0 network and Beacon API bounds, S2 light client and rewards".

- `Store::eip_8560_applies(epoch)` is the one place that says whether EIP-8560
  applies: enforcement is on, and the epoch is at or past `GLOAS_FORK_EPOCH`.
  Blocks ask it with their own slot's epoch.
- `gossip::operations::attester_slashings_disabled` is the one reading of the
  clock for a slashing outside a block, shared by the p2p actor, the topic's
  checks and the Beacon API. It allows `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, as
  the specification's `is_future_epoch` does. The p2p actor and the Beacon API
  read it when a slashing arrives and again when its checks finish.
- The pinned specification is v1.7.1, whose fork choice and gossip vectors
  include EIP-8560's own, and the spec test harnesses run with enforcement on.

24 tests, twelve patches.

### Evidence

- The 24 tests registered for `FC-001` pass by exact name:
  `ethlambda-state-transition` 14, `ethlambda-blockchain` 2, `ethlambda-p2p` 3
  and `ethlambda-rpc` 5.
- `soundness/planted/run.sh`, given the twelve `FC-001` patches, killed 12 of 12,
  each with its expected test:

| Patch | Expected failure |
|---|---|
| `fc-001-block-gossip-accepts-attester-slashing.patch` | `beacon::gossip::block::tests::eip_8560_rejects_a_gloas_block_carrying_an_attester_slashing` |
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
  registry; the last full run is the one at `1b39b5cf` below.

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
- `./soundness/verify.sh --full` has not been recorded with `NET-005` in the
  registry; the last full run is the one at `1b39b5cf` below.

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
| `PEER-003` | Shared | The swarm's idle timeout was `u64::MAX` seconds and nothing else timed a peer out, so one that connected and said nothing kept its slot for good. Beacon sent no `Ping`. | 25 s from a peer's first connection for a `Status` this node accepts, in whichever direction, the `status/2` retry included. One that arrives later is turned away, whether or not the close has begun. A probe round comes 45, 60 and 75 s after the last answer, whatever became of the one before and on lean beside a refresh still out, and a close comes at 90 s, so a close for silence follows three probe rounds. A first `Status` lost with one transport while another stays is asked for again at once. Only a success answer, over a connection the peer still holds, restarts the wait. A close stands once it has begun, since its disconnect goes to the swarm at that moment: neither an answer nor a `Status` takes it back, and nothing said during it counts. A `Status`, an answer or a failure from before a reconnect touches nothing of the peer that came back, a disconnect names the connections it is for, and a probe, a `Status` request or a `Goodbye` goes out only while one of the connections it was meant for is still open, so none queued behind a reconnect reaches the peer that came back. `lean_peers_closed_total` counts each close once, when it begins, and a peer closed for silence that then shows it is on another network is told why and counted once. Time the process was suspended closes nobody unasked. A lean `Status` is refused when the finality it names is past its own head, at its head's slot under another root, or at a slot this node finalized with another block, when it finalizes the zero root anywhere but slot 0, when its head is the zero root at any slot, or when its head at slot 0 is not this chain's genesis block. The idle timeout is 120 s. |
| `PEER-004` | Shared | `DialError::Denied` was mapped to `DialOutcome::Unreachable` and produces no swarm event. A discovered candidate it hit was dropped, with its slot in discovery's cycle spent. A bootnode it hit, at startup or on redial, was never dialed again, since the redial timer is set from events. All dials shared one budget, and outbound peers were counted by the direction each first connected in, so the loop could chase slots that were taken. | The budget is partitioned (160 ordinary, 24 targeted, 16 bootnode on beacon; 48, 8, 8 on lean), each dial charged by connection id until its own terminal event. A refusal is `DialOutcome::Denied` with its cause, counted in `lean_dials_denied_total{class,cause}` under the class the dial was submitted in, a bootnode the crawl dialed included; one made only once the connection is up, which the swarm reports as a failed dial, is recognized by its `DialError::Denied` and handled the same way, its class looked up by the dial's connection id, so the refusal of an earlier dial handled after the peer was dialed again is counted as its own and leaves the later dial its class. A candidate is held and tried again after 1 s, doubling, six times at most; a bootnode without end, at most 12 s apart, with discovery on or off. Bootnodes are dialed by the actor rather than as the swarm is built. Outbound slots are counted on open connections, nothing is dialed when none is free, and starts are 20 ms apart at least, bootnodes' included and measured from the last dial that did start, so two timers firing late do not dial together. |
| `PEER-005` | Shared | Nothing tied connections to the host behind them, so one host, or one IPv6 /64 with as many addresses as it liked, could fill the peer table. Beacon's gossipsub scoring penalized loopback like any other address. | Per IPv4 address and per IPv6 /64, over both transports: 4 inbound handshakes, 2 dials, 8 peers, 8 inbound, 4 outbound and 12 connections. IPv4-mapped addresses count as IPv4. Each connection owns its places by id and gives them back on failure, on a later behaviour's refusal, on close and when it moves; a move onto a full prefix closes the connection, and a prefix holding nothing is forgotten. On a configured bootnode's address one of the 2 dials is kept for the bootnode, since anyone can publish records naming that address; the bootnode's own dial takes that place and leaves the other to anyone, whichever goes first. Loopback is exempt here and, as `127.0.0.1`, `::ffff:127.0.0.1` and `::1`, whitelisted in beacon's IP colocation penalty. |
| `PEER-006` | Beacon | The subnet hunt and the ranking counted a peer on every subnet its `attnets` named, in its record or its `MetaData`, whether or not it had joined any, so three peers claiming every subnet ended the search. | Coverage is the topics gossipsub reports each peer joining and leaving, kept per peer and digest, and counted only for peers whose last accepted `Status` is on the digest asked about, which is the wall clock's and not the one this node's topics are on. Attestation, sync committee and column subnets are kept apart, a topic name is accepted only in its one spelling, for a subnet that exists, under a scheduled digest, and a switch counts what was joined under the new digest ahead of it. The target stays 3. Lean has only records to go by and is unchanged. |
| `PEER-007` | Beacon | Every start of `ethlambda beacon` served `MetaData` `seq_number` 0, below the number Prysm peers held from before the restart, and Prysm disconnects a node after five such pings (one Prysm node did so about 650 times in 3 hours on a devnet). The first fix recorded the number, but read an unreadable or corrupt record as nothing recorded, served 0 and wrote it over the record, so every later start began low too. | The number is recorded in the `Metadata` row `p2p_metadata_seq_number`. A start serves 0 with no row and one past the row otherwise, staying at `u64::MAX` with a warning rather than wrapping, and `P2P::spawn` resumes and records it before discovery or the swarm starts. A digest switch, a `syncnets` change and a validator custody raise record their bump before it is served; a failed runtime write is logged and the number served anyway. `Store::raise_p2p_metadata_seq_number` never lowers the row and never writes over one that does not decode. A row that cannot be read or does not decode, or a failed startup write, is `SpawnError::MetadataSeqNumber`: the node does not start, and the row is left as it was. |
| `DA-003` | Beacon | Custodians with the same load were ordered by peer id, so one of them was asked for every block, and a peer could grind an id to be it. A custodian that kept answering with nothing was asked first again for the next block. The dial loop counted every peer whose custody group count covered a column, so ten claiming all 128 ended the search with nobody to ask. | The custodian asked longest ago goes first, reconnecting or not, ties broken by a hash keyed per process and block; within a lookup one not asked yet goes before one that missed a column, and one whose `Status` starts after the block goes behind the others. A `Status` is taken at its word about where its columns start, past its head and the current slot too, as this node's own lies after its custody grew across a restart: an empty answer for an earlier block is not held against it, and it is asked for one after the others. The same goes for a peer whose custody is not known, asked for a column no known custodian covers: one whose `Status` starts after the block, or after the first slot of a range, is asked only when no other such peer can be. Three distinct blocks answered empty within 120 s put that column of that peer behind the others for 60 s, the only custodian still being asked. Both the empty answers and the cooldown outlive the connection, at most 4,096 of each. An answer counts only from a known custodian, over a held connection, for the current lookup, for a block older than the previous slot that its `Status` claims to serve, and not when it ended in an error chunk, which now makes a column or envelope answer an error as it does a block answer. A custodian counts towards the target of 10 with a `Status` on this fork, the column's topic joined or the column delivered during this stay, by root or by range and whichever of its transports the answer came over, and neither a cooldown on it nor a disconnect under way, nor a start past the next slot: a peer whose `Status` names the last slot there is serves nothing to come, and would otherwise fill a target for good. A `metadata/3` answer replaces the record's count and a record never replaces it. |
| `DA-004` | Beacon | Each block's columns were asked for in requests of their own, so with several blocks held one custodian got a request per block every slot, past the two it takes at once. Asking for them together would have let one block's column answer for another's, since the checks report by column index alone. | One request a custodian for every block of a step, each block named once, 128 blocks and 128 sidecars at most, a larger ask on its own. Requests of one step for one block are merged before it is planned, and a column named twice is asked for once. The answer is judged whole, so a sidecar of a block or column not asked for, a repeat or one too many fails every block named, and is then split by block, each share checked and settled on its own: a block the checks refuse leaves the others as they were, and one left out is an empty answer of its own, a strike like any other. A failure, a timeout or an error response fails every block named whose lookup still waits on it. Blocks settled together are asked again together after the same backoff, and one whose lookup ended or was replaced is passed over. A request that never went out leaves its columns, its ask beyond custody and its peer's turn as they were, ends a lookup with nothing else on the wire, and touches no lookup that came after. |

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
| `FC-001` | Beacon | EIP-8560 disables attester slashings from the gloas fork, and one reaches a node by seven paths: block import and its speculative transition, block gossip, the publish route, block production, the slashing topic, the Beacon API's pool route and the chain actor's own queue. A path that misses the rule imports, relays or proposes a block its peers refuse. A clock read without the gossip disparity, or before genesis, starts the rule at another moment than the network does. | From `GLOAS_FORK_EPOCH` a block carrying an attester slashing is refused by import, speculation, gossip and the publish route, judged by its own slot's epoch, and produced blocks carry none. A standalone slashing is ignored from `MAXIMUM_GOSSIP_CLOCK_DISPARITY` before the fork, never before genesis, without reaching the pool, a peer or fork choice. Pre-gloas blocks are unaffected, and `--disable-eip-8560` turns all of it off. |
| `SYNC-002` | Shared | `verify_beacon_anchor_pairing` trusted any non-zero `state_root` in the state's `latest_block_header` and filled a zero one in with the state's own root, whatever the slots, so a same-slot state with changed fields passed beside the genuine block when its header cached that block's root, and a state past its block with an unfilled header passed beside a block committing to it. `get_forkchoice_store` took a zero historical root, and a header ahead of its state, when the block committed to that header. Both refused the genuine pair of a fork's empty first slot, whose state is on the new fork and block on the old one, and `get_forkchoice_store` panicked on a lean pair. It wrote the anchor in seven commits or more, panicking when one failed, and saturated a clock past the millisecond range. `GET /lean/v0/states/finalized` zeroed the header's root whatever the state's slot, so a state past its block was served with its historical root gone, and panicked on a finalized state that was missing, unreadable or not lean's. The lean rebuild from diffs followed cyclic links for ever, rebuilt a state from a diff that names another base or slot than its block's header, and panicked on a slot that did not advance or outgrew the history's limit; another block's snapshot was served as the finalized block's state, or taken for the base of its diffs, a damaged block header was taken for the block's, and a snapshot with no root in its header was handed on without it, over which the state writer panicked on the next child, as it did on the first child of a state past its block. A state was rebuilt from a diff under a header with a zero `state_root`. `anchor_pair_is_consistent` paired a lean state past its block with a block committing to that state | Both beacon checks recompute the root at the block's own slot from the state with the field zeroed, use the historical root past it, and refuse a zero historical root (checked with a block committing to zero in both, and to the state's own root in the pairing check) and a header ahead of its state. A same-slot state caching its real root is accepted, and the store keeps the recomputed one. A phase0 block at the last slot of epoch 0 pairs with the altair state at the first of epoch 1 when the schedule activates altair there, and with none of three other schedules; a fulu block under a gloas state gets no gloas records; two forks at one slot, and a lean state or block, are refused. Times past `u64::MAX` milliseconds are refused with nothing written, up to the last that fits. The anchor goes in as one commit, holding row for row what the separate writers put down, and with the backend refusing the batch, the write to any one of its seven tables, the delete of a stale diff or the commit, the error is returned and the rows there before are there unchanged, with none added. The lean export clears the root only when `state.slot == state.latest_block_header.slot` and serves a state advanced by `process_slots` byte for byte as stored, its historical root distinct from its own; a missing finalized state is a `404`, and a checkpoint or state row that does not decode, a state that is not lean's, a header ahead of its state, a zero root past the block, a diff that skips its block's parent, one at another slot than its block's, a block at an impossible slot, a header whose `body_root` changed (the finalized block's or its parent's), a cycle of one or two and the sound snapshot of the block one slot later, or of a sibling at the same slot, are each a `500`, the last two on a second request too. A diff over an older block's state advanced to its base's slot is refused, and a snapshot whose header differs from the stored one in any one field is refused at and past the block's slot, as every snapshot is before it. A zero `state_root` is taken at that slot alone and in the state the block commits to, and a child is written and read back over such a snapshot. The child at slot 6 of a block at slot 3, over that block's state advanced to slot 4 and read from cold, is written as a snapshot with no diff, its own child at slot 7 as a diff, and both read back whole. A diff under a header with a zero `state_root` is refused, the target's own or its parent's, while the same header with no state row is a block with no state. What is refused is not cached. A lean state one slot before its block, or one or four past it, is not paired with a block that commits to it |
| `STORE-003` | Shared | Import asked whether it already held a block's post-state by looking up the block's row first, by root alone. For a new block no row exists, and finding that out read a data block from disk on every import. | The state tables are asked by slot and root, and a block with no state is answered without looking up its row. The answer is the same wherever a state can be, a state on disk counts only at its block's own slot, and a failed read is an error. |
| `EVENT-001` | Beacon | A head's events waited for the `forkchoiceUpdated` answer even when its payload was already `VALID`. Sent before the answer on that payload's verdict alone, they can report the head or the finalized block optimistic for good, or not optimistic when nothing vouched for it, and a gloas head whose payload was then refused stayed announced as full. | A head is announced early only when its payload is `VALID` on record and nothing else the store tracks, the finalized block's record included, is waiting for a verdict. Any other waits for the answer. A gloas head that gains or loses its payload gets another `head_v2`. |
| `CONS-001` | Beacon | Checkpoint sync took a provider's finalized state whatever its age, its balances or its length, one from a slot not reached yet included, and nothing let an operator say which checkpoint to trust, so a stale or hostile provider, or a directory left on another chain, could put a node on a chain finalized outside its weak subjectivity period. An import went to disk in several batches, so a crash or a late failure left a block without its checkpoints. A resume wrote its head repair and config before it was done judging the directory, took any block or state row that decoded for the one its key named, and panicked, as fork choice did, on a row that was missing, cut short or a lean chain's: the anchor slot, the config, the clock, a checkpoint, a block or a state | An anchor past its fork's period, ahead of the clock, with an impossible balance or longer than its cap is refused, at the slot the clock reads once it is downloaded. Under `--weak-subjectivity-checkpoint`, checkpoint sync takes only the checkpoint's own state, a resumed directory or a genesis that contradicts it or cannot judge it does not start, and until finality reaches its epoch fork choice imports no block from there on, and picks no head, off its chain. An import and a resume are each judged whole and written in one batch. A resume hashes the blocks and states it goes by. A row it needs that does not read back, or holds what nothing writes, fails the start with an error and nothing written, and one that the head computation or an import meets fails that call alone |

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
