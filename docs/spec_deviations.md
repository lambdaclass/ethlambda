# Spec Deviations

ethlambda diverges from its reference specifications in a few places. This page
lists those deviations; each will be fleshed out with rationale, implementation
notes, and trade-offs over time.

There are two references, because this repository builds for two chains. The
lean node is measured against [leanSpec](https://github.com/leanEthereum/leanSpec),
and its deviations below are mainly for performance. The beacon node is
measured against [consensus-specs](https://github.com/ethereum/consensus-specs)
and the [Beacon API](https://github.com/ethereum/beacon-APIs), and the validator
client against consensus-specs and the
[keymanager API](https://github.com/ethereum/keymanager-APIs). Their deviations
are scope decisions rather than optimizations.

> **Read the validator client's deviation before running it with real keys.**
> It is the only entry on this page that can cost you money rather than
> performance.

## Asynchronous signature aggregation with an early start and an early stop

Aggregation runs off the main BlockChainServer actor loop, may start before its
interval, and stops early once it runs out of time.

- **ethlambda:** the actor snapshots everything aggregation needs (`snapshot_aggregation_inputs`, `crates/blockchain/src/aggregation.rs`) and spawns a `tokio::task::spawn_blocking` worker (`run_aggregation_worker`, `aggregation.rs`). Candidates are the store's gossip-signature groups plus payload-only groups (`new_payload_keys`, which need at least two existing proofs to merge). A tiered greedy selector orders them by consensus value (current-slot before stale, then `Finalize > Justify > Build`, mirroring the block builder) and emits at most `MAX_AGGREGATION_JOBS` jobs, dropping to a single job in the slot before one of our validators proposes. The worker streams each finished group back as an `AggregateProduced` message; the actor loop is never blocked on XMSS work.
- **Early start:** a session normally fires at interval 2, but may start up to `EARLY_AGGREGATION_WINDOW` earlier once the 2/3 signature threshold is already met (`maybe_start_early_aggregation`, `crates/blockchain/src/lib.rs`), so the proof lands earlier in the slot.
- **Early stop:** a `send_after(AGGREGATION_DEADLINE, ...)` timer cancels the session that long after **session start**, so a session that started early also ends early (`AGGREGATION_DEADLINE`, `aggregation.rs`). The worker checks `cancel.is_cancelled()` before each job (`aggregation.rs`); in-flight jobs finish, remaining jobs are dropped.
- **leanSpec:** `aggregate()` is called inline and synchronously from `tick_interval`, at interval 2 only. It walks every attestation data with fresh evidence, with no job cap, no time budget, no worker, and no cancellation.
- **Equivalence:** on cancellation the worker emits only the groups that finished, so a slot may pack fewer aggregates than the synchronous path would; any such subset still yields a valid block, affecting how many votes are included rather than signature validity. The job cap has the same character: it bounds prover work per slot, not what a block may carry.

## The duty sync gate compares the head with peers' heads, not with imported blocks

A node reports itself syncing, and stops proposing and attesting, only when its
head trails the wall clock **and** its peers report a head ahead of it.

- **leanSpec:** `ValidatorService._is_synced_for_duties` (PR #708) takes the
  freshest block it knows from imported blocks only. When that block is more
  than 8 slots behind the wall clock it reads the network as stalled and allows
  duties; otherwise the node is syncing once its head is more than 4 slots
  behind the clock, with a hysteresis band of 2.
  `test_no_extra_blocks_treats_isolation_as_network_stall` pins the case of a
  node 100 slots behind with nothing newer imported, which does its duties.
- **ethlambda:** the node is syncing when its head is more than 4 slots behind
  the wall clock and the head its peers report is more than 1 slot ahead of its
  own, with a band of 2 on the clock lag (the band never takes the lead's
  threshold below 1 slot, so the lead gets none) (`SyncThresholds::LEAN`,
  `crates/net/api/src/sync.rs`, judged in
  `crates/blockchain/src/sync_status.rs`). The peers' head comes from `Status`
  (`crates/net/p2p/src/peer_heads.rs`): the highest of each connected peer's
  latest report, re-requested every 2 slots and counted for 8 slots after it
  arrives, with a head past the wall clock by more than a slot dropped and a
  head the node has already imported not counted (the peer is not ahead of
  it, whatever its slot). A node whose own clock runs slow therefore drops
  honest heads too, and reads as synced however far behind it is: when most
  connected peers, and at least two, report a head past its clock it warns,
  at most once a stall window, and counts them in
  `lean_sync_peers_held_back{reason="future"}`.
  The peer lead is smaller
  than the clock lag because a report is up to 2 slots old: a node 5 slots
  behind a producing network sees its peers' 2-slot-old heads 2 slots ahead.
  With no report at all the node cannot be behind anyone and reads as synced,
  from the first judgment on: a node resuming a stale database does its duties
  on its stale head until a peer reports a lead, as a Lighthouse node does in
  its initial `Stalled` state. Assuming the network is at the clock instead
  would idle every node at once whenever all of them are behind it (a slow
  start, a restart after an outage), and a network where nobody proposes stays
  stalled.
- **Stall window:** a lead that does not turn into progress is given up on. A
  node that has read as syncing on its peers' word for 16 slots in all
  (`SyncThresholds::stall_window`) with its head flat throughout treats the
  network as stalled and does its duties, until its head next advances. The
  slots are added up rather than counted from when the node last fell behind:
  each slot spent behind counts once, and a lead that lapses for less than the
  window pauses the count rather than restarting it. One judgment counts at
  most half a window: judgments come at least once a slot, so a longer gap is
  the process not running (a `docker pause`, a host suspend), and a resume
  must not find the window spent before range sync has had a chance. A
  judgment older than the last by up to that much is judged at the last, so
  no slot counts twice; one further back is the wall clock stepping back (a
  clock that ran ahead, corrected), and the count's slots move back with it
  rather than the count stopping until the clock passes its old reading. A
  lead absent for longer
  than that (an outage) ends the count once per head position, and the next
  claim gets a whole window, unless the node already gave up on a lead at
  that head. A peer that claims a head it does not serve (an empty answer,
  invalid blocks, no answer at all) therefore costs at most that window at
  each head the node reaches (two around an outage), not the rest of a
  network stall. A peer that has just failed to serve a range request, or
  whose range blocks left the head where it was for a whole window, does
  not count towards the lead for a while either. An empty range answer
  counts as such a failure even over a span an honest chain skipped every slot
  of (a long run of missed proposals): it cannot be told from a peer claiming
  a head it does not serve, and excused, that peer would take a range batch
  on every `Status` it sends. Range sync does not step past a span a whole
  batch long with no block either way (its cursor moves only on delivered
  blocks): the parent lookups of newer blocks fill it, and the peers serving
  it stop counting for a while, so the node can read as synced meanwhile. The cost: if the node's own
  import stalls for a window (an execution client down), the honest peers
  that delivered the lowest batch stop counting too, and the node reads as synced on its stale head
  until the head passes what they handed over, or for 4 stall windows at
  most. The same happens to an honest peer whose batch ends short (its last
  slots were missed) when the peer serving the batch above lies: the short
  batch is held only to its last block when the next batch's first block
  names that block as its parent, and the upper sender chooses that parent
  (`HeadWatch::note_delivery`). These bounds hold per peer identity: a fresh identity starts with
  none of the history (claims, cooldowns, suspicion) its predecessor
  earned, so an adversary with many identities is bounded by how many it
  can connect, as for any client. The window is sized above what can legitimately hold a
  catching-up head still.
- **Why:** imported blocks cannot tell "the network is stalled" from "this node
  is behind". A node catching up has imported nothing recent either, so the
  specification's rule reports it synced for the whole catch-up and it proposes
  and attests on a stale head (lambdaclass/ethlambda#559). Lighthouse and Prysm
  decide against what their peers report, and require the head to trail the
  clock too, so no peer's claim can idle a node that is current. Comparing with
  peers also keeps a run of missed proposals (leanSpec #1194) from closing the
  gate on every honest node, since none of them is more than propagation behind
  another.
- **Equivalence:** the two agree whenever no peer is further ahead of the node
  than its newest imported block. They differ for a node behind its peers with
  nothing newer imported, which the specification lets do its duties and this
  node does not, until its head has been flat for the stall window.

The beacon node runs the same rule with Lighthouse's numbers (two epochs of
clock lag, one epoch of peer lead), a band of 4 slots that neither Lighthouse
nor Prysm has (this node re-judges on every block arrival, and would otherwise
flip twice a slot at the boundary), an epoch of stall window, and Prysm's
`Status` refresh, every half epoch (Lighthouse refreshes every 300 s). The
stall window has no counterpart in either client. A follower more than two
epochs behind the clock whose head stays flat for an epoch while peers report
a lead (columns that never arrive, an execution client that is down) does its
duties on a stale head, and its votes are penalized as wrong or missed, never
slashed. Without the window, a peer claiming a head it does not serve keeps
such a node from doing any duty for as long as it keeps claiming, which costs
those votes and the proposals with them.
consensus-specs has no sync gate, and the Beacon API leaves `is_syncing` to the
client.

## Attestation scoring on block building

Attestations are scored and selected when packing a block, rather than taken in
target-slot order as they are scanned.

- **ethlambda:** `select_attestations` (`crates/blockchain/src/block_builder.rs`) ranks candidate `AttestationData` entries by tier `Finalize > Justify > Build` (`enum Tier`, `block_builder.rs`). The within-tier order is tier-dependent (`EntryScore::ordering_key`, `block_builder.rs`): `Finalize`/`Justify` entries already cross 2/3, so newer chain progress leads (target slot, attestation slot, then new-voter count); `Build` entries only add marginal voters, so coverage leads (new-voter count, target slot, then attestation slot). `data_root` is the final deterministic tiebreak in both tiers. Each round picks the best candidate against a projected post-state.
- **Proposer budget:** rounds stop at `max_attestations_per_block` distinct `AttestationData` entries (`--max-attestations-per-block`, default 3), clamped to `MAX_ATTESTATIONS_DATA`. The *consensus* cap is `MAX_ATTESTATIONS_DATA`, the same value leanSpec enforces in its state transition; only the proposer-side budget differs, and it is configurable.
- **Collapsing duplicate data:** a winning entry may carry several proofs, which must collapse to one proof per `AttestationData` before the block is valid. By default ethlambda keeps only the best-coverage proof and **drops** the rest (`keep_best_proof_per_data`, `block_builder.rs`), skipping the leanVM merge at the cost of the voters those proofs carried. With `--enable-proposer-aggregation`, `compact_attestations` (`block_builder.rs`) instead merges them through recursive proof aggregation, which is what leanSpec always does.
- **leanSpec:** `build_block` scans candidates sorted by `(target.slot, data_root)`, oldest target first, and includes the first ones that pass its filters (greedy, no scoring), re-running the scan as a fixed point when justification/finalization advances. Its proposer budget is `MAX_ATTESTATIONS_DATA` itself.
- **Equivalence:** both produce a valid block. ethlambda front-loads the attestations that advance justification and finality, and within those tiers prefers the *newest* target where leanSpec takes the *oldest*; combined with the smaller default budget, an older entry can be outranked by newer ones round after round, so which votes reach peers through blocks differs even though every block stays valid. The smaller budget yields smaller blocks and lower build times.
- **Upstream status:** the tiered strategy is proposed upstream as leanSpec [PR #1149](https://github.com/leanEthereum/leanSpec/pull/1149) (open at the time of writing), so this deviation may converge; the recursive-merge collapse follows leanSpec #510.

## The validator client keeps EIP-3076's minimal watermarks, not full history

`ethlambda validator` records, per validator, only the highest block slot and
the highest attestation source and target epochs it has signed, and refuses
anything that does not advance past them.

- **The specification:** [EIP-3076](https://eips.ethereum.org/EIPS/eip-3076)
  forbids signing two *distinct* attestations with the same target epoch (a
  double vote), one whose source and target surround or are surrounded by
  another's, and two distinct blocks for one slot. It allows enforcing those
  either against the full signing history or with the stricter minimal rule
  over watermarks.
- **ethlambda:** the minimal rule. An attestation is signed only if its target
  is above the recorded target and its source is not below the recorded source;
  a block only if its slot is above the recorded slot. The record is
  `<validators-dir>/slashing_protection.sqlite`, a SQLite database holding each
  validator's three watermarks (`validators`, `watermarks`, joined by the
  `validator_watermarks` view), each leanXMSS key's next unused leaf
  (`leanxmss_keys`, `leanxmss_leaves`, joined by `leanxmss_leaf_counters`) and
  the chain's `genesis_validators_root`; import and export speak EIP-3076
  version 5. While the client runs the database is in WAL mode (exclusive
  locking, `synchronous = FULL`, and `fullfsync` on macOS): each write is one
  commit to the write-ahead log, flushed before the signature exists, an
  attestation batch as one `attestation_log` row naming the validators it
  raised, a block as one `block_log` row, and a leanXMSS batch's next leaves as
  one `leaf_log` row, in the same commit as the attestations or block they sign;
  a write that fails leaves the message unsigned. A start reads every watermark
  and leaf with the logs replayed on top; once 32 commits have built up the logs
  are folded into the rows at the end of a slot, off the signing path, never
  lowering one. A clean stop folds them and leaves `slashing_protection.sqlite`
  alone, in rollback mode; after a crash `slashing_protection.sqlite-wal` is
  beside it, holds the latest commits, and must be kept and backed up with it. A
  database that is empty, that this client did not create, of another schema
  version, that fails SQLite's `quick_check`, whose rows or log rows name
  validators or leanXMSS keys that do not exist or a source at or past its
  target, that holds a key without its watermarks or leaves row, that is for
  another chain, or that is in WAL mode without its `-wal` and was not shut down
  cleanly (a copy taken without the write-ahead log) stops the client at startup
  rather than being read as "nothing signed", or as older than it is. An
  exclusive `flock` on the validators directory itself, the one inode nothing
  replaces or deletes, keeps a second process away from it. Up to v3.0.0-rc.4
  the record was `slashing_protection.json`, an EIP-3076 minimal interchange;
  the first start of a later release moves it into the database and leaves in
  its place a marker those releases refuse. See `crate::slashing_protection`.
- **What the strictness costs:** a byte-identical re-sign is refused. A client
  that recorded an attestation, crashed before publishing it, and restarted
  into the same slot loses that attestation rather than publishing it; the same
  holds for a block. An honest validator's messages otherwise advance this way,
  so nothing else is refused. Lighthouse and Prysm keep signing roots to allow
  the identical re-sign; Teku keeps the same watermarks as this client.
- **A wedged record:** the client refuses attestation data whose source is at
  or past its target, which is never valid outside genesis, so an impossible
  answer from a beacon node is refused rather than recorded. What it cannot
  tell is a possible one: a source below the target but ahead of what the
  chain has justified passes, the record keeps it, and every honest
  attestation after it is refused as `SourceRegressed` until justification
  reaches it, which during non-finality may be never. That is trust in the
  beacon node, the same trust every attestation already places in it; the
  symptom is the `SourceRegressed` refusal in the log and a non-zero
  `attestations_refused_total`. There is no tool that lowers a watermark, by
  design: stop the client cleanly, so the logs are folded and the database is
  a single file, lower it with the `sqlite3` shell (`UPDATE watermarks SET
  source_epoch = ..., target_epoch = ... WHERE validator_id = (SELECT id FROM
  validators WHERE pubkey = x'...');`), and start it again. Lowering a watermark is only safe for a key that has not signed
  past the value written. The same holds for a clock that jumps forward: the
  target is pinned to the slot the local clock asked for, so a beacon node
  that answers for a slot far ahead lets the record run ahead of the chain.
  A bound against the clock would be circular; the guard would be the beacon
  node's own view of the head, which nothing here checks the clock against
  yet.
- **No checksum of the watermarks:** SQLite's `quick_check` at every start
  finds a damaged database's structure, not a flipped digit inside a row that
  still reads; the disk's and the filesystem's own integrity checks are there
  for that. A checksum of our own would refuse the hand edit above. The
  database is plain SQLite, readable by any SQLite tool.
- **Keys with no record:** refused at startup. `--init-slashing-protection`
  registers them as never having signed, and a key imported through the
  keymanager API with no history is registered the same way before it is
  loaded. Nothing here stops such a key from signing again what it signed
  elsewhere a moment ago, so the flag is only for keys that have signed nothing
  anywhere for at least two epochs. `--enable-doppelganger-protection` narrows
  that migration window: with it on, such a key signs no attestation or block
  until the beacon network has seen it silent for a full epoch, though like any
  doppelganger check it cannot see a client that is down while it looks (see
  [Doppelganger protection](./cli.md#doppelganger-protection)).
- **Messages outside the rule:** sync committee messages and contributions
  are not slashable, and are not recorded. A gloas proposer also signs an
  execution payload envelope, and a payload timeliness committee member signs
  a payload attestation; neither is slashable, so neither is recorded. An envelope is
  published once per proposal, right after its block, and a failure to publish it
  is logged at error and counted without failing the proposal. A PTC vote has an
  in-memory dedup of `(validator, slot)` pairs recorded at signing time
  (`PayloadAttestationService`), so a duty abandoned between signing and
  submission is lost rather than re-signed. A second, different vote for one
  slot is equivocation that peers penalize in gossip, not a slashing.
- **What is not covered:** the same keys running in another client on another
  machine. No local record can see that.
- **A key held by a remote signer:** a key in a Web3Signer (see
  [Remote signing](./cli.md#remote-signing-web3signer)) is registered in this
  record and checked against it like any other, and is then signed by the
  signer, which receives every message in full and keeps a record of its own;
  a message it refuses is dropped here and never retried. The two records are
  separate: the signer's is neither imported into this one nor exported from
  it, so a key moved to or from a signer carries its history through the
  signer's own tools.
- **Interchange:** an import (`ethlambda slashing-protection import`, or the
  keymanager API's `POST /eth/v1/keystores`) reduces each validator to its
  highest slot, source and target and merges them with the record by maximum,
  so slashable data in the file is absorbed rather than refused, as Lighthouse
  and Nimbus do. The one exception is an attestation whose source is at or
  past its target outside genesis, which fails the whole import: it is never
  valid, and read into the record it would refuse every honest attestation
  until the chain justified past that source. An export (`ethlambda slashing-protection export`, or `DELETE
  /eth/v1/keystores`) is the record itself, in the minimal format. Both pass
  the shared `eth-clients/slashing-protection-interchange-tests` v5.3.0 vectors
  under their `should_succeed` (minimal) expectations.
- **leanXMSS keys ([EIP-8559](https://eips.ethereum.org/EIPS/eip-8559)):**
  their history moves as version 6, through `ethlambda slashing-protection`
  only (`export --leanxmss`); the keymanager API refuses it. The record keeps
  each key's next unused leaf, not the leaves it used, so an export names one
  range, from leaf 0 to the one before it, whatever gaps the key's real use
  left (leaves a crash wasted, or a first leaf past 0), and an import keeps
  the leaf past the highest range named, counting every gap below it as used.
  Both lose leaves, never reuse one. A key whose leaves the record does not
  hold is refused by the export rather than written with no range, which
  would read as a key that never signed. Version 6 is read as strictly as
  this client's version 5: a member the EIP does not define is refused.

## Builder bids: gossip and API only (no builder API)

A gloas proposer served by this node can take a builder's bid from gossip or
from the Beacon API, and no other way.

- **The specification:** a gloas proposer may take a builder's signed bid
  (`SignedExecutionPayloadBid`, from gossip or a builder API) instead of building
  its own payload. `produceBlockV4` takes a `BuilderConfig` (`min_bid`,
  `builder_boost_factor`, `builders`) to steer that choice.
- **ethlambda:** bids seen on `execution_payload_bid` or posted to
  `POST /eth/v1/beacon/execution_payload_bids` are pooled, and `produceBlockV4`
  compares the best one with the local build under the top-level `min_bid` and
  `builder_boost_factor`: the bid must reach `min_bid`, and wins when
  `builder_boost_factor * bid_value > local_value / 10^7` (in Gwei against Wei,
  so a factor of 100 is parity). The local build wins a tie, and
  `shouldOverrideBuilder` from the execution client is honored. With no
  execution client, or a failed local build, the best viable bid is taken.
- **What it does not do:** the `builders` entries are decoded and not
  consulted, so no builder is asked for a bid over HTTP and no
  `Eth-Builder-Url` is returned (tracked in issue #929). The validator client
  side is done: `ethlambda validator` resolves each key's builder configuration
  (keymanager `builder_config`) and sends every builder in it with the
  proposer's `SignedBuilderRequestAuth` for the slot, so a beacon node that does
  ask builders gets what it needs, and this one will once #929 lands. Its
  `builder_preferences` forwarding is served (`POST
  /eth/v1/validator/builder_preferences`).
  Gossip bids are not filtered by `builder_pubkeys` either, since the Beacon API
  puts that list on each entry and it governs only that entry's own bid.
  `Eth-Consensus-Block-Value` stays `0`, because the consensus reward is not
  computed.
- **A bid win returns no envelope.** The block commits to the builder's bid, the
  builder reveals the payload, and nothing is cached for
  `GET .../execution_payload_envelopes`, so that endpoint answers `404` and
  `Eth-Execution-Payload-Included` is `false`. The node never signs or
  publishes an envelope for such a block, and the proposer-signed
  self-build envelope is refused for it, since its `builder_index` differs from
  the bid's.
- **Why:** gossip and API bids need only a pool and the gossip rules. A builder
  API client is a separate crate with its own failure modes and timeouts, and
  is left for a later phase for gloas. Fulu's builder API (MEV-Boost) is now
  served (`produceBlockV3` and `blinded_blocks`); gloas's is not.

## `builder_preferences`: only publicly routable builders by default

- **The specification:** `POST /eth/v1/validator/builder_preferences` has the
  beacon node submit each entry to the builder its `url` names, and answer
  `200` when every one was accepted.
- **ethlambda:** the same, within an egress policy: a builder whose host
  resolves to any address that is not publicly routable (loopback, private,
  link-local, shared, documentation and other reserved ranges, IPv6 forms
  embedding one) fails that entry, unless the node runs with
  `--allow-private-builder-urls`. A URL with credentials, a query or a
  fragment fails too, redirects are not followed, and a submission is bounded
  in concurrency and time (see [rpc.md](./rpc.md#builder-preferences)).
- **Why:** the URLs come from the request, so without the check a caller could
  have the node open connections into its own network (cloud metadata
  services, admin ports). Builders on public networks are unaffected; a devnet
  opts in.

## Builder bids: the fee recipient is not checked

- **The specification:** builder-specs' `process_bid` asserts
  `header.fee_recipient == fee_recipient`.
- **ethlambda:** a mismatch is logged at `debug` only.
- **Why:** a builder names its own address as the payload's fee recipient
  (the coinbase), so priority fees and MEV accrue to it, and pays the proposer
  with a transaction to the registered fee recipient, worth the bid's `value`,
  as the payload's last transaction. A mismatch is therefore the normal case,
  and the assertion would refuse nearly every real bid. Every client reviewed
  (Lighthouse, Teku, Prysm, Nimbus, Lodestar, Grandine) skips it. A counter of
  mismatches would rise on nearly every bid and tell an operator nothing.
- **The payment itself is not checked either, by this node or any client
  reviewed.** A bid carries only the payload's header: the transactions,
  payment included, stay with the builder until the proposer has signed. After
  signing, `submitBlindedBlockV2` returns no payload; the builder publishes
  the block, which reaches this node over gossip like any other, by which time
  nothing can be undone.
- **Who does check it:** the relay. Before serving a builder's bid, a relay
  validates the submission on an execution node, and that validation requires
  the proposer payment. Flashbots' block-validation API
  (`flashbots_validateBuilderSubmission*`) passes the registered fee
  recipient and the bid's value to `ValidatePayload`, which requires the
  block's last transaction to pay that address at least that much (or, if the
  relay configures it, the address's balance to rise by it). The proposer
  relies on the relay for this, as for the payload's validity. A relay
  publishes what it delivered on its data API
  (`/relay/v1/data/bidtraces/proposer_payload_delivered`), which is where an
  underpayment would surface. An operator who wants more than that trust must
  choose relays accordingly. A check after the fact, comparing a published
  block's last transaction with the bid it won, is possible but not
  implemented.

## `builder_boost_factor` scales the bid before rounding

- **The specification:** beacon-APIs' `produceBlockV3` serves the local payload
  iff `exec_node_payload_value >= builder_boost_factor *
  (builder_payload_value // 100)`: the bid is rounded down to a multiple of
  100 wei, then scaled.
- **ethlambda:** the local payload wins iff its value is at least
  `(builder_boost_factor * builder_payload_value) // 100`, scaled first and
  rounded down once (`builder_flow::choice::boosted`), saturating at
  `u128::MAX`. A tie still goes local, and the factors 0, 100 and `2^64 - 1`
  keep the meanings the specification gives them.
- **Why:** rounding first loses up to 99 wei of the bid before it is weighed,
  so even at the default factor of 100 a bid slightly better than the local
  payload lost to it. Scaling first makes 100 an exact comparison. The two
  differ by less than `factor` wei, only ever in the bid's favour. The gloas
  `produceBlockV4` comparison (`bid_selection::choose_payload`) already
  multiplies first. Teku and Lodestar compare `local * 100` against
  `factor * bid`, and Nimbus computes `(factor * bid) div 100` (giving a tie to
  the builder). Lighthouse follows the specification's order but skips the
  arithmetic at factor 100 for the same reason (sigp/lighthouse#5352).

## Fee recipient and gas target come from proposer preferences, with fallbacks

- **The specification:** the payload is built toward the `target_gas_limit` of
  the proposer's `SignedProposerPreferences`, which also names the fee
  recipient builders must pay, and `bid.gas_limit` must be compatible with the
  target (`is_gas_limit_target_compatible`).
- **ethlambda:** the self-build reads the signed preferences for
  `(slot, dependent_root)` that name the proposer, from gossip or the Beacon API.
  The fee recipient is theirs, else `prepare_beacon_proposer`'s, else zero with
  a warning. The target gas limit is theirs, else the `gas_limit` of
  `latest_execution_payload_bid` of the state being built on, so the execution
  client holds the gas limit where it is.
- **Equivalence:** the bid is built from the payload the execution client
  returns, so `bid.gas_limit` is whatever that payload carries and is always
  consistent with the block. A proposer that wants the limit to move without
  preferences cannot say so through this node: it follows the previous block's.

## Bid and preference gossip never queues

- **The specification:** several rules say the message "MAY be queued": an
  unknown parent block, an unimported parent, an unseen dependent block.
- **ethlambda:** every one of them is IGNORE. A bid or preferences message that
  names a block or state this node lacks is dropped, never parked, so a burst
  of them holds no memory and nothing is replayed later.
- **Why:** both topics are only useful for the next slot or two, and a bid that
  arrives after its parent was imported would be stale by the time a replay ran.
  A proposer that missed a message builds locally.

## Bid gossip judges against the recorded head and cached states

- **The specification:** `validate_execution_payload_bid_gossip` reads
  `get_head(store)`, `store.block_states[parent]` and the parent state advanced
  with `process_slots` to the bid's slot.
- **ethlambda:** the head node is the one the chain actor recorded
  (`Store::head` and `head_payload_status`), with a fresh `get_head_node` walk
  only when no status is recorded. The dependent root is read from the parent
  state's `block_roots`, which the lookahead rule keeps in range. The parent
  state stands in for the advanced one when the bid is in the parent's own
  epoch, since gloas's `process_slot` touches none of `builders`,
  `finalized_checkpoint`, `builder_pending_*`, `fork` or
  `latest_execution_payload_bid`, which are all the later rules read. Across an
  epoch the cached `CheckpointState` of the bid's epoch is used and filled, the
  same entry attestation target states use. A state that is not cached is
  IGNORE and is never rebuilt from disk.
- **Why:** gossip verdicts are waited on by gossipsub, and the state cache holds
  32 states, so a spec-literal read of a parent about an epoch old would miss
  often. The head record and the equivalence above give the same verdict
  without a replay.

## Known execution payloads are gossip-accepted or self-published envelopes only

- **The specification:** `seen.execution_payloads` holds a payload for every
  envelope accepted from gossip.
- **ethlambda:** the known payloads are the market's, a 256-entry LRU filled by
  envelopes that passed gossip validation and by envelopes this node publishes
  (gossip never echoes a node's own messages). They are not persisted, and an
  envelope that was queued and verified later, or fetched by request and
  response, does not count. After a restart bids on a pre-restart payload are
  IGNORE until new envelopes arrive.
- **Exception:** a pre-gloas parent's own payload counts as known, with its
  execution payload header's gas limit, see the fork boundary entry below.

## Proposer preferences are judged off cached states only

- **The specification:** the lookahead is read from
  `store.block_states[dependent_root]` advanced to the epoch before the
  proposal's.
- **ethlambda:** the cached head state is used when it shares the dependent root
  and is in the epoch before the proposal's or the proposal's own (the whole
  canonical case), else the cached `CheckpointState` of the epoch before the
  proposal's, else IGNORE. Nothing is rebuilt from disk.
- **Why:** a dependent block about an epoch old is usually out of the 32-state
  cache, so reading it would IGNORE most honest preferences.

## The fulu-to-gloas boundary for bids and preferences

- **The specification:** says nothing about a parent that is not a gloas block.
- **ethlambda:** a pre-gloas parent's payload counts as known, with its header's
  `gas_limit`. A pre-gloas head's payload hashes come from its payload header,
  and a bid is compatible with it when it builds on that head and its payload.
  The builder-exit check is skipped for a pre-gloas parent, which carries no
  envelope.
- **Consequence:** builders onboarded at the fork are inactive until their
  deposit epoch is finalized, so gossip bids are rejected for the first epochs of
  gloas and `produceBlockV4` self-builds.

## Beacon API answers for bids and preferences

- **An IGNORE verdict is a `400`,** the same as a REJECT, because the API has no
  separate status for it. The message names the verdict and the reason, such as
  `ignore: preferences_unseen`.
- **An identical resubmission is a `200`** and is not published again.
- **The prose and the rules disagree** on a mismatched fee recipient or gas
  limit: the Beacon API text says the bid is rejected, while consensus-specs
  IGNOREs it. ethlambda follows consensus-specs.
- **`Eth-Consensus-Version` may be absent** on the bid and preferences posts. If
  present it must name a gloas-compatible fork.

## No minimum bid increment or rate limit

- **The specification:** a note says implementations SHOULD guard against
  builders spamming bids with minimal increments, for example with a minimum
  threshold or by forwarding only the best bid at intervals.
- **ethlambda:** neither is implemented. Spam is bounded by the specification's
  own rules: at most `get_builder_bid_limit` bids per builder per `(slot,
  parent_hash, parent_root)` (one per whole ETH of the builder's balance net of
  its pending withdrawals, consensus-specs #5805 and #5843), none before the
  previous slot's payload attestation deadline, a strictly higher value than
  the best seen, and a funded active registered builder with a valid
  signature. On top of those, a cap on keys per slot and on bids pooled per
  parent, and a separate permit pool for validating them. Bids are validated
  concurrently, so recording compares the count with the limit again under
  the market's lock, and the limit holds however many of one builder's bids
  are in validation at once. A configurable minimum increment is a follow-up.

## `skip_randao_verification` takes no value

- **The specification:** `produceBlockV3`'s and `produceBlockV4`'s
  `skip_randao_verification` lets a caller skip the node's check of
  `randao_reveal`; when it is set, the reveal must be the point at infinity.
- **ethlambda:** honored, read the way Lighthouse reads it: the flag is
  present without a value (`?skip_randao_verification` or
  `?skip_randao_verification=`), and the reveal must then be the point at
  infinity, which is not verified. A value (`=true` included) is a `400`
  rather than a guess, and so is the flag with a real reveal, which would
  otherwise produce a block against a reveal nothing checked. Without the flag
  the reveal is checked against the slot's proposer up front, a `400`
  (`invalid randao_reveal`) when it does not verify.

## A pre-gloas head counts as FULL in `attestation_data.index`

- **The specification:** at a gloas slot `data.index` is `0` when the attested
  block is from the attestation's own slot, and otherwise `0` for an `EMPTY` and
  `1` for a `FULL` payload status in the validator's fork choice. It does not say
  which a pre-gloas block is.
- **ethlambda:** at a gloas slot `data.index` is `0` when the head block is from
  the requested slot, `1` when fork choice holds the head's payload as FULL
  (the status recorded for the head root the answer names,
  `Store::payload_status_of_head`, or one `get_head_node` walk when none is
  recorded for it, whose status counts only if it still picks that root;
  otherwise `0`), and `1` for a pre-gloas head, the same boundary rule
  [fork choice applies](#the-fulu-to-gloas-fork-choice-boundary). So the first
  gloas slots vote for the last fulu block's payload.
- **Why:** the vote should name the node fork choice itself walks to, and
  that rule makes a pre-gloas block's one node FULL.

## `payload_present` is judged by the envelope's arrival time

- **The specification:** a PTC member sets `payload_present` when an envelope
  for the block was seen before `get_payload_due_ms()` into the slot. It need
  not check the payload's full validity, but the envelope must pass the
  networking specification's checks.
- **ethlambda:** `GET payload_attestation_data` compares the time the envelope
  reached the node (`Store::beacon_envelope_seen_ms`) with the slot's start
  plus `get_payload_due_ms()` (`fork_choice::payload_due_ms_since_genesis`).
  The chain actor records that time once the envelope's block is imported and
  the envelope passes the gossip rules: it matches the bid, the builder signed
  it, it fits the block's post-state, it carries no more transactions than the
  parent payload's gas limit allows, and its payload hashes to its block hash
  (recomputed by the node, since gossip validation queues an envelope whose
  block it cannot judge yet before reaching these). That is where it parks for
  its sampled columns, or else just before the execution client is asked about
  it. Neither the columns (`blob_data_available` reports those) nor the
  client's verdict holds the record back. An envelope that came before its
  block is recorded when the block imports, still from its own arrival; held
  copies are tried earliest first, and the earliest recorded arrival wins.
  - An `INVALID` verdict after the record leaves it standing: the payload's
    execution validity is not the committee's question. So does
    `INVALID_BLOCK_HASH`: the node recomputed the block hash before recording,
    so that answer is the client disagreeing with the gossip rule.
  - Only an arrival before the deadline is recorded, since a later one answers
    `false` as no record does. Range sync's envelopes skip the checks.
  - The record lives in memory only, pruned with the execution block hash
    cache.
- **Consequence:** a restart forgets it. Only the slot in flight can be wrong
  (a member asked after a restart answers `payload_present = false` for an
  envelope that arrived before it), and the next slot's record starts fresh.

## Sync duties are not served for a period before the head's

`POST /eth/v1/validator/duties/sync/{epoch}` refuses a period before the head
state's own with a `400`. Later periods follow the wall clock, as the Beacon
API defines: up to the clock's current period plus one, read from the head or,
when the head lags a period boundary, from a copy advanced across it.

- **Beacon API:** allows any period up to the current one plus one, so an
  earlier period is valid to ask about.
- **ethlambda:** the head state carries only `current_sync_committee` and
  `next_sync_committee`. Answering an earlier period means loading the state
  at the start of that period, which is what Lighthouse does; Prysm also
  serves it. A validator client only asks about the current and next period,
  so this refuses rather than add a historical state lookup to a duty
  endpoint (`sync_duties`, `crates/net/rpc/src/beacon/validator.rs`).

## The anchor's own slot resolves through the named roots

`Table::BlockRoots` is the slot-to-root index every slot lookup reads, and
`Store::update_checkpoints` is its only writer. That writer computes its delta
by walking from the old head to the new one (`block_root_index_changes`,
`crates/storage/src/store.rs`) and returns early when the two are the same
root, which is exactly the situation at bootstrap: `Store::init_beacon_anchor`
seeds `KEY_HEAD` with the anchor. It writes the anchor's row as well now, but a
directory bootstrapped by a build from before that has none.

That slot is the one `checkpoint_sync.rs` asks a peer for immediately after
reading that peer's finalized state, so a `404` there would make this node
unusable as a checkpoint-sync source for any client.
`anchored_root_at_slot` (`crates/net/rpc/src/shared/block_id.rs`) covers it: on
an index miss it tries the roots the store can name (finalized, justified,
head) and accepts one only when the root's block really sits at the slot asked
for. A slot the store holds nothing at still answers `404`, since no candidate
matches. `genesis` resolves only to a real slot-0 block, never to an anchor
past genesis.

## The inactivity-leak check runs once per epoch step, not once per validator

A state whose finalized checkpoint is past its previous epoch fails epoch
processing here even where the specification never reaches the failing check.

- **ethlambda:** `get_finality_delay`
  (`crates/blockchain/state_transition/src/beacon/helpers/finality.rs`) returns
  `ArithmeticOverflow` when `previous_epoch - finalized_checkpoint.epoch`
  underflows. From altair on, the inactivity-score update and
  `RewardContext::new` read the leak flag once, before their loop over
  validators, so either fails whenever the delay does. altair's
  `get_inactivity_penalty_deltas` also builds a `RewardContext`, so it fails
  too. phase0 reads the flag where the specification does.
- **consensus-specs:** the subtraction is the same, and a `uint64` underflow
  makes the transition invalid. But `process_inactivity_updates` and
  `get_flag_index_deltas` call `is_in_inactivity_leak` inside their loops, for
  eligible (and, for rewards, participating) validators only, and altair's
  `get_inactivity_penalty_deltas` never calls it. A state where no validator
  reaches the check passes.
- **Consequence:** none on a real chain. Justification only finalizes an epoch
  behind the current one, so the finalized epoch never passes the previous
  epoch, and only a crafted pre-state tells the two apart. Lighthouse reads
  the leak once per epoch as well (`process_epoch_single_pass`), failing on the
  same `safe_sub`. The randomized equivalence tests keep the finalized epoch
  behind the previous one for this reason: past it, the fast path and the
  specification-shaped reference fail at different points.

## EIP-8560: attester slashings disabled

EIP-8560 (temporarily disable attester slashings) is a soft fork, part of
fulu's and gloas's rules in the pinned consensus-specs release (`v1.7.3`, #6043
and #6072), and Izar takes it back out. ethlambda follows both and enforces them
by default; the flag, and the points below that say so, are its own.

- **When it applies:** from `ATTESTER_SLASHINGS_DISABLED_EPOCH`, a `Config`
  key, up to, but not including, `IZAR_FORK_EPOCH`. A `config.yaml` without the
  key never disables attester slashings, the one key whose absence does not mean
  mainnet's value. No fork before fulu has the rule, whatever the key says. A network that schedules no
  Izar has no end to it. The bounds live in one place,
  `Store::eip_8560_applies(epoch)`.
  - A block is subject when its own slot's epoch is in the window, whenever it
    is processed: a fulu block carrying a slashing still imports after the
    epoch, and a heze one is still refused once the clock is past Izar.
  - A standalone attester slashing is subject while the wall clock is in the
    window. Gossip and the Beacon API pool read it with
    `MAXIMUM_GOSSIP_CLOCK_DISPARITY` added, as the specification's
    `is_future_epoch` does at both ends, so the window opens and closes 500 ms
    before each epoch's first slot (`operations::attester_slashings_disabled`).
    It is read when a slashing arrives and again when its checks finish.
- **What it changes:**
  - `on_block` fails for a subject block whose body carries an attester
    slashing, before the parent lookup and before the state transition, so
    `on_attester_slashing` never runs for its slashings. The speculative
    transition that warms the next block's state skips such a block too.
  - `beacon_block` gossip REJECTs it (`attester_slashings_disabled`) unless a
    block was already seen for its slot and proposer (#6057).
  - Block production packs no attester slashing into a subject block, and
    `POST /eth/v2/beacon/blocks` refuses one.
  - `attester_slashing` gossip is IGNOREd before every other rule, decode and
    the seen records included, is not relayed, and never reaches the pool or
    fork choice. `POST /eth/v2/beacon/pool/attester_slashings` refuses the
    slashing with a `400` before any other check.
  - Other operations are unchanged.
- **At Izar** every one of those takes attester slashings again: PQ blocks
  carrying leanXMSS slashings import, pass gossip and are produced, and a
  leanXMSS slashing on its own is validated, pooled, relayed and given to fork
  choice.
- **The wall clock decides, not the topic's digest.** The specification has one
  rule per fork's topic. The two readings differ for one message only: a
  slashing on heze's topic, still held for the epochs after the boundary. Heze's
  rule goes on ignoring it; here the topic's other rules judge it. With a PQ
  head they ignore it too, since PQ's registry cannot verify a BLS slashing;
  while the head is still a heze block a valid one is pooled and relayed.
- **The chain actor's guard:** `on_wire_attester_slashing` also drops a BLS
  slashing while the window holds the store's own clock, for one validated just
  before `GLOAS_FORK_EPOCH` and delivered just after. The specification has no
  such check in `on_attester_slashing`. A leanXMSS slashing is never held to it:
  gossip accepts one up to 500 ms before `IZAR_FORK_EPOCH`, when that clock can
  still read heze.
- **The state transition is unchanged.** `state_transition` and gloas's
  `process_attester_slashing` still process a slashing, as the specification's
  do; EIP-8560 is enforced around them, in fork choice, gossip, block production
  and the Beacon API. A block refused by fork choice never reaches the
  transition.
- **`--disable-eip-8560`** turns all of it off: the node then behaves as one
  that does not implement EIP-8560, including for a block it refused earlier,
  since no invalid-block record is kept and the block can arrive again. A node
  running with it forks off a network that enforces EIP-8560 the first time a
  block carrying an attester slashing is proposed, and is logged at `warn` at
  startup. The setting is per process: it is not stored in the database or in
  `Config`, and a block imported while enforcement was off stays imported after
  a restart with it on.
- **Spec tests:** the harnesses run with enforcement on, as the node does; the
  `v1.7.3` vectors cover fulu's, gloas's, heze's and Izar's sides of it.
- **Unknown parent:** the `beacon_block` rule runs right after the seen check,
  as the specification's does, before the parent is looked up. A subject block carrying an attester slashing whose parent is
  unknown is therefore REJECTed, not IGNOREd and queued: its body is invalid
  whatever its parent turns out to be, as with those rules.
- **Pool:** attester slashings pooled before the epoch are not purged; block
  production just stops packing them, and `GET pool/attester_slashings` still
  lists them. The pool drops a slashing only once no validator it names is
  slashable any more, and with no block able to include it that means once
  each has been slashed some other way or become withdrawable, so in practice
  they stay until a restart empties the in-memory pool. A PQ block never packs
  one: it takes leanXMSS slashings only.

## The fulu-to-gloas fork-choice boundary

The gloas fork-choice text describes only a store anchored at a gloas block, so
it says nothing about a tree that crosses from fulu into gloas, which is the
tree every live follower holds at the fork epoch.

- **The specification:** `get_parent_payload_status` reads the parent block's
  execution payload bid, which a fulu parent does not have. Consensus-specs
  issue #5096 asked what a pre-gloas parent should answer and was closed as
  not planned. Pull request #5125 is open, as of this writing, and proposes
  `PENDING`.
- **ethlambda:** a pre-gloas block is a single node whose payload status is
  `FULL`, since its payload ran inside the block and never had an empty branch.
  Concretely, `get_parent_payload_status` of a gloas block with a pre-gloas
  parent answers `FULL`; a pre-gloas block's only child (`get_node_children`) is
  its `FULL` node; a vote for one (`get_supported_node`) supports that node
  whatever its `payload_present` says; and `gloas_get_ancestor` stepping onto
  one lands on `FULL`. Its payload also counts as verified, timely and available
  (`is_payload_verified`, `payload_timeliness`, `payload_data_availability`), so
  the first gloas block passes `on_block` and an `index == 1` vote for the last
  fulu block passes `validate_on_attestation`.
- **Which rules the head uses:** `get_head_node` runs one bottom-up walk for
  every fork, and the current slot's fork, not the head block's or the
  justified checkpoint's, selects its two fork-dependent rules. From
  `GLOAS_FORK_EPOCH` on, blocks carry the payload dimension their bids give
  them and the proposer boost is gated by `should_apply_proposer_boost`; before
  it, every block is a single full node and the boost applies whenever it is
  set. `compute_head` and `gloas_get_head` are the references the walk is
  tested against.
- **Other clients:** Lodestar and Prysm also treat a pre-gloas parent as
  `FULL`. Lighthouse (v8.2.2) answers `EMPTY` for a pre-gloas parent, although
  #5125 describes its handling as `PENDING`.
- **Consequence:** if #5125 lands, only the answers above change, and each is
  named in the header comment of `fork_choice.rs`'s gloas section.

## The gloas head tolerates state the specification asserts on

Three places in the gloas head read something the specification would abort on,
because a live node holds gaps a fixture tree never has. Each is marked
"Implementation choice, not spec text" at its definition. The head the node
runs is `walk_head` (through `get_head_node`) over the weights of
`cached_node_weights`, the store's cached vote weights, which the tests hold
equal to `compute_node_weights`; the spec-literal references carry the same
tolerances so that the tests compare like with like.

- **Pruned votes** (`compute_node_weights`; in the references,
  `get_attestation_score`, and through it `is_head_weak` and
  `is_parent_strong`, the latter reached from `get_proposer_head`). A vote
  for a root missing from the block index contributes nothing, where
  `get_ancestor` would raise. Pruning removes only entries below the finalized
  slot, and every root scored is indexed at or above it, so such a vote cannot
  descend from the scored root and the specification's own contribution for it
  is zero too.
- **Unknown voters** (`compute_node_weights`; `gloas_get_attestation_score` in
  the reference). A vote for a root the store never held is skipped, where
  `get_supported_node` would raise, so one stale voter cannot abort a head
  computation. The walk drops a block pruned from the index but still in the
  store the same way, with the pruned votes above; the reference does not skip
  it, and its vote walks the block table and contributes nothing.
- **Missing timeliness** (`should_apply_proposer_boost`). A candidate with no
  `block_timeliness` entry reads as not timely by either deadline, where the
  specification indexes the entry directly. A gloas block's entry is persisted
  (`Table::BlockTimeliness`) and reloaded on resume; a pre-gloas block's is in
  memory only, so a restart empties it. The reading can only miss withholding a boost from an
  early equivocation, never withhold one wrongly.
- **Equivalence:** each is the specification's answer wherever the specification
  has one; they differ only where it would have raised.

## The envelope check reads the cached state root

`verify_execution_payload_envelope` compares `envelope.beacon_block_root` with
the root of the state's latest block header.

- **The specification:** sets `header.state_root = hash_tree_root(state)` on a
  copy of the header. That is exact for a state fresh out of block processing,
  whose `latest_block_header.state_root` is still zero.
- **ethlambda:** uses `BeaconState::compute_state_root`. The function's caller
  hands it a stored state, and this repository writes the real root into that
  header field as soon as the block's transition returns. Hashing such a state
  would hash a header whose `state_root` is already set, a different value from
  the one the header committed to, and every stored state's envelope would fail.
  `compute_state_root` returns the cached value only while the state is still
  at that block's slot and the field is set, and hashes otherwise, so both
  shapes give the same root. The cache stays internal: the state-serving HTTP
  endpoints use `BeaconState::to_canonical_ssz` for SSZ and
  `BeaconState::canonical_json` for beacon JSON to clear
  `latest_block_header.state_root` in the encoding only while
  `state.slot == latest_block_header.slot`, so external consumers see the
  canonical specification state.
- **Equivalence:** the same check, on both kinds of state.

## The attestation deadline takes the epoch that picks the fork's rule

- **The specification:** `get_attestation_due_ms()` takes no argument, and
  gloas replaces it with a function that reads `ATTESTATION_DUE_BPS_GLOAS`.
- **ethlambda:** one `get_attestation_due_ms(epoch, config)`
  (`fork_choice.rs`) that reads the basis points of the fork `epoch` falls in
  (`ForkRules::of`), so both sides of the fulu-to-gloas boundary share it.
- **Equivalence:** the same deadline for every slot, since the epoch is the
  one the specification's own per-fork function would have been selected for.

## The head is one bottom-up walk, not the specification's per-node `get_weight`

The specification's gloas `get_head` calls `get_weight` for every candidate
node, and each call walks every latest message and every ancestor step.

- **ethlambda:** `get_head_node` computes every node's attestation score in one
  pass over the latest messages and one over the blocks (highest slot first),
  folding each block's total into the payload node of its parent that it builds
  on, then descends from the justified checkpoint over that table. The proof
  that the fold equals `get_attestation_score` for every node, from
  `is_ancestor`'s definition, is in the `fork_choice.rs` section "The head
  computation". The proposer boost is added along the boosted block's chain
  after `should_apply_proposer_boost` has read the parent's score from the same
  table, so that gate no longer re-walks the votes either.
- **Few decodes:** a block's fork and parent payload status are recorded as a
  `BlockPayloadLink` when `on_block` imports it, and the head's slot reads
  come from the block index, so a head computation decodes no block in the
  ordinary case. Two cases still decode. A block imported before a restart has
  no entry (the scratch is in memory), and the walk derives it once by
  decoding the block and its parent and records it; the actor does the same for
  each new finalized root before pruning links. And a weak boosted-block parent
  from the previous slot scans same-slot candidates for an early equivocation,
  which needs their proposer indexes; that scan is rare and bounded by the
  candidates at one slot.
- **Bounded at the finalized block:** vote placement, the fold and the boost
  chain stop at the least of the finalized block's slot, the justified block's
  slot and the boosted block's parent's slot, which on a live node is the
  finalized block's. The other two terms make the bound safe without assuming
  that the justified block and the boosted block's parent are at or above the
  finalized block. Finality pruning drops the block index rows below the
  finalized block's own slot, so on a live node the index already starts
  there; the bound holds the walk to that window whatever the index still
  keeps below it. Links below the finalized block are pruned because nothing
  reads them.
- **No boost outside the justified subtree:** the specification evaluates
  `should_apply_proposer_boost` whenever a boost root is set. The walk skips
  the boost, gate included, when the boosted block is not under the justified
  root: the boost reaches only that block's ancestors, none of which the
  descent compares, so the head is the same. It also keeps the gate from
  reading a parent that finality pruning removed after the boost was set,
  which would otherwise fail the head computation until the next slot.
- **Cost:** work is proportional to the latest messages plus the indexed
  blocks at or above the finalized block, the unfinalized window. The
  spec-literal form is proportional to the messages times the
  candidate nodes, with block decodes at each ancestor step and for each voter,
  which would wedge the chain actor on a large tree.
- **Equivalence:** the walk names the head and gives every node at or above the
  finalized block the weight the specification's `get_head` and `get_weight`
  do, wherever they do not raise; the tolerances above are the only
  differences. The fixture harness checks the head at every `head` step and
  every viable leaf's weight, and a seeded randomized test checks both over
  trees that cross the fork boundary.
- **Why still tested against the spec-literal form:** `gloas_get_head` and
  `gloas_get_weight` remain, as the references the walk is compared with, at
  every `head` check of every fork-choice fixture and on randomized trees;
  `compute_head` is the pre-gloas reference.

## The execution client judges a gloas payload before the envelope is applied

`verify_execution_payload_envelope` asks the execution engine last, as part of
one boolean function. The follower runs the pure consensus checks first
(`check_execution_payload_envelope_columns_verified`: signature, bid, state;
data availability is every sampled column being stored, since a column is
verified before it is stored), then asks the engine with `engine_newPayloadV5` only about an envelope that
passed them, and records it with `accept_execution_payload_envelope`. The
engine's part is answered "valid" inside the checks because its answer has
three outcomes and the specification's `ExecutionEngine` has two.

- **`VALID`:** applied; the payload is recorded `VALID`.
- **`SYNCING` / `ACCEPTED`:** applied, since the consensus checks passed and the
  payload is `NOT_VALIDATED` (`optimistic-sync.md`); recorded `SYNCING`, which
  the attestation gossip rules already read as not yet validated. A later
  `forkchoiceUpdated` `VALID` for the head, or for a descendant payload, moves
  it and every optimistic payload on that chain to `VALID`. Unlike a pre-gloas
  block there is no `is_optimistic_candidate_block` gate: a payload is applied
  to a block the consensus layer already imported, so there is no
  merge-transition poisoning to guard against.
- **`INVALID`:** not applied, so the FULL node of the block never exists; the
  payload is recorded `INVALID`, children held for it are dropped and later
  blocks that name it as their FULL parent are dropped instead of held. The
  block itself and its EMPTY branch stay. `latestValidHash` can reach further
  back, in which case the first payload after it is condemned the same way
  (`beacon_payloads::resolve_invalid_payload`, which skips blocks that carry no
  payload, unlike the pre-gloas `resolve_invalid_block`). A `forkchoiceUpdated`
  `INVALID` for a payload already applied removes it again (its FULL node, its
  stored envelope, and every child built on it).
- **A hash mismatch (`INVALID_BLOCK_HASH`, or `INVALID` with a null
  `latestValidHash`):** the envelope's contents do not hash to the block hash it
  claims, so only that envelope (by its own root) is refused; the root's
  payload is not condemned, since the builder's real envelope may still arrive.
  ethrex has no `INVALID_BLOCK_HASH` status: it answers a block hash mismatch
  with `INVALID` and a null `latestValidHash`, and an executed-and-failed
  payload with `INVALID` and its last valid ancestor. So a null one is read as
  a mismatch and a non-null one as the payload being invalid. A payload that
  failed with no valid ancestor to name is read as a mismatch too, which only
  costs a refused envelope.
- **No answer after the retry ladder:** the payload is not applied, as for a
  block, but unlike a block the envelope is consensus-valid and already held,
  so it is kept and the per-slot redrive asks again, about the oldest held
  envelope only and the rest once that ask is answered, so a down client costs
  one retry ladder per slot however many wait. It is not fetched again:
  that would repeat the ladder for every copy that arrives.

`latestValidHash` and `VALID` follow the execution-layer chain, not every
verified ancestor: a gloas block's EL parent is the ancestor whose payload hash
is its `bid.parent_block_hash`, skipping blocks it built past on their EMPTY
node, and a pre-gloas block's is its parent. Both walks stop at finality.

## A deferred gloas column is relayed only within gossipsub's cache window, and its senders are not charged

- **The specification:** a gloas `data_column_sidecar` queued for its block
  that then fails validation MUST get its forwarding peers downscored, and one
  that passes MUST be re-broadcast (`gloas/p2p-interface.md`).
- **ethlambda:** the gossip verdict of a queued gloas sidecar is held until the
  chain checks decide, then reported to gossipsub
  (`p2p/src/beacon/deferred_columns.rs`). A late `Accept` relays the message.
  A late `Reject` marks it invalid, but gossipsub's invalid-message penalty
  counts only on topics with score parameters, and `data_column_sidecar_*` has
  none, so no peer is charged. Gossipsub is sure to keep a message for five
  700 ms heartbeats, so a verdict still held at 3.5 s is reported with its
  `Queue` instead: a block that arrives later still gets the column stored, but
  the column is not relayed.
- **Why:** gossipsub refuses to publish bytes already in its duplicate cache, so
  a sidecar received by gossip cannot be re-broadcast any other way, and it has
  nothing to forward once the message has left its cache. Column topics are
  unscored as in every client but Prysm (see `beacon_wire.md`, "Peer scoring"),
  and this node has no application-level peer score to charge instead.
- **Consequence:** the re-broadcast holds for the usual case, a column that
  arrives a moment before its block, and lapses for a block that arrives
  seconds late. The downscore waits on column topic score parameters, or an
  application-level peer score.

## Columns built from the execution client's blobs are verified

- **The specification:** fulu `p2p-interface.md`, "Distributed blob publishing
  using blobs retrieved from local execution-layer client": a client that
  builds data column sidecars from `engine_getBlobsV2`'s answer SHOULD skip
  verifying them, and MUST then treat them as received on gossip.
- **ethlambda:** the built sidecars go through every chain check a fetched
  column gets, KZG proofs included, before they are published, recorded seen
  or stored (`crates/blockchain/src/beacon_blobs.rs`, `check_built`), fulu
  and gloas alike. Columns that fail are dropped and counted in
  `lean_engine_blob_columns_refused_total`.
- **Why:** a stored column keeps every later copy of it out (`AlreadyStored`),
  and block import trusts the stored columns, so a wrong blob or proof taken
  on trust from a faulty execution client would either stop its block for
  good or import it on data nobody verified. The same checks also catch a
  block from the wrong proposer past its parent state's lookahead, which the
  proposer precheck made before the call cannot.
- **Consequence:** one KZG batch over the custody columns per `getBlobsV2`
  hit, on the blocking pool, between the answer and publication.

## Only a supernode reconstructs data columns

- **The specification:** fulu `das-core.md`, "Reconstruction and
  cross-seeding": any node that has obtained at least half of a block's
  columns SHOULD reconstruct the rest, and MUST expose a rebuilt column as if
  received over the network, sending it to its topic mesh when subscribed to
  the column's subnet.
- **ethlambda:** only a node whose custody set is every column
  (`custody_columns.len() == NUMBER_OF_COLUMNS`: `--supernode`, a
  `--custody-group-count` of `NUMBER_OF_CUSTODY_GROUPS`, or validators that
  raised it there) reconstructs (`crates/blockchain/src/beacon_reconstruction.rs`).
  A node custodying 64 to 127 columns never does, though it may hold half of a
  block's columns. Rebuilt columns are also checked before they leave, as
  columns built from the execution client's blobs are (see above).
- **Why:** such a node is subscribed to its own custody subnets only, so most
  of what it rebuilt would be columns it neither stores nor can send to a
  mesh, and the recovery (a few hundred milliseconds of CPU per block with
  blobs) would buy it nothing it samples.
- **Consequence:** on a network short of supernodes, a column whose every
  custodian missed it is recovered only by the supernodes that hold half the
  block, not also by the larger custody sets.

## Range answers with something left out are taken

- **The specification:** fulu `p2p-interface.md`,
  "DataColumnSidecarsByRange": a server MUST include every requested sidecar
  of each block it includes any of. Gloas `p2p-interface.md`,
  "ExecutionPayloadEnvelopesByRange": a server answers with the payloads of the
  chain defined by its head, each of which builds on the one before it.
- **ethlambda, as a client:** a range answer over its request's count, out of
  order, carrying a repeated or unrequested item, or naming one block at two
  slots is refused whole, as the specification allows it none of these. One
  that leaves out some of a block's requested columns is taken, and so is one
  whose neighbouring envelopes do not build on one another, which is only
  logged (`req_resp/envelope_client.rs`, `unlinked_neighbours`).
- **Why:** an item left out cannot harm this node. Every sidecar and envelope
  is checked on its own against its block, and what is missing is asked for by
  root, of other peers. An honest server can leave one out: a column its
  custody set does not hold yet, or an envelope whose row was deleted after the
  answer was planned, which this node's own server passes over.
- **Consequence:** a peer that withholds part of a range costs by-root
  lookups, not the rest of its answer.

## `forkchoiceUpdated` for a gloas head

- The head hash follows the head node: `bid.block_hash` for a FULL head,
  `bid.parent_block_hash` for an EMPTY one. A head whose payload status has not
  been computed yet is skipped.
- `finalized_block_hash` is the finalized block's `bid.parent_block_hash`, as
  the specification has it.
- `safe_block_hash` is the Fast Confirmation Rule's confirmed block's
  `bid.parent_block_hash`, the specification's gloas
  `get_safe_execution_block_hash`. (It used to be the justified block's, a
  stand-in from before the rule was implemented.) Before the rule's first run,
  or while the node is far behind the clock and the rule is not run, the
  confirmed root is the finalized block, which is what the rule's own
  initialization sets it to.
- **One deviation, on every fork:** the confirmed block is sent only while it
  is on the stored head's chain at or above the finalized epoch's start slot,
  and the finalized block is sent otherwise. The rule runs once a slot, while
  imports move the head (and send `forkchoiceUpdated`) many times a slot, and
  the specification's `get_safe_execution_block_hash` names the confirmed block
  whatever the head is. An execution client answers `-38002 Invalid forkchoice
  state` to a safe block that is not an ancestor of the head. The confirmed
  block leaves the head's chain only when the rule's synchrony assumption
  broke, and the rule's next run falls back to the finalized block then too
  (`get_latest_confirmed`), so this only answers early what the rule will
  answer at the next slot. The check is one read of the canonical `BlockRoots`
  index (`beacon_payloads::safe_root`).
- A pre-gloas checkpoint block, including one beneath a gloas head, keeps its
  own payload hash.
- The call is V4 with the node's custody columns when the head block is gloas,
  and V3 before; `engine_newPayloadV5` is for envelopes and V4 for pre-gloas
  blocks.
- A hash of zero is "nothing to say" on either fork, so a payload whose hash is
  zero (the fixtures' placeholder) sends no `forkchoiceUpdated`.

## Sync committee gossip takes the signing domain from the fork schedule

`sync_committee_{subnet_id}` and `sync_committee_contribution_and_proof`
validate against the cached head state, choosing the committee from the
message's slot and the signing domain from the config's fork schedule.

- **Specification:** `p2p-interface.md`'s `get_sync_subcommittee_pubkeys` and
  `validator.md`'s `compute_subnets_for_sync_committee` pick the committee by
  the message's `slot + 1` (consensus-specs #5838, v1.7.0-beta.5; `state.slot +
  1` before it), as ethlambda always has, but `get_domain(state, ..)` takes the
  fork version from `state.fork`.
- **ethlambda:** the domain comes from `Config`'s schedule at the message's
  epoch (`helpers::sync_committee`), and the validator client signs with the
  same domain. When the head is in the message's fork the answer is the
  specification's. When it lags across a fork boundary, the specification
  would reject honest messages and this does not.
- **Unanswerable cases are IGNORE:** a head state that is not cached is
  `IGNORE` (`state_unavailable`), like every other topic, and a period the head
  state's two committees cannot cover is `IGNORE sync_committee_unavailable`,
  since neither is the sender's fault.

## Sync committee subnets are joined on request, immediately

- **Specification:** `validator.md` ("Sync committee subnet stability") has a
  validator join its subnets a random 1 to `SYNC_COMMITTEE_SUBNET_COUNT` epochs
  before its period starts, and has the node advertise them in the ENR's
  `syncnets`.
- **ethlambda:** a subnet is joined only when a validator client posts
  `POST /eth/v1/validator/sync_committee_subscriptions`, at once, until
  `until_epoch` (exclusive) clamped to the end of the next period. The node
  never subscribes without a request, because validating every subnet would
  cost each follower up to `SYNC_COMMITTEE_SIZE` BLS verifications a slot.
  What is joined is advertised as the specification asks: MetaData's
  `syncnets` and the ENR's `syncnets` entry carry the same bits, and
  `discovery::LocalEnrWriter::publish_syncnets` re-signs the served record
  whenever a subnet is joined or left, so peers looking for a sync subnet
  through discovery find this node while it is on it. Only the timing
  departs: a subnet nobody requested is never joined or advertised ahead of
  its period.
- The `sync_committee_contribution_and_proof` topic is the exception: it is
  subscribed under every digest and always validated, and accepted
  contributions are relayed and pooled for block production.

## Block production packs only the parent's sync committee votes

`validator.md` ("Sync committee") describes block packing in terms of
contributions only.

- **ethlambda:** a block at slot `N` packs only what is pooled for
  `(N - 1, parent_root)`. For each subcommittee it takes the best pooled
  contribution and adds every pooled direct message at a position that
  contribution does not cover. The result is verified exactly as
  `process_sync_aggregate` will check it
  (`block_production::verified_sync_aggregate`); a failure, or a proposer
  whose parent is not the root the committee signed, gets the empty aggregate.
  Every "retry without operations" fallback also drops it. That costs rewards,
  never the block.
- Messages from earlier slots over the same root are not packed.

## The validator client withholds payload timeliness votes over an optimistic head

- **Specification:** `specs/bellatrix/optimistic-sync.md` says an optimistic
  validator must not produce a block, attest, or take part in sync
  committees. It does not name `DOMAIN_PTC_ATTESTER`, and the Beacon API asks
  for a `503` on `GET /eth/v1/validator/payload_attestation_data` only while a
  node is syncing. Its answer carries no `execution_optimistic`.
- **ethlambda:** the validator client asks every configured beacon node
  `/eth/v1/node/syncing` once a slot, a sixth of a slot before the boundary
  (`crates/validator/src/beacon_node/health.rs`). It does not ask a node whose
  last probe reported syncing or optimistic for payload attestation data, and
  casts no vote when no node is left to ask. A slot in which every node that
  answered reported syncing or optimistic signs nothing at all, this vote
  included.
- **Why:** the vote is signed over the block's root and says whether its
  payload arrived, which a node tracking an unvalidated payload is in no
  position to say. ethlambda's own beacon node already refuses the data for an
  optimistic block (`require_validated` in `crates/net/rpc/src/beacon/ptc.rs`),
  so this matters against other implementations. A node that turns optimistic
  between its probe and the vote is not caught by the client.

## The keymanager API keeps a deleted keystore's files

- **The specification:** `DELETE /eth/v1/keystores` in the
  [keymanager API](https://github.com/ethereum/keymanager-APIs) deletes the
  keys it names from the client's storage.
- **ethlambda:** the key is dropped from the running client and from
  `validator_definitions.yml`, so a restart does not load it, and the answer
  is `deleted` with the key's slashing-protection record. The keystore file and
  its password file stay where they are.
- **Why:** `deleted` means the client has stopped using the key, not that it
  destroys an operator's key material on an HTTP call.
- **What it means for tooling:** an operator moving a key to another machine
  removes the two files by hand after the delete.

## The validator client's builder proposals

With `--builder-proposals` the validator client registers its validators with
the beacon node's builder and may sign a blinded block (builder-specs and
`validator.md`'s builder flow), for fulu and earlier slots. A blinded block
has the root of the full block it stands for, so slashing protection records
its slot like any other block's, durably and before it is signed: one slot, one
signature, whichever way the node answered. Three departures:

- **A blinded block is published only on the beacon node that produced it, with
  no failover.** This is this client's choice, not the specification's: only
  that node's builder holds the payload and only that node claimed the slot, so
  offering the signed block to another node would hand it to a builder that
  never saw the bid. If the producing node fails, the publish fails, and
  slashing protection has already recorded the slot, so nothing retries. A 5xx
  other than 503, or no answer once connected, is reported as unconfirmed
  (logged at error, counted on `blinded_blocks_unconfirmed_total`) and not as a
  missed proposal, since the relay may still publish the block. A 4xx, a 503 or
  a connection never made (refused, or past the client's 3 s connect timeout)
  is a missed proposal: the node cannot have handed the block on. The block
  carries the node that produced it (`Producer`, filled in by the fallback),
  and the proposal path sends the signed block back to it; Teku pins a blinded
  block to its producer too, in a cache keyed by slot and root, while
  Lighthouse, Lodestar and Nimbus fail over or broadcast instead.
  Two status codes are read the wrong way: some of ethlambda's own 500s are
  definite (no builder configured, the block failing the node's checks) and
  count as unconfirmed, and a proxy's 503 sent after it forwarded the request
  counts as definite. Neither leads to a retry or a second signature.
- **A blinded block stays signed but undelivered for longer.** The node waits
  up to 5 s on the relay and the client up to 8 s on the node, against well
  under a second for a full block. The publish runs on its own task so the
  proposal budget cannot cut it off: past the budget the proposal returns
  "still publishing" and the task reports the outcome itself. A SIGINT or
  SIGTERM in that window waits for the task, up to 8 s after the signal; a
  publish still going then, or a SIGKILL, ends it with the request.
- **Registrations stop at gloas.** The client sends no `register_validator` from
  the gloas fork epoch on: the builder market works through proposer
  preferences there (see the next section), and `produceBlockV4` sends the
  configured boost factor (default `100`) and `--builder-min-bid` (default
  `0`), with or without `--builder-proposals`, and no builders
  (`--self-build-only`: `0` and `2^64 - 1`).
  Validators with no fee recipient are not registered either (the field is
  required), and only validators the beacon node resolved, pending or active,
  are signed for: the flashbots relay refuses a whole batch over an exited or
  withdrawn key, as Teku's validator client and Lighthouse's beacon node
  account for.

## The validator client's proposer preferences

- **Signing domain: no departure.** The validator client signs under
  `DOMAIN_PROPOSER_PREFERENCES` at the proposal epoch's fork version
  (`SigningContext::sign_proposer_preferences`), as consensus-specs'
  `get_signed_proposer_preferences` does with
  `compute_fork_version(proposal_epoch)` since v1.7.0-beta.4, and as
  Lighthouse, Prysm, Teku, Lodestar and Nimbus all sign and verify.
- **Published unconditionally,** not gated on `--builder-proposals`, since from
  gloas the preferences carry every proposal's fee recipient. Validators with no
  fee recipient are skipped (the field is required), and a preference cannot be
  replaced for the same slot and dependent root.
- **Re-sent once an epoch,** as signed, to every node, while its slot is ahead.
  The specification says nothing about re-sending; it is here because a beacon
  node holds them in memory only
  and gossip does not replay them, so a node that restarts would otherwise
  self-build without them, and ignore builders' bids, until the next dependent
  root. `prepare_beacon_proposer`, which a restart loses too, is re-sent every
  slot instead: it is one request for every validator, where the kept
  preferences are one request each, since a node answers a call carrying
  several with one status for all of them.

## The validator client sends `committee_index=0` at gloas slots

- **Beacon API:** `GET /eth/v1/validator/attestation_data` marks
  `committee_index` deprecated and optional: "For slots in Electra and later,
  this parameter MAY always be set to 0. For slots in Gloas and later, this
  parameter SHOULD be omitted."
- **ethlambda:** the validator client sends `committee_index=0` at every fork,
  gloas included (`HttpBeaconNode::attestation_data_path`).
- **Why:** Lighthouse (v8.3.3, and `unstable`) still declares the parameter
  required and answers a query without it with a `400`, so omitting it would
  miss every gloas attestation against a Lighthouse beacon node. The value
  changes nothing: Lighthouse's handler produces the data for committee 0
  whatever the query names, ethlambda's own beacon node ignores the
  parameter, and the answer's `index` is the payload signal whatever was
  asked. ethlambda's beacon node still answers a query that omits it, as
  spec-following validator clients send.
- **Until:** Lighthouse's `ValidatorAttestationDataQuery` makes
  `committee_index` optional. The gloas query can then omit it again, as the
  Beacon API asks.

## The gossip event streams are tagged `gloas` at a heze slot

- **Beacon API:** the `execution_payload_bid`, `payload_attestation_message`
  and `proposer_preferences` events are `{version, data}`, with the fork of the
  message's slot.
- **ethlambda:** all three are tagged `gloas` at every slot, a heze one too
  (`Versioned::gloas` in `crates/blockchain/src/events.rs`). The `data` is
  right either way: heze keeps the three containers unchanged.
- **Why:** the event bus is handed the message alone, with no fork schedule
  to place its slot in. The request and response paths, which have the store,
  tag these containers with the slot's fork (`envelope_era_fork`).
- **Until:** the event bus is given the schedule, or the p2p and API sides
  pass the fork with the event.

## A heze payload goes through the Amsterdam Engine API methods

- **Specification:** heze pairs with the Bogotá execution fork, whose Engine
  API methods execution-apis has not settled.
- **ethlambda:** a heze payload is built with `engine_forkchoiceUpdatedV4` and
  `engine_getPayloadV6` and judged with `engine_newPayloadV5`, the methods
  gloas uses. What heze adds travels inside them: request types `0x05` and
  `0x06` (EIP-8483) in the `executionRequests` list.
- **Why:** the payload is gloas's own container and the requests are an opaque
  typed list to these methods, so nothing in their shape has to change for
  heze. It is what hegota-devnet-0's clients are expected to speak.
- **Until:** execution-apis names Bogotá's methods. If they differ, the three
  calls take the new versions for a heze slot.

## Izar's config keys are also read under their older `PQ` names

- **Specification:** Izar is one fork (consensus-specs #6044),
  scheduled by `IZAR_FORK_VERSION` and `IZAR_FORK_EPOCH`, with its subnet
  counts in `ATTESTATION_SUBNET_COUNT_IZAR` and `SUBNETS_PER_NODE_IZAR`. Until
  that change PQ Orbit was a second fork stacked on it at the same epoch, with
  `PQ_FORK_VERSION`, `PQ_FORK_EPOCH`, `ATTESTATION_SUBNET_COUNT_PQ` and
  `SUBNETS_PER_NODE_PQ`.
- **ethlambda:** follows #6044: one fork, `izar` on the Beacon API and
  `ForkName::Pq` in the code. A `config.yaml` naming the older keys is still
  read: each `IZAR` key wins, and each one absent is taken from its `PQ` twin.
  A file naming both epochs, apart, runs at Izar's, with a warning. The
  validator client reads a node's `PQ_FORK_*` the same way. None of the older
  names is reported by `/eth/v1/config/spec`.
- **Why:** devnet files written before the change name both sets (orb-devnet-1)
  or the older one alone (ethpandaops' genesis generator before Izar).
- **Consequences:** a data directory that crossed the upgrade while it was two
  forks holds states stamped `{IZAR_FORK_VERSION, PQ_FORK_VERSION}` and must be
  wiped. There is no migration.
- **Until:** no network ethlambda runs on names the older keys.

## `/eth/v1/beacon/blobs` with too few columns is a `404`

- **Beacon API:** after fulu "only supernodes (which custody all data columns)
  are required to return blobs", and nodes "may implement blob reconstruction
  logic". The specification names no status for a node that cannot.
- **ethlambda:** blobs are rebuilt from the verified data columns held for the
  block (`ethlambda_state_transition::beacon::blob_recovery`): straight from
  columns `0..64` when all are held, by Reed-Solomon recovery from any 64
  distinct columns otherwise, each blob checked against its commitment. With
  fewer than `NUMBER_OF_COLUMNS / 2` distinct verified columns the answer is a
  `404`. A deneb or electra block with blobs is a `404` too: blob sidecars from
  before fulu are not retained. A block committing to no blobs, or to none of
  the hashes asked for, is `200 []`.
- **Why:** a committed blob this node cannot produce is not available here,
  and an empty list would claim the block has none. Nothing is fetched from
  peers to answer, and no blob is stored beside the columns.

## `/eth/v1/beacon/headers`: one flag pair for every entry, and a `503` while the index is built

- **Beacon API:** the response carries one `execution_optimistic` and one
  `finalized` for a list of headers, without saying how entries combine.
- **ethlambda:** `execution_optimistic` is set when any entry is optimistic,
  and `finalized` when every entry is finalized (so `false` for an empty list).
  The list reads the all-branch `beacon_api/v1/` slot and parent index; over a
  directory written before that index existed, or one an older build wrote
  blocks into after it was indexed (detected at startup), it is a `503` until
  the background backfill has visited every block, rather than an answer that
  could leave blocks out.

## The fork-choice debug routes read a published snapshot

- **Beacon API:** `/eth/v2/debug/fork_choice` and `/eth/v2/debug/beacon/heads`
  describe "all current fork choice context".
- **ethlambda:** they describe the fork choice as the chain actor's last
  successful head computation left it: a snapshot published after each one,
  so votes counted since are not in it until the next (a tick or block
  arrival away). Before the first head computation the routes are a `503`.
  Each node's justified and finalized checkpoints are its block's post-state
  checkpoints, recorded at import; for a block imported before a restart they
  are read from its state the first time a request needs them, and recorded.
  The deprecated `/eth/v1/debug/fork_choice` is one node per block, which for a
  gloas block is its `pending` node (its whole subtree's weight, and the bid's
  `parent_block_hash` and that payload's validity).
- **Why:** reading the cached weights directly can rebuild them from every
  latest message while holding the lock the head computation needs; a
  snapshot copies them once per head computation and serves any number of
  readers.

## `GET /eth/v2/beacon/pool/attestations` is versioned by the slot asked for

- **Beacon API:** one `version` for the whole list.
- **ethlambda:** the version is the fork of the `slot` filter, or of the
  current slot without one, and every attestation is served in that fork's
  container. The pool takes votes from electra on only, so an earlier fork's
  answer is empty. `committee_index` filters by the committee each vote was
  pooled under, never `data.index`. Each entry is the best aggregate of its
  data and committee (the pooled votes aggregated, or a better-covered
  recorded aggregate), not the individual votes.

## `light_client/updates` chunks carry the epoch's fork digest

- **Beacon API:** v5.0.0-beta.0 describes the `ForkDigest` before each SSZ chunk
  as one of the attested header's fork version.
- **ethlambda:** the digest of the attested header's epoch, which from fulu on
  includes the blob parameters in force there (EIP-7892).
- **Why:** it is the digest consensus-specs defines and every other message
  travels under, and the Beacon API was corrected to say so after the release
  (`beacon-APIs` commit `99c00d5`).

## Reward routes: phase0 blocks, unknown ids and ideal balances

- **Beacon API:** silent on all three.
- **ethlambda:** `rewards/blocks` and `rewards/sync_committee` answer `400` for a
  phase0 block. An id naming no validator is left out, so a list of such ids is
  answered with an empty list. `ideal_rewards` has a row for each whole-ETH
  effective balance up to the rewarded epoch's maximum (32, or 2048 from
  electra), whatever ids the request names.
- **Why:** phase0 pays a proposer at an epoch boundary, for votes it was first to
  include, so a block has no reward to report and a later fork's formula would
  invent one. The other two follow this node's own `validators` routes and
  Lighthouse's range.

## Slashings seen before Izar do not hide Izar's

- **The specification:** `validate_proposer_slashing_gossip` and
  `validate_attester_slashing_gossip` read `seen.proposer_slashing_indices` and
  `seen.attester_slashing_indices` in every fork, Izar's included (`v1.7.3`),
  and nothing in its text empties them at the upgrade.
- **ethlambda:** leanXMSS slashings have seen records of their own, in gossip
  (`SeenOperations`), the operation pool and the Beacon API's submission ledger.
- **Why:** an Izar block cannot carry a BLS slashing. With one set, a BLS
  slashing seen before the upgrade and never included would have every later
  leanXMSS slashing of that validator IGNOREd until the node restarts, so the
  validator could go unslashed.
- **Effect on peers:** at most one more slashing per validator and kind is
  relayed, one that a peer following the specification to the letter IGNOREs,
  which carries no penalty.

## Fast confirmation at the PQ upgrade: a checkpoint that cannot cross it confirms nothing

Once a node runs PQ's fork choice, `get_checkpoint_state` reads a checkpoint
from before the upgrade at `IZAR_FORK_EPOCH`, its block state advanced across the
upgrade (`specs/izar/fork-choice.md`). Izar's upgrade applies only the
validator registrations written at or below the finalized slot of the state it
upgrades (`upgrade_validators_to_izar`), and exits every validator without one
at the upgrade epoch. A checkpoint's state can be older than the chain's
finality, so it can keep none. Its upgraded state then has no attesting
candidate, and the upgrade's own proposer draw asserts `total > 0` in
`compute_balance_weighted_selection`.

- **The specification:** at the upgrade epoch's first slot, the rule rotates
  the previous epoch's observed justified checkpoint in. That checkpoint is two
  epochs old, so its state is the likeliest to predate the registrations'
  finality. `is_confirmed_chain_safe` then reads it as the previous balance
  source, for every block of the confirmed chain past the current observed
  checkpoint, and raises. The registration deadline Izar's `fork.md` gives
  (written by the first slot of `IZAR_FORK_EPOCH - 2`) does not prevent this.
  orb1-interop hit it: registrations at slot 9, the upgrade at epoch 5, and an
  observed `(3, root@24)` whose state had finalized nothing past slot 0. The
  pq-orbit branch at `9fbec5e4` and at `9954c20` reads the same, and so does
  #6044 at `448a5e30`.
- **ethlambda:** such a balance source confirms nothing. `is_one_confirmed`
  against it is `False`, so the confirmed chain is not re-confirmed: the rule
  falls back to the finalized block, may restart from the current observed
  checkpoint, and carries on, instead of failing the run and resetting its
  variables. The source counts as uncrossable only when it is a checkpoint
  `pq_checkpoint` rewrites, its block state exists, and advancing that state
  fails. Any other failure, a missing state included, still fails the run.
- **Also changed, to match the specification:** a balance source is read where
  the specification reads it, once a block of the chain is checked against it,
  so an empty chain reads none. The rule used to read both sources up front,
  and so failed at the upgrade even when the specification would not have
  read the stale source.
- **Not changed:** the head's justified balances go through the same
  `get_checkpoint_state` (`justified_balances`). A justified checkpoint whose
  state predates every registration the upgrade keeps would fail the head
  computation, as it would fail the specification's `get_head`. That needs
  every registration written after the justified state's finalized slot, which
  Izar's deadline does not rule out. Short of a failure, a stale checkpoint's
  upgraded registry also differs from the chain's: it leaves out registrations
  the chain keeps. That is the specification's own reading, and it is not
  changed either.
- **Cost:** an uncrossable source is tried once per run, and nothing records
  the failure across runs. So the advance to the upgrade epoch is repeated in
  every slot that reads the source, until the rule observes a checkpoint from
  after the upgrade: normally the upgrade epoch and the next one's first slot,
  longer if justification stalls.
