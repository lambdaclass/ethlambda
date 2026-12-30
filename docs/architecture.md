# Architecture

A running node is two actors, a few helper tasks, and one shared `Store`. The actors are
genservers: each owns its state, and the only way in is a message.

- **`BlockChainServer`** (`crates/blockchain/src/lib.rs`) drives consensus. It runs the slot
  clock, performs validator duties, imports blocks and attestations, and is the sole writer
  of consensus state.
- **`P2PServer`** (`crates/net/p2p/src/lib.rs`) owns the network side: gossip publication,
  request/response, peer bookkeeping and long-range sync.

Everything else hangs off those two: an aggregation worker on a blocking thread, the libp2p
swarm loop on its own task, and the axum servers that expose the node to the outside world.

This page describes the Lean Chain node, `ethlambda node`. `ethlambda beacon` runs the
same two actors over its own `Store`, but its chain actor (`BlockChain::spawn_beacon`) has
no validator keys, no aggregator role and no duties for the sync gate to hold back: it
imports blocks and runs the Beacon Chain's fork choice. [The mainnet wire](./beacon_wire.md)
and [Beacon Chain state transition](./beacon_stf.md) cover that side.

> Note: for what a genserver is, read [this blogpost on the `spawned` crate](https://blog.lambdaclass.com/introducing-spawned-erlang-style-actors-for-rust/).

```text
                        Tick (self-message, one per interval)
                      ┌──────────────────────────────┐
                      ▼                              │
       ┌─────────────────────────────┐               │      ┌────────────────────┐
       │      BlockChainServer       │───────────────┘      │  aggregation       │
  ┌───▶│  actor, sole state writer   │─────── jobs ────────▶│  worker            │
  │    │                             │◀───── aggregates ────│  (blocking thread) │
  │    └──────────────┬──────────────┘                      └────────────────────┘
  │                   │
  │ P2PToBlockChain   │ BlockChainToP2P
  │ new block/vote    │ publish, fetch block
  │                   ▼
  │    ┌─────────────────────────────┐  SwarmCommand   ┌────────────────────┐
  └────│          P2PServer          │────────────────▶│   swarm adapter    │
       │  actor, gossip + req/resp   │◀────────────────│   (libp2p task)    │◀══▶ peers
       └─────────────────────────────┘  AdapterEvent   └────────────────────┘

       ┌────────────────────────────────────────────────────────────────────┐
       │ Store: pluggable key-value backend + in-memory fork-choice buffers │
       │ written by BlockChainServer, read by P2PServer and the API servers │
       └────────────────────────────────────────────────────────────────────┘
```

## Actor protocols

The two actors never share memory: they talk over the typed protocols in
`crates/net/api/src/lib.rs`.

| Direction | Messages |
| --- | --- |
| `BlockChain` → `P2P` | `publish_block`, `publish_attestation`, `publish_aggregated_attestation`, `fetch_block` |
| `P2P` → `BlockChain` | `new_block` (tagged `Gossip` or `Sync`), `new_attestation`, `new_aggregated_attestation` |

Both refs start as `None`. The `InitP2P` and `InitBlockChain` messages fill them in right
after spawn, so neither actor needs the other to exist at construction time.

## The `BlockChainServer`

### The tick loop

The actor schedules its first `Tick` for genesis time, and every handler re-arms the next one
at the following interval boundary. A handler that overruns that boundary re-arms with a zero
delay instead, so the interval it just missed still gets its duty. The handler derives
`(slot, interval)` from the wall clock, compares it against the store's own interval counter,
and skips ticks the store already passed.

`store::on_tick` then walks the store clock forward one interval at a time, fast-forwarding
if it fell more than a slot behind, so a late tick still runs each interval's bookkeeping in
order. That walk and the actor split the duties:

| Interval | In `store::on_tick` | In the actor |
| --- | --- | --- |
| 0 | accept new attestations, if we propose this slot | nothing: the build ran at the previous interval 4 |
| 1 | nothing | produce attestations, arm the early-aggregation check |
| 2 | nothing | start the aggregation session |
| 3 | update the safe target | nothing |
| 4 | accept accumulated attestations | build and publish the next slot's block |

See [Slots and Intervals](./slots_and_intervals.md) for what each duty means at the protocol
level, and why the proposer builds one interval early.

The actor also advances its XMSS signing keys on every tick, and catches them up to the
current slot once at spawn. The keys are one-time and slot-bound, so a node that skipped this
would have nothing left to sign with.

### Block import

Blocks take the same path whether they arrived on gossip or came back from a `BlocksByRange`
sync request. The actor verifies the signature, then runs the state transition
(`crates/blockchain/state_transition`): `process_slots` advances the pre-state through empty
slots, `process_block` validates the header and applies the block's attestations, and the
result is rejected unless the recomputed state root matches the one the proposer committed
to. Justification and finalization move as part of that transition, following the
[3SF-mini](./3sf_mini.md) rules. The actor then writes the block and its post-state, and
recomputes the head with [LMD GHOST](./lmd_ghost.md) (`crates/blockchain/fork_choice`).

### Aggregation off the message loop

XMSS proving costs hundreds of milliseconds, so it cannot run on the actor loop: a blocked
actor stops importing blocks. The actor instead snapshots aggregation inputs from the store,
ranks candidates by consensus value, and hands a job list to a `spawn_blocking` worker
(`crates/blockchain/src/aggregation.rs`). The worker holds no store access, streams one
`AggregateProduced` message back per finished job, and ends with `AggregationDone`. The actor
publishes each result on gossip when it arrives.

A soft deadline cancels the worker through a `CancellationToken`, so an overrunning slot
cannot eat the next one. The session can also start up to `EARLY_AGGREGATION_WINDOW` before
interval 2, once two thirds of the expected signatures are in. Either entry point counts as
the slot's one session, so a slot aggregates once. Starting early buys proving time, not an
earlier publication: the worker holds each finished aggregate until the interval-2 boundary
before delivering it to the actor.

Block import runs a second, smaller aggregation path. `reaggregate.rs` splits an imported
block's merged proof back into per-attestation aggregates and folds them into the local pool,
which is how a node that only saw a vote inside a block gets its fork-choice weight.
Aggregators go one step further and republish those aggregates on gossip. Each split runs a
fresh SNARK, so `reaggregate.rs` caps how many it does per block, and the actor skips the
whole path while the node is catching up.

A job works in two phases: it aggregates the fresh XMSS signatures gossip delivered for its
attestation data, then covers the validators it holds no signature for from proofs it already
has (other aggregators', or a block's, through the re-aggregation above).

### Subnet-windowed aggregation

Two aggregators handed the same pool of existing proofs would otherwise pick the same two
children every session, since the greedy selection in `aggregation.rs` is deterministic: all
that duplicated leanVM proving buys nothing once one of them publishes. Each aggregator instead
scores that pool through a window: a contiguous run of subnets starting at its duty subnet, the
first value of `--aggregate-subnet-ids` (or the lowest subnet it subscribes to, if that flag is
unset). A proof outside the window still counts if it partly overlaps, but earns credit only
for its in-window share, so aggregators with different windows tend to land on different
children without anyone being excluded from merging.

The width is derived, not chosen: wide enough to hold two proofs at the reach of the
aggregator's *anchor*, capped at the committee count, so it only widens once a data root's
proof has actually climbed. The anchor is the largest-coverage proof in the candidate's pool
that touches the aggregator's own duty subnet. Picking it by coverage rather than by reach
keeps a sparse proof, one validator in each of many subnets, from setting the width for
everybody; requiring it to touch the duty subnet means "no anchor" says "no peer has covered
my subnet", which is exactly when this node's raw signatures are irreplaceable, and the
narrowest window then leaves it aggregating those instead of merging other aggregators'
proofs. The price is that two aggregators reading one lopsided pool can derive different
widths, so their windows nest rather than tile; that costs a round of climbing, not
correctness.

A window can still decline a merge the unwindowed pool would have allowed, when the proof pool
is sparse relative to the window's contiguous span (a strided aggregator placement is the
common cause); selection then retries once with the full committee set, so the feature can
only improve on the pre-window selection, never regress below it.

`--skip-redundant-aggregation` trades that safety net away on purpose. With it set, an
aggregator sits out any candidate whose derived width it does not own in the current slot
(`duty_subnet % width == slot % width`), and the freed job goes to the next-best attestation
data rather than to a narrower merge of the same one. Ownership rotates with the slot, so
every duty subnet gets a turn, and the narrowest width is owned by everyone, so a candidate
with no anchor on this node's subnet is never skipped. The full-width fallback is disabled
under the flag: every width below the committee count has several owners, so retrying there
would rebuild exactly the duplication the flag buys away.

The rotation guarantees an owner at every width only when every subnet below the committee
count has an aggregator holding it as its duty subnet, so treat that as a precondition for
the flag. On a sparser placement a width can have no owner in a given slot even with every
configured node healthy: with duty subnets {0, 2} at committee count 4, nothing owns width 4
in an odd slot, and with the fallback off that merge level is dropped for the slot. Leave the
flag unset on a placement that does not cover every subnet.

### The aggregator role

At least one node on a network **must** run with `--is-aggregator`, or nothing finalizes.
Every node verifies gossiped attestations, but only an aggregator keeps the verified signature
for interval 2 (the `is_aggregator` gate in `on_gossip_attestation`, `store.rs`); everyone
else drops it after logging "Attestation processed". Without an aggregator no aggregate is
ever produced, every block is built with `attestation_count=0`, and `justified_slot` and
`finalized_slot` stay at 0 indefinitely while block production and attestation gossip look
healthy.

The role can be toggled at runtime through `/lean/v0/admin/aggregator`, but the gossip
subnets a node subscribes to are fixed at startup, so a standby aggregator has to boot with
`--is-aggregator=true`; see [HTTP API](./rpc.md) for the hot-standby model.

### Sync gate

`sync_status.rs` decides whether the node is behind. It is syncing, and stops attesting
and proposing, when its head trails the slot clock **and** the head its peers report is
ahead of its own, since a head derived from a partial view is not worth voting for. The
peers' head is the highest of each connected peer's latest `Status`, re-requested every few
slots per peer (spread over the interval, so a node with hundreds of peers never asks them
all at once), not counting a head the node has already imported, nor a report older than
four refresh intervals, which p2p publishes on `Store::network_head`
(`crates/net/p2p/src/peer_heads.rs`). The thresholds, and the refresh
cadence they depend on, are `SyncThresholds` in `crates/net/api/src/sync.rs`, shared by both
actors. A hysteresis band stops the state from flapping at the boundary, and a network-wide
stall (nobody else is ahead either) leaves the node synced so its validators can help the
chain recover. So does starting up before any peer has reported, as in Lighthouse: assuming
the network is at the clock would idle every node at once whenever all of them are behind it.
A lead the head does not advance towards for a whole stall window reads as a
stall too, so a peer claiming a head it never serves cannot idle the node for longer than
that at one head (two windows around an outage). This departs from leanSpec's rule; see `docs/spec_deviations.md`. The gate is judged
on every tick and again whenever the head can move between ticks (every lean block arrival,
every beacon head recompute, `INVALID` `forkchoiceUpdated` verdicts included): on a
catch-up, range sync puts the whole span into the actor's mailbox at once and the tick
waits behind all of it, so a gate judged only on the tick kept reading synced until the
catch-up was over. An import cascade that runs into a new wall-clock slot is judged between
its blocks as well, beacon running fork choice for it, since each judgment also publishes the
head slot p2p's range watermark reads (`Store::judged_head_slot`) and a long cascade would
otherwise look like a flat head there. The same status feeds the `lean_node_sync_status` metric and, through a
shared controller, the `/lean/v0/node/syncing` endpoint.
`--disable-duty-sync-gate` reduces the gate to observe-only.

### Missing parents

The actor cannot import a block whose parent is unknown, so it parks the block in
`pending_blocks` under its parent root and records the deepest missing ancestor it can find,
walking back through already-stored pending blocks, in `pending_block_parents`. That ancestor
is what it asks the `P2PServer` to fetch. Once the ancestor lands, the actor cascades down
the parent index and re-imports every block that was waiting.

### Chain events

The actor is the sole publisher on an `EventBus` (`crates/blockchain/src/events.rs`), which
carries seven topics: head moves, imports and gossip sightings of blocks, single votes and
aggregates, plus justification and finalization updates. The bus is best-effort:
emission never blocks the actor, and a slow subscriber loses events instead of
back-pressuring consensus. The API server subscribes one receiver per SSE client.

## Lean cryptography

Lean validators sign with XMSS, a post-quantum, hash-based scheme whose keys are one-time per
slot. Signing, verification and aggregation all come from leanVM (one pinned revision of its
facade crate), wrapped by `ethlambda-crypto`; leanVM carries XMSS in its own `xmss` crate, so
there is no separate signature-scheme dependency. The wire sizes, `PUBLIC_KEY_SIZE`
(`crates/common/types/src/state.rs`) and `SIGNATURE_SIZE`
(`crates/common/types/src/attestation.rs`), are static-asserted against leanVM's scheme
constants in `crates/common/crypto/src/signature.rs`.

A leanVM bump can invalidate every key and every stored proof even when those sizes do not
change: the move from Poseidon over KoalaBear to BLAKE2s over binary fields kept them all.
That is why `ethlambda keygen` generates keys through the same types the node loads them
with and records `leanvm_rev` in its manifest; see
[Validator Key Generation](./keygen.md#why-the-client-generates-its-own-keys).

### Initialization and the prover thread

`ethlambda_crypto::init_leanvm(use_arena)` must run once at startup, before any proving or
proof decoding: proving panics without the aggregation bytecode it compiles, and decoding a
stored proof without it misreports as a corrupt proof (`DeserializationFailed`). Binaries
call it right after argument parsing; tests that touch a proof call it themselves.
`use_arena` is `--prover-arena`, which opts into leanVM's bump arena: it recycles the
prover's large buffers across proofs instead of re-faulting them, so its pages stay resident
for the node's lifetime, where the system allocator trades throughput for memory that comes
back.

Every proof runs on one dedicated `leanvm-prover` thread (`prove` in `ethlambda-crypto`).
leanVM allows one proof at a time per process, and a second concurrent one panics; the single
thread serializes them. It also bounds the arena: the arena pins a slab to each thread that
ever drives a proof and never takes it back, so proving from whichever thread asked (tokio's
blocking pool, the actors) grew RSS by one proof's peak per new thread until aggregators
running `--prover-arena` were OOM-killed. `crates/common/crypto/tests/arena_slabs.rs` guards
this. Wrap only the prove call in `prove`: decoding and argument conversion run on the
caller, and a job must never call back into `prove`, since the prover thread would wait on
itself.

### Aggregation shape

leanVM has a single `AggregateSignature`, whose claims are grouped by `(epoch, message)`.
`ethlambda-crypto` builds the same grouping: one `XmssGroup` per distinct pair, carrying that
pair's strictly sorted, deduplicated keys. Type-1 (one message) and Type-2 (several merged)
aggregates are therefore the same object, with one group or several. Two consequences run
through every caller:

- **A slot can carry several messages.** Validators attesting moments apart can see
  justification advance in between, so two distinct `AttestationData` at one slot are
  ordinary rather than an equivocation, and a block routinely carries both. The groups are
  sorted on the whole pair: with two of them at one slot, sorting on the epoch alone would
  rebuild a different signer set and fail a valid proof.
- **The binding is off the wire.** The `to_bytes_without_pubkeys()` form carries neither the
  keys nor the `(slot, message)` pairs, so every decode rebuilds the whole signer set from
  the caller's own view of it, one `SignerSet` per claim. A wrong set, message or slot
  decodes fine and fails inside the SNARK verifier, so there is no cheap binding check ahead
  of verification.

Narrowing replaces splitting: `split_type_2_by_message` re-aggregates the parent proof with a
declaration naming the group to keep, which produces a fresh proof over that group alone
(and costs a SNARK). It needs every claim the parent carries, since none of them is on the
wire.

## The `P2PServer`

Only the swarm adapter task touches the `libp2p::Swarm`. The actor sends it `SwarmCommand`s
(publish, dial, send request, send response) and receives `AdapterEvent`s back as actor
messages: a `SwarmEvent` as the swarm reported it, or the end of an outbound request, answered
or failed. That split keeps non-`Clone` swarm types (response channels, for one) out of the
typed protocol, and keeps the adapter polling network I/O while the actor is busy with a
message.

What the actor does with those events:

- **Gossip.** It decodes blocks, aggregates and per-subnet attestations, then forwards them
  to the `BlockChainServer`. The node computes its subscriptions once at startup from its
  validator set and aggregator role, and never revisits them.
- **Status.** Sent on the first connection to a peer, not on every redundant one. When a peer
  reports a head ahead of ours, the actor opens a long-range sync range or extends the one it
  has, then requests `BlocksByRange` batches one at a time, dropping peers that fall behind
  the range.
- **`BlocksByRoot`.** Backs the `fetch_block` requests above. Each attempt goes to a random
  connected peer that has not already failed for that root, falling back to the full
  connected set once every peer has failed. Retries back off exponentially, doubling from
  `INITIAL_BACKOFF_MS` (5 ms, then 10, 20, ... up to 2,560 ms), for at most
  `MAX_FETCH_RETRIES` (10) attempts. That ladder, each attempt capped by the request-response
  timeout, is what bounds how long a lookup persists; a block still held after it is evicted
  by finality on its own schedule.
- **Message ids.** Gossipsub identifies a message by the first 20 bytes of a SHA-256 over a
  4-byte domain, the topic's length (little-endian `u64`), the topic and the data
  (`compute_message_id`). The domain is `MESSAGE_DOMAIN_VALID_SNAPPY` with the decompressed
  payload when the message decompresses, and `MESSAGE_DOMAIN_INVALID_SNAPPY` with the raw
  bytes when it does not. A beacon `config.yaml` carries both domains, and startup refuses a
  network that sets either to anything else, since the node would compute ids its peers do
  not.

The `P2PServer` holds its own `Store` clone, which it only ever reads, so it answers `Status`
and `BlocksBy*` requests without a round trip through the consensus actor.

## The `Store`

The `Store` follows a similar approach as ethrex's: a safe, easy to use interface over a
pluggable key-value backend (`StorageBackend`, RocksDB for a normal node and in-memory for
tests and the Hive test driver).
Cloning one shares the backend, the state LRU cache, and the in-memory buffers that fork
choice runs on: the new and known attestation payload buffers, the latest votes, and the
gossip signatures awaiting aggregation. The node never persists those buffers, since they
only matter for the slot they belong to.

Every component gets a clone, but only the `BlockChainServer` writes consensus state. A
reader can therefore hold a handle without interleaving with a state transition.

See [Data Storage](./data_storage.md) for the table layout, the snapshot/diff scheme used for
states, and pruning rules.

## HTTP API

We use `axum` as our API router, with requests served in tokio tasks. Handlers read node state
without messaging the actors: the `Store` is router state, and the `EventBus` and the runtime
controllers arrive as extension layers. Metrics and debug endpoints live in their own routers,
on a port you configure separately: distinct ports bind two independent servers, equal ports
merge all three routers onto a single listener. See [HTTP API](./rpc.md) for the endpoint
reference.

## Startup

`bin/ethlambda/src/main.rs` wires the node in a fixed order. Everything before the actors
spawn is fail-fast, so a misconfigured node stops at boot instead of hours later.

1. Install the tracing subscriber, parse CLI options, register metrics, raise the
   file-descriptor limit for RocksDB's unbounded table cache.
2. Load genesis config, validator config, bootnode ENRs and validator keys.
3. Open the database, then load the node key: `--node-key`, else the `node.key` stored in
   the data directory, generated there on its first start. Then pick an anchor: resume from
   disk if the on-disk head is recent enough, otherwise
   [checkpoint sync](./checkpoint_sync.md) from the configured URLs, and otherwise build the
   genesis state. A stale database with no checkpoint URL configured is
   resumed anyway, with a warning, since that is the setup the node was given.
4. Build the shared handles: aggregator controller, sync-status controller, event bus, and
   the subnet set that both the swarm and the actor need to agree on.
5. Build the swarm and spawn `P2PServer`, then the API and metrics servers, then
   `BlockChainServer` (which schedules its first tick for genesis time), and wire the two
   actors together with `InitP2P` and `InitBlockChain`. Gossip that arrives before the
   wiring finds the `P2PServer`'s `blockchain` ref still `None` and is dropped; every access
   checks for `None`, and the window is a handful of statements.

Shutdown runs in reverse: the first ctrl+c or SIGTERM stops both actors and cancels the servers'
shutdown token, and three more, of either kind, force the process to exit if a graceful stop hangs. With
[traces](./tracing.md) exported, the last batch is sent once everything else has stopped.

> Note: booting with `HIVE_LEAN_TEST_DRIVER=1` short-circuits everything from step 2 on and
> exposes only the Hive test-driver endpoints, so a driver run never touches the node key,
> the genesis config or any other consensus prerequisite.
