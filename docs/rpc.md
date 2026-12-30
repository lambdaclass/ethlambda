# HTTP API

ethlambda exposes HTTP over **two independent [Axum](https://github.com/tokio-rs/axum) servers** on separate ports, so the API and the metrics/debug surface can have different network policies:

- **API server** — consensus data (blocks, states, checkpoints, fork choice) and admin controls.
- **Metrics & debug server** — Prometheus metrics and heap-profiling endpoints. No store access.


Which API server a node serves follows from its store's chain tag, not from the
sub-command: `ethlambda node` serves the lean surface under `/lean/v0`,
`ethlambda beacon` serves the [Beacon API](#beacon-api-server-5052-on-ethlambda-beacon)
under `/eth/v1` and `/eth/v2`. The two are alternatives, never merged, because the
lean handlers read state variants and metadata keys a beacon directory does not
carry. Roots are serialized as `0x`-prefixed hex strings on both.

## Servers & Ports

| Flag | Default | Description |
|------|---------|-------------|
| `--http-address` | `127.0.0.1` | Bind address of the API server, and of the metrics server without `--metrics-address` |
| `--api-port` | `5052` | API server port |
| `--metrics-address` | `--http-address` | Bind address of the metrics & debug server |
| `--metrics-port` | `5054` | Metrics & debug server port |

If both servers have the same address and port, all three routers (API, metrics, debug) are merged onto a single listener; that is supported, not a misconfiguration. Otherwise two independent servers bind. One port on two different addresses is two servers as well, but is refused at startup when one address is a wildcard covering the other (`0.0.0.0` and `127.0.0.1`), since the port can be bound only once.

Both servers speak HTTP/1.1, and HTTP/2 over cleartext (`h2c`) to a client
that opens with HTTP/2's preface (prior knowledge, e.g. `curl
--http2-prior-knowledge`); there is no TLS and no `Upgrade: h2c`. Every
accepted connection has `TCP_NODELAY` set, so a small answer is not held back
by Nagle's algorithm waiting for the client's delayed ACK.

### Wiring

Both sub-commands bind from one site in `run_node` (`bin/ethlambda/src/main.rs`),
which picks the API router by `Store::chain()`, never by sub-command, so the
surface and the data behind it cannot disagree: a lean store gets
`start_rpc_server` (`/lean/v0`), a beacon store `start_beacon_rpc_server` (the
Beacon API, `crates/net/rpc/src/beacon/`, one file per endpoint group). Both are
handed the DB-backed, anchored `Store` the `P2PServer` already holds and a clone
of the `SyncStatusController` the chain actor writes to. The lean arm also takes
the `AggregatorController` and the `EventBus`. The beacon arm takes no
`AggregatorController`, since a follower has no aggregator duty to toggle, but
takes the same `EventBus` (for `/eth/v1/events`), shares its `FeeRecipients` map
with the chain actor (which reads it to publish `payload_attributes`, from the
same preparation `produceBlockV3`/`V4` use, `ethlambda_blockchain::payload_attributes`),
and takes the P2P actor's `RpcToP2PRef` (`crates/net/api`), the one path by
which the HTTP API publishes on the beacon wire: `POST /eth/v2/beacon/pool/attestations`,
for one, validates a validator client's attestations and publishes them through
it, as every endpoint that gossips does.

The two API routers are never merged: serving the lean handlers off a beacon
store would answer lean questions with beacon data, or panic the request, which
is what a beacon node's `/lean/v0` did before it had a surface of its own.
`start_http_servers(config, api_router, shutdown)` takes the API router as an
`Option`; `None` serves only the metrics and debug routers, on `--metrics-port`,
and leaves `--api-port` unbound. No startup path passes `None` any more.
`crates/net/rpc/tests/http_servers.rs` pins both halves: with no API router,
metrics and debug answer and a `/lean/v0` path is a `404`; the beacon router
answers `/eth/v1` and is a `404` on `/lean/v0`.

### What the servers trust

Neither server authenticates its callers. Anyone who can open a connection to
`--api-port` or `--metrics-port` is treated as this node's operator and its
validator client, which is why `--http-address` defaults to `127.0.0.1`. Bind
it anywhere else only behind something that decides who may call, such as a
firewall rule or an authenticating reverse proxy, and never expose it to the
internet. For a Prometheus on another host, move only the metrics server with
`--metrics-address`: the API stays on loopback.

**What the node checks for itself.** Nothing it gossips on a caller's behalf
is taken on the caller's word. A published block's proposer signature and KZG
proofs, an envelope's signature and KZG proofs, attestations, aggregates, sync
committee messages and contributions, slashings, exits, BLS changes, and
gloas's payload attestations, builder bids and signed proposer preferences are
all checked against the chain, signatures included, before they reach the
network; a failed check is a `400`. A caller can only make this node publish
what passes these checks. They are not every gossip rule, so peers may still
ignore a message that passed them, such as a duplicate or one outside gossip's
timing windows.

**What it takes on the caller's word.** These carry no signature to check, or
one the node does not check:

- **Where a validator's execution rewards go.**
  `POST /eth/v1/validator/prepare_beacon_proposer` sets the fee recipient of
  any validator index, and `POST /eth/v1/validator/register_validator` sets it
  for the key of any active or pending validator, for the blocks this node
  builds. A builder registration is signed, but the node does not verify the
  signature (neither does Lighthouse). It sets the fee recipient first, then
  forwards the registration to `--builder`, which does verify it; the fee
  recipient stays set whatever the builder answers, and with no `--builder` at
  all. The last call wins, so a caller can redirect a validator's rewards from
  locally built blocks for as long as it keeps calling: the validator client's
  own call, normally once an epoch, restores the address only until the
  caller's next one.
- **Which subnets the node joins.**
  `POST /eth/v1/validator/beacon_committee_subscriptions` and
  `/eth/v1/validator/sync_committee_subscriptions` join gossip subnets on
  request, which costs bandwidth and CPU until the slot or epoch the caller
  named. A sync committee subscription is capped at the end of the next sync
  committee period; an attestation subnet's is capped at the last slot of the
  latest epoch duties are served for.
- **How many custody groups the node holds.** Both
  `beacon_committee_subscriptions` (every entry's, an aggregator's or not) and
  `prepare_beacon_proposer` record every validator index they name as attached
  to this node, with no check that the node runs it. Once an epoch the node raises its recorded
  custody count to what those validators' effective balance requires
  ([Validator custody](./beacon_wire.md#validator-custody)), and that record
  never falls, as fulu's validator custody has it, so a caller naming
  validators the node does not run raises its custody, and the bandwidth and
  storage that go with it, for good: the advertised count at once, within the
  groups it already holds, and the rest from the next start. Only a new data
  directory forgets it. The named indices are kept in memory for two epochs
  past their last mention, however many a caller names.
- **When the node builds a block.** Every
  `GET /eth/v3/validator/blocks/{slot}` and
  `POST /eth/v4/validator/blocks/{slot}` request has the execution client
  build a payload.
- **On a lean node, who aggregates.** `POST /lean/v0/admin/aggregator` switches
  the aggregator role on or off.
- **On the metrics server, heap profiles, when asked for.** With
  `--enable-heap-profiling`, `/debug/jemalloc/heap` writes a jemalloc heap dump
  on request, one at a time: a request while one is being written or sent is a
  `503`. Without the flag the route is not there (`404`).

## API Server (`:5052`)

| Method | Path | Response | Description |
|--------|------|----------|-------------|
| `GET` | `/lean/v0/health` | JSON | Liveness check |
| `GET` | `/lean/v0/config/spec` | JSON | Protocol constants the node runs with |
| `GET` | `/lean/v0/genesis` | JSON | Genesis time and validator count |
| `GET` | `/lean/v0/states/finalized` | SSZ | Latest finalized `State` |
| `GET` | `/lean/v0/blocks/finalized` | SSZ, or JSON on request | Latest finalized `SignedBlock` |
| `GET` | `/lean/v0/checkpoints/justified` | JSON | Latest justified `Checkpoint` |
| `GET` | `/lean/v0/events` | SSE | Live stream of chain events |
| `GET` | `/lean/v0/blocks/{block_id}` | JSON | Block by root or slot |
| `GET` | `/lean/v0/blocks/{block_id}/header` | JSON | Block header by root or slot |
| `GET` | `/lean/v0/fork_choice` | JSON | Fork-choice tree with per-block weights |
| `GET` | `/lean/v0/fork_choice/ui` | HTML | Interactive D3.js visualization |
| `GET` | `/lean/v0/node/identity` | JSON | Client version and libp2p peer ID |
| `GET` | `/lean/v0/node/syncing` | JSON | Sync status relative to the wall clock |
| `GET` | `/lean/v0/admin/aggregator` | JSON | Current aggregator role |
| `POST` | `/lean/v0/admin/aggregator` | JSON | Toggle aggregator role at runtime |

### `GET /lean/v0/health`

The handler emits a fixed, compact body (no whitespace):

```json
{"status":"healthy","service":"lean-rpc-api"}
```

### `GET /lean/v0/config/spec`

Protocol parameters the node is running on. Keys mirror the leanSpec constant names.
`MILLISECONDS_PER_SLOT` and `MILLISECONDS_PER_INTERVAL` reflect the network's config
file rather than a compile-time constant, so a node on an 8-second network reports
`8000` and `1600` here:

```json
{
  "MILLISECONDS_PER_SLOT": 4000,
  "INTERVALS_PER_SLOT": 5,
  "MILLISECONDS_PER_INTERVAL": 800,
  "HISTORICAL_ROOTS_LIMIT": 262144,
  "FORK_DIGEST": "12345678"
}
```

`FORK_DIGEST` is the 4-byte hex string (no `0x` prefix) embedded in gossipsub topic names.

### `GET /lean/v0/genesis`

```json
{ "genesis_time": 1770407233, "validator_count": 16 }
```

`validator_count` is read from the head state's validator registry. Lean validators are fixed at genesis (no churn), so it always equals the size of the genesis registry.

### `GET /lean/v0/states/finalized`

SSZ-encoded `State` at the latest finalized checkpoint (`Content-Type: application/octet-stream`). The served state has its `latest_block_header.state_root` zeroed only when `state.slot == state.latest_block_header.slot`. Once the state has advanced past the header's slot, the historical root is preserved. This matches the canonical state the state transition produces, so checkpoint-sync peers reconstruct an identical state root. Returns `404` when the store holds no state for the finalized checkpoint, and `500` when reading it fails, it is not a lean state, or its header is one the state transition never produces: ahead of the state, or behind it with no root filled in. See [Checkpoint Sync](./checkpoint_sync.md).

### `GET /lean/v0/blocks/finalized`

SSZ-encoded `SignedBlock` at the latest finalized checkpoint, or JSON when the `Accept` header names `application/json`. SSZ stays the default, the opposite of the Beacon API's, deliberately: `bin/ethlambda/src/checkpoint_sync.rs` and other clients' lean checkpoint sync read these bytes and may send no `Accept` at all, so moving the default would break every one of them. The same holds for `/lean/v0/states/finalized`, which is SSZ only, and the lean surface's JSON keeps bare integers (see [Encoding](#encoding) for the Beacon API's). The genesis/anchor block has no stored signature, so a placeholder blank proof is synthesized and the endpoint still returns `200`. Returns `404` only in the rare case where a non-genesis finalized block's signature has been pruned below the finalized boundary and can no longer be served.

### `GET /lean/v0/checkpoints/justified`

```json
{ "slot": 128, "root": "0x1a2b…" }
```

### `GET /lean/v0/events`

Server-Sent Events stream (`Content-Type: text/event-stream`) of live chain events published by the blockchain actor. Eight event types:

Payload fields mirror the Ethereum beacon-API eventstream where an analog exists: `block` is the block root, `state` the state root, and `slot` stands in for the beacon `epoch`. `justified_checkpoint` and `aggregate` are ethlambda extensions with no beacon topic.

| Event | Payload | Emitted when |
|-------|---------|--------------|
| `head` | `{ "slot": 128, "block": "0x…", "state": "0x…" }` | Fork choice selects a new head within `HEAD_EVENT_RECENCY_SLOTS` (32 slots) of the wall clock; no head events fire during catch-up |
| `block` | `{ "slot": 128, "block": "0x…" }` | A block is imported into the store |
| `justified_checkpoint` | `{ "slot": 120, "block": "0x…", "state": "0x…" }` | The justified checkpoint advances |
| `finalized_checkpoint` | `{ "slot": 96, "block": "0x…", "state": "0x…" }` | The finalized checkpoint advances |
| `block_gossip` | `{ "slot": 128, "block": "0x…" }` | A block is seen on the network, before import |
| `attestation` | `{ "validator_id": 4, "data": { "slot": 128, "head": {…}, "target": {…}, "source": {…} } }` | A single validator vote passes gossip validation (signature omitted) |
| `aggregate` | `{ "participants": [0, 3, 4], "data": { "slot": 128, "head": {…}, "target": {…}, "source": {…} } }` | A committee-signature aggregate is produced locally or accepted from gossip (proof omitted) |
| `chain_reorg` | `{ "slot": 130, "depth": 1, "old_head_block": "0x…", "new_head_block": "0x…", "old_head_state": "0x…", "new_head_state": "0x…" }` | The new head does not descend from the previous one; sent ahead of that `head`, and never gated on recency. `slot` is the new head's; `depth` is how many slots the old head sat above the two heads' common ancestor (the Beacon API's definition, in slots; the `lean_fork_choice_reorg_depth` metric counts blocks walked instead) |

The topic name travels only on the SSE `event:` line; the `data:` line carries the flat JSON payload. Example frame:

```
event: head
data: {"slot":128,"block":"0x1a2b…","state":"0x3c4d…"}
```

#### Filtering with `?topics=`

A **required** comma-separated list of event names selects which events to stream:

```bash
curl -N 'http://127.0.0.1:5052/lean/v0/events?topics=head,finalized_checkpoint'
```

Valid values are exactly the event names above: `head`, `block`, `justified_checkpoint`, `finalized_checkpoint`, `block_gossip`, `attestation`, `aggregate`, `chain_reorg`. A Beacon API topic this surface does not serve (`data_column_sidecar`, say) is refused as unknown. As in the Beacon API `eventstream` endpoint, `topics` is mandatory: there is no "subscribe to everything" default; list the topics you want.

| Status | Condition |
|--------|-----------|
| `200` | Stream opened for the listed topics |
| `400` | `topics` is missing or empty, or any listed name is not a known topic (body names the offending value) |

Each topic has its own bounded broadcast channel, and a stream subscribes to the channels of the topics it lists alone, so events of other topics never wake it. Across its topics a stream writes events in the order the node emitted them (a `block` before the `head` it made). A client that reads too slowly skips past the events it missed: they are dropped for that subscriber rather than back-pressured onto the actor, so treat the stream as best-effort and re-sync via the blocks endpoints after a gap. A client that falls behind receives an SSE comment line `: error - dropped N messages` marking the gap, written ahead of the events after it, before the stream continues; re-sync via the blocks endpoints rather than trusting the skipped range. A keep-alive comment (`:`) is sent after 15 seconds without an event to hold idle connections open.

Each event is encoded and framed once, however many clients stream it, and every client writes those same bytes. Events already queued for a client when it is written to (a burst of attestations, say) go out together, up to 16 events or 32 KiB per write, so a burst costs a few writes rather than one per event.

The stream ends when the node shuts down; expect the connection to close and reconnect once the node is back. A client that has stopped reading can still stall its response, as it can any other, so the HTTP servers wait at most `HTTP_DRAIN_TIMEOUT` (`crates/net/rpc/src/lib.rs`) for responses still in flight before they stop waiting. The bound applies to every response, one still being read included: a long download, such as a whole state, is cut off if it has not finished by then.

Because each topic has its own ring, a subscriber's tolerable stall is `capacity / rate` of the topics it listed: the high-rate `attestation`, `aggregate`, `single_attestation`, `data_column_sidecar`, `blob_sidecar`, `execution_payload_bid` and `payload_attestation_message` rings hold 8192 events each, every other topic's 512 (many epochs of a handful of events a slot), so an attestation flood never evicts a `head` or `finalized_checkpoint` subscriber.

### `GET /lean/v0/blocks/{block_id}` and `/header`

`block_id` is either:

- a `0x`-prefixed **32-byte hex root**, or
- a **decimal slot**.

Slot lookups resolve through the head state's `historical_block_hashes`, so **only canonical blocks are reachable by slot**; blocks on side forks must be addressed by their root. The `/header` variant returns just the `BlockHeader`.

| Status | Condition |
|--------|-----------|
| `200` | Block (or header) found, returned as JSON |
| `400` | `block_id` is neither a valid `0x` root nor a decimal slot |
| `404` | No block at that root, the slot is empty / out of range, or the block was never imported |

A block held until its parent arrives is stored before anything has checked it, so it is a `404` until it imports (`Store::has_admitted_block`).

Error bodies are JSON: `{ "error": "invalid block_id" }` / `{ "error": "block not found" }`.

### `GET /lean/v0/fork_choice`

The fork-choice tree from the finalized root, with LMD-GHOST weights computed over the live chain and currently known attestations.

```json
{
  "nodes": [
    { "root": "0x…", "slot": 128, "parent_root": "0x…", "proposer_index": 3, "weight": 12 }
  ],
  "head": "0x…",
  "justified": { "slot": 128, "root": "0x…" },
  "finalized": { "slot": 96,  "root": "0x…" },
  "safe_target": "0x…",
  "validator_count": 16
}
```

`/lean/v0/fork_choice/ui` serves an interactive D3.js page rendering this data. See [Fork Choice Visualization](./fork_choice_visualization.md).

### `GET /lean/v0/node/identity`

```json
{
  "version": "ethlambda/v0.1.0-main-892ad575/x86_64-unknown-linux-gnu/rustc-v1.97.1",
  "peer_id": "16Uiu2HAm7v1x…"
}
```

`version` is the full client version string, identical to what `ethlambda --version` prints: crate semver, git branch and short SHA, target triple, and rustc version. Baked in at compile time from `CARGO_PKG_VERSION` plus the `vergen-git2` build metadata.

`peer_id` is the node's libp2p peer ID (base58), derived from the node key and fixed for the lifetime of the process; it matches the identity the node presents to peers on the wire.

### `GET /lean/v0/node/syncing`

```json
{ "is_syncing": false, "head_slot": 1024, "sync_distance": 1, "finalized_slot": 986 }
```

`is_syncing` is the node's own stateful sync decision, updated each tick and after each block arrival: true while the head trails the wall clock and the head the node's peers report in `Status` is ahead of it, with hysteresis. With no peer ahead (a stalled network, or no peers, including right after startup before any peer has reported) it is false. It is also false once peers have claimed a lead for more than a stall window in all (`SyncThresholds::LEAN.stall_window`, 16 slots) while the head stayed flat, until the head next advances, and a peer that has just failed to serve a range request does not count towards the lead while it cools down. It is the same signal that gates validator duties and drives the `lean_node_sync_status` metric, so the endpoint, the gate, and the metric always agree.

`sync_distance` is the raw number of slots between the node's current head and the current wall-clock slot, computed per request. Because `is_syncing` carries hysteresis and stall handling and is not recomputed from `sync_distance`, the two can point different ways near the threshold or during a network-wide stall.

### `GET` / `POST /lean/v0/admin/aggregator`

Toggle the aggregator role at runtime without restarting the node (hot-standby model, ported from leanSpec PR #636).

```bash
# Read current role
curl http://127.0.0.1:5052/lean/v0/admin/aggregator
# → {"is_aggregator": true}

# Toggle role; body must be a JSON boolean
curl -X POST http://127.0.0.1:5052/lean/v0/admin/aggregator \
  -H 'content-type: application/json' -d '{"enabled": false}'
# → {"is_aggregator": false, "previous": true}
```

| Status | Condition |
|--------|-----------|
| `200` | Role read / set |
| `400` | Missing/malformed body, missing `enabled`, or `enabled` not a JSON boolean (integers `0`/`1` and strings are rejected) |
| `503` | Aggregator controller not wired (does not occur in normal `main.rs` boot) |

> **Note:** `--is-aggregator` only seeds the initial value. A toggle lives in process memory and is not persisted: a restart is back at the flag's value. A toggle does **not** resubscribe gossip subnets either; those are computed once at startup and subscribed by `build_swarm`, so switching aggregation on aggregates only the subnets the node already subscribes to. A node booted with `--is-aggregator=false` holds only its own validators' committee subnets, without the `--aggregate-subnet-ids` subnets (or the subnet-0 fallback) an aggregator boot adds, so turning it on later gives it no extra subnets to aggregate, and a node with no validators nothing at all. Standby aggregators therefore boot with `--is-aggregator=true`, so the subscriptions are in place, and rotate duties through this endpoint. At least one node must hold the role for the chain to justify and finalize (see [Slots and Intervals](./slots_and_intervals.md#interval-1-vote-propagation) and [Architecture](./architecture.md)).

## Beacon API Server (`:5052`, on `ethlambda beacon`)

The [Ethereum Beacon API](https://ethereum.github.io/beacon-APIs/), all 86 paths
of its v5.0.0-beta.0 release. It **replaces** the `/lean/v0`
surface rather than sitting beside it; a `/lean/v0` path on a beacon node is a
`404`.

| Method | Path | Response | Description |
|--------|------|----------|-------------|
| `GET` | `/eth/v2/beacon/blocks/{block_id}` | JSON or SSZ | `SignedBeaconBlock` at `block_id` |
| `GET` | `/eth/v1/beacon/blocks/{block_id}/root` | JSON | That block's root |
| `GET` | `/eth/v2/beacon/blocks/{block_id}/attestations` | JSON | The block's attestations in its fork's shape, versioned |
| `GET` | `/eth/v1/beacon/blinded_blocks/{block_id}` | JSON or SSZ | The block with its payload replaced by the payload's header, through fulu; a gloas block is a `400` (see below) |
| `GET` | `/eth/v1/beacon/execution_payload_envelopes/{block_id}` | JSON or SSZ | Gloas `SignedExecutionPayloadEnvelope` of that block (see below) |
| `GET` | `/eth/v1/beacon/headers/{block_id}` | JSON | `SignedBeaconBlockHeader`, plus `canonical` |
| `GET` | `/eth/v1/beacon/headers` | JSON | Every stored block at `?slot` and under `?parent_root`, on any branch, each with `canonical` (default: the head's slot; see below) |
| `GET` | `/eth/v2/debug/beacon/states/{state_id}` | JSON or SSZ | `BeaconState` at `state_id` |
| `GET` | `/eth/v1/beacon/states/{state_id}/finality_checkpoints` | JSON | That state's three checkpoints |
| `GET` | `/eth/v1/beacon/states/{state_id}/fork` | JSON | That state's `Fork`: previous and current version, and the epoch it changed |
| `GET` | `/eth/v1/beacon/states/{state_id}/root` | JSON | That state's canonical root |
| `GET` | `/eth/v1/beacon/states/{state_id}/committees` | JSON | An epoch's beacon committees, by `?epoch` (previous, current or next), `?slot` and `?index` |
| `GET` | `/eth/v1/beacon/states/{state_id}/sync_committees` | JSON | The current or next sync committee as indices, one per seat, and its subcommittees |
| `GET` | `/eth/v1/beacon/states/{state_id}/randao` | JSON | The RANDAO mix of `?epoch` (default: the state's) |
| `GET`, `POST` | `/eth/v1/beacon/states/{state_id}/validator_balances` | JSON or SSZ | Balances, all or by id (`GET`: at most 64 `?id`s, else `414`; `POST`: a JSON array) |
| `POST` | `/eth/v1/beacon/states/{state_id}/validator_identities` | JSON or SSZ | `index`, `pubkey`, `activation_epoch`, all or by id (a JSON array) |
| `GET` | `/eth/v1/beacon/states/{state_id}/pending_deposits` | JSON or SSZ | The electra deposit queue, versioned; before electra a `400` |
| `GET` | `/eth/v1/beacon/states/{state_id}/pending_consolidations` | JSON or SSZ | The electra consolidation queue, versioned |
| `GET` | `/eth/v1/beacon/states/{state_id}/pending_partial_withdrawals` | JSON or SSZ | The electra partial withdrawal queue, in queue order, versioned |
| `GET` | `/eth/v1/beacon/states/{state_id}/proposer_lookahead` | JSON or SSZ | The fulu proposer lookahead, preset-sized, versioned; before fulu a `400` |
| `GET` | `/eth/v1/beacon/blobs/{block_id}` | JSON or SSZ | The block's blobs, by `?versioned_hashes`, rebuilt from the data columns held (see below) |
| `GET` | `/eth/v1/debug/beacon/data_column_sidecars/{block_id}` | JSON or SSZ | The verified data column sidecars held for the block, by `?indices`, versioned |
| `GET` | `/eth/v1/beacon/light_client/bootstrap/{block_root}` | JSON or SSZ | The `LightClientBootstrap` of that block, versioned (see [Light client data](#light-client-data)) |
| `GET` | `/eth/v1/beacon/light_client/updates` | JSON or SSZ | The best `LightClientUpdate` of each sync committee period from `?start_period`, for `?count` periods, at most 128 |
| `GET` | `/eth/v1/beacon/light_client/finality_update` | JSON or SSZ | The latest `LightClientFinalityUpdate`, versioned |
| `GET` | `/eth/v1/beacon/light_client/optimistic_update` | JSON or SSZ | The latest `LightClientOptimisticUpdate`, versioned |
| `GET` | `/eth/v1/beacon/rewards/blocks/{block_id}` | JSON | What the block's proposer earned from the operations it included (see [Rewards](#rewards)) |
| `POST` | `/eth/v1/beacon/rewards/attestations/{epoch}` | JSON | What each validator's attestations of the epoch earned or lost, all or by id (a JSON array) |
| `POST` | `/eth/v1/beacon/rewards/sync_committee/{block_id}` | JSON | What the block's sync aggregate paid or cost each committee member, all or by id |
| `GET` | `/eth/v2/debug/beacon/heads` | JSON | The leaves of the fork-choice tree, one per `(root, payload_status)` |
| `GET` | `/eth/v2/debug/fork_choice` | JSON | Every fork-choice node: `pending`, `empty` and `full` from gloas, with raw weights, validity and PTC counts |
| `GET` | `/eth/v1/debug/fork_choice` | JSON | Deprecated: one node per block, from the same snapshot |
| `GET` | `/eth/v1/beacon/genesis` | JSON | Genesis time, validators root, fork version |
| `GET` | `/eth/v1/config/spec` | JSON | The store's `Config`, plus `PRESET_BASE`, `CONFIG_NAME`, the preset and the constants (see below) |
| `GET` | `/eth/v1/config/deposit_contract` | JSON | The `Config`'s deposit chain id and contract address |
| `GET` | `/eth/v1/config/fork_schedule` | JSON | Every scheduled fork as `{previous_version, current_version, epoch}` |
| `GET` | `/eth/v1/node/syncing` | JSON | Head slot, sync distance, whether the head is optimistic |
| `GET` | `/eth/v1/node/health` | *(status only)* | `200` caught up; `206` (or `?syncing_status`, 100 to 599, else `400`) while syncing, on an optimistic head, or with the execution client offline |
| `GET` | `/eth/v1/node/version` | JSON | Client version string |
| `GET` | `/eth/v2/node/version` | JSON | This node's and its execution client's `ClientVersionV1` (see below) |
| `GET` | `/eth/v1/node/identity` | JSON | Peer ID, ENR and listen multiaddrs (see below) |
| `GET` | `/eth/v1/node/peers` | JSON | Connected peers, filterable by `state` and `direction` (see below) |
| `GET` | `/eth/v1/node/peers/{peer_id}` | JSON | One connected peer; `400` for a malformed id, `404` if it is not connected |
| `GET` | `/eth/v1/node/peer_count` | JSON | Peers per connection state, as quoted integers |
| `GET`, `POST` | `/eth/v1/beacon/states/{state_id}/validators` | JSON | Registry entries by index or pubkey, with status |
| `GET` | `/eth/v1/beacon/states/{state_id}/validators/{validator_id}` | JSON | One registry entry, by index or pubkey; `404` if there is none |
| `GET` | `/eth/v1/validator/duties/proposer/{epoch}` | JSON | Proposers for any epoch from the head's up to one past the wall clock's |
| `GET` | `/eth/v2/validator/duties/proposer/{epoch}` | JSON | The same, with v2's `dependent_root` (what Lighthouse asks for) |
| `POST` | `/eth/v1/validator/duties/attester/{epoch}` | JSON | Committee assignments for the given indices |
| `POST` | `/eth/v1/validator/duties/sync/{epoch}` | JSON | Sync committee seats for the given indices, up to the wall clock's current period plus one |
| `POST` | `/eth/v1/validator/liveness/{epoch}` | JSON | Whether this node saw each validator act in the epoch (doppelganger protection) |
| `POST` | `/eth/v1/validator/duties/ptc/{epoch}` | JSON | Payload timeliness committee seats for the given indices (gloas) |
| `GET` | `/eth/v1/validator/attestation_data` | JSON or SSZ | What to attest to at `slot` |
| `GET` | `/eth/v1/validator/payload_attestation_data` | JSON or SSZ | What a committee member signs for `slot` (gloas) |
| `POST` | `/eth/v2/beacon/pool/attestations` | *(status only)* | Validate and gossip `SingleAttestation`s (JSON or SSZ body) |
| `GET` | `/eth/v2/beacon/pool/attestations` | JSON | The pool's best aggregate per data and committee, by `?slot` and `?committee_index`, versioned (see below) |
| `GET`, `POST` | `/eth/v1/beacon/pool/proposer_slashings` | JSON | The operation pool's `ProposerSlashing`s; validate, pool and gossip one |
| `GET`, `POST` | `/eth/v2/beacon/pool/attester_slashings` | JSON | The pool's `AttesterSlashing`s (GET carries `Eth-Consensus-Version`, the fork of the wall clock's current epoch); validate, pool and gossip one, and add the validators it slashes to fork choice's equivocation set |
| `GET`, `POST` | `/eth/v1/beacon/pool/voluntary_exits` | JSON | The pool's `SignedVoluntaryExit`s; validate, pool and gossip one |
| `GET`, `POST` | `/eth/v1/beacon/pool/bls_to_execution_changes` | JSON | The pool's `SignedBLSToExecutionChange`s; POST takes an array |
| `POST` | `/eth/v1/beacon/pool/payload_attestations` | *(status only)* | Validate, pool and gossip `PayloadAttestationMessage`s (gloas; JSON or SSZ body) |
| `GET` | `/eth/v1/beacon/pool/payload_attestations` | JSON / SSZ | The pool's votes as aggregated `PayloadAttestation`s (gloas) |
| `POST` | `/eth/v1/validator/beacon_committee_subscriptions` | *(status only)* | Aggregators' entries join their committee's subnet, for at most the epochs duties are served for; every entry's validator counts as attached, for validator custody; an unknown validator is a `400` for the whole request |
| `GET` | `/eth/v2/validator/aggregate_attestation` | JSON or SSZ | The pooled votes for a data root and committee, aggregated |
| `POST` | `/eth/v1/validator/beacon_committee_selections` | *(status only)* | Distributed-validator middleware's endpoint: always `501` |
| `POST` | `/eth/v1/validator/sync_committee_selections` | *(status only)* | Distributed-validator middleware's endpoint: always `501` |
| `POST` | `/eth/v2/validator/aggregate_and_proofs` | *(status only)* | Validate and gossip `SignedAggregateAndProof`s (JSON or SSZ body) |
| `POST` | `/eth/v1/beacon/pool/sync_committees` | *(status only)* | Validate, pool and gossip `SyncCommitteeMessage`s |
| `GET` | `/eth/v1/validator/sync_committee_contribution` | JSON | The pooled messages for `(slot, subcommittee_index, beacon_block_root)`, aggregated |
| `POST` | `/eth/v1/validator/contribution_and_proofs` | *(status only)* | Validate, pool and gossip `SignedContributionAndProof`s |
| `POST` | `/eth/v1/validator/sync_committee_subscriptions` | *(status only)* | Join sync committee subnets until an epoch |
| `GET` | `/eth/v3/validator/blocks/{slot}` | SSZ or JSON | An unsigned fulu block built on the head, or, with `--builder`, the blinded block around a winning bid (`produceBlockV3`) |
| `POST` | `/eth/v4/validator/blocks/{slot}` | SSZ or JSON | An unsigned gloas block: self-built, with its envelope and blobs when asked, or on a builder's bid, pooled or requested (`produceBlockV4`) |
| `GET` | `/eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}` | SSZ or JSON | The unsigned envelope `produceBlockV4` built (gloas) |
| `POST` | `/eth/v2/beacon/blocks` | *(status only)* | Gossip and import a signed fulu or gloas block (`publishBlockV2`; JSON or SSZ body) |
| `POST` | `/eth/v2/beacon/blinded_blocks` | *(status only)* | Hand a signed fulu blinded block to the builder to reveal (`publishBlindedBlockV2`; JSON or SSZ body) |
| `POST` | `/eth/v1/beacon/execution_payload_envelopes` | *(status only)* | Gossip a signed envelope and its data columns (gloas; JSON or SSZ body) |
| `POST` | `/eth/v1/beacon/execution_payload_bids` | *(status only)* | Validate, pool and gossip a builder's `SignedExecutionPayloadBid` (gloas; JSON or SSZ body) |
| `POST` | `/eth/v1/validator/proposer_preferences` | *(status only)* | Validate, cache and gossip `SignedProposerPreferences` (gloas; JSON or SSZ body) |
| `POST` | `/eth/v1/validator/builder_preferences` | *(status only)* | Forward each entry's `BuilderPreferencesRequest` to the builder its `url` names (gloas; JSON or SSZ body; see [Builder preferences](#builder-preferences)) |
| `GET` | `/eth/v1/beacon/proposer_preferences` | JSON / SSZ | The signed preferences the node holds for proposal slots not yet past (from gossip and the POST above), narrowed by `?slot` and `?dependent_root` (each at most once, `slot` an unsigned decimal; else a `400`), versioned `gloas` |
| `POST` | `/eth/v1/beacon/states/{state_id}/builders` | JSON | The gloas builder registry, filtered by id and status |
| `GET` | `/eth/v1/beacon/states/{state_id}/ptc` | JSON / SSZ | The payload timeliness committee of `?slot` (default: the state's slot), from the state's `ptc_window`; a slot before gloas or outside the window, or one that is not an unsigned decimal named once, is a `400` |
| `GET` | `/eth/v1/beacon/states/{state_id}/builder_pending_payments` | JSON / SSZ | The gloas state's `builder_pending_payments`, versioned |
| `GET` | `/eth/v1/beacon/states/{state_id}/builder_pending_withdrawals` | JSON / SSZ | The gloas state's `builder_pending_withdrawals`, versioned |
| `POST` | `/eth/v1/validator/prepare_beacon_proposer` | *(status only)* | Record each known validator's fee recipient for block production (see below), and that it is attached, for validator custody |
| `POST` | `/eth/v1/validator/register_validator` | *(status only)* | Forwards builder registrations of active or pending validators to `--builder`, and sets their fee recipients |
| `GET` | `/eth/v1/events` | SSE | Live stream of chain events (see below) |

### Validator endpoints

These are what `ethlambda validator` needs to attest through this node. Every
answer is computed from the fork-choice head's post-state, read off the store
the chain actor writes, so no request waits on the actor.

- **Duties** are bounded by the wall clock, as the Beacon API defines it: any
  epoch up to one past the current one is served (or one past the head's, if
  the head is ahead of a lagging clock), so a validator client's next-epoch
  lookahead at an epoch boundary, while the head is still in the previous
  epoch, is answered. Proposer duties (v1 and v2) read fulu's
  `proposer_lookahead`, which covers the head's epoch and the next; attester
  duties read the head state as it is for its previous, current and next epoch.
  A later epoch is computed from a copy of the head advanced with
  `process_slots` to the first epoch that can derive it, taken from fork
  choice's `checkpoint_state` cache and run on a blocking thread. An epoch
  before the head's (attester: more than one before) or past the bound is a
  `400`.
  `dependent_root` follows each endpoint's own definition: the last block
  before the epoch for v1 proposer duties, and the last block before the
  previous epoch for v2 proposer duties and attester duties. v2's is the block
  fulu's lookahead depends on, so it changes only on reorgs that can change the
  duties. Proposer duties v2 is a `503` while syncing. Attester duties read
  the epoch's shuffling from the shared committee cache, and each requested
  validator from that shuffling's attester index (its committee and position,
  4 bytes per validator index, built on the epoch's first attester-duties
  request and evicted with the shuffling), so a request costs what it names
  rather than a walk over every committee; a validator named twice has one
  duty, and the duties are listed by slot, committee and position. An empty
  list of indices, or an index the head state's registry does not hold, is a
  `400`, here and for sync duties, liveness and PTC duties. An epoch in the
  path and every index in the body is an unsigned decimal: a sign (`+1`), a
  space or anything past `u64::MAX` is a `400`. Gloas
  epochs are served like fulu ones: gloas keeps fulu's `proposer_lookahead` and
  `upgrade_to_gloas` carries it over, so a fulu head already answers proposer
  duties (v1 and v2) for the first gloas epoch, and a gloas head answers from
  its own lookahead.
- **Sync duties** read the head state's `current_sync_committee` for an epoch in
  the head's own sync committee period and `next_sync_committee` for the one
  after. The upper bound is the wall clock's, as the Beacon API defines it: the
  period after the clock's current one. When the head lags a period boundary
  (its block is late or missing), the later period is read from a copy of the
  head advanced to the first epoch of the period before it, through fork
  choice's checkpoint-state cache on a blocking thread. A period past that
  bound or before the head's is a `400` (an earlier one would need a
  historical state; see `docs/spec_deviations.md`). A validator is matched by pubkey and
  gets every seat it holds, since the committee is drawn with replacement; one
  with no seat is left out. An unknown index is a `400`, and the endpoint is a
  `503` while the node is syncing. What a duty asks for is served by the four
  sync committee endpoints in [Sync committee](#sync-committee) below.
- **Liveness** is this node's own view, which the Beacon API allows. A
  validator is live in an epoch if the head state credits it for that epoch (a
  non-zero participation byte, so anything a block already included), **or**
  the node observed it act: an accepted gossip aggregate (its aggregator and
  every attester its signature verified) or subnet attestation, an imported
  block's proposer, or a submission through `pool/attestations` or
  `aggregate_and_proofs`. The observed half covers what no block has included
  yet, most of the current epoch; it keeps the newest three epochs recorded,
  as one bitset each. The window is the store clock's previous, current and
  next epoch (the next is always `false`); anything else, and an unknown
  index, is a `400`, and the endpoint is a `503` while the node is syncing.
  The epoch and indices are checked first; the registry reads then run on
  the blocking pool under the duty gate, and the observed record is read
  under one lock for every index asked.
- **`attestation_data`** follows phase0's `validator.md`: the head block, the
  epoch's boundary block as target, and as source the current justified
  checkpoint of the head state advanced to the slot's epoch (through fork
  choice's cached `checkpoint_state`, and only when the head is in an earlier
  epoch). A slot before the head, or past the wall clock, is a `400`. An
  optimistic head is a `503`: the Beacon API requires one whenever the
  answer's `beacon_block_root` has not been validated by the execution client,
  and the head is always that root here. So is every request on a node run
  without an execution client: nothing validates a payload there, and the
  blocks it imports are never marked optimistic, so the optimistic check
  alone would pass a block nobody checked. Some blocks still read optimistic
  on such a node, from records a run with an execution client left: a
  persisted `INVALID` verdict or one that cannot be read, or a pre-gloas
  block's `NOT_VALIDATED` one (a restart puts such a block in the unfinalized
  window back in the optimistic set). A query without a `slot`, or naming
  `slot` or `committee_index` twice, empty or as anything but an unsigned
  decimal (a sign, `%2B` included, or a space), is a `400` in the Beacon API's
  `{code, message}` shape. A node with no head block yet answers `503`. The
  answer is `{data}` as JSON, or the SSZ `AttestationData` on `Accept:
  application/octet-stream` with `Eth-Consensus-Version` naming the slot's
  fork; an `Accept` refusing both is a `406`, before any other check.
  Those checks need no state and run first. The answer is computed on a
  blocking thread, since a slot in an epoch the head has not reached advances
  the head state across the boundary, and every validator client asks for the
  same slot at once (the next epoch's first one included), so the computation
  is shared: requests for a head root and slot already being computed wait for
  that computation's answer and start nothing. At most 4 distinct pairs are
  computed at once; a request that would start a fifth is a `503` at once.
  A computation keeps its place among the four until it ends, even when every
  request for it has given up, and nothing is kept once it ends.
  `committee_index` is optional and ignored: from electra on every committee of
  a slot attests to the same data. `data.index` is `0` before gloas. At a gloas
  slot it is the payload-present flag: `0` when the head block is from the
  requested slot itself (its payload cannot be revealed yet), otherwise `1`
  exactly when fork choice holds the head block's payload as FULL
  (`Store::payload_status_of_head`, or one fresh `get_head_node` walk when none
  is recorded for this head). A pre-gloas head counts as FULL (see
  [Spec Deviations](./spec_deviations.md#a-pre-gloas-head-counts-as-full-in-attestation_dataindex)).
- **`states/{state_id}/validators/{validator_id}`** is one entry of the list
  endpoint, in the same shape and with the same `state_id` handling,
  `execution_optimistic` and `finalized`. The id is an index or a `0x` pubkey;
  one naming no validator is a `404` (the list form omits it), a malformed one
  a `400`. Lighthouse's validator client resolves each key to its index this
  way, and stays inactive without it.
- **`pool/attestations`** checks each attestation with the very functions the
  `beacon_attestation_{subnet_id}` gossip rule runs (clock window,
  `data.index`, target epoch; then, against the **voted block's own state**,
  the signature before any committee is derived, the committee and subnet,
  the target as the voted block's checkpoint block, and the finalized
  checkpoint as its ancestor), on the blocking pool under the job gate, then
  gossips it on its subnet through fanout, without subscribing. A rejected
  attestation comes back in an `IndexedErrorMessage` with its position; the
  valid ones in the same batch are still published. Gossip's first vote per
  validator and target epoch holds across requests (see Submissions). Each
  attestation that went out also goes into the node's **attestation pool**,
  since gossip never delivers a node its own messages. `Eth-Consensus-Version` must
  name electra, fulu or gloas here and on `aggregate_and_proofs`, and must match
  the fork of each item's slot: a `gloas` header on a pre-gloas slot, or an older
  one on a gloas slot, fails that item (not the batch) with
  `Eth-Consensus-Version does not match the attestation slot's fork`. At a
  gloas slot `data.index` may be `0` or `1`, checked with gloas's payload-status
  gossip rule (a vote in the voted block's own slot must be `0`; `1` needs the
  node to have verified the payload, otherwise the item fails). A gloas
  `SingleAttestation` is electra's own container.
- **`beacon_committee_subscriptions`**: each aggregator's entry makes the node
  join its committee's attestation subnet until the end of that slot, so the
  committee's votes from other validators reach the pool too: every
  attestation this node relays has passed the `beacon_attestation_{subnet_id}`
  checks first, and the ones accepted on a joined subnet are pooled. Joined
  subnets are left once their slot has passed, and never appear in `attnets`.
  A duty on a subnet the node backbones pools its votes the same way, without
  joining or leaving the topic, which is the node's for good.
  Every entry's validator, aggregator or not, is also recorded as attached to
  this node, as `prepare_beacon_proposer`'s are: the p2p layer sizes its
  custody by the attached validators' effective balance once an epoch, and
  forgets a validator not named again for two epochs (see
  [Validator custody](./beacon_wire.md#validator-custody)). An index the head
  state's registry does not hold is a `400` for the whole request, judged
  before anything is recorded or joined: unlike `prepare_beacon_proposer`'s,
  the endpoint's specification has no rule accepting an unknown validator, and
  an aggregator's entry for one would otherwise join a subnet for a duty no
  validator has.

  How long a subscription holds is bounded: the subnet is the one the entry's
  own slot names, but the node stays on it until at most the last slot of the
  latest epoch it serves duties for (one past the wall clock's, or the head's),
  so a request naming a slot far ahead cannot pin a subnet for longer than a
  duty could need; an entry whose slot has already passed joins nothing. Every
  entry must name a committee that can exist (`committees_at_slot` between 1
  and `MAX_COMMITTEES_PER_SLOT`, `committee_index` below it), or the whole
  request is a `400` and nothing is joined or recorded.
- **`aggregate_attestation`** answers from the pool: every vote held for the
  data root and committee, as electra's `Attestation` with the BLS aggregate of
  their signatures; at a gloas slot the answer is `{version: "gloas", data}`
  with gloas's `Attestation` (the same JSON shape). `Accept:
  application/octet-stream` answers the bare SSZ container instead (gloas's at
  a gloas slot, electra's before); both encodings carry
  `Eth-Consensus-Version`. `Accept` is negotiated by weight and by the most
  specific range naming each type (`application/json;q=0, application/*`
  serves SSZ), and one refusing both encodings, or naming neither, is a
  `406`. A missing or malformed query parameter is a `400` in the Beacon
  API's shape. `404` when nothing is held, and `503` when the
  block the votes name is optimistic, whether or not it is the head, or when
  no execution client is configured. The work runs under the duty gate (see
  [admission](#admission-and-bounds)), a `503` when that is full; the pool's lock is held
  only to copy the bucket's votes out, and the BLS aggregation runs after it
  is released, as block production's does for every bucket, so gossip
  inserts never wait on either.
- **`aggregate_and_proofs`** checks each aggregate with the same
  `beacon_aggregate_and_proof` gossip conditions this node applies to its
  peers' aggregates (`gossip::aggregate`), signatures included, against a
  fresh seen-cache (a node never receives its own messages, so P2P's says
  nothing about them). What passes is gossiped on the topic, goes into the
  pool, and is handed to the chain actor, which applies it to fork choice and
  announces it on `/eth/v1/events`'s `attestation`. Gossip's first aggregate
  per aggregator and target epoch holds across requests (see Submissions): the
  identical aggregate again is a success that publishes nothing, a different
  one is refused. The `Eth-Consensus-Version`
  header picks the decoder: `gloas` takes gloas's `SignedAggregateAndProof`,
  the others electra's.
- **Request body encodings.** `pool/attestations`, `pool/payload_attestations`
  and `aggregate_and_proofs` take either JSON (`application/json`, also the
  reading of a request with no `Content-Type`) or the SSZ `List[...]` of the
  same items (`application/octet-stream`): the offset-table encoding every
  variable-size list uses, which is what prysm sends for aggregates and payload
  votes, with a JSON retry only on a `415`, and what nimbus can send for
  attestations. Any other content type is a `415`, and a body that does not
  decode in the type's encoding a `400`. `POST beacon/blocks` and
  `POST beacon/execution_payload_envelopes` choose the same way (below); the
  other validator-client submissions are JSON.
- **The attestation pool** holds, the best-covered per data root and
  committee: votes from `pool/attestations` and the aggregator subnets,
  aggregates from `aggregate_and_proofs`, and every electra gossip aggregate
  P2P accepts (gloas aggregates included, in gloas's container), once all three
  of its signatures have verified. Gossip aggregates are pooled on arrival, so a slot's aggregates are there when the
  next slot's block is asked for. Entries more than an epoch old are dropped
  once a slot.
- **`prepare_beacon_proposer`** skips, without an error (the Beacon API
  forbids one for an unknown validator), every index the head state's
  registry does not hold, so the map stays bounded by the registry; a
  validator client repeats the call, so a validator whose deposit is processed
  later is recorded then. It records each other validator's fee recipient, in
  memory, so a restart forgets it and the node builds its own payloads for
  `beacon --fallback-fee-recipient` (the zero address without it) until the
  next call. ethlambda's validator client repeats the call every slot, as
  Lighthouse's does. The fallback pays any proposer no validator client named
  a recipient for, but does not register it: the `payload_attributes` event
  still follows `prepare_beacon_proposer`.
- **`register_validator`** takes a JSON array or an SSZ list of signed
  builder registrations. Registrations of validators the head state does not
  hold, or holds as exited, are dropped and counted
  (`lean_beacon_builder_registrations_total`), not refused. Exit is judged at
  the later of the head's epoch and the wall clock's, so a lagging head cannot
  let an exited validator through. The beacon-APIs say
  they must not reach the builder, not that the request fails. Each kept
  registration also sets its validator's fee recipient, so a block built
  locally still pays the registered address. As in Lighthouse, that happens
  before the builder is asked: it holds whatever the builder answers, and with
  no `--builder` at all. Signatures are not checked here (Lighthouse does not
  check them either); the builder does. A validator registered more than once
  in one request keeps only its newest registration by `timestamp` (the later
  one on a tie, as builders order them), counted as `duplicate`. The kept ones
  go to `--builder` in one call, skipped when none are left. A builder's 400
  is passed through and any other failure is a 500; with no `--builder` the
  answer is 500, an empty list included, which is answered without reading
  the head state. Only once the builder accepts them are they remembered for
  block production (the proposer asks the builder for a bid, against the
  registered gas limit): the builder verifies their signatures and this node
  does not, so a registration it refuses must not steer this node's bids.
  Future improvement: every other call walks the whole
  registry once, with nothing bounding how many walks run at once; a
  pubkey-to-index map beside the head state would make it a lookup per
  registration.
- **`blocks/{slot}`** advances the head state to the slot and asks the node's
  own execution client to build on the head (`forkchoiceUpdatedV3` with
  payload attributes, then `getPayloadV5`), with the proposer's fee recipient.
  The body packs the pool's best aggregates (committees voting alike merged
  into one EIP-7549 attestation, up to `MAX_ATTESTATIONS_ELECTRA`). A candidate
  is packed only if its target root is the advanced state's own block root for
  that epoch and its aggregate signature verifies against that state, so an
  aggregate made on another branch cannot fail the whole block. The body also
  votes the state's own `eth1_data`, and carries the operation pool's
  slashings, exits and BLS changes, packed by `pack_operations` (each kept only
  if its `process_*` succeeds on a scratch copy of the state with everything
  packed before it applied, up to the preset's maximums), and the sync
  aggregate described under [Sync committee](#sync-committee) (empty when
  nothing verifiable is pooled). The payload bundle's KZG commitments go in the body. The state
  root comes from running the block through `process_block`. The answer is
  fulu `BlockContents`: the block, the bundle's cell proofs and its blobs, with
  `Eth-Execution-Payload-Blinded: false`. It is a
  **`503`** while the node is syncing (checked before the head is read, as
  for the duties endpoints), without a configured execution client, or when
  the bundle is malformed (its commitments, proofs and blobs disagree in
  count). The head state is advanced to the slot on a blocking thread. A slot the
  schedule does not place at fulu (gloas included) is a `400`, checked before
  the execution client; `produceBlockV3` is the fulu endpoint, and a gloas slot
  goes to `produceBlockV4`. So is a slot that has not started yet: one starting
  more than `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (500 ms) after this node's clock,
  gossip's `is_future_slot`, is refused before any state is advanced to it.
  Every block endpoint here applies the same bound, since advancing to a
  far-future slot would run every epoch transition up to it. A validator client
  asks once its slot has started, and a block further ahead would be ignored on
  gossip anyway. A head whose execution payload is not `VALID` yet is a `503`,
  before a payload or a bid is asked for, as `produceBlockV4` answers it: an
  optimistic node must not propose.

  **The builder path** (`beacon/builder_flow/`: bid checks, circuit breaker,
  boost-factor choice; registrations are forwarded by `beacon/registrations.rs`
  through the client in `beacon/builder_client/`) is taken only when `--builder` is set, the proposer
  registered through this node (`register_validator`, remembered for two
  epochs after it was last sent), and the circuit breaker is quiet: it keeps
  the builder out while the node is syncing, the head is optimistic, finality
  is too far behind, or too many slots were skipped (the `--builder-fallback-*`
  flags set the thresholds). The builder's `getHeader` is then asked
  concurrently with the local build, bounded by its own timeout, and an error
  or a timeout means no bid. Once a bid has passed its checks, the local build
  has until two seconds after the two were asked for (`LOCAL_BUILD_DEADLINE`,
  a sixth of a 12 s slot, well past what a healthy execution client takes):
  an execution client still silent then is given up on with a warning, and
  the bid is served as for any failed local build. Without a valid bid the
  local build is waited for as it is without a builder. A bid is checked
  before it competes: the head's execution block as its parent, the
  proposal's `prev_randao`
  and timestamp, the parent's block number plus one, the withdrawals root,
  the blob commitment and blob gas bounds, a gas limit within one step of the parent's toward the registered target,
  and its signature, verified against the key the bid itself names. That
  catches a corrupted bid and an honest endpoint's mistakes, not the endpoint
  or a man in the middle on a plain-HTTP `--builder` signing a changed bid
  again under a key of its own: the endpoint is trusted, as in every client
  (Lighthouse, Teku, Prysm and Nimbus verify against the bid's own key too,
  and Lodestar does not verify it). Its fee recipient is not checked, since builders
  name themselves there and pay the proposer with a transaction this node never
  sees before signing; the relay checks that payment (see
  `spec_deviations.md`). A bid that passes goes through `assemble_blinded_block`
  with the packed attestations, operations and sync aggregate, so the blinded
  block's state root comes from running the block through `process_block`.
  `builder_boost_factor` (percent, default 100) then weighs the two: the local
  payload wins iff its value is at least `factor * bid / 100`, multiplied
  first and rounded down once (the spec's text rounds the bid first; see
  `spec_deviations.md`), so a tie and a
  factor of 0 keep it and `u64::MAX` takes the bid; the execution client's
  `shouldOverrideBuilder` keeps the local payload whatever the bid pays. If one
  side fails the other is served, even under the override: a local block that
  fails to build then gives way to the builder's, with a warning, since a
  block beats a missed slot. A bid that pays nothing is not refused, but
  it never beats a local payload, whatever the factor: it is served only when
  the local payload or its block fails. A blinded answer is the blinded block as SSZ
  or JSON, with `Eth-Execution-Payload-Blinded: true` and
  `Eth-Execution-Payload-Value` set to the bid's value in wei.
- **Graffiti** is the validator client's, with both clients' codes and
  commits appended as far as they fit: `hello RH1a2bLA3c4d` for reth at
  `1a2b…` under ethlambda at `3c4d…`. The execution client's half comes from
  `engine_getClientVersionV1`, asked alongside the payload build and given up
  on after `EL_VERSION_TIMEOUT`, and is left out when it cannot be had
  (`hello LA3c4d`). A request without `graffiti` is read as an empty one, so
  its block carries the suffix alone (`RH1a2bLA3c4d`). The
  suffix shrinks rather than cutting the validator's text short, in
  Lighthouse's tiers, and is appended to every block unless the node runs with
  `--disable-graffiti-client-versions`, which leaves the graffiti as sent and
  does not ask the execution client for its version; the `graffiti_policy` parameter Lighthouse's validator client sends is not read.
  `LA` is ethlambda's own code: `identification.md` reserves none for it and
  lets an unlisted client pick any two letters no listed client uses.
- **`POST beacon/blocks`** takes JSON or SSZ, by `Content-Type` as above, and
  the `Eth-Consensus-Version` header (`fulu` or `gloas`, else `400`; any other
  content type is a `415`). The JSON is the specification's: lodestar's and
  nimbus's validator clients post it, teku's falls back to it, and lighthouse
  and prysm post SSZ. Both reach the same checks after decoding. Fulu: a
  `SignedBlockContents`. A slot the schedule does not place at fulu, one that
  has not started yet (see `produceBlockV3`), or one at or below the finalized
  checkpoint's first slot is a `400`, and so is a parent at or below that slot
  that is not the finalized block itself, since the finalized checkpoint
  cannot be its ancestor (gossip's IGNORE and REJECT rules for the two). All
  are checked before any state is advanced, and so before the signature: they
  bound how far an unauthenticated request can make this node advance an old
  parent's state. The block is then checked against its
  **parent's** state advanced to its slot: an unknown parent, a slot not after
  the parent's, the wrong proposer or a bad proposer signature is a `400`. Then
  every blob's cells are computed and all cell proofs batch-verified on a
  blocking thread (`400` on any failure, nothing gossiped); the time that takes
  is `lean_beacon_publish_data_columns_seconds`. Then the block is gossiped on
  `beacon_block`, then, if it carries blobs, all 128 data column sidecars, each
  on `data_column_sidecar_{compute_subnet_for_data_column_sidecar(index)}`, and
  last the chain actor gets this node's custody columns, then the block, to
  import. Gloas: a bare `gloas::SignedBeaconBlock` (a gloas block carries no
  payload or blobs, so no sidecars go with it; they follow in the envelope). The
  slot must be scheduled at gloas, have started and be after the finalized
  slot, the parent must be held and pass the same finality check, the slot must be
  after the parent's, and the proposer and signature are checked against the
  parent's state advanced to the slot (all `400` otherwise), before the block is
  gossiped and handed to the chain actor. A gloas block sent with
  `Eth-Builder-Url` then also goes to that builder
  ([Requesting bids](#requesting-bids-from-builders)). This node publishes one block per
  slot: a block for a slot whose root differs from one published (or being
  published) through this endpoint or `blinded_blocks` is a `400`, since a
  validator that signed two would be slashed. The same block again is a retry
  and passes. A block refused before it goes out (an equivocation) or whose
  publish the network actor did not take leaves the slot free. A slot
  below the finalized one is refused too, since claims there are forgotten.
  `?broadcast_validation` (`gossip`, the default, `consensus` or
  `consensus_and_equivocation`; anything else is a `400`) adds checks before
  anything is broadcast: at `consensus` the block also goes through the whole
  state transition on its parent's state advanced to its slot (every signature
  and field, and the post-state root; the payload's transactions are the
  execution client's and are taken as valid), and at
  `consensus_and_equivocation` a block whose proposer has another block for
  the slot in this node's store is refused, checked immediately before the
  broadcast. A failure at the requested level is a `400`, and nothing goes
  out. The equivocation check also reads the blocks parked before import (a
  bounded index restored on restart); when that index dropped a key at or
  above the slot, or could not read one, and no competitor turned up
  anywhere, the answer is a `503` rather than a pass, until finality passes
  the slots it lost (until a restart, when the index could not be read at
  startup at all). `blinded_blocks` and the execution payload envelope
  publish answer the same `503` at `consensus_and_equivocation`. The answer is `200` once this node has imported the block too (its
  post-state is stored), and `202` when the block was broadcast but not
  imported within two seconds, which a validator client reads as "broadcast,
  check the node's execution layer".
- **`POST beacon/blinded_blocks`** takes a fulu `SignedBlindedBeaconBlock` as
  JSON or SSZ, by `Content-Type` as above, with `Eth-Consensus-Version: fulu`.
  It is checked as a fulu `beacon/blocks` is, before anything leaves this node:
  the slot is scheduled at fulu, has started and is after the finalized slot,
  the parent is held, passes the finality check and is before the block, the
  proposer is the one the parent's state names for the slot, and the proposer's
  signature verifies (a blinded block has its full block's root, so the check
  is the same). Then the slot is claimed, shared with `beacon/blocks`, and the
  block goes to the builder (`submitBlindedBlockV2`) on its own task, so a
  validator client that hangs up cannot cancel the reveal. The builder
  publishes the full block and its data columns; it returns over gossip and
  imports like any block, and nothing is gossiped here. The body limit is
  the one `beacon/blocks` has (`413` over it). The builder's answer is logged
  from the submission task, an error when it did not take a signed block.
  Once the builder took it (its 202), the answer is `200` when this node has
  imported the block within two seconds (the builder publishes it and gossip
  brings it back), and `202` when it has not yet, as `beacon/blocks` answers;
  a builder `400` stays `400`, and anything else
  is a `500`. Only 202 is success, as builder-specs defines `submitBlindedBlockV2`;
  a builder answering another 2xx (200 is what V1 answered) gets a `500` too,
  with an error log of its own saying the builder may have published the block
  anyway, so an operator can tell it from a refusal. There is no local fallback, since a second block would be an
  equivocation. With no `--builder` the answer is `500`. `?broadcast_validation`
  adds to the checks above, which always run, before the block goes to the
  builder: at `consensus` the block goes through the state transition with
  every body field as it was signed (`check_blinded_block`: its `eth1_data`
  vote and deposits, every operation and signature, the sync aggregate, the
  commitments and requests), only the payload being a stand-in built from the
  builder's header, and the post-state root must be the block's; at
  `consensus_and_equivocation` a block whose proposer has another block for the
  slot in this node's store is refused just before the hand-off. A failure is a
  `400`, and the builder never sees the block.
- **The operation pool** holds, beside the attestation pool and in memory in
  the same `Store` (`Store::operation_pool`): proposer slashings (one per
  proposer), attester slashings (one per `hash_tree_root`), voluntary exits and
  BLS changes (one per validator), first one wins. Entries come from the four
  `pool/*` POST routes and from gossip P2P accepts, so each has passed the
  topic's gossip rules; the pool never checks a signature. Entries the head
  state has made pointless are pruned.
- **`pool/proposer_slashings`, `pool/attester_slashings`, `pool/voluntary_exits`
  and `pool/bls_to_execution_changes`**: `GET` lists the pool. `POST` runs the
  specification's `validate_*_gossip` rule for the topic against the head's
  post-state as it is (consensus-specs v1.7.3; no `process_*` and no
  state advance, and an attester slashing's range and slashability checks run
  before its BLS checks), pools the operation and gossips it on the topic. The
  rules apply under an electra, fulu or gloas head. An attester slashing's JSON
  and SSZ bytes are the same from electra on (gloas's progressive
  `IndexedAttestation` changes only its root). A
  rejected operation is a `400`. `bls_to_execution_changes` takes an array: on
  partial failure the response is a `400` listing the failures by index, and
  the valid entries are still pooled and published.
- **EIP-8560** (temporarily disable attester slashings; on unless the node runs
  with `--disable-eip-8560`, see
  [spec_deviations.md](./spec_deviations.md#eip-8560-attester-slashings-disabled))
  changes four routes from `ATTESTER_SLASHINGS_DISABLED_EPOCH` on:
  - `POST pool/attester_slashings`, from the moment gossip ignores one (500 ms
    before that epoch on the wall clock), answers `400` with `attester slashing
    refused: ignore: attester_slashings_disabled` before anything else: an attester
    slashing already pooled is refused too, rather than answered `200`, and nothing is
    pooled, gossiped, emitted or given to fork choice. `GET` still lists what
    the pool held before it.
  - Block production (`produceBlockV3` and `V4`) packs no attester slashing
    into a block whose slot is at or past that epoch, whatever the pool holds.
  - `POST beacon/blocks` and `POST beacon/blinded_blocks` refuse a block at or
    past it that carries an attester slashing at every `broadcast_validation`
    level, with `400` (`the block fails gossip validation: reject:
    attester_slashings_disabled`), and send nothing, to peers or to the
    builder.

### Gloas block production

A gloas proposer signs two things on their own, the block and the envelope that
reveals its payload, and this node serves both halves for a block it builds
itself (`beacon/gloas_proposal.rs`: `produceBlockV4` and the envelope
endpoints). It may instead build on a builder's bid: one it holds in the shared
builder market (see [Builder market](#builder-market)), or one it requests from
the builders the validator client names (see
[Requesting bids](#requesting-bids-from-builders)). Then the builder, not this
node, reveals the payload.

**`POST /eth/v4/validator/blocks/{slot}`** (`produceBlockV4`):

| | |
|---|---|
| Query | `randao_reveal` (required), `include_payload` (required, `true` or `false`), `graffiti` (optional, 32-byte hex), `skip_randao_verification` (optional, a flag without a value: `randao_reveal` must then be the point at infinity, and is not verified; a value, or a real reveal with the flag, is a `400`) |
| Request headers | `Eth-Consensus-Version` is optional, but when present must be `gloas`: another fork, or a value naming none, is a `400`. `Content-Type` is `application/json` (also the reading of none) or `application/octet-stream`, in any letter case; anything else is a `415`. `Accept: application/octet-stream` for SSZ, JSON otherwise |
| Body | A `BuilderConfig`, JSON or SSZ: `min_bid` and `builder_boost_factor` (govern the bids seen over p2p) and `builders` (up to 64 entries, each asked for a bid with its `SignedBuilderRequestAuth`; its own terms govern that bid, see below). Integers are quoted strings, as everywhere in the Beacon API. A missing or undecodable one is a `400` |
| `200` SSZ | Self-built with `include_payload=true`: `BlockContents` (`block`, `execution_payload_envelope`, `kzg_proofs`, `blobs`). Otherwise, and for every bid-won block, the bare `gloas::BeaconBlock` |
| `200` JSON | `{version: "gloas", consensus_block_value, execution_payload_value, execution_payload_included, data}`, where `data` is the same container as the SSZ body |
| Response headers | `Eth-Consensus-Version: gloas`, `Eth-Execution-Payload-Included` (`true` or `false`; always `false` for a bid-won block), `Eth-Execution-Payload-Value` (wei, decimal; a winning bid's total, as counted below, times `10^9`), `Eth-Consensus-Block-Value` (always `0`: the comparison is of execution payload values only). `Eth-Builder-Url` when the winning bid was requested from a builder: that entry's `url` as it was sent. Absent for a self-built block and for a p2p bid |
| `400` | A slot the schedule does not place at gloas or that has not started yet (more than 500 ms ahead of this node's clock, as for `produceBlockV3`), a missing or malformed query, a wrong `Eth-Consensus-Version`, a bad body, a slot not after the head block, or a `randao_reveal` that does not verify against the slot's proposer. The slot check precedes the execution-client check, so it is a `400` on any node |
| `503` | The node is syncing (checked before the head is read), it has no execution client, whatever bids it holds (nothing has validated the chain it would propose on), the execution client did not start or return a build (and no bid took its place), the node is building on a FULL parent whose envelope it does not hold, or the winning bid failed to build and there is no local payload to fall back on |

The node advances the head state to the slot, and decides which parent payload
to build on with `should_build_on_full` over the payload status fork choice
recorded for the head. It then asks its execution client to build
(`forkchoiceUpdatedV4` with `PayloadAttributesV4`, then `getPayloadV6`). The
fee recipient and gas target of that build come from the proposer's signed
`ProposerPreferences` for the slot when the market holds them under the slot's
dependent root, else from `prepare_beacon_proposer` (fee recipient, or the zero
address with a warning) and the parent bid's gas limit. The body packs the
attestation pool's best aggregates, the payload attestation pool's votes for
the parent block, the operation pool's slashings, exits and credential changes
(through `pack_operations`, run with gloas's own slashing rules) and the sync
committee's aggregate over the parent (an operation that does not verify
against the advanced state is dropped, since one bad operation fails the
block). The slashings, exits and credential changes are checked against that
state with the parent payload's execution requests applied, which a gloas
block runs before its operations: a parent's withdrawal or consolidation
request can already have exited a validator whose exit is pooled. A block
built on a builder's bid packs the same body. The state root comes
from running the block through `process_block`. The bid is a zero-value
self-build bid read off the built payload. What was built is cached by `(slot,
block root)`, for the current and previous slot only.

**Choosing between the local payload and a bid.** The bids considered are the
market's for `(slot, head root, parent payload hash)` and the ones the request's
builders answered with, each with this build's parent payload and
`prev_randao`, within the epoch's blob limit, packable into a block on the advanced state, paying the
proposer's fee recipient, and at a gas limit compatible with the proposer's
target (`is_gas_limit_target_compatible` from the parent payload's gas limit;
consensus-specs #5916). Both values are the ones the local build uses: the
preferences' when held, else the `prepare_beacon_proposer` (or
`--fallback-fee-recipient`) recipient and the parent bid's gas limit. The
parent payload's gas limit is the chain's: the advanced state's latest bid when
the build extends that bid's own payload, else the block on the head's chain
whose verified envelope (before gloas, whose own payload) has the parent
payload's hash. The walk down the head's chain passes at most 64 blocks (two
epochs of blocks that skipped their payload). Only when the chain does not hold
the payload (below a checkpoint anchor, an anchor block whose envelope is not
stored, or a payload the execution client found invalid) is the one the builder
market recorded from that payload's envelope used. A walk that reaches its
bound, or that the store fails to read a block or envelope for, leaves the gas
limit unknown: the payload may still be on the chain, so the market's entry is
not used either. No external bid is taken then, and the local build goes ahead
(a read error is logged as a warning). No bid is considered when no
recipient is known for the proposer, or when the node does not know the parent
payload's gas limit.

A requested bid must also be signed by its builder (gossip has checked a pooled
one's signature) and, when its entry lists `builder_pubkeys`, by one of those.
A requested bid that breaks a rule is logged at `warn!` and counted in
`lean_beacon_builder_bid_rejections_total`; it is never pooled or gossiped.

Each bid competes under its own terms: its entry's `min_bid`,
`builder_boost_factor` and `max_execution_payment` when it was requested, the
config's top-level `min_bid` and `builder_boost_factor` when it was seen over
p2p. Its total is `value + min(execution_payment, max_execution_payment)`,
saturating at `2^64 - 1` (gossip takes no bid with an `execution_payment`). A bid
whose total is below its `min_bid` is out. The best of the rest has the highest
`builder_boost_factor * total`, then the highest total, then comes first:
requested bids in the order of their entries, then pooled ones. It wins iff
`builder_boost_factor * total > floor(local_value_wei / 10^7)` (the
specification's weighting of the local value by 100, in integers), and the local
payload wins a tie, so a factor of `0` prefers it and `2^64 - 1` prefers the bid.
An engine that sets `shouldOverrideBuilder` keeps the local payload. Without a
local payload (the build failed) the best bid is taken whatever its
weight. A bid-won block caches nothing, so the envelope `GET` below answers
`404` for it, and `POST /eth/v1/beacon/execution_payload_envelopes` refuses a
proposer-signed (self-build) envelope for it because the builder index differs
from the bid's. The builder's own envelope goes through that endpoint as for any
block.

#### Requesting bids from builders

`produceBlockV4` asks every usable entry of `builders` for a bid
(`beacon/gloas_builder.rs`), all at once and beside the local build:
builder-specs' `getExecutionPayloadBid`, `POST
{url}/eth/v1/builder/execution_payload_bid/{slot}/{parent_hash}/{parent_root}/{proposer_pubkey}`,
with the entry's `auth` as the body, exactly as received, and
`Eth-Consensus-Version: gloas`, `Date-Milliseconds` and `X-Timeout-Ms`. The bid
is read as SSZ or JSON. No `--builder` is needed: that one is asked before gloas
only.

An entry is left out when its `auth` is empty or for another slot, or when an
earlier entry has the same `url` and auth data. None is asked when no bid could
be used (the proposer's fee recipient or the parent payload's gas limit is
unknown), when it is too late in the slot (below), or when the circuit breaker
trips (counted in `lean_beacon_builder_fallback_total`).

**The circuit breaker** (`beacon/builder_flow/breaker.rs`, `check_gloas`) counts
*withheld payloads*, not empty slots: from gloas a builder that fails leaves a
block without its payload. A payload counts as withheld when the state still
holds its builder's payment (`builder_pending_payments`) and the block's votes
reached the builder payment quorum, so the builder owed it. A self-build, a block
few attested to and one whose proposer was slashed never count, nor does a bid
that pays only off chain, which the state does not record. The head block's
payload is not judged until a later block has counted the votes for it. The
breaker trips on more than `--builder-fallback-skips` withheld payloads in a row,
more than `--builder-fallback-skips-per-epoch` in the epoch's worth of slots
before the proposal, or a finalized checkpoint more than
`--builder-fallback-epochs-since-finalization` epochs back.

Besides, **each builder that withheld a payload** since the start of the previous
epoch is not trusted, until that is no longer so: one to two epochs. All of this
is read off the head state, so it survives a restart and follows a reorg.

A bid that is not trusted, requested or pooled, because the breaker tripped or
because of who made it, is built on only when there is neither a local payload
nor a trusted bid: a block whose payload may be withheld beats no block.

A builder that refuses, fails, answers `204` (no bid) or does not answer in time
costs the block nothing but its bid. A builder is given `--builder-bid-timeout`
(500 ms by default, builder-specs' `BUILDER_PROPOSAL_DELAY_TOLERANCE`) in
`X-Timeout-Ms`, and its answer is waited for 150 ms longer, so one that uses all
its time is still heard. Resolving the builder's host name, when it is not known
already, gets `--builder-bid-timeout` of its own. The wait ends sooner in two
cases:

- 1667 basis points into the slot (2 s of 12), whatever the flag says. A builder
  asked with less time left than the flag gives is told the shorter time, and none
  is asked when there is none left.
- As soon as the local payload is in, when the execution client asks for it to be
  used over any bid (`shouldOverrideBuilder`).

**Warm connections.** Bid requests, warm-ups and signed blocks share one HTTP
client per builder (at most 256), which keeps one idle connection for 30 s and is
rebuilt, its host name resolved and checked again, after 60 s. Two seconds before
a slot (half a slot, if shorter) the node sends `GET
{url}/eth/v1/builder/status` to each builder that accepted
[builder preferences](#builder-preferences) for it, so the bid request finds the
connection open (`beacon/builder_warmup.rs`). The answer is ignored. A validator
client that sends no builder preferences gets no warm-up, and its bid requests
connect at the slot.

The URLs come from the request, so they are held to
the same egress policy as [builder preferences](#builder-preferences)
(`--allow-private-builder-urls` included), an answer may hold at most 512 KiB,
and at most 256 bid requests are in flight across every production; an entry past
that gives no bid. Neither URLs nor auth data are logged: an entry is named by
its position.

**Handing the block back.** A validator client returns `Eth-Builder-Url` with the
signed block to `POST /eth/v2/beacon/blocks` (`ethlambda validator` does, to
whichever node publishes the block). Once the block has passed every check of
that endpoint and gone out to the network, this node also posts it as JSON to
that builder's `/eth/v1/builder/beacon_blocks` (`submitSignedBeaconBlock`), so the
builder need not wait for gossip to reveal the payload. This runs in the
background within 5 s, at most 16 at once, under the same egress policy. It is
best effort: a URL that cannot be used, or a builder that does not answer `202`,
is logged at `warn!` and never changes the endpoint's answer, and the signed
block is never replaced with a local one. The header is ignored on a self-built
block and before gloas.

**`GET /eth/v1/validator/execution_payload_envelopes/{slot}/{beacon_block_root}`**
serves the cached unsigned envelope, for a client that asked for the block with
`include_payload=false`: `{version: "gloas", data}` as JSON, or the SSZ
`ExecutionPayloadEnvelope` on `Accept: application/octet-stream`, with
`Eth-Consensus-Version: gloas`. `404` when nothing is cached for the pair
(unknown, or older than the previous slot); `400` for an unparseable slot or
root. The cache holds the productions of two slots, the highest one asked for
and the one before it, at most 16 of them and 128 MiB of envelopes, blobs and
proofs, since a caller can ask for any number of productions within a slot.
Cache pressure never fails `produceBlockV4`: a production the cache cannot
hold is still answered `200`, with a warning logged, and is only not cached,
so its envelope must be published with its blobs (`include_payload=true`,
then `Eth-Blob-Data-Included: true`). That is a production for a slot older
than the two live ones, one larger than 128 MiB on its own, and one made with
`skip_randao_verification` that finds no room. Productions made with
`skip_randao_verification`, which anyone can ask for, evict each other oldest
first and never evict or downgrade one whose `randao_reveal` was verified;
they are evicted first to make room for a verified one. A verified production
that still finds no room evicts the oldest verified ones (earlier slot first,
then the order they were made in), so it is always cached. A reveal only
names a proposer and an epoch, and anyone can read it off the proposer's
first gossiped block of the epoch, so replaying it can still rotate a held
verified production out of the cache; it can never make `produceBlockV4`
fail. An envelope is read from the cache shared, not copied.

**`POST /eth/v1/beacon/execution_payload_envelopes`** takes the signed envelope,
as JSON or SSZ by `Content-Type` (any other is a `415`; teku's validator client
posts JSON, nimbus posts the bare envelope as JSON and the contents as SSZ,
lighthouse posts SSZ, prysm posts SSZ and retries as JSON on a `415`), with
`Eth-Consensus-Version: gloas` and `Eth-Blob-Data-Included` (both required, else
`400`):

- `true`: the body is `SignedExecutionPayloadEnvelopeContents` (the signed
  envelope, `kzg_proofs`, `blobs`).
- `false`: the body is the bare signed envelope, and the blobs and proofs come
  from the production cache. `400` when none is cached and the block's bid
  commits to blobs.

The envelope's block is waited for, polling every 50 ms for up to 4 seconds,
since a validator client publishes the envelope right after the block returns,
which is before the chain actor has imported it; a block still unknown after
that is a `400` (`unknown block`), as is one an `INVALID` verdict took out of fork
choice. The 4 seconds bound the wait for the block
to appear. Loading a block found stored (its decode and its post-state) is
bounded by its own deadline, the wait's or 2 seconds after the look that found
it, whichever is later: it queues for a publish permit no later than that, and
a gate still full then, or a load still running then, is a `503`. So a block
found by the wait's last look still loads, and the whole wait ends within 6
seconds. The envelope must fulfill the block's bid (builder index, gas limit
and block hash), its payload must hash to that block hash
(`compute_execution_block_hash` over the payload, the envelope's
`parent_beacon_block_root` and its execution requests, gossip's own rule), the
blobs must match the bid's commitments, the signature
must verify under `DOMAIN_BEACON_BUILDER` against the block's
post-state, and every data column built from the blobs must carry one cell and
one proof per commitment; when the blobs came in the body and differ from the
ones this node's own production of the block cached, their cell proofs must
also verify against the commitments. Any failure is a `400`. The signature is
checked before the payload's block hash is computed, so an envelope nobody
signed is refused before the block hash's tries over its transactions are
built. The cached blobs'
proofs, and those of blobs sent back byte for byte as cached (as a validator
client does for every self-built block it got with its blobs), are not
verified here: they came from this node's own execution client
(`engine_getPayload`'s blobs bundle), which checked them when it admitted their
blob transactions (EIP-7594 has the sender compute them and the node verify
them). They are verified once, after gossip: this node's own copy of each column
goes through p2p's chain checks, KZG proofs included, before it is stored
(`column_checks.rs`). That is the `gossip` level of `broadcast_validation`, the
default. `?broadcast_validation=consensus` adds
`verify_execution_payload_envelope` against the block's post-state (every
payload field against the bid and the state, and the execution requests' root;
the execution client's verdict is left to the import), and
`consensus_and_equivocation` then refuses an envelope whose block's proposer
has another block for the slot in this node's store. A failure at the requested
level is a `400` and nothing is broadcast; an unknown level is a `400` too. The
equivocation decision is taken at the publication boundary, once the data
columns have verified, immediately before the broadcast. The envelope and all
`NUMBER_OF_COLUMNS` gloas data column sidecars are then handed to P2P, which
gossips them together; the answer is `200` once this node has verified the
envelope too, and `202` when it was broadcast but not integrated within two
seconds. A node that does not subscribe to a column's
subnet publishes through gossipsub fanout.

### Builder market

Three endpoints serve the gloas builder market. Bids and preferences go through
the same rules as the `execution_payload_bid` and `proposer_preferences` gossip
topics and are held in one shared builder market that p2p also fills, so a
message accepted from either side is seen by both.

- **`POST /eth/v1/beacon/execution_payload_bids`** takes one
  `SignedExecutionPayloadBid`, as JSON (or no `Content-Type`) or SSZ
  (`application/octet-stream`, at most 196,932 bytes; any other type is `415`).
  `Eth-Consensus-Version` is optional and must be `gloas` when present. An
  identical bid already pooled is `200` and is not republished. Otherwise the
  gossip rules run (a known parent, the preferences for the slot and their fee
  recipient and gas limit, a known parent payload, an active funded builder, the
  signature), and a bid that is anything but accepted is a `400` whose message is
  `"{outcome}: {reason}"` (for instance `reject: bad_signature` or `ignore:
  preferences_unseen`), because there is no status for a valid bid this node
  would not relay. An accepted bid is pooled for block production and gossiped.
  `500` when the network actor is down.
- **`POST /eth/v1/validator/proposer_preferences`** takes a list of
  `SignedProposerPreferences` (at most `(MIN_SEED_LOOKAHEAD + 1) *
  SLOTS_PER_EPOCH`, 64 on mainnet), as a JSON array or an SSZ list, a JSON
  entry read strictly (see
  [Admission and bounds](#admission-and-bounds)
  below). `Eth-Consensus-Version` is required (a missing one is a `400`) and
  may be `fulu` or `gloas`. It and then `Content-Type` are judged on the
  headers before any of the body is read, so a body past the size limit is a
  `400` or `415` for them rather than a `413`. Validator
  clients name `gloas` even during the epoch before the fork (the fork of the
  preference's slot); `fulu` is accepted as leniency towards one that names its
  wall clock's fork. Each entry runs the gossip rules in order; an entry already
  cached, identical, succeeds without a republish, including one gossip cached
  while this copy was being validated. Accepted entries are cached
  (the first per `(proposal slot, dependent root)` wins) and gossiped, and the
  node prepares a payload for their proposer ahead of the slot, as
  `prepare_beacon_proposer` has it do (see `payload_attributes` under
  [`GET /eth/v1/events`](#get-ethv1events)); an
  entry whose publish the network actor does not take is taken back out of
  the cache (only if the cache still holds that very message) and fails, so
  a retry is published rather than answered as cached. Requests submitting
  preferences under the same `(proposal slot, dependent root)` take turns at
  caching them and handing them to the network actor, an entry at a time
  (validation runs outside the turns), and every check of whether an
  entry is already cached waits for a turn under way at its key to end (at
  most two seconds, else the entry fails with a message to retry), so a
  request never answers as cached preferences whose publish could still fail
  and be taken back. The gossip rules' own already-seen check does not wait,
  so a request racing a handoff that then fails can get `ignore:
  already_seen` for that entry once the turn has ended, or the message to
  retry while it outlasts the wait. An unresolved or failed handoff alone
  never justifies a cached `200`: once a failed one has taken the preferences
  back, a request that waited answers `200` only by publishing them itself,
  or once a later successful handoff or gossip has cached the identical
  message. If any entry fails the answer is `400`
  `{code, message, failures: [{index, message}]}` and the others were still
  published. The endpoint is not gated on the sync status. A node whose
  dependent block is unknown answers `ignore: unknown_block` for that entry.
- **`POST /eth/v1/beacon/states/{state_id}/builders`** takes an optional JSON
  body `{ids?: [index | 0x pubkey], statuses?: [pending | active | exited]}`
  (empty or absent selects everything) and answers `{execution_optimistic,
  finalized, data: [{index, status, builder}]}` in registry order, integers
  quoted. An id naming no builder is omitted. `exited` is a set
  `withdrawable_epoch`, else `active` per `is_active_builder`, else `pending`.
  `400` for a malformed body, id or status, or a pre-gloas state; `404` for an
  unknown state. The Beacon API defines no `GET` form.

### Builder preferences

**`POST /eth/v1/validator/builder_preferences`** (gloas) takes a JSON array, or
the SSZ `List[BuilderPreferencesEntry, MAX_BUILDER_ENTRIES * (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH]`
(4096 on the mainnet preset), of `{proposer_pubkey, url, auth, max_execution_payment}`
entries, and submits each to the builder its `url` names as builder-specs'
`submitBuilderPreferences`: `POST {url}/eth/v1/builder/builder_preferences/{proposer_pubkey}`
with `Eth-Consensus-Version: gloas` and the JSON body
`{preferences: {max_execution_payment}, auth}`, `auth` forwarded exactly as
received. A builder's `202` is success.

| | |
|---|---|
| Request headers | `Eth-Consensus-Version: gloas` (required: missing or anything else is a `400`). `Content-Type` `application/json` (or none) or `application/octet-stream`; anything else is a `415` |
| `200` | Every entry was accepted by its builder |
| `400` | An empty list or more entries than the list holds (refused before any entry past the limit is decoded: in SSZ from the first offset alone, in JSON as soon as one more element follows the limit's worth, that element only skipped over; the message names the limit), a body that does not decode, or one or more entries not accepted: `{code, message, failures: [{index, message}]}`, the others still submitted. An entry fails on its own for a URL that is not `http`/`https` with a host, carries credentials, a query or a fragment, an empty `auth.message.data`, an address that is not publicly routable (below), a builder that answers anything but `202` (its message, at most 256 bytes of the first 8 KiB, on one line: line breaks, control characters and bidirectional marks are written as escapes), a transport error, or the batch deadline |
| `503` | The node is syncing, or four submissions are already being forwarded. Both are answered before the body is read |

The URLs come from the request, so this endpoint opens connections to hosts a
caller chooses. It is bounded on every side:

- **Where.** Unless the node runs with `--allow-private-builder-urls` (a devnet
  whose builders sit on private addresses), every address a builder's host
  stands for must be publicly routable: loopback, private (RFC 1918, IPv6
  unique-local), link-local (cloud metadata services included), shared
  (CGNAT), documentation, benchmarking, multicast, broadcast and other
  reserved ranges are refused, and so are IPv6 forms that embed one of them
  (`::ffff:127.0.0.1`, NAT64). An IP literal is checked as it is. A host name
  is resolved once per submission, when its builder's first entry goes out
  (2 s timeout, the wait for a lookup slot included), and every other entry
  for that builder reuses the answer, a failed one too; a name with any
  non-public address among its answers is refused whole, and the connection
  is pinned to the addresses that passed, so a later DNS answer (rebinding)
  cannot send it elsewhere. Redirects are not followed and no proxy is used.
- **How much.** At most four submissions are forwarded at once, each with at
  most 16 requests in flight. An admitted submission's body must arrive within
  10 s (else a `400`), so a caller that stalls mid-body cannot hold one of the
  four. A builder's HTTP client lives for the submission and keeps no idle
  connection: a connection closes once its answer is read, so a submission
  holds at most 16 connections and none outlives its request. A builder that
  accepted is contacted once more, shortly before the entry's slot (see
  [Requesting bids](#requesting-bids-from-builders)). A builder whose name is slow to resolve holds up only
  its own entries. System DNS lookups run on blocking threads, at most 16 at
  once across every submission; one that outlives its timeout keeps its slot
  until it returns, so slow lookups cannot pile up threads. A connection gets
  2 s, a request 5 s, and a whole submission 15 s; an entry not answered by
  then fails as timed out.
- **What comes back.** At most 8 KiB of a builder's error body is read.
  Neither the URL nor the auth data is logged or echoed in a failure.

### Sync committee

All four endpoints are JSON only (beacon-APIs lists no SSZ body for them), and
read integers quoted or bare. All share one `SharedSyncCommitteePool`, which
P2P fills from accepted gossip as well. None of it reaches the chain actor:
sync committee votes have no fork-choice effect.

- **`POST /eth/v1/beacon/pool/sync_committees`** takes a JSON array of
  `SyncCommitteeMessage`s and needs no `Eth-Consensus-Version`. Each is
  checked against the head state and the shared `SharedSyncCommitteePool`
  seen cache with the rules `sync_committee_{subnet_id}` gossip applies (the
  current slot; the validator holds a seat in the committee its slot names,
  which is the next committee at a period's last slot; the signature). The
  seen key is `(slot, validator_index, subnet)`; first valid wins across HTTP
  and gossip. The checks run on the blocking pool under the submission gate,
  every signature of the request verified together. Each valid message is
  judged and published per distinct subnet in ascending order, waiting for
  gossipsub's publish outcome. It is pooled once per seat even if publishing
  fails or times out, so aggregators and block production still see it.
  Resubmitting an identical message retries publishing without re-pooling
  only if it is still valid and the network actor has settled the prior
  attempt as unsent; a 5-second HTTP timeout leaves publishing in flight,
  so an immediate retry is refused as seen.
  Not gated on syncing, like `pool/attestations`. Seen or invalid
  messages, publish failures and 5-second timeouts are per-item failures,
  reported for the lowest failing subnet as `{outcome}: {reason}` in an
  `IndexedErrorMessage` (`400`) with the message's position; the rest still go
  out. A body that is not a list of messages is a `400` with no `failures`; a
  dead network actor is a per-item failure.
- **`GET /eth/v1/validator/sync_committee_contribution?slot=&subcommittee_index=&beacon_block_root=`**
  answers `{data: SyncCommitteeContribution}` (no `version`): the best pooled
  contribution for the key, extended by every pooled direct message at a
  position it does not cover. `404` when the pool holds nothing for it, `400`
  when `subcommittee_index` is not below `SYNC_COMMITTEE_SUBNET_COUNT`, and
  `503` while the node is syncing, when it has no execution client, or when the
  block is optimistic or unknown (an aggregator must not sign over a root this
  node cannot vouch for), and when the duty gate is full: the pool's lock is
  held only to copy the subcommittee's signatures out, and they are aggregated
  after it is released, on the blocking pool under that gate.
- **`POST /eth/v1/validator/contribution_and_proofs`** takes a JSON array of
  `SignedContributionAndProof`s. Each passes the checks
  `sync_committee_contribution_and_proof` gossip applies (current slot,
  subcommittee in range, a participant, the selection proof selects the
  aggregator, aggregator is in the subcommittee, and the selection proof,
  envelope and aggregate signatures) against the pool's shared seen cache,
  under the submission gate, every signature of the request verified
  together. The cache first checks whether a single admitted mask for
  `(slot, beacon_block_root, subcommittee_index)` holds every bit, then
  whether the aggregator was already seen for `(slot, subcommittee_index)`
  across any root. First valid wins across HTTP and gossip. A contribution
  that passes every other check but whose bits an admitted one already holds
  (a peer's copy that arrived first, or an equal one earlier in the same
  request, as a validator client signing it for each of its aggregators on a
  subnet sends) is a success that publishes nothing, as on Lighthouse: gossip
  would ignore it, and the node already holds every bit. The cover must be
  one the network has (gossip admitted it, or a peer took a submission of
  it) or an earlier item of the same request, whose own failure is in the
  same answer. Covered only by other requests' submissions no peer has yet
  (being published or owed a publish), it stays `covered_bits`, so the client
  can try another node; it also stays a failure when any other check fails.
  A valid contribution is pooled and gossiped, waiting for gossipsub's
  publish outcome. If publishing fails or times out after 5 seconds, it stays pooled
  and is returned in `failures`.
  Resubmitting an identical contribution retries publishing without
  re-pooling only if it is still valid and the network actor has settled
  the prior attempt as unsent; a 5-second HTTP timeout leaves publishing
  in flight, so an immediate retry is refused as seen. The
  `contribution_and_proof` SSE event is emitted only when the response reports
  it as published. Refused, failed or timed-out submissions emit no event,
  even if a late publish or relayed peer copy later reaches the network, and
  neither do covered ones. The failure shape is the same as above.
- **`POST /eth/v1/validator/sync_committee_subscriptions`** takes
  `[{validator_index, sync_committee_indices, until_epoch}]`. The subnet of a
  position is `index / SYNC_SUBCOMMITTEE_SIZE`; entries are grouped by subnet
  keeping the latest `until_epoch` (exclusive), clamped to the end of the sync
  committee period after the wall clock's or the head's, whichever is later, and
  handed to P2P, which joins the subnets
  immediately. A position at or above `SYNC_COMMITTEE_SIZE` is a `400` and
  nothing is joined. A node forgets these on restart, so a client repeats them
  every epoch. `sync_committee_selections` (distributed validators) is not
  served; beacon-APIs lets a node leave it out.

**Block production.** The block at slot `N` packs only what is pooled for
`(N - 1, parent_root)`: per subcommittee the best contribution, extended by
pooled direct messages at uncovered positions. The signatures are copied out
under the pool's lock and combined after it is released
(`SyncCommitteePool::snapshot_sync_aggregate`), so gossip never waits on a
proposal's BLS aggregation. The result is verified exactly
as `process_sync_aggregate` will check it, against the state the block is built
on; if it fails, or nothing is pooled, the block carries the empty aggregate.
Fulu (`blocks/{slot}`) and gloas (`produceBlockV4`) do the same, and the
"retry without operations" fallback of each also drops the sync aggregate.

### Payload timeliness committee

- **`POST /eth/v1/validator/duties/ptc/{epoch}`** takes a JSON array of quoted
  validator indices (an empty array, a bad index or a repeated one is a `400`,
  and so is an index the head state's registry does not hold, before an epoch
  without a committee is answered) and answers
  `{dependent_root, execution_optimistic, data: [{pubkey, validator_index,
  slot}]}`: one duty per validator, the first slot of the epoch whose committee
  seats it. An index with no seat gets none. The epoch may be at
  most one past the later of the head state's and the wall clock's epoch (else
  `400`). An epoch before the gloas fork answers `200` with an empty `data`, so
  a client can ask every epoch. A gloas head state answers from its
  `ptc_window` (`helpers::gloas::get_ptc_assignments`); an epoch the head has not caught up to, or the first gloas epoch
  under a fulu head, is answered from a copy of the head state advanced only to
  the first epoch whose window covers it, `epoch - MIN_SEED_LOOKAHEAD` or the
  gloas fork epoch when that is later, crossing the gloas upgrade where it
  falls: a head one epoch behind the clock asked for the clock's next epoch
  crosses one boundary, not two, and reads the state the epoch precompute and
  the attestation data for the clock's epoch use. A gloas epoch more than one
  before the head state's is a `400`. An
  older pre-gloas epoch is still an empty `200` while its `dependent_root` is
  in the head state's root window, and a `400` once it is not.
  The gloas fork epoch is a `400` until its first slot has started by the wall
  clock, allowing `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (500 ms), while the head is
  still before it: its committee is computed at the fork from the effective
  balances the last pre-gloas epoch ends with, so it can change until then
  (Lighthouse refuses it the same way). `dependent_root` is defined as for
  attester duties, except for the fork epoch, whose root is the block root at
  the last slot before the fork (the genesis block's when gloas starts at
  genesis).
  The body's indices are parsed, and the duties computed and encoded, on the
  blocking pool under the duty gate (`duty_jobs`), as the other duties are: a
  `503` when it and its queue are full, a malformed body's too. A node that is
  syncing answers `503` before the gate.
- **`GET /eth/v1/validator/payload_attestation_data?slot=`** takes `slot` as
  one unsigned decimal, named once (missing, repeated, empty or signed is a
  `400`), and answers
  `{version: "gloas", data: {beacon_block_root, slot, payload_present,
  blob_data_available}}` as JSON, or the SSZ `PayloadAttestationData` on
  `Accept: application/octet-stream`, with `Eth-Consensus-Version: gloas`. The
  data is for the block of that very slot on the head's chain; a slot with no
  such block (or whose block is not a gloas block) answers `204` with no body,
  which a client reads as "cast no vote". A slot before the gloas fork is a
  `400`, and a node that is syncing answers `503`, as does one run without an
  execution client or whose block has an unvalidated execution payload behind
  it (the same rule as attestation data). `payload_present` is whether
  an envelope for the block that passes the gossip rules reached this node
  before the slot's start plus `PAYLOAD_DUE_BPS` of it, judged by arrival time,
  whether or not its columns or the execution client's verdict have come in
  since (see
  [Spec Deviations](./spec_deviations.md#payload_present-is-judged-by-the-envelopes-arrival-time)).
  `blob_data_available` is true when the bid commits to no blobs, the payload is
  verified, or every column this node custodies for the block is stored.
- **`POST /eth/v1/beacon/pool/payload_attestations`** takes a JSON array of
  `PayloadAttestationMessage`s or the SSZ `List[PayloadAttestationMessage,
  PTC_SIZE]`; `Eth-Consensus-Version` is required and must be `gloas` (missing
  or anything else is a `400`). It and then `Content-Type` are judged on the
  headers before any of the body is read, so a body past the size limit is a
  `400` or `415` for them rather than a `413`; the `GET` on the same path is
  served whatever they say. More than `PTC_SIZE` messages, in either
  encoding, is a `400` before any is judged or the pool or the ledger is read.
  A JSON message is read strictly (see
  [Admission and bounds](#admission-and-bounds)
  below). Each message passes the checks gossip applies to a
  peer's (the current slot, a known block at the slot, committee membership,
  signature) against a fresh seen-cache. A valid one is pooled and gossiped; one
  already pooled or already published through the API is neither pooled nor
  gossiped again and still counts as accepted, and a different one from a
  validator for a slot it already voted in through the API is refused before
  it goes out. A rejected one comes back in an `IndexedErrorMessage` (`400`) as
  `{outcome}: {reason}` with its position, and the rest still go out; a
  head-state cache miss is a per-item `ignore: state_unavailable`.
- **`GET /eth/v1/beacon/pool/payload_attestations?slot=`** (`slot` optional,
  one unsigned decimal named once when given, else a `400`) answers `{version:
  "gloas", data}` with the pool's votes as the specification's
  `PayloadAttestation`s, those of `slot` only when given: one aggregate per slot
  and `PayloadAttestationData`, a bit per seat of that slot's committee
  (`get_ptc` on the head state) and the seats' signatures aggregated, the way
  block production packs them. The pool itself keeps the individual messages.
  JSON by default, or the SSZ `ProgressiveList[PayloadAttestation]` on `Accept:
  application/octet-stream`; both carry `Eth-Consensus-Version: gloas`. A vote
  whose slot falls outside the head state's committee window is left out. The
  pool is copied, aggregated and encoded on the blocking pool under the job
  gate, and the body held under the medium-response gate until sent, a chunk
  the connection still holds included: a `503` when either is full.

The payload attestation pool (one `SharedPayloadAttestationPool`) is shared
with P2P, which fills it from accepted gossip, so a block this node builds
carries the votes its peers sent too. The endpoints above are in
`beacon/ptc.rs`.

A `cl_type: ethlambda` participant in
[`ethpandaops/ethereum-package`](https://github.com/ethpandaops/ethereum-package)
runs an ethlambda validator client that, by default,
talks to this node alone, so every block its validators propose is one this
node built.

### Encoding

**JSON is the default**, as the Beacon API has it; SSZ is served on
`Accept: application/octet-stream`. An `Accept` listing both is ranked by its
`q` weights (RFC 9110). Every response carrying a fork-versioned container also sets
`Eth-Consensus-Version` to the lowercase fork name, in both encodings, since SSZ
carries no type tag.

JSON here follows the Beacon API's own encoding, which is **not** the lean
surface's: every integer is a quoted decimal string, byte strings are
`0x`-prefixed hex, and `Uint256` is quoted decimal rather than hex. Errors are
`{"code": ..., "message": ...}`, where the lean surface uses `{"error": ...}`.

Serving `/eth/v2/debug/beacon/states/finalized` as SSZ is what makes this client
checkpoint-syncable from itself: it is the exact path
[`checkpoint_sync.rs`](./checkpoint_sync.md) fetches from other clients.

### `GET /eth/v1/beacon/execution_payload_envelopes/{block_id}`

Gloas moves a block's execution payload into a separate signed envelope. This
serves the one the node has verified, as `{version: "gloas", execution_optimistic,
finalized, data}` JSON or as SSZ on `Accept: application/octet-stream`, with
`Eth-Consensus-Version: gloas` either way. It is also what a checkpoint-syncing
node asks for the payload of its anchor (see
[`checkpoint_sync.md`](./checkpoint_sync.md)).

| Status | When |
|--------|------|
| `400` | `block_id` is malformed |
| `404` | the block is unknown, or the node holds no envelope for it |

The second `404` is deliberately one status for several situations: the store
keeps verified envelopes only, so a withheld payload, a payload not yet
received and a pre-gloas block (which has no envelope; the specification's
error list names no other status for it) are indistinguishable here. A caller
must read `404` as "unknown to this node", not as "the payload is empty".

### `execution_optimistic` under gloas

Before gloas a block's payload ran inside the block, so the flag is whether the
block is in the store's optimistic set. From gloas on the payload is a separate
object that may arrive late or never, and two rules share the flag:

- an **envelope** response is optimistic iff that payload's verdict is not
  `VALID` (an unrecorded verdict reads as `NOT_VALIDATED`);
- a **block, header, state, finality-checkpoints or duties** response for a
  gloas block (the duties' flag is about their head block: proposer, attester,
  sync and PTC duties alike) is optimistic iff the latest FULL payload the
  block builds on is not `VALID`.
  The walk starts at the block's parent: if the block's bid names the parent's
  payload as its parent block hash it reads the parent's verdict, and otherwise
  it steps back to the parent and repeats. A pre-gloas block on the way reads
  the optimistic set. The block's own payload does not count, so a withheld
  payload does not make the chain look unverified.

Each verdict is kept twice. The **scratch** records (the optimistic set, and
the gloas verdict map) are what the chain actor works from, and finality's
sweep prunes both below the finalized slot. The **persisted** record
(`beacon_api/v1/execution/<root>`) is written whenever a scratch record is
(but for two restart seeds that leave that record as it is: a payload whose
record cannot be read, and a payload whose record already says `INVALID`
and whose envelope is gone), survives that prune and a restart, is never
moved from `VALID` or `INVALID` back to not validated, and is carried down
by `Store::promote_durable_ancestors` when a
payload above it is validated, in walks of bounded length that the next
`VALID` answer resumes (see `docs/data_storage.md`). The two rules above read
them in this order:

- a **pre-gloas** block's payload is optimistic while the optimistic set
  holds it, or when its persisted record is `INVALID` or cannot be read.
  Otherwise a block above the finalized slot is not optimistic (the set is
  authoritative there, so a block with no persisted record reads as it
  always did), nor is a block from before bellatrix. At or below the
  finalized slot the persisted record decides: `VALID` is not optimistic,
  `NOT_VALIDATED` is, and with no record a block on the finalized chain is
  not and one off it is;
- a **gloas** payload reads its scratch verdict while the map holds one,
  then its persisted record; anything but `VALID`, no record included, is
  optimistic, since a stored envelope is no proof the execution client ever
  judged it.

At and below finality the block rule picks the payload differently:

- the **finalized block** reads the payload it builds on like any other block.
  That payload is below the finalized block. A gloas one's scratch verdict is
  the one entry finality's prune keeps below its bound, beside the finalized
  block's own (which a skipped epoch boundary also leaves below the bound, and
  which a child on its FULL branch reads), and a restart seeds it
  (`NOT_VALIDATED` with an execution client, `VALID` without; `INVALID`
  whatever the client when its persisted record says so, and
  `NOT_VALIDATED` when that record cannot be read, which the seed then
  leaves as it is). At the fork
  boundary it is the last pre-gloas block's, which the optimistic set holds
  until the sweep prunes it, after which its persisted record answers. Either
  way the walk a `VALID` answer starts stops at the finalized block, one
  payload above this one, so it is validated by name: when the last block of
  the validated chain builds on it, or when the answer names its hash, which
  is the head hash of a head with no FULL payload from the finalized block
  up. Validating it records `VALID` in both records (taking a pre-gloas block
  out of the optimistic set) and carries the verdict to the payloads below
  it; a later `VALID` answer naming it again resumes a carry the bound cut
  short. A payload found `INVALID` is never validated this way, and nor is
  a gloas one whose persisted record cannot be read, which may hold that
  refusal: both records stay as they are;
- a **block the finalized one descends from**, gloas or not, answers with the
  finalized block's flag, whatever its own records say. A payload's
  ancestors are valid with it, so a finalized block that is not optimistic
  vouches for every block below it, persisted record or not. The other way
  round is the cautious reading: while the finalized block is optimistic, so
  is every block below it, one whose persisted record says `VALID` included,
  except a block from before bellatrix (phase0, altair), which carries no
  execution payload and is never optimistic. Whether a block is one the
  finalized block descends from is read from the blocks' Beacon API
  summaries and the canonical index (below); when one of those rows cannot
  be read or does not decode, the block is optimistic rather than read on
  its own;
- a **block of a fork that lost**, which stays stored below finality and can
  be asked for by root, does not take that flag: the canonical index
  (`BlockRoots`) does not name it at its slot, so it is read on its own,
  through the persisted records once the sweep has pruned the scratch. A
  gloas one takes the verdict of the payload it builds on, read as above, so
  a gloas payload with no record leaves it optimistic; a pre-gloas one from
  bellatrix on is not optimistic only when its own record says `VALID`,
  since with no record it is off the finalized chain. The index follows the
  head, which an import recomputes after it has moved the finalized
  checkpoint, so the index must name the finalized block too before it is
  believed: until the head has followed finality, no block below the
  finalized one takes its flag.

Pre-gloas responses are otherwise unchanged. `Store::is_beacon_block_optimistic` and
`Store::is_beacon_payload_optimistic` (`ethlambda-storage`'s
`execution_optimistic` module) implement the two rules, and every response
that carries the flag goes through them, as do `/eth/v1/events`'s `head`,
`head_v2` (both emissions), `chain_reorg`, `block` and `finalized_checkpoint`,
which take the block rule. `execution_payload` applies the envelope rule to the
verdict its envelope was just imported on. The store's own
optimistic set alone would read `false` for every gloas block, since a gloas
block's import asks the execution layer nothing.

### `GET /eth/v1/config/fork_schedule`

The `Fork` objects of the `Config`'s schedule, oldest first, as
`{previous_version, current_version, epoch}` with the epoch quoted. Phase0 is
first, at epoch `0` and its own predecessor; every later fork whose epoch is not
`FAR_FUTURE_EPOCH` follows, and an unscheduled fork is skipped without breaking
the chain, so each entry's `previous_version` is the one before it in the list.
Nimbus's validator client reads this every epoch, requires that linked-list
shape, and marks a node it cannot decode as incompatible. Nimbus also compares
`/eth/v1/config/spec` against its own constants before use: the 13 preset
values, the 7 domain types, `SECONDS_PER_SLOT` (or `SLOT_DURATION_MS`, which
this node does not report) and every fork's `*_FORK_VERSION` and `*_FORK_EPOCH`,
with altair scheduled. All are served (a unit test pins the list).

### `GET /eth/v1/config/spec`

One flat object holding the network's configuration, the active preset's values, and
the specification's constants, as the Beacon API asks. Validator clients depend
on it: lighthouse's refuses a beacon node whose `PRESET_BASE` does not match
its own, and treats an absent key as a mismatch.

The key set is lighthouse's plus gloas's preset and constant keys, read from
`beacon::preset` and `beacon::constants` rather than typed here: `PTC_SIZE`,
`MAX_PAYLOAD_ATTESTATIONS`, `MAX_BUILDER_DEPOSIT_REQUESTS_PER_PAYLOAD`,
`MAX_BUILDER_EXIT_REQUESTS_PER_PAYLOAD`, `MAX_BUILDERS_PER_WITHDRAWALS_SWEEP`,
the four gloas domains (`DOMAIN_BEACON_BUILDER`, `DOMAIN_PTC_ATTESTER`,
`DOMAIN_PROPOSER_PREFERENCES`, `DOMAIN_BUILDER_DEPOSIT`), the builder withdrawal
prefix and request types, and the `BUILDER_INDEX_*`,
`BUILDER_PAYMENT_THRESHOLD_*` and `PAYLOAD_BUILDER_VERSION` constants. Gloas's
schedule, timing and churn keys are `Config` fields, so they were already
reported. Six keys are left out because the specification does not define them:
`GAS_LIMIT_ADJUSTMENT_FACTOR`, `RESP_TIMEOUT` and `TTFB_TIMEOUT`, and the gossip
size bounds that were gloas preset keys until v1.7.1 gave the lists they follow
from a limit (`MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE`,
`MAX_ATTESTER_SLASHING_SIZE`, `MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE`). Domain
types and withdrawal prefixes are `0x`-prefixed hex;
`VERSIONED_HASH_VERSION_KZG` is a decimal, as lighthouse reports it.
`GENESIS_TIME` is absent: `/eth/v1/beacon/genesis` reports it.
`GAS_LIMIT_SCHEDULE` (gloas, EIP-8261) is a list of `{"EPOCH", "GAS_LIMIT"}`
entries with quoted values, ascending by epoch, as `BLOB_SCHEDULE` is and as
lighthouse reports it, and `[]` on a network that schedules nothing (lighthouse
leaves the key out while gloas is unscheduled). Validator clients, this one's
included, take their default gas limit from it. The data directory stores it, in
a row of its own; a directory written before that row existed takes the network
`config.yaml`'s on its next start.

The configuration keys come from the `Config` the data directory was
initialized with. Some of them (the custody and subnet counts, the
`MAX_REQUEST_*` limits, `MAX_PAYLOAD_SIZE`, the snappy message domains,
`MAXIMUM_GOSSIP_CLOCK_DISPARITY`) the node runs on compile-time constants for,
rather than reading them from `Config`. Startup refuses a network whose
`config.yaml` sets any of them to a different value (see
[`cli.md`](./cli.md)), so what this endpoint reports is what the node uses.
`CONFIG_NAME` is the stored name: a resume under a renamed `config.yaml` warns
and keeps it.

### State queries

Under `/eth/v1/beacon/states/{state_id}` (`beacon/state_queries.rs`), each on
a state the shared resolver names, with its flags:

- **`/root`** is the state's canonical root, the one its exported form
  merkleizes to: after an import that is the root the block declares for its
  post-state, not the stored state's (which caches that root in its header).
- **`/committees`** reads one epoch's shuffling, computed once through the
  shared committee cache. The epoch (default: the state's) must be the state's
  previous, current or next; a `slot` outside it, or an `index` at or past the
  epoch's committees per slot, is a `400`. Every value in the body is a quoted
  integer, which JSON never escapes, so it is written as bytes into one buffer
  sized from the members it lists, the same bytes serde_json writes for it (as
  is the `/validators` list, whose values are integers, hex, booleans and
  status names).
- **`/sync_committees`** lists one index per seat, so a validator seated twice
  is listed twice, and the same list cut into the `SYNC_COMMITTEE_SUBNET_COUNT`
  subcommittees. A state before altair, or an epoch outside the state's
  current and next sync committee periods, is a `400`.
- **`/randao`** checks both ends of the `EPOCHS_PER_HISTORICAL_VECTOR` ring
  before reading it: an epoch past the state's, or a whole ring or more behind
  it, is a `400`, never another epoch's mix.
- **`/validator_balances`** and **`/validator_identities`** take ids the way
  `/validators` does (index or pubkey, unknown ones left out), through the
  shared pubkey index. A `POST` body is a JSON array of ids; an absent or
  empty body, or `[]`, asks for every validator. SSZ is
  `List[Container{index, balance}]` and `List[Container{index, pubkey,
  activation_epoch}]`: fixed-size elements, so their encodings in order.
  Whole-registry answers are encoded element by element on the blocking pool.
- **The three electra queues and the fulu lookahead** are served whole, in
  order, as the state holds them (progressive lists from gloas), tagged with
  the state's fork in both encodings.

### Headers, block attestations and blinded blocks

`GET /eth/v1/beacon/headers/{block_id}` and `GET
/eth/v1/beacon/blocks/{block_id}/root` read the block's summary row (its
header fields and signature, ~200 bytes) rather than the whole block, which
they decode only for a block the index does not cover yet.
`GET /eth/v1/beacon/headers` reads the all-branch slot and parent index
([Data Storage](./data_storage.md#beacon-api-indexes)), so blocks on branches
that lost are listed too, each with `canonical` (whether the canonical index
names it at its slot). With neither filter it lists the head's slot; with
both, the blocks matching both; an unknown parent is an empty list. While the
index is still being backfilled over a directory written before it existed,
the list could leave blocks out, so it is a `503` instead. The one top-level
`execution_optimistic` is set when any entry is optimistic, and `finalized`
when every entry is finalized (so not for an empty list). The index is read
under the job gate, stopping one block past 16, and a list of up to 16 blocks
(the usual one, a block or two at a slot) is encoded there too. A longer one,
which takes many branches at one slot, keeps nothing from that read: it is
read and encoded under the medium-response gate, and held there until
it has been sent, so a `503` when that gate is full (see
[Admission and bounds](#admission-and-bounds)). A list of more than 8192
blocks (about 5 MiB) is refused with a `400` rather than cut short; naming both
filters narrows it. `canonical` and `finalized` are read for the whole list
from one snapshot of the store, so a list answered while the head moves to
another branch still describes one chain.

Only an imported block is served, by these routes and by every other taking a
`block_id`. A block that waits for its parent or its data columns is stored,
but no state transition has run on it, so its root is a `404` until it is
imported. A handler given a block root by its caller therefore reads the block
through `Store::get_admitted_block` (or `blocks::load`/`blocks::locate` in
`beacon/blocks.rs`), never `Store::get_signed_block`: a parked block has the
same `BlockHeaders` row an imported one has, and `get_signed_block` would hand
it out. So does a block an `INVALID` verdict took out of fork choice, whose
post-state stays stored too: the envelope publish waits for an admitted block, not
for one with a post-state.

`GET /eth/v2/beacon/blocks/{block_id}` with `Accept:
application/octet-stream` serves the block's SSZ as it is stored, never
encoded again: the stored row is the block's fork selector and then its SSZ,
so the answer is those bytes, under the fork the selector names. The bytes are
served only once they are known to decode as that fork, so the SSZ and JSON
answers refuse the same rows: a row whose selector names no beacon fork, or
whose bytes do not decode, is a `500`. The store keeps the rows it has decoded
(up to 32 MiB, LRU; no row over 4 MiB) and reads the live row every time, so a
repeat read of an unchanged row is a byte comparison rather than a decode, and
a row rewritten since is decoded again. A body past 512 KiB, in either
encoding, is held under the medium-response gate until it has been sent; the
row's length says which before anything is encoded.

`GET /eth/v2/beacon/blocks/{block_id}/attestations` serves phase0's container
through deneb, electra's in electra and fulu, and gloas's from gloas.
`GET /eth/v1/beacon/blinded_blocks/{block_id}` (deprecated) replaces the
payload with its header (`transactions_root`, and `withdrawals_root` from
capella, by hash tree root), keeping the block's root and signature; phase0
and altair blocks are served whole, and a gloas block, which has no blinded
form, is a `400`.

### `GET /eth/v2/beacon/pool/attestations`

The best aggregate the pool makes for every data and committee it holds votes
or a recorded aggregate for, filtered by `slot` and by the committee each
entry was pooled under (`data.index` is `0` from electra and the payload flag
from gloas, so it is not the committee). The version, in the body and the
header, is the fork of `slot`, or of the current slot without one. The pool
takes only electra-shaped votes, so an earlier fork's answer is an empty
list; a gloas answer carries gloas's container. The pool's lock is held only
to copy the matching entries; the signatures are aggregated afterwards, on the
blocking pool, and the copy and the body are held under the medium-response
gate until the body has been sent.

### Data columns and blobs

Both read only verified sidecars (`Table::DataColumns`); a parked, unverified
one is never served or counted.
`GET /eth/v1/debug/beacon/data_column_sidecars/{block_id}` lists the sidecars
held for the block, ascending by column, narrowed by `indices` (each below
`NUMBER_OF_COLUMNS`, else a `400`); a block before fulu is a `400`. The
block's slot and fork come off its summary row, the block itself decoded
only when the index does not cover it yet. The columns named are read by
key, one lookup each, rather than by reading every column held. Every
request, filtered or not, is held under the
medium-response gate until its body has been sent, so a `503` when that gate
is full (see [Admission and bounds](#admission-and-bounds)); it never takes
the large-response gate.

`GET /eth/v1/beacon/blobs/{block_id}` rebuilds blobs: no blob is stored as
such. Without `versioned_hashes`, every commitment position is served (a
commitment the block repeats, at each position); with them, one blob per
hash asked for that the block commits to, in the order of each commitment's
first position. A block before deneb is a `400`. A block committing to no
blobs, or to none of the hashes asked for, is an empty list. Otherwise:

| The node holds | Answer |
|---|---|
| Columns `0..64` | the blobs, read straight from those columns' cells |
| At least 64 distinct columns | the blobs, recovered (`recover_cells_and_kzg_proofs`) |
| Fewer than 64 distinct columns | `404` |
| A deneb or electra block's blobs | `404`: blobs from before fulu are not retained |
| A column that rebuilds a blob other than its commitment | `500` |

The columns are read in two steps: the first half (`0..64`), and the
second only when one of those is missing. A node holding the whole first
half (a supernode, or one custodying that half) answers from it alone, never
reading, decoding or recovering from the other 64. A stored row whose
sidecar names another column than the one it is stored under is left out
(and logged), in either half, so it never counts towards the first half
being whole nor stands in for a column it is not. The blobs asked for are
rebuilt in parallel on a rayon pool of their own (half the cores, at most
four threads, named `blob-recover-N`), never on rayon's global pool, which
consensus uses; a single blob is rebuilt on the request's own blocking
thread. When several fail the error is the first failing blob's in the
order asked.

Every rebuilt blob is checked against the block's commitment before it is
served. One reconstruction runs at a time (the blob gate above), under a
large-response permit taken before it and held until the body has been sent
(the blob gate's own is released once the blobs exist, and the body is
encoded under the job gate), and nothing is fetched from peers to answer.
The `404` for too few columns is this node's policy; see
[Spec Deviations](./spec_deviations.md).

Checked blobs are kept, up to 16 MiB of them (`BLOB_CACHE_MAX_BYTES`, about
128 blobs), oldest first out, keyed by block root and commitment position. A
request whose blobs are all kept is encoded from memory, with no blob permit
and no column read; otherwise concurrent requests for the same block and
positions share one reconstruction (one takes the blob permit, the others
wait for its answer without one), which rebuilds only the positions not kept
by then. Failures, the `404` for too few columns included, are never kept:
columns keep arriving after their block, so the next request tries again.

### Fork-choice debug

`/eth/v2/debug/beacon/heads`, `/eth/v2/debug/fork_choice` and the deprecated
`/eth/v1/debug/fork_choice` read a snapshot the chain actor publishes after
each head computation (`ethlambda_storage::fork_choice_snapshot`), never the
cached weights themselves, so a request takes the fork-choice lock for no more
than a pointer copy and never rebuilds anything. Before the first head
computation they are a `503`.

- **Nodes.** A pre-gloas block is one `full` node. A gloas block is a
  `pending` node, an `empty` child and, once its envelope is verified, a
  `full` child; both children name their own block's `pending` node as
  parent, and a block's `pending` node names the parent block's node its bid
  builds on (`null` when that block is not retained).
- **`execution_block_hash`** is the payload's hash on a `full` node and the
  bid's `parent_block_hash` on `pending` and `empty` nodes; **`validity`** is
  the verdict on that payload's chain.
- **`weight`** is the cached subtree weight in Gwei, with no proposer boost.
- **PTC counts** count committee positions, so a validator holding two
  positions counts twice; they are the same on every node of a block and zero
  before gloas.
- **Checkpoints** are the block's post-state justified and finalized
  checkpoints, recorded at import. A block imported before a restart has
  them read from its state once, off the actor, and recorded; a state rebuilt
  for that is not kept in the store's state cache, so the debug route never
  evicts a state consensus is about to need.
- **Heads** are the `empty` and `full` nodes no retained block builds on, so a
  gloas block can be two heads. **The v1 projection** is one node per block:
  a gloas block's `pending` node.

### `GET /eth/v2/node/version`

`beacon_node` is this node's `ClientVersionV1`. `execution_client` is the
**first** entry the execution client reports to `engine_getClientVersionV1`
(a multiplexer reports several). It is fetched in the background, at startup
and when the cached answer is older than five minutes, and a request never
waits for it: without an execution client, or before its version arrives, or
after it stopped answering, `execution_client` is omitted.

### Coverage

Every path of the pinned specification (`beacon-APIs` v5.0.0-beta.0) is served:
86 of 86. `.github/scripts/check_openapi.py` holds the routes to it in CI. Two
of them, the distributed-validator selection endpoints, always answer `501`, as
the specification lets a node do.

### Light client data

What a light client follows the chain from. The chain actor derives it as blocks
become canonical, from each block's parent state, and keeps it
([Data Storage](./data_storage.md#light-client-data)), with or without anyone
asking: those states are pruned within a few epochs of finality. None of these
responses carries `execution_optimistic` or `finalized`.

**`finality_update`** and **`optimistic_update`** are the latest of the canonical
chain, held in memory in both encodings. A request picks one and is answered
with those bytes: no storage read, no hashing, no encoding. The two handlers
take nothing of the store but its `LatestLightClientHandle`
(`Store::latest_light_client`, one `ArcSwap` over the pair of updates, each
`Bytes` encoded once when collected), so they can reach neither storage nor an
admission gate; keep it that way. Both follow a reorg. A `404` until there is one; there is no finality update while the
finalized block itself is not stored, for the first epochs after a checkpoint
sync.

**`bootstrap/{block_root}`** takes a block root only. Bootstraps of finalized
checkpoint blocks are kept for good, and any other imported block's is derived
while its own post-state is held. It is a `404` for every other root: an
unknown block, one waiting to be imported, a phase0 block, or one whose state is
gone.

**`updates?start_period=&count=`** requires both, as plain decimals given once
(`400` otherwise). It answers the best update of each period of `[start_period,
start_period + count)`, from the earliest one held anywhere in that range to the
first period without one, and at most 128. `count=0` and a range holding
nothing are empty answers, `[]` or no bytes. A range is sized and loaded off
one snapshot, and encoded only under the memory gate that size picks (see
[Admission and bounds](#admission-and-bounds)): one that grows between two
reads moves up a gate, never past the one it holds. A stored update that does
not decode is a `500` in either encoding.

```bash
curl 'http://127.0.0.1:5052/eth/v1/beacon/light_client/updates?start_period=1636&count=2'
# [{"version":"fulu","data":{"attested_header":{…},…}},{"version":"fulu","data":{…}}]
```

As SSZ it is a sequence of chunks, with no list around them and no
`Eth-Consensus-Version`, since a range can span forks:

```text
length       8 bytes, little-endian: 4 + the update's length
fork digest  4 bytes
update       the LightClientUpdate's SSZ
```

The digest is `compute_fork_digest` at the epoch of the update's attested header.
From fulu on it includes that epoch's blob parameters (EIP-7892), so it changes
with a blob-parameter fork too. The tagged specification still describes the
digest as one of the fork version alone; upstream corrected that in
[`99c00d5`](https://github.com/ethereum/beacon-APIs/commit/99c00d5ff759c24c7111e1efcd40563c256c1d5f),
which this node follows. On mainnet that is `0xcc2c5cdb`, then `0xcb0d1acc` from
epoch 412672 and `0x8c9f62fe` from 419072, never the version's own
`0x82fae541`.

### Rewards

What the consensus layer paid, in Gwei, as quoted decimals, negative for a
penalty. Execution fees, builder payments and withdrawals are not part of it.
JSON only, in the usual `{"execution_optimistic", "finalized", "data"}`; those
two flags are read for each response, never kept with the amounts. The amounts
are shared through `RewardCache` (`beacon/rewards.rs`, on
`coalesce::SharedCache`), keyed by block root (an epoch's accounting also by the
slot its state is advanced to) and kept whole, never per filter.

**`blocks/{block_id}`** replays the block on its parent's post-state and reports
what each kind of operation credited the proposer, and their `total`. The answer
for a canonical block is stored, so it outlives that state. A `404` for an empty
slot, and for a block whose parent's state was pruned before anyone asked.

```bash
curl http://127.0.0.1:5052/eth/v1/beacon/rewards/blocks/head
# {"execution_optimistic":false,"finalized":false,"data":{"proposer_index":"123","total":"1594721",
#  "attestations":"1377","sync_aggregate":"1593344","proposer_slashings":"0","attester_slashings":"0"}}
```

**`attestations/{epoch}`** is settled by the last slot of `epoch + 1`, until when
an attestation of `epoch` can still be included: a `404` before the chain has
passed it, and once the state there is pruned. `total_rewards` has a row per
validator the epoch could pay or charge; `ideal_rewards` one per whole-ETH
effective balance up to the epoch's maximum, for a validator that voted
correctly and was included at once. `inclusion_delay` is present in phase0
accounting only.

```bash
curl -X POST -H 'Content-Type: application/json' -d '["42"]' \
  http://127.0.0.1:5052/eth/v1/beacon/rewards/attestations/350000
# {…,"data":{"ideal_rewards":[{"effective_balance":"1000000000","head":"78","target":"145","source":"78","inactivity":"0"},…],
#  "total_rewards":[{"validator_index":"42","head":"2499","target":"4641","source":"2499","inactivity":"0"}]}}
```

**`sync_committee/{block_id}`** is what the block's sync aggregate paid or cost
each member, summed over the seats it holds. A member whose seats cancel out is
listed with `"0"`. The proposer's share is in the block's `sync_aggregate`.

Both `POST` routes take a JSON array of indices and public keys:

| Body | Answer |
|---|---|
| none, empty (JSON whitespace alone: space, tab, line feed, carriage return), or `[]` | every validator (or member) |
| ids | a row for each validator they name, in validator order, once each |
| ids naming nobody this state (or committee) has | an empty list, never everyone |
| a malformed, signed, overflowing or non-string id, the same string twice, or anything that is not JSON (a form feed or vertical tab alone included) | `400`, before anything is read |

A `Content-Type` other than `application/json` (none is read as JSON) is a
`415` on the headers alone, before any of the body is read, whatever its
length.

**Phase0.** A phase0 block has no reward of its own: phase0 pays a proposer at an
epoch boundary, to whoever first included a vote, and it has no sync committee.
The block and sync committee routes answer `400` for one rather than apply a
later fork's formula. Attestation rewards are served for every fork.

### `block_id` and `state_id`

Both accept `head`, `finalized`, `justified`, `genesis`, a slot number and a
`0x`-prefixed 32-byte root, but they name different things, and resolve
separately (`shared/block_id.rs`, `shared/state_id.rs`):

- **`genesis`** is the real slot-0 block, or its state, when this directory
  holds it (a node that synced from genesis). A checkpoint-synced directory
  has none, and its anchor is never answered for `genesis`: that is a `404`.
- **A `block_id` root** is a block root. **A `state_id` root** is a state's own
  root, found through the `beacon_api/v1/state/` index
  ([Data Storage](./data_storage.md#beacon-api-indexes)), or, for a skipped
  slot's state on the canonical chain, through the head state's
  `state_roots`. A root whose base state has since been pruned is a `404`.
- **`finalized` and `justified` as a `state_id`** are the checkpoint states:
  the checkpoint block's state advanced to the checkpoint epoch's first slot.
  **A slot** is the state of the latest canonical block at or before it,
  advanced to that slot. A state is advanced through at most two epochs of
  empty slots from a stored one; further, or past the head, is a `404`, never
  a different state.
- **The anchor's own slot** resolves as a `block_id`, despite being absent from
  `Table::BlockRoots` in a directory bootstrapped before the anchor was
  indexed: the lookup falls back to the roots the store can name and accepts
  one only when its block really sits at that slot. It is the slot a
  checkpoint-syncing peer asks for right after reading the finalized state.

Every exported state (`/eth/v2/debug/beacon/states/{state_id}`, JSON or SSZ)
is the specification's: import caches a state's own root in its
`latest_block_header`, and the export clears it (`BeaconState::to_canonical`),
so the bytes merkleize to the state's root.

`finalized` on a response is the finalized chain, not slot age: a block is
finalized when it is at or below the finalized checkpoint's slot **and** the
canonical index names it there (or it is the finalized block). A block on a
branch that lost is never finalized. `execution_optimistic` reads the
execution client's verdicts, which outlive the scratch memory that tracks
them through finality and restarts in a persisted record. Below finality, a
block the finalized block descends from takes the finalized block's flag
whatever its own record says, so it is optimistic while the finalized block
is, except a block from before bellatrix (phase0, altair), which carries no
execution payload and is never optimistic. A block of a fork that lost is
read on its own, and with no record a pre-gloas one from bellatrix on is
optimistic (see
"`execution_optimistic` under gloas" above).

### Admission and bounds

Heavy work is admitted through bounded gates (`beacon/admission.rs`), before
it allocates or reaches the blocking pool, and a request that finds its gate
saturated, with a short queue full or waited out, is a `503`. The two read
gates (blocking jobs and validator duties) queue up to 128 requests, each for
up to 10 s, so a burst of millisecond reads from a busy client pool waits its
turn rather than being refused; the memory-heavy gates (state exports, blob
reconstructions, registry-sized bodies) keep a queue of 4, and the
medium-body gate one of 32. Each read gate alone leaves half the cores free;
both full at once can use every core:

| Work | Concurrent |
|---|---|
| State rebuilds and slot advances | 2 |
| Full state exports (`debug/beacon/states`), held until the body is sent | 1 |
| Blocking jobs: registry scans, large encodings, block and blob reads | half the cores, rounded up, 1 to 6 |
| Validator duties (proposer v1 and v2, attester, sync committee, `liveness`, `aggregate_attestation`, `sync_committee_contribution`) | half the cores, rounded up, 1 to 6 |
| Block production (`produceBlockV3`/`V4`) and the execution payload envelope `GET` (`proposal_jobs`) | 2 |
| Block and blinded block bodies, taken before the body is read and held until it is decoded | 4 |
| Execution payload envelope bodies, likewise | 4 |
| Block, blinded block and execution payload envelope publishes | 2 |
| Execution payload envelope publishes in progress, the wait for the block included | 8 |
| Builder registrations (`register_validator`), taken before the body is read | 2 |
| Submission checks, signatures included: attestations, aggregates, sync committee messages and contributions, payload attestations, pool operations, execution payload bids, proposer preferences | `min(4, cores)` |
| `/eth/v1/events` subscribers, held for the stream's life | 64 |
| Blob reconstructions (`/eth/v1/beacon/blobs`) | 1 |
| Registry-sized response bodies in memory (`validators`, `validator_balances`, `validator_identities` with no ids or more than 4096; `rewards/attestations` with no ids or more than 4096; `light_client/updates` past 4 MiB; `beacon/blobs` with any blob to serve; `debug/beacon/heads` and both `debug/fork_choice` routes), held until the body is sent | 2 |
| Medium response bodies in memory, many records but usually a few megabytes (a block past 512 KiB; `light_client/updates` past 512 KiB; `rewards/attestations` naming 1025 to 4096 ids; `committees` unless both `slot` and `index` pin one committee; `pending_deposits`, `pending_partial_withdrawals`, `pending_consolidations`; `builder_pending_payments`, `builder_pending_withdrawals`, `builders`; `GET execution_payload_envelopes/{block_id}`; `GET pool/attestations` and the pool's slashings, exits and BLS changes; `GET headers` listing more than 16 blocks; `debug/beacon/data_column_sidecars`; `validators`, `validator_balances`, `validator_identities` naming 1025 to 4096 ids), held until the body is sent | half the cores, rounded up, 1 to 6 |

Block, blinded block and envelope publishing (decoding, the parent's state,
every check and the envelope's wait for its block) runs on the blocking pool
under its own publish gate, never the job gate, so registry scans, attestation
batches and block reads saturating the job gate can neither delay a proposal
nor answer it `503`; the publish gate has the same queue and deadline, so a
flood of publishes is still refused. An envelope waiting for its block gives its
publish permit back meanwhile, for up to 4 s, still holding the envelope, its
blobs and an event subscription, so its whole publish also takes one of 8 places
of its own. A published body may be 64 MiB, so it is not read until it holds a
permit: a request that gets none is a `503` with its body unread, after the checks
of its query and headers. The permit is not a publish one, which a slow sender
would hold while its body arrives, and blocks and envelopes have separate gates, so
slow or waiting envelopes keep no block out. A builder registration takes its
permit before its body is read too, and each such body then has 10 s to arrive. Validator duty and pool submissions
(attestation batches, aggregates, payload attestations, operations and
execution payload bids) run their checks, signatures included, under a
submission gate of their own, so heavy reads saturating the job gate cannot
delay or `503` a duty either. Validator duties run under their own duty gate
for the same reason: registry reads filling the job gate cannot hold back or
refuse a validator client's duties, and a flood of duty requests is still
bounded. Block production has a proposal gate of its own (`proposal_jobs`,
2 permits, a queue of 32 waiting up to 10 s, like the publish gate), apart
from the duty gate: a flood of duty or `liveness` requests filling the duty
gate can neither delay a proposal nor answer it `503`, and a flood of
productions is still refused. `produceBlockV3` and `V4` advance
the head state, then (once the execution client's payload and any bid are
in, with no permit held across that wait) copy the pools' candidates out,
aggregate, pack and build the block and encode the answer, each half under a
proposal permit; the envelope `GET` encodes its payload under one as well. A
submission batch has every signature it carries verified together, in one
random-weighted pairing batch, falling back to one check at a time only
when that batch fails, so each refused item still gets the reason it would
alone. Attestations and aggregates are checked in two such stages, as gossip
orders its rules: the attester's signature (an aggregate's selection proof
and envelope signature) first, and only for the items that passed it the
committee rules (an aggregate's own signature among them), so a forged item
costs no committee derivation. Both stages run in windows of consecutive
items naming at most 4 distinct voted blocks, each window's signatures
verified together as above and its states dropped
before the next window reads any, so however many blocks a batch votes for it
holds at most 4 states at once, outside the store's own bounded cache; an
honest batch votes for one or two blocks and is one window. The accepted items are then settled strictly
in request order, in runs: each run is claimed under one lock of the ledger,
published and pooled under one lock of the pool, and marked live under one
lock of the liveness record. A run ends before an item repeating a key
(validator and target epoch, or slot) of its own run, and before an item the
ledger cannot answer without waiting (the identical message being published
by another request, or a ledger at its bound), which is handled on its own
once the run before it has settled, so the pool's and the ledger's room go to
the earlier item, as with one item at a time. The block, blinded block, header, blob and data column reads, the
fork-choice debug routes' block reads, and the parsing of a `POST` body of ids
run on the blocking pool under the job gate. A state's root is computed only for
`.../root` and a `0x` state id, and then on the blocking pool too. A job
permit is released once its body is encoded, so slow readers cannot hold the
job gate; a body that may cover the whole registry is held
under its own memory gate instead, taken before the encoding and released
once the body has been sent; a body of many records that is usually a few
megabytes (an epoch's committees, about 7.5 MiB of JSON on mainnet) is held
under the medium gate, so two whole-registry exports being read never refuse
it. A few of those can run larger at their worst (every column of a block
with many blobs, the unfiltered pool at its byte budget, a long deposit
queue), so up to as many as that gate admits can be held at once. A list of
up to 1024 validators (about 512 KiB of JSON) needs neither; one of up to
4096 (about 2 MiB) is held under the medium gate, never the large one. A blob
recovery takes the large memory permit before its own, and releases its own
once the blobs exist, so a slow reader never holds back another caller's
recovery. The job permit and the memory permit both travel with the
blocking task that encodes the body, so a client that hangs up mid-encoding
releases neither while that work still runs.

A state a `state_id` names that the store does not hold in memory (the
finalized state, two epochs behind the head, usually is not) is rebuilt with
`Store::get_state_without_caching`, which leaves the store's own state cache,
the one consensus reads, as it was. The API keeps the last 4 states it
rebuilt or advanced (`RPC_STATE_CACHE_CAPACITY`, keyed by block root and
target slot), so the finalized and justified states stay resident through
their epoch; a state the store already holds (the head) takes none of those
entries. Concurrent requests for one state share one rebuild or advance:
only the request leading it takes a reconstruction permit, and the others
wait, up to that gate's deadline, for its answer without one, so a burst for
the new finalized state is one rebuild and no `503`s. A leader that goes away
once its rebuild is running still finishes it for the others; one that goes
away while still queued for its permit hands the lead to one of them. Errors
are handed to the requests waiting on them and never kept.

Rewards and bootstraps are shared the same way, and the last of them kept in
memory, each kind up to a budget of its own: an epoch's accounting (64 MiB,
about 11 MiB per million validators, one whatever ids each request names), the
encoded `data` of an epoch for every validator (256 MiB), block reports (4 MiB),
sync committee rewards (8 MiB) and bootstraps (8 MiB). All are keyed by block
root, so a reorg asks for another entry and none ever goes stale. A response
for every validator is its own flags in front of the kept bytes, which it
shares rather than copies, and holds a registry-sized permit until it is sent.

Validator ids are found through the shared pubkey index and sets, never one
registry pass per id; `statuses` filters are folded into one bit per status
before the scan, so repeating a name costs nothing; an unknown `status`
filter is a `400` before any state is loaded, and more than 64 ids in a
`GET .../validators` query is a `414` (`POST` takes any number). Every Beacon
route that serves SSZ answers an `Accept` that refuses both JSON and SSZ with
a `406`, and every route that answers JSON only (the state, block, header,
config, genesis, node, debug and pool `GET`s, `POST .../validators` and
`.../builders`, and the validator duty routes: proposer, attester, sync and
PTC duties, liveness and the two selection routes) answers one that refuses
JSON (`application/octet-stream` alone, `application/json;q=0`) with a `406`
too. A media range's weight is its first `q` parameter, read as RFC 9110
(12.4.2) writes a `qvalue` (`0` or `1`, then at most three decimals, nothing
above `1`); one written any other way (`q=2`, `q=+0.5`, `q=1e0`, `q=abc`,
`q =0`, a bare `q`) weighs its range `0`, a refusal of the types it names,
never the default `1`. The header is split into ranges at `,`, and a range
into its parameters at `;`, only outside a quoted string (RFC 9110, 5.6.4,
`\` escaping the character after it inside one), so a quoted parameter value
holding either (`profile="a;q=0,b"`) is one value, never a weight or another
range; a quoted string left open weighs the range it opens in `0`, and
nothing after it is read as a range. On the validator routes (`/eth/v1/validator/...`) these
checks guard each method's own route, so a method a path does not serve is a
`405`, whatever the request's `Accept` and `Content-Type`.
Committee subscriptions and `prepare_beacon_proposer` answer a `200` with no
body, so they serve whatever `Accept` names. The `POST`s reading a JSON body
(`validators`, `validator_balances`, `validator_identities`, `builders`, and
the attester, sync and PTC duties, liveness, committee subscriptions and
`prepare_beacon_proposer`) answer a `Content-Type` other than
`application/json` (any letter case) with a `415`, as every route choosing
between JSON and SSZ by `Content-Type` answers one naming neither, and all of
them answer a request naming `Content-Type` on more than one field line with a
`415` too, whatever the lines say; judged on the headers
before the body is read, so a body past the size limit is a `415` too rather
than a `413` (as it is on `POST /eth/v1/beacon/pool/payload_attestations` and
`POST /eth/v1/validator/proposer_preferences`, which judge
`Eth-Consensus-Version` first, a `400`); and a body that is not JSON of the request's shape with a `400`
in the same `{code, message}` shape, never a bare-text `422`. Committee
subscriptions and `prepare_beacon_proposer`, and a JSON body of
`POST /eth/v1/beacon/pool/payload_attestations` or
`POST /eth/v1/validator/proposer_preferences`, read each entry, and the
`data` or `message` object inside it, from a JSON object only (one written as
an array of its members is a `400`), with every member named once (a member
named twice is a `400`, whether the entry defines it or not; a member the
entry does not define is otherwise ignored, its value not looked into); every
number in them as a quoted unsigned decimal (a sign, padding or a bare number
is a `400`); and every root, signature and fee recipient as `0x` and exactly
the hex digits of its width (64, 192 and 40; either case; a missing prefix,
padding or another length is a `400`). The attester, sync and PTC duty, liveness, committee
subscription and `prepare_beacon_proposer` bodies, and a JSON body of
`POST /eth/v1/beacon/pool/payload_attestations` or
`POST /eth/v1/validator/proposer_preferences`, are read as text first: one
that is not UTF-8 (RFC 8259, section 8.1) is a `400` that does not quote it,
its bytes in a member the request does not define included, which a JSON
parser reading bytes skips without checking them.

### Submissions

A submission is one transaction (`beacon/submissions.rs`): validate, publish,
and only then pool it, mark it live, report it on `/eth/v1/events` and record
it as published. A publish the network actor does not take leaves nothing
behind, so a retry is validated and published afresh. Gossip's dedup rules
hold across the API's own requests: the same attestation, aggregate,
payload attestation or operation again is a success that publishes nothing,
and a different one under a key already taken is refused before it goes
out: a vote from a validator for a target epoch it already voted in, an
aggregate from an aggregator for a target epoch it already aggregated in, a
payload attestation from a validator for a slot it already voted in, or an
operation for a validator another one (published or being published) names,
per slashed validator for an attester slashing. "Already published" is said
only of a publish that went out: a request finding the identical attestation,
aggregate or payload attestation being published by another waits for that
outcome (a failed publish lets it publish itself), and an identical bid being
published right then is a `503` to retry. A bid is reserved in the market
before its publish, which changes nothing a reader sees (no pooling, count or
eviction), and recorded only once the publish went out; a failed publish
leaves the market as it was. The reservation holds its place among the
`(parent, builder)` pairs a slot tracks, so a bid that would add one to a full
slot is a `400` before it is published, and counts against its builder's bid
limit, for gossip's bids too, so a bid gossip delivers cannot take the last
bid a builder has left while a reserved one is being published. An aggregate
is pooled and marks its attesters live only once published.
A submission the local pool has no room for (the attestation pool's byte
budget for attestations and aggregates, the operation pool's for attester
slashings) is refused before it is published, as a failure entry for
attestations and aggregates and a `503` for an attester slashing, and leaves
nothing behind, so a retry once room frees up is published and pooled. If
gossip fills the pool between that check and the insert, the submission is
published but not pooled, which is logged; a retry of such an attestation,
aggregate or operation pools it without publishing it again (an operation's
retry is a `503` while the pool still has no room).
Proposer preferences are cached before their publish is handed over, since
the network actor reads them there, so requests submitting preferences under
one `(proposal slot, dependent root)` take turns at caching and handing them
over: no request answers an entry as cached while a turn at its key is
under way, and a publish that failed is taken back before the next turn
begins. Validation runs outside the turns, so a slow one (a
checkpoint state to advance) holds no other request.
`pool/attester_slashings`,
`execution_payload_bids` and `pool/payload_attestations` require
`Eth-Consensus-Version`, as the Beacon API specifies.

`/eth/v1/node/identity` reports the peer id, the ENR discv5 serves at the moment
of the request, and the QUIC, TCP and discv5 multiaddrs that ENR advertises, all
from one read of discovery's own copy. Once discv5's IP voting re-signs the
record with the external address, the endpoint reports that record and its
addresses rather than the startup ones, and so it does after a fork boundary
republishes the record's `eth2` entry. With `--discovery.advertise-ip` the
record carries that address from the start. Without it, a restart starts from
the address its last record carried (see
[Peer discovery](./discovery.md#the-enr)), while a first start bound to
`0.0.0.0` does not know the address peers reach it on: the ENR carries no usable
IP and the multiaddrs are empty until IP voting supplies one. `metadata` is the
`MetaData` the node answers peers with over req/resp, read at request time, so
`syncnets` and `seq_number` follow the sync committee subnets a validator client
asks for. That `seq_number` versions `MetaData` alone: the p2p specification
counts it separately from the ENR's `seq`. A data directory's first start
serves `0`, and each later start one past the last number it served, staying at
`u64::MAX` once there rather than wrapping. A start that cannot read or write
that number (a storage error, or a row that does not decode) refuses to start,
leaving the row as it was, rather than serve a number peers may hold above it
(see
[The MetaData sequence number](./beacon_wire.md#the-metadata-sequence-number)).
`metadata.custody_group_count` is `MetaData` v3's: the count the node started
with, or higher once validator custody has raised it at runtime. The ENR's
`cgc` follows it as soon as it rises (see
[Validator custody](./beacon_wire.md#validator-custody)).

`/eth/v1/node/peers`, `/eth/v1/node/peers/{peer_id}` and
`/eth/v1/node/peer_count` read the p2p layer's table of connected peers at
request time. Only **connected** peers are tracked: a peer enters the table when
its first connection is established and leaves when its last one closes, so
`state` is always `connected`. A `state` filter naming `disconnected`,
`connecting` or `disconnecting` is valid and returns an empty list, and
`peer_count` reports `"0"` for those states. A `state` or `direction` value
outside the specification's enum is a `400`; the parameters may be repeated or
comma-separated, values of one parameter are alternatives, and the two
parameters are AND-combined. Empty values (`?state=`, a trailing comma) are
skipped rather than refused, so `?state=` filters nothing. `meta.count` is the
length of the filtered list, and peers are ordered by peer id.

`direction` is that of the peer's first connection, and `last_seen_p2p_address`
is that connection's remote address, ending in `/p2p/<peer id>` (appended, or
put in place of a trailing `/p2p` naming another peer). It is set when the peer
connects and not updated by later connections, and for an inbound peer it is
the remote's ephemeral source port rather than an address to dial, as in
Lighthouse. `enr` is the record discovery supplied for the peer, kept by peer
id for every peer the dial loop dials, so a peer that also connected to us
first still carries it; it is `null` when discovery never supplied one, as for
a peer that found us first or a bootnode dialed from `--bootnodes`. No request
is made to obtain it. A `peer_id` must decode the way libp2p's own parser
accepts it (base58 of a sha2-256 multihash, or of an inlined key of at most 42
bytes, with nothing left over), or it is a `400`; a well-formed one that is not
connected is a `404`.

### `GET /eth/v1/events`

The Beacon API eventstream: the same Server-Sent Events stream as
[`/lean/v0/events`](#get-leanv0events) (topic on the `event:` line, payload on
`data:`, a best-effort ring per topic, `: error - dropped N messages` on a gap,
queued events coalesced into one write, ended at shutdown),
with the Beacon API's own topics and payloads. The response also sets
`X-Accel-Buffering: no`, so a reverse proxy does not hold events back.

```bash
curl -N 'http://127.0.0.1:5052/eth/v1/events?topics=head&topics=block,finalized_checkpoint'
```

`topics` is required, and may be repeated (`?topics=head&topics=block`, the
specification's form) or comma-separated (`?topics=head,block`, which
lighthouse also accepts). Duplicates collapse. A missing or empty `topics`, or
a name that is not a Beacon API topic, is a `400` in the Beacon API error shape:
`{"code":400,"message":"Invalid topic: weather_forecast"}`.

**Accepted is not emitted.** Every topic in the specification is accepted, so
a validator client subscribing to several at once is not turned away, but only
these are ever sent:

| Event | Payload | Emitted when |
|-------|---------|--------------|
| `head` | `{"slot":"10", "block":"0x…", "state":"0x…", "epoch_transition":false, "previous_duty_dependent_root":"0x…", "current_duty_dependent_root":"0x…", "execution_optimistic":false}` | The head changed, and is within 32 slots of the wall clock. Deprecated by the specification in favour of `head_v2`, and still emitted |
| `head_v2` | `{"version":"gloas", "data":{"slot":"10", "block":"0x…", "state":"0x…", "payload_status":"full", "epoch_transition":false, "current_epoch_dependent_root":"0x…", "next_epoch_dependent_root":"0x…", "execution_optimistic":false}}` | Right after every `head` (before gloas too, with `payload_status` `full`), and again for the same block when its payload status goes from empty to full, or from full back to empty (the execution client refused the payload). `version` is the head state's fork |
| `block` | `{"slot":"10", "block":"0x…", "execution_optimistic":false}`; from gloas on also `"builder_index":"42", "block_hash":"0x…"` (the block's bid's), absent before | A block is imported |
| `block_gossip` | `{"slot":"10", "block":"0x…"}` | A block passed gossip validation, or was published through `POST /eth/v2/beacon/blocks` |
| `finalized_checkpoint` | `{"block":"0x…", "state":"0x…", "epoch":"2", "execution_optimistic":false}` | The finalized checkpoint advanced |
| `chain_reorg` | `{"slot":"200", "depth":"50", "old_head_block":"0x…", "new_head_block":"0x…", "old_head_state":"0x…", "new_head_state":"0x…", "epoch":"2", "execution_optimistic":false}` | The new head does not descend from the previous one |
| `attestation` | the aggregate's `Attestation` | An aggregate passed the `beacon_aggregate_and_proof` rules: accepted from gossip, or submitted through `POST /eth/v2/validator/aggregate_and_proofs` |
| `single_attestation` | `{"committee_index":"1", "attester_index":"1", "data":<AttestationData>, "signature":"0x…"}` | A subnet attestation passed the `beacon_attestation_{subnet_id}` gossip rules, or was accepted by `POST /eth/v2/beacon/pool/attestations`. This is the highest-rate topic (every attestation on the node's backbone subnets). Nothing is built unless a client is subscribed to `single_attestation` itself (or to every event): p2p asks the bus about this topic before copying the attestation, so a client following other topics alone costs nothing here. Each topic has its own ring, so the event goes only into `single_attestation`'s: a client subscribed to other topics is neither woken by it nor made to lag, while a `single_attestation` subscriber has the busiest ring to keep up with |
| `data_column_sidecar` | `{"block_root":"0x…", "index":"1", "slot":"1"}` | A column this node custodies is stored, from any source |
| `fast_confirmation` | `{"block":"0x…", "slot":"1", "current_slot":"2"}` | The Fast Confirmation Rule ran, once per slot at the slot's tick, whether or not the confirmed block changed. `block` and `slot` are the most recent confirmed block's (after a restart or a slot without a run, the restored one while it wins), `current_slot` the slot of the run. Not sent while the head is more than 32 slots behind the wall clock, nor for a slot whose tick ran past its attestation deadline (the rule is not run then) |
| `execution_payload` | `{"slot":"10", "builder_index":"42", "block_hash":"0x…", "block_root":"0x…", "execution_optimistic":false}` | The chain actor imported a gloas envelope (from gossip, req/resp or `POST /eth/v1/beacon/execution_payload_envelopes`). `execution_optimistic` is the envelope rule of "`execution_optimistic` under gloas": true when the execution client answered `SYNCING` or `ACCEPTED` |
| `execution_payload_gossip` | `{"slot":"10", "builder_index":"42", "block_hash":"0x…", "block_root":"0x…"}` | An envelope passed the `execution_payload` gossip rules, or was accepted by `POST /eth/v1/beacon/execution_payload_envelopes` |
| `execution_payload_available` | `{"slot":"10", "block_root":"0x…"}` | Right after `execution_payload` (see below) |
| `execution_payload_bid` | `{"version":"gloas", "data":<SignedExecutionPayloadBid>}` | A bid passed the `execution_payload_bid` gossip rules, or was accepted by `POST /eth/v1/beacon/execution_payload_bids` |
| `payload_attestation_message` | `{"version":"gloas", "data":<PayloadAttestationMessage>}` | A message passed the `payload_attestation_message` gossip rules, or was accepted by `POST /eth/v1/beacon/pool/payload_attestations` |
| `proposer_preferences` | `{"version":"gloas", "data":<SignedProposerPreferences>}` | Preferences passed the `proposer_preferences` gossip rules, or were accepted by `POST /eth/v1/validator/proposer_preferences` |
| `payload_attributes` | `{"version":"fulu", "data":{"proposer_index":"…", "proposal_slot":"…", "parent_block_number":"…", "parent_block_root":"0x…", "parent_block_hash":"0x…", "payload_attributes":{…}}}`; from gloas, `parent_block_number` is gone and `safe_block_hash`/`finalized_block_hash` are added | The next slot's attributes, a third of a slot before it, for a proposer registered through `prepare_beacon_proposer` (every proposer with `--always-prepare-payload`); again when an input to them changes after that point (see below) |
| `voluntary_exit`, `proposer_slashing`, `attester_slashing`, `bls_to_execution_change` | The `SignedVoluntaryExit`, `ProposerSlashing`, `AttesterSlashing` or `SignedBLSToExecutionChange` as is, with no version wrapper | The operation passed its topic's gossip rules, or was accepted by its `pool/*` POST route. An attester slashing's JSON is the same at electra and gloas |
| `contribution_and_proof` | The `SignedContributionAndProof` as is, with no version wrapper | Gossip validated and admitted the contribution itself, excluding peer copies relayed in place of HTTP submissions, or `POST /eth/v1/validator/contribution_and_proofs` confirmed it was published. Refused, failed or timed-out HTTP submissions emit no event, nor do covered ones answered as successes, even if a late publish or relayed peer copy later reaches the network; admitted contributions stay pooled. Emitted at most once across both paths. Copied only while a client follows `contribution_and_proof` (or every event) |
| `light_client_finality_update` | `{"version":"fulu", "data":<LightClientFinalityUpdate>}` | The canonical chain's finalized header changed, or the update proving it gained a two-thirds supermajority. Once each |
| `light_client_optimistic_update` | `{"version":"fulu", "data":<LightClientOptimisticUpdate>}` | The last canonical header a sync committee signed changed, a reorg included |

Never emitted: `blob_sidecar`, which beacon-APIs#577 removed from the
specification's `master`. Its last release still lists it, so it is accepted.

The two light client events carry the bytes the matching `GET` serves, and are
sent once it does. An update that replaces another over the same headers is
served without an event.

The gloas topics, `single_attestation`, `contribution_and_proof` and the operation topics are emitted by whichever part of the
node accepted the object, since several never reach the chain actor: the actor
publishes `execution_payload` and `execution_payload_available`; p2p publishes
the gossip-accepted `execution_payload_gossip`, `execution_payload_bid`,
`payload_attestation_message`, `proposer_preferences`, `single_attestation`
(subnet attestations are relayed, never applied) and `contribution_and_proof`
(contributions are pooled for block production, never applied); and the API
handlers publish what a validator client or builder submits.

**`execution_payload_available` is not a separate moment.** The specification
asks for it when the payload and its blobs are verified available. The chain
actor imports an envelope only once both hold (the payload verified, and every
sampled column of a bid with commitments stored), so `execution_payload` and
`execution_payload_available` are emitted back to back from the same import,
`execution_payload` first.

How head and finality events behave:

- **One `head` per head recompute.** The chain actor recomputes the head once
  per tick and once per import cascade, and diffs it against the head it last
  reported. A cascade importing several blocks announces each `block`, then a
  single `head` for where it ended.
- **Any head change counts**, including one no block caused (a tick's votes
  moving the head to a sibling, or an execution client's `INVALID` verdict
  moving it back to an ancestor). Lighthouse reports only the `chain_reorg` for
  those; Prysm reports both, as this node does.
- **Stale heads are not reported.** A head more than 32 slots behind the wall
  clock (catch-up) sends no `head` and no `head_v2`, nor the second `head_v2`
  when its payload arrives; `block` events still show progress.
  `chain_reorg` and `finalized_checkpoint` are not gated.
- **Order:** each `block` as it imports, then `chain_reorg`, `head`, `head_v2`,
  `finalized_checkpoint`.
- **Not held for `forkchoiceUpdated`.** A head whose payload the execution
  client already answered `VALID` for, with no payload before it still waiting
  for a verdict, is reported before the node sends it `forkchoiceUpdated`, so
  the execution client may not have made it its own head yet. Any other head is
  reported once that call returns, with the `execution_optimistic` its answer
  leaves. An `INVALID` answer moves the head back, reported as any other head
  change, or takes a gloas head's payload away, reported as a `head_v2` with
  `payload_status` `empty`.
- `epoch_transition` is whether the head's epoch is later than the previous
  head's. The dependent roots follow the specification, with the genesis block
  root on underflow (epochs 0 and 1).
- `chain_reorg.depth` is how many slots the previous head sat above the two
  heads' common ancestor (lighthouse's definition).
- `execution_optimistic` is reported as it is, optimistic heads included
  (lighthouse suppresses those `head` events; Prysm sends them flagged).

An aggregate this node's own validator client submits reaches the chain actor
too: gossip never delivers a node its own messages, so
`POST /eth/v2/validator/aggregate_and_proofs` hands each accepted one to the
actor after gossiping it. That is also what puts this node's own aggregates
into its fork choice.

How `payload_attributes` behaves:

- **What it carries** is what `produceBlockV3`/`produceBlockV4` would send the
  execution client for a block at `proposal_slot` on the current head, from
  the same code: the head state advanced to the slot, the fee recipient
  (on gloas the proposer's signed preferences first, then on every fork
  `prepare_beacon_proposer`'s, else `--fallback-fee-recipient`, else the zero
  address), and on gloas the parent payload fork choice selects (the head's
  payload status, and for a head at the previous slot the PTC's votes on its
  payload) and the preferences' gas target. `payload_attributes`
  is the execution API's `PayloadAttributesV3` (`V4` from gloas) in
  `snake_case` with quoted integers.
- **When**: at two thirds of each slot (Lighthouse's default
  `--prepare-payload-lookahead` of a third of a slot), then once more each time
  an input to the attributes changes before the slot ends: the head; on gloas
  the parent payload the proposal extends (the head's payload arriving, or the
  PTC voting it late, which happens after the lookahead point) and the
  proposer's signed preferences (from gossip or
  `POST /eth/v1/validator/proposer_preferences`); and the fee recipient
  `prepare_beacon_proposer` names, once something else re-checks. An event is
  sent only while the inputs it was computed from are still current, so a
  change while it is being computed replaces it rather than following it. A
  computation that fails is retried at the next re-check, up to three times
  for the same inputs. Not while the node is syncing, and only for slots at
  fulu or later. Without an execution client to start a build for, it is
  computed only while a client is subscribed to `payload_attributes` itself
  (or to every event); one following other topics alone does not start it.
- **For whom**: proposers some validator client named through
  `prepare_beacon_proposer` or a builder registration; on gloas also the
  proposer of a slot whose signed preferences were submitted to this node
  through `POST /eth/v1/validator/proposer_preferences`, which the Beacon API
  has replace `prepare_beacon_proposer` (preferences only heard on gossip do not
  count, since every proposer sends them); or every proposer with
  `beacon --always-prepare-payload`, which an external builder reading this
  stream (ethereum-package's buildoor) needs.
- **The build starts here too.** With an execution client, the same
  computation sends `forkchoiceUpdated` with these attributes, as other
  clients do at the same point, and again whenever a re-check finds new
  inputs. `produceBlockV3` and `produceBlockV4` then collect that build with
  `getPayload` when their own attributes match it (same slot, parent payload
  and attributes): at once, the execution client having had seconds to fill
  it, unless a late re-check restarted it less than half a second before, in
  which case they wait for the rest of that half second. Otherwise they start
  the build themselves and collect it half a second later: asked at once,
  geth and ethrex answer with the payload they started from, with few or none
  of the pending transactions (lambdaclass/ethlambda#894). The update carries
  the same safe and finalized hashes as the head's own `forkchoiceUpdated`
  (the finalized block as safe too when the head moved since the build's head
  was read), and one the execution client has not answered by the proposal
  slot's start, or by the time its inputs change, is abandoned. No build starts
  on a head whose payload is not `VALID` yet, and a `payloadId` counts only in an
  answer that calls the head `VALID`, here and in block production.

Event payloads are built only while at least one client is connected, whatever
topics that client asked for; with none, the stream costs nothing. A proposal
on a node with an execution client is computed either way, for its build, as
long as some validator client registered a proposer here (or
`--always-prepare-payload` is set). Its event is then kept, and a client that
subscribes later in the window gets it at the next re-check, as it would
from a node that computes only for subscribers; each set of inputs' event
is sent once.

## Metrics & Debug Server (`:5054`)

| Method | Path | Response | Description |
|--------|------|----------|-------------|
| `GET` | `/metrics` | text | Prometheus-format metrics |
| `GET` | `/health` | JSON | Liveness check (same payload as the API health endpoint) |
| `GET` | `/debug/jemalloc/heap` | bytes | Raw jemalloc heap dump (`heap_v2`); only with `--enable-heap-profiling`, `404` otherwise |

The metrics endpoint reads from the global Prometheus registry and needs no store access. See [Metrics](./metrics.md) for the full list of exposed series.

The heap-profiling endpoint is mounted only when the node is started with `--enable-heap-profiling`: the port takes no authentication, and a dump names the process's memory map. It is backed by jemalloc's built-in profiler and is **only functional on Linux**; other platforms return `501 Not Implemented`. On Linux it returns `500` if profiling was not enabled at startup (or if the dump failed, whose cause is logged and not answered), and `503` at once while another dump is being written or sent. One dump runs at a time, and it keeps that slot until it finishes, even if its client disconnects, and then until its client has read it.

The dump is jemalloc's own format: sampled stacks of raw return addresses followed by the process's memory map. It is served as `application/octet-stream`, not text, since the map's file paths need not be UTF-8. It names no build, so the response carries the running binary's GNU build ID, in hex, as an `X-Ethlambda-Build-Id` header when the binary has one. The node does not symbolize or convert the dump. `tooling/heap-profile` turns it into a pprof profile or a flamegraph offline, given the same `ethlambda` binary (`jeprof` reads it too):

```bash
curl -D headers.txt -o heap.txt http://<node>:5054/debug/jemalloc/heap
grep -i '^x-ethlambda-build-id' headers.txt    # the build that wrote the dump
cargo run --manifest-path tooling/heap-profile/Cargo.toml --release -- flamegraph heap.txt --binary ./ethlambda --build-id <id> -o heap.svg
cargo run --manifest-path tooling/heap-profile/Cargo.toml --release -- pprof heap.txt --binary ./ethlambda --build-id <id> -o heap.pb.gz
```

Run these from the repository root, with the node's `ethlambda` binary copied there: `--manifest-path` builds the tool without changing directory, so `heap.txt` and `./ethlambda` resolve where the dump was saved.

With `--build-id`, the binary's own build ID must match the node's, and the pprof profile records it. Without it, the tool only checks that the binary's segments fit the pages the dump's memory map lists, which catches a build laid out differently (another version, profile or feature set) but not a rebuild whose segments land on the same pages, as after a small change.

These replace `/debug/pprof/allocs` and `/debug/pprof/allocs/flamegraph`, which converted in the node. Doing that pulled in a pprof encoder whose prost feature flags Cargo would have applied to the node's own protobuf decoding; the tool's README has the details.

## Test-Driver Endpoints (Hive)

When the binary boots with `HIVE_LEAN_TEST_DRIVER=1` (any of `1`/`true`/`yes`), it runs in **test-driver mode** instead of the normal API server. The [ethereum/hive](https://github.com/ethereum/hive) lean simulator drives these endpoints to replay leanSpec fixtures over HTTP. The driver swaps its in-process `Store` on every `fork_choice/init`, so one container can replay many fixtures without restart.

| Method | Path | Response |
|--------|------|----------|
| `GET` | `/lean/v0/health` | JSON liveness (for the hive port check) |
| `POST` | `/lean/v0/test_driver/fork_choice/init` | `204` / `400` |
| `POST` | `/lean/v0/test_driver/fork_choice/step` | `StepResponse` |
| `POST` | `/lean/v0/test_driver/state_transition/run` | `StateTransitionResponse` |
| `POST` | `/lean/v0/test_driver/verify_signatures/run` | `VerifySignaturesResponse` |

## Content Types

| Kind | `Content-Type` |
|------|----------------|
| JSON | `application/json; charset=utf-8` |
| SSE | `text/event-stream` |
| SSZ | `application/octet-stream` |
| Heap dump | `application/octet-stream` |
| Prometheus metrics | `text/plain; version=0.0.4; charset=utf-8` |
| HTML | `text/html; charset=utf-8` |
