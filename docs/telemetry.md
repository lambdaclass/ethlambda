# Block telemetry (ClickHouse)

With `--telemetry.clickhouse-url`, a node writes one row for each start and
end of a section in each block's life, and per data column arrival, to a
ClickHouse table named `block_events`. The table layout is
[Silver](https://github.com/gattaca-com/silver)'s, so both clients' rows can
share one table; the stage names are ethlambda's own (see [Stages](#stages)).

Rows are batched and sent over ClickHouse's HTTP interface on a one second
tick, with one request in flight at a time, since ClickHouse writes a part per
insert. A full request's worth of backlog goes out without waiting for the next
tick. A failed request is retried on a later tick, with the backlog capped so an
unreachable ClickHouse costs bounded memory (the oldest rows are dropped first).
A batch ClickHouse rejects as malformed (HTTP 400) is dropped instead, since
retrying it would block every later row. Refusals are logged at `warn` on the
first and then at most once a minute, with the batches and rows dropped since
the last report, so a table whose schema the rows do not fit stays visible. A
row field the table lacks is ignored rather than refusing the batch
(`input_format_skip_unknown_fields`), so a table created by an older layout
still takes the columns it has.

On a graceful shutdown the writer sends what is still pending before the node
exits, waiting at most 12 seconds; rows it cannot deliver are counted as
dropped.

Delivery is at least once: a request that times out after ClickHouse committed
it is sent again, so a query should take `min`/`any` per block, stage and client
rather than count rows. Rows still pending when the node exits are lost.
`lean_telemetry_rows_total` and `lean_telemetry_insert_failures_total` say what
happened to the rows. The table is created on first use; that statement is best
effort, so a user that may insert but not create still works against an existing
table.

## Flags

| Flag | Default | Meaning |
|---|---|---|
| `--telemetry.clickhouse-url` (or `ETHLAMBDA_TELEMETRY_CLICKHOUSE_URL`) | off | ClickHouse HTTP endpoint, e.g. `http://127.0.0.1:8123`. `user:pass@` in the URL is sent as basic auth; `?database=` passes through. Pass a URL with a password through the environment variable: a command line is readable by any local user |
| `--telemetry.client-name` | `--node-id` (`node`), `ethlambda@<hostname>` (`beacon`) | `meta_client_name` on every row; requires the URL |

`meta_network_name` is the network's `CONFIG_NAME` on `beacon` (`unknown` when a
loaded network directory has none) and `lean-<genesis time>` on `node` (the
genesis Unix time in seconds), so lean devnets sharing one table, or one devnet
reset with a new genesis, stay apart.

In a container, set `--telemetry.client-name` (or the container's hostname):
Docker's default hostname is the container ID, so the `beacon` default would
change on every recreate and split one node's rows across names. Only
`http`/`https` URLs are accepted; ClickHouse's native port (9000) is not this
interface. A rejected URL is never echoed back, since it may hold a password.

## Columns

| Column | Content |
|---|---|
| `event_date_time` | Wall clock of the event, nanoseconds |
| `stage` | Which point in the block's life (below) |
| `slot`, `slot_start_date_time` | The block's slot and when it started |
| `time_into_slot_ms` | Offset from the slot start; NULL outside the two slots after it (catch-up, backfill) |
| `block_root` | `0x`-prefixed |
| `source` | Blocks: `gossip`, `sync` (`replay` comes only from the offline benchmark and replay commands, which never install telemetry). Columns: `gossip`, `by_root`, `by_range`, `local`, `recheck` |
| `verdict` | `el_end` rows: `Valid`, `Optimistic`, `Invalid`. `import_end` rows: `Imported`, `Failed`. NULL on every other row |
| `column_index` | `column_*` rows only |

## Stages

Block rows are written once a block's import finishes (imported by its own
state transition, or failed); a block that never leaves a hold has no rows, and
a re-delivery of a block already stored writes none. Every row starts or ends a
section, `x_start` and `x_end`, and the time it took is the one minus the
other. Most sections are the [import timing](./metrics.md#block-import-timing)'s
own, under the same name (`cl`, `store`, `stf`, `writer_wait`, ...); the
others map onto it as follows. `import` is its `total`. Its `store` row
excludes `writer_wait`. Beacon's per-block `fc_head` is the arrival's
`get_head`. `el` is the request itself, whose `el_wait` row reports only the
wait the transition did not hide. The only block that writes no rows is lean's locally built one, which
crossed no wire and carries no source. A block re-delivered after waiting for
its slot reports under its original source and adds `defer_start` and
`defer_end`. On `beacon`, a proposal handed over by a validator client enters
as `gossip`, starting at the hand-off, with no `decode_*` rows.

| Stage | Meaning |
|---|---|
| `import_start`, `import_end` | The whole import, the log line's end to end: from the block coming off the wire (gossip) or reaching the chain actor (req/resp) to the last section written. `import_end` carries the outcome in `verdict`: `Imported` or `Failed` |
| `decode_*`, `queue_*` | Decompressing and decoding the block, gossip only; then the chain actor's mailbox, for every source. `decode_end` and `queue_start` are one instant, and so are `import_start` and the first of `decode_start` and `queue_start` |
| `da_check_start`, `da_check_end` | The data-availability check. Ending it is no claim that the block needed data: one with no blobs, or a gloas block (whose data gates the envelope instead), is checked too. A block that needed columns has `column_*` rows |
| `el_start`, `el_end` | Beacon, the execution client's half: `engine_newPayload` sent and answered; only when an execution client answered. `el_end` carries the verdict in `verdict` |
| `cl_start`, `cl_end` | Beacon, the consensus half: the block's state transition, computed ahead of `fork_choice::on_block` (below) |
| `store_start`, `store_end` | Beacon: `fork_choice::on_block` after the verdict, given that transition: the store writes and fork-choice bookkeeping (below) |
| `stf_start`, `stf_end` | Lean: the state transition |
| `fc_head_start`, `fc_head_end` | The head computation that made the block attestable. Lean updates its head per block, so every imported block writes its own. Beacon recomputes the head once per arriving block, after the whole import cascade, and writes that computation under every block the cascade imported and the new head includes, so they share its instants. A block imported onto a losing branch never became attestable and writes none, nor does any block when the head computation failed (it moved nothing) |
| `column_start`, `column_end` | A data column arrived, and passed validation. Written only for a column that passed (or, for `column_start`, was judged to wait for its block), so rejected columns and re-delivered stored ones write nothing. At least once per block, column and stage: a column delivered again while it waits, or two copies passing at once in separate deliveries, write again, so take the earliest. A copy repeated within one delivery (one peer's answer, say) is dropped unchecked and writes nothing. A column that waited writes `column_end` with source `recheck`, so join the two on block root and column index, not on source. By-root and by-range answers stamp every column with the moment the whole answer reached the handler. A gossip-accepted column's `column_end` comes after the verdict's trip back through the p2p actor; a checked one's when its check finished, which is when the KZG sub-batch it was verified in (at most 16 of its block's columns) finished, not when its block's last one did |
| `cascade_*`, `prune_*`, `get_head_*`, `fcu_*` | Once per arrival, filed under the arriving block, when that block was imported in that cascade. `get_head_*` is written whether or not the head computation succeeded |
| everything else | The [import timing](./metrics.md#block-import-timing) section of the same name |

A beacon block's state transition is computed ahead of `on_block`, for every
block. With an execution client, ethlambda sends `engine_newPayload` first and
computes the transition while the request is in flight: `el_start`..`el_end`
is the request, `cl_start`..`cl_end` the transition, and the two start a moment
apart. The import continues once both are done, so whichever ends later is what
it waited for. A block nobody asks about (no execution client, or no payload to
ask about: pre-merge or gloas) writes `cl_*` rows with no `el_*` rows beside
them. Only a block `speculate_transition` declined writes no `cl_*` rows; it is
one `on_block` refuses before any transition.

`store_start`..`store_end` is `on_block` given that transition: the store
writes and the fork-choice bookkeeping that must not happen before the verdict
(the block, its post-state and its fork-choice node; timeliness and the
proposer boost, which can walk the head; gloas's payload attestations; the
checkpoints and the unrealized justification), plus the `writer_wait` nested
inside it. At an epoch's first block the transition also makes two passes over
the registry that `on_block` used to make after it: the balances of the new
checkpoint, and the unslashed target balances its unrealized justification is
weighed with. The block's state-transition time is the two spans added together
(less `writer_wait`), the import's log line's `cl` and `store` rows. The
transition is kept
only for a verdict that agrees with it: after an `Invalid` verdict
`store_start`..`store_end` runs it again, and both spans are transitions the
import paid for.

The table layout is Silver's, but the stage names are ethlambda's own, so a
query over both clients' rows has to map between them. Silver's `received`,
`da_available`, `el_sent`, `el_verdict`, `stf_done` and `attestable` are
roughly `import_start`, `da_check_end`, `el_start`, `el_end`, `store_end` (or
lean's `stf_end`) and `fc_head_end` here. `source` and `verdict` hold
ethlambda's own values too, not Silver's (`Gossip`, `Rpc`, `Syncing`, ...).
The table's DDL is still Silver's verbatim, so the `verdict` column's own
comment names `el_verdict` alone.

Rows written before this naming carry the earlier one: Silver's names above,
`stf_start` with `stf_done` or `stf_end` for beacon's `on_block`,
`stf_spec_start` and `stf_spec_end` (some nightly builds) for `cl_*`,
`failed` for a failed import, `column_recv` and `column_validated` for
`column_*`, and no `decode_start`, `queue_start` or `import_end`. A query
spanning them must match both.

## Every stage written

| Group | Stages |
|---|---|
| Per block, in order | `import_start`, `decode_start`, `decode_end`, `queue_start`, `queue_end`, `defer_start`, `defer_end`, `admit_start`, `admit_end`, `guards_start`, `guards_end`, `preamble_start`, `preamble_end`, `parent_wait_start`, `parent_wait_end`, `cascade_wait_start`, `cascade_wait_end`, `da_check_start`, `da_check_end`, `columns_wait_start`, `columns_wait_end`, `verify_struct_start`, `verify_struct_end`, `verify_crypto_start`, `verify_crypto_end`, `cl_start`, `cl_end`, `stf_start`, `stf_end`, `store_start`, `store_end`, `writer_wait_start`, `writer_wait_end`, `db_write_start`, `db_write_end`, `fc_head_start` and `fc_head_end` (lean), `block_atts_start`, `block_atts_end`, `import_end` |
| Per block, with an execution client | `el_start`, `el_end`, which run alongside `cl_start`..`cl_end` |
| Per block on the new head (beacon) | `fc_head_start`, `fc_head_end` |
| Per arrival | `cascade_start`, `cascade_end`, `prune_start`, `prune_end`, `get_head_start`, `get_head_end`, `fcu_start`, `fcu_end` |
| Per column | `column_start`, `column_end` |

Only the stages a block actually crossed are written. `admit_*` is the chain
actor's admission section; it is written here and listed in no other doc.

## Where the rows come from

The sink is process-wide: `run_node` calls `ethlambda_telemetry::install`
before `P2P::spawn`, so the P2P actor's first column rows are not lost, and a
second install is ignored. Every emit site goes through
`ethlambda_telemetry::emit(|| ...)`, whose closure builds the rows only when a
sink is installed, so a node without `--telemetry.clickhouse-url` builds none.
Emitting never blocks the actor: rows reach the writer task through a channel
of 16,384, and one that finds it full is counted as dropped.

| Emitted by | Rows |
|---|---|
| `BlockImportReport::telemetry_events` (chain actor) | A block's own rows, from its final pass only: the one that imported it through its own state transition (`imported_here`), or failed it. Beacon's `fc_head_*` are not among them |
| `CascadeTelemetry::events` (chain actor) | Once per arrival, after the head recomputation: `cascade_*`, `prune_*`, `get_head_*` and `fcu_*` under the arriving block, and beacon's `fc_head_*` under every block the cascade imported that the new head includes |
| `column_checks::column_rows` (p2p) | A column the p2p chain checks judged: when kept, `column_start` and `column_end`, or `column_end` alone on a re-check; when it waits for its block, `column_start` alone (nothing on a re-check); none when dropped. This node's own gloas columns are checked too, so theirs (source `local`) come from here |
| `column_checks::passed_rows` (p2p) | Called directly for columns that need no check of their own: a gossip-accepted column, after the verdict's trip back through the p2p actor, and, through its known-root variant `passed_rows_under`, this node's own fulu custody columns (source `local`) |

## Known gaps

- On a node with a validator client, its own beacon proposals appear under
  `source = 'gossip'` with near-zero arrival latency. Filter them out by their
  missing `decode_*` rows when comparing with another client.

- A held block keeps its arrival marks (`import_start`, `decode_*`,
  `queue_*`, `defer_*`, `admit_*`, the starts of its waits) across the
  hold, but the sections after them (`guards_*`, `da_check_*`, the import
  itself) are the final pass's: an earlier pass's failed check is not
  written.
- A block re-delivered while held reports the last delivery as its
  `import_start`, not the first (the import timing histogram does the same).
- Some blocks released from a hold carry no timings and write no rows, e.g.
  one held again by the execution client after its columns arrived. A block
  the execution client could not judge, or that is not an optimistic
  candidate, writes no rows either.
- An ancestor read back from storage (mainly after a restart) reports that
  read as its `import_start`.
- On gloas the payload goes to the execution client with its envelope, not
  the block, so gloas blocks have no `el_*` rows; a gloas block held for its
  parent's payload has no wait section of its own.
- Lean's `fc_head_end` is the end of its head update plus the bookkeeping an
  import ends with (events, eviction, table sizes), sub-millisecond in
  practice; beacon's `block_atts_end` takes the same bookkeeping.

## A query to start from

Per-block arrival to attestable, in milliseconds:

```sql
SELECT block_root, any(slot) AS slot,
       (toUnixTimestamp64Nano(minIf(event_date_time, stage = 'fc_head_end'))
      - toUnixTimestamp64Nano(minIf(event_date_time, stage = 'import_start'))) / 1e6 AS total_ms
FROM block_events
WHERE meta_client_name = 'ethlambda@<host>' AND event_date_time > now() - INTERVAL 1 HOUR
GROUP BY block_root
HAVING countIf(stage = 'fc_head_end') > 0
ORDER BY slot DESC
LIMIT 50
```

## Retention

The table has no TTL. Set one as an operator, e.g.
`ALTER TABLE block_events MODIFY TTL toDateTime(event_date_time) + INTERVAL 14 DAY`.

# Measurement events (OTLP Logs)

Separate from the ClickHouse rows above, `--telemetry-events` exports the
[`eth.telemetry/0.6`](https://github.com/ethDreamer/pq-measurement-spec)
measurement events (registry `0.19.0`) as OTLP log records. It turns on these
hooks and nothing else: no tracing layer, no application log export, no
extra gossip subscription, and no change to fork choice, packing, signature
verification or publication.

| Process | `--telemetry-events` selectors | Events |
|---|---|---|
| `ethlambda beacon` | `cl` | `eth.cl.context`, `eth.cl.object_publication`, `eth.cl.object_received`, `eth.cl.object_processed`, `eth.cl.object_stage` for gloas, heze and PQ blocks and execution payload envelopes |
| `ethlambda beacon` | `cl-attestation` | A second `eth.cl.context` (object kind `single_attestation`, with `attestation_sampling`), `eth.cl.object_publication` and `eth.cl.object_received` for individual votes, `eth.cl.attestation_subscription` |
| `ethlambda beacon` | `cl-ptc` | Another `eth.cl.context` (object kind `payload_attestation_message`, with `ptc_sampling`), `eth.cl.object_publication` and `eth.cl.object_received` for individual PTC votes, gloas's and PQ's |
| `ethlambda beacon` | `orbit` | `eth.orbit.context`, `eth.orbit.proposal_attempt` (PQ block construction and packing), `eth.orbit.block_verification` (a PQ block import's attestation signatures) |
| `ethlambda validator` | `orbit` | `eth.orbit.context`, `eth.orbit.duty_scheduled`, `eth.orbit.duty_completed` (PQ proposal duties) |

## Running it

1. Point the exporter at a collector and name the node:

   ```sh
   export OTEL_EXPORTER_OTLP_LOGS_ENDPOINT=http://otel-collector:4317
   export OTEL_EXPORTER_OTLP_LOGS_PROTOCOL=grpc          # or http/protobuf
   export OTEL_RESOURCE_ATTRIBUTES=eth.node.id=ethlambda-1
   ```

2. Add the selectors to each process, a comma-separated list without
   whitespace, given once:

   ```sh
   ethlambda beacon ... --telemetry-events=cl,cl-attestation,cl-ptc,orbit \
       --telemetry-attestation-slots=4,8,16,24 --telemetry-ptc-slots=6,10,18,26
   ethlambda validator ... --telemetry-events=orbit
   ```

3. Expect one `eth.cl.context` per CL profile and one `eth.orbit.context` on
   each process at start, then records as blocks, envelopes and votes arrive.
   Another `eth.orbit.context` follows at each blob schedule entry after the PQ
   fork (see [Orbit contexts](#how-it-works)).
   The exporter-health counters below are on each process's own metrics
   endpoint.

A bad selector (anything but the ones above, `pq`, `wap`, `bandwidth`,
`*`, an empty item, whitespace), a repeated flag, a bad
`OTEL_*` value or a missing `eth.node.id` stops startup. An unreachable
collector does not: records are dropped and counted instead. Nor does a
beacon node whose `/eth/v1/config/spec` has no readable `BLOB_SCHEDULE` and
`MAX_BLOBS_PER_BLOCK_ELECTRA`, which the validator client needs for its fork
digest: the client starts, exports nothing, warns, and counts one lost
observation for each of its two duty events. Measuring adds no request to the
validator client's startup.

`--telemetry-attestation-slots` takes zero-based slot positions within an
epoch (decimal digits, leading zeros allowed), each below the network's slots
per epoch and listed once; it needs `cl-attestation`. Without it every slot
is measured. A vote is in or out by its own `data.slot`, so a late one is
judged by its slot, not the slot it arrives in. Subscription history is
recorded for every slot. `--telemetry-ptc-slots` is the same for PTC votes
and needs `cl-ptc`; the two lists are independent and may overlap. The
decision is made before any other telemetry work, so an unmeasured vote is
neither keyed nor hashed. Every process of a run should be given the same
list, which the context declares (`ptc_sampling`) even when it is every slot.

## Configuration

The standard OTLP exporter variables, signal-specific first:
`OTEL_EXPORTER_OTLP_LOGS_ENDPOINT` / `OTEL_EXPORTER_OTLP_ENDPOINT` (the
general one is a base URL, `/v1/logs` appended for `http/protobuf`),
`..._PROTOCOL` (`grpc` by default, or `http/protobuf`), `..._HEADERS` (never
logged; nor is anything of the endpoint but its scheme, host and port),
`..._COMPRESSION` (`gzip`, `none`), `..._TIMEOUT` (milliseconds),
`..._CERTIFICATE`, `..._CLIENT_CERTIFICATE`, `..._CLIENT_KEY` (an `https`
endpoint only; each file must hold at least one certificate, or the key, over
either protocol). `OTEL_RESOURCE_ATTRIBUTES` must carry `eth.node.id`, 1 to 256
bytes. It is also the contexts' `deployment_ref`, unless `eth.deployment.ref`
names one;
`OTEL_SERVICE_NAME` defaults to `ethlambda-bn` or `ethlambda-vc`. Each
process takes a fresh UUID as `service.instance.id`; one set in the
environment is ignored with a warning.

## How it works

`ethlambda_telemetry::pq_events` builds every record and exports it itself,
over `prost` with `hyper` (gRPC over HTTP/2) or `reqwest` (`http/protobuf`),
rather than through an OpenTelemetry SDK, so the collector's
`partial_success` answer is read directly. A success acknowledges records only
when it is one: over gRPC, an `application/grpc` answer with status 0 and one
whole message; over HTTP, a 200 of type `application/x-protobuf`, whose body
may be empty. Anything else is a failed call.

One recorder per process owns the process UUID, the one `event_seq` counter and
the contexts. A hook checks an atomic flag, builds its record, and `try_send`s
it to a bounded queue (8,192 records); a background task batches the queue, one
request per context and event, retries a retryable failure twice, never
retries a partial success, re-announces a context after a failure, and drains
within 12 s (5 s on the validator client) at shutdown.

**Orbit contexts.** An `eth.orbit.context` names a fork digest, which a blob
schedule entry changes within the fork. The process knows every digest of its
PQ slots at start, from the schedule the node's gossip topics follow, and gives
each a context ID of its own (`ethlambda-bn-orbit-0x<digest>`). A record names
the context of the slot it is about, late or early, and a context is announced
at start or ahead of the first record that needs it. The validator client
follows the chain its beacon nodes serve while it runs: a fork schedule they
change (a fork newly scheduled, an epoch or version moved), and the blob limits
(`BLOB_SCHEDULE`, `MAX_BLOBS_PER_BLOCK_ELECTRA`) once every node with a say
agrees on them, which it reads from each node's spec only with
`--telemetry-events`. Either change recomputes its digests: a digest it had no
context for takes a new one (its own ID, announced at once if it is in force,
else ahead of its first record), and a digest it already had keeps its context.
Every record of a duty stays under the context it was scheduled under, so its
records share one fork digest.

**Clock.** Monotonic readings count from the recorder's start
(`monotonic_origin`), and the declared resolutions are what `clock_getres`
reports for the two clocks read.

**Locks.** No hook waits for the exporter. The gossip, block, envelope and vote
hooks take their tracking state with `try_lock` only: one that finds it busy
counts the observation lost and goes on. A publication that finds the shared
pending budget full first retires what expired (summaries past their horizon,
stage correlations past their 64 slots) through the same `try_lock`, so a vote
publication takes the `cl` state only then. The rest is locked briefly, never
across I/O. The validator client's duties and what a block construction has
established are locked for a lookup or an update, their records built and
queued after. The subnet subscriptions belong to the swarm adapter's task alone,
which queues their records under the lock, and a context is announced under one
on its first use.

**Bounds.** The `cl` profile keeps 64 slots and 4,096 first-observation keys;
individual attestations keep their own pool of 4 slots and 16,384 keys, keyed
by route (topic, message ID and subnet), and PTC votes another of 4 slots and
4,096 keys, keyed by topic and message ID. Open processing summaries, stage
correlations and publications of every CL profile take their entries from one
counter of 4,096. A hook closes at most eight summaries that expired meanwhile; the rest
close at later hooks and at shutdown. At most 4,096 proposal duties and 256
block constructions are tracked at once: one past that is served or built all
the same, and counted lost.

Where each boundary is read is in the contexts' hook descriptions:

- **Receipt**: `gossipsub::handle_gossip_message`, before the handler's
  decompression and decode. Each delivery's processing attempt has a token of
  its own, so two copies of one message never share an attempt. A vote's
  receipt (an attestation's, a PTC vote's) is recorded with that reading once
  its existing decode exposes the vote, before any check.
- **Publication**: the handoff in the Beacon API (`POST
  /eth/v2/beacon/blocks`, the envelope POST, `POST
  /eth/v2/beacon/pool/attestations`, for PQ's votes and the BLS forks', `POST
  /eth/v1/beacon/pool/payload_attestations` for a PTC vote that passed its
  checks and is not already published), the
  invocation and result around `gossipsub::Behaviour::publish` in the swarm
  adapter. An object the stopped network actor does not take is a `local`
  failure, reason `shutdown`. A block whose unsigned root this node built
  (`produceBlockV3` or `V4`, this slot or the last), and the envelope of a
  payload it built for one, are published as `originator` with origin
  `local_duty`, reference `proposer_duty/<slot>/<proposer_index>`: cl.md
  counts constructing the object as owning its duty, and Prysm, Lodestar and
  Teku report their own blocks so. Anything else handed to the API, votes
  included, is `api_submission`, origin `unknown`, unless
  `OTEL_RESOURCE_ATTRIBUTES` carries `eth.cl.producer.ref` (Lighthouse's name
  for it): the operator's word that one producer hands this node everything.
  It is then `originator`, origin `configured_producer`, with that reference.
  Latency from a vote's publisher is measured only over votes whose origin is
  known, so a measured network wants it set on every node with validators.
- **Stages**: block import after `on_block_speculative_observed`; envelope
  data availability, the raw `newPayload` answer and import in
  `apply_or_hold_envelope`. Availability is reported once per delivery,
  however often the execution client is asked again.
- **Subscriptions**: on the swarm adapter's task, from gossipsub's own
  topic set: a snapshot at start and at each epoch, a change only for an
  accepted `subscribe`/`unsubscribe` transition. A fork digest with no topic
  left ends its coverage with a gap in its sequence, and starts again from a
  snapshot if it is joined again.
- **Orbit**: construction from `produce_block_response`, its parent and
  proposer noted before the RANDAO reveal is checked; packing around the choice
  of the attester slashings and `compute_block_attestations`, through an
  optional per-call observer; block verification through an observer passed
  only by the chain actor's import; the validator client's duties in
  `PqDutyService`, each settled when the beacon node answers the signed block,
  before its payload is revealed.

## Exporter health

On the metrics endpoint, every series zero-initialized when the recorder
starts, labelled by event name:
`pq_measurement_generated_total`, `pq_measurement_dropped_total` (with a
bounded `reason`), `pq_measurement_export_errors_total` (failed calls),
`pq_measurement_export_unconfirmed_total`,
`pq_measurement_export_rejected_total`, `pq_measurement_export_warnings_total`,
`pq_measurement_observation_losses_total` (observations lost before a record
existed) and `pq_measurement_summary_evictions_total`.

## What the Orbit records say

**A duty claims a publication only on the beacon node's word.** A measuring
validator client names the duty revision it serves on its `produceBlockV3`
and `POST /eth/v2/beacon/blocks` requests, in the ethlambda-private header
`ethlambda-orbit-duty` (a compact JSON `duty_revision`). An ethlambda beacon
node names it back in the construction's `duty`, and answers with two private
headers of its own: `ethlambda-orbit-proposal-attempt` names the attempt that
built the block, and `ethlambda-orbit-publication` names the block's
`eth.cl.object_publication` (its reference, the `invoked` point and the
network's outcome). The second waits, at most 500 ms, for the network actor to
publish the block, and the status stays 200 whatever the network answered, so
the client goes on to reveal the payload as before. Each header is sent only
when its record was queued, so no reference names a record no collector gets.
A node that sends none (another client, the `cl` profile off, no answer in
time) leaves the duty as before.

| What the validator client saw | `outcome` / `reason` | `closed.cause` | `published_at` |
|---|---|---|---|
| A 2xx naming an accepted publication | `published` / `none` | `resolved` | the node's `invoked` point |
| A 2xx naming a failed publication | `failed` / `publication` | `resolved` | `not_reached` |
| A 2xx naming a suppressed duplicate, or a publication with no result | `unknown` / `none` | `expired` | `not_exposed` |
| A 2xx naming no publication, or no answer from some node asked (a timeout, a broken connection, a gateway's 502 or 504) | `unknown` / `none` | `expired` | `not_exposed` |
| An HTTP refusal from every node asked | `failed` / `publication` | `resolved` | `not_reached` |
| The slot's end, the block already sent | `unknown` / `none` | `expired` | `not_exposed` |
| The slot's end before that | `missed_deadline` / `deadline` | `resolved` | `not_reached` |

`proposal_attempt` and `cl_publication` are the node's references when it
named them; under `--broadcast blocks`, those of the best answer, one that
names its publication preferred. orbit.md asks that no API change only to
fill a telemetry field; these headers are opt-in, private, and change
nothing for a client or node that does not send them.

A reorg that moves an epoch's schedule supersedes each duty still held with its
next revision, and a proposal closes only the revision it began. An answer that
names another dependent root than the held duties' cancels (`cancelled` /
`reorg`) each open duty whose proposal has not begun the moment the client drops
them, so a fetch that then fails leaves none open on the replaced schedule. A
duty a reorg takes away before its slot is scheduled afresh, as a new duty, if a
later one gives it back. `proposal_attempt` is `not_reached` on a duty whose
proposal failed before it asked the beacon node to build the block (slashing
protection, the RANDAO reveal), and the node's attempt, else `not_exposed`, once
it had.

**A verification is judged by its signatures.** `outcome` is `valid` once every
attestation's signatures passed, even if the block then broke another rule, and
`failed` when another rule ended the attestations after some had passed.
`input_signatures` is exact once every attestation was visited, `not_exposed`
otherwise. `started` is when the first attestation's signature checks begin,
and `finished` when the check that settles the outcome ends: the last
attestation's for `valid`, the bad signature's for `invalid`. Each
attestation's signatures are checked between its own committee, participation,
builder payment and reward steps, so the interval holds those steps for the
attestations between the first check and the last. Both come from the import's last transition run, so a speculation the
import discards and runs again is never timed across the wait for the
execution client. A block with no attestations is `not_applicable`; a phase no
check settled (`failed`) has `finished` `not_exposed`. A block
held for its parent, for its parent's payload, or for its slot to start (early
by no more than clock disparity) is a `not_reached` / `deferred` record, and
each later try one of its own. One refused before its import could check
anything (its slot further ahead than clock disparity allows, or a precheck
before it waits for its parent) is `not_reached` / `early_gate`.

**Packing counts what the packer assessed.** A vote the orbit cap passes over
before its signature is looked at is not counted eligible, and the count's scope
is then `examined`. A packer that fails before counting reports `not_reached`,
not zero, for the votes. The attester slashings' signatures are counted from
the block; they have no limit of their own (0 in the configuration record). `selection_cut` is the instant the vote
pool is copied, under its lock, after the slashing pool: nothing either pool
takes later reaches the block. A construction reads its pools once, so a bid
that falls back to the local build packs the same copy.

## Known gaps

- `proposal_attempt` and `cl_publication` are `not_exposed` on the validator
  client's records, and `duty` on the beacon node's, when the other process is
  not an ethlambda one measuring the same duty.
- There is no verified-signature cache, so `cache_hits` is 0.
- Envelope stages name no receipt for an envelope fetched by request.
