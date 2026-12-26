# Traces (OpenTelemetry)

`ethlambda beacon`, `ethlambda node` and `ethlambda validator` can export
OpenTelemetry traces over OTLP/gRPC: where the time went in one block's import,
one block's production or one validator duty, as a tree of spans. Any OTLP
collector takes them (Tempo, Jaeger, an OpenTelemetry Collector). In an
[`ethereum-package`](https://github.com/ethpandaops/ethereum-package) devnet,
`additional_services: [otel]` starts one and sets the variables below on every
client.

## Turning it on

There is no flag. The exporter runs when the environment names an endpoint, and
reads the rest of its settings from the
[standard variables](https://opentelemetry.io/docs/specs/otel/configuration/sdk-environment-variables/):

```bash
OTEL_EXPORTER_OTLP_ENDPOINT=http://127.0.0.1:4317 \
OTEL_SERVICE_NAME=ethlambda-1 \
ethlambda beacon --network mainnet ...
```

| Variable | Meaning |
|---|---|
| `OTEL_EXPORTER_OTLP_ENDPOINT` | The collector's gRPC endpoint, `http://` or `https://`. Unset or empty: nothing is exported |
| `OTEL_EXPORTER_OTLP_PROTOCOL` | Only `grpc`, which is also what an unset one means here |
| `OTEL_SERVICE_NAME`, `OTEL_RESOURCE_ATTRIBUTES` | What the traces are attributed to. Without a name they come from `unknown_service:ethlambda` |
| `OTEL_EXPORTER_OTLP_HEADERS`, `OTEL_EXPORTER_OTLP_TIMEOUT` | Sent with, and bounding, each export |
| `OTEL_TRACES_SAMPLER`, `OTEL_TRACES_SAMPLER_ARG` | Which traces are kept; all of them by default. `traceidratio` with `0.1` keeps one in ten |
| `OTEL_BSP_SCHEDULE_DELAY`, `OTEL_BSP_MAX_QUEUE_SIZE`, `OTEL_BSP_MAX_EXPORT_BATCH_SIZE` | How spans are batched (5 s, 2048 and 512 by default) |

The endpoint, protocol, headers and timeout also have a traces-only form
(`OTEL_EXPORTER_OTLP_TRACES_ENDPOINT`, and so on), which wins over the general
one. An `https` endpoint is checked against the system's certificate store and
the built-in Mozilla roots.

Traces never decide whether a node runs:

- An endpoint that is not a URL, or a protocol other than `grpc`, is a warning at
  startup, and nothing is exported.
- A collector that cannot be reached is an error line from `opentelemetry_sdk`
  for each batch it fails to send. The batch is dropped.
- Spans that arrive faster than they are sent are dropped once the queue is
  full, which a node importing at full speed during a sync can reach. Raise
  `OTEL_BSP_MAX_QUEUE_SIZE`, or sample.

On a graceful shutdown the spans still queued are sent before the process
exits, waiting at most 5 seconds. A shutdown forced by repeated signals skips
that.

## What is exported

Spans at `INFO` and above from ethlambda's own crates, with the log events
inside them. The filter is fixed: `RUST_LOG` decides what is logged and has no
effect on traces, in either direction. The spans in turn never show in the log.

A span whose work failed has an error status, which is set for a failed import,
engine call or remote signature, and for any span an `ERROR` line was logged in.
Integers are exported as strings, so a search by slot reads `slot = "123"`.

### A block's import

```text
block                          slot, proposer
├─ gossip_validation           outcome, reason
├─ import_block                slot, block_root, outcome
│  ├─ data_availability
│  ├─ engine_newPayloadV4
│  ├─ state_transition
│  ├─ fork_choice              the store's checks and writes
│  └─ block_attestations
└─ recompute_head
   └─ engine_forkchoiceUpdatedV3
```

`block` starts once a gossiped block has passed the checks that need no state,
or when the chain actor picks up a block that came some other way (range sync,
by-root), which has no `gossip_validation`. It ends when the block's last step
does, so a block that waits for its columns, its parent or its slot is one trace
with a gap in it, and an `import_block` for each attempt. `outcome` is
`imported`, `held` or `failed`, and is missing for a block set aside before its
import began, whose log events say why.

The engine call overlaps `state_transition` on purpose: see
[The execution layer pairing](./beacon_engine.md).

Blocks released by their parent's import have traces of their own. The head is
recomputed once for all of them, in the trace of the block that released them.

From gloas on, a payload arrives on its own and has a trace of its own,
`import_envelope`, with `engine_newPayloadV5` under it. A `recompute_head` that
no block caused (the per-slot tick, an envelope) is also a trace of its own, as
is any other engine call made outside the ones above.

On a lean node a block's trace is `block` and `import_block` only.

### Block production

```text
produceBlockV3                 slot
├─ advance_state               the head state, advanced to the slot
├─ build_payload
│  ├─ engine_forkchoiceUpdatedV3
│  └─ engine_getPayloadV5
├─ fetch_bid                   with a builder configured
├─ engine_getClientVersionV1
├─ pack                        attestations, operations, sync aggregate
└─ build_chosen                the block, its state transition included
```

`produceBlockV4`, from gloas on, has `prepare`, `build_payload`,
`gather_candidates` and `assemble_production` in place of `advance_state`,
`build_payload`, `pack` and `build_chosen`.

### Validator duties

Each duty is a trace, starting when the client begins its work rather than when
it starts waiting for the slot: `propose`, `attest`, `aggregate`,
`sync_committee_messages`, `sync_committee_aggregate` and `payload_attest`, all
with a `slot`. Under them, `remote_sign` is one round trip to a remote signer
(`kind`, `pubkey`), the wait for a free connection to it included. A proposal's
publish that outlives its duty is `publish_blinded_block` or `reveal_envelope`.

The client's requests to its beacon node have no span of their own, and carry
no trace context: a duty and the node's `produceBlockV3` for it are two traces.

## Adding a span

Use `tracing`'s `info_span!` or `#[instrument]`; a span at `DEBUG` or below is
never exported. A new thread or task starts outside every span, so work handed
to `tokio::spawn` or `spawn_blocking` needs the span carried over
(`.in_current_span()`, or `Span::in_scope` around the closure).
