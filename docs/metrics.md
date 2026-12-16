# Metrics

We collect various metrics and serve them via a Prometheus-compatible HTTP endpoint at `http://<http_address>:<metrics_port>/metrics` (default: `http://127.0.0.1:5054/metrics`).

For the Lean Chain, a ready-to-use Grafana + Prometheus monitoring stack with pre-configured [leanMetrics](https://github.com/leanEthereum/leanMetrics) dashboards is available in [lean-quickstart](https://github.com/blockblaz/lean-quickstart).

The Lean Chain's metrics follow [the leanMetrics specification](https://github.com/leanEthereum/leanMetrics/blob/2719baad8351c9ad5eaf3c8621f33fcec20a1dc7/metrics.md), with some metrics not yet implemented. The Beacon Chain side has no such specification: its own metrics are among the [Custom Metrics](#custom-metrics-non-leanmetrics) (the "Beacon" sections and Data Column Sidecars), and the validator client's are under [Validator client](#validator-client). We have a full list of implemented metrics below, with a checkbox indicating whether each metric is currently supported or not.

## Node Info Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Supported     |
|--------|-------|-------|-------------------------|--------|---------------|
| `lean_node_info` | Gauge | Node information (always 1) | On node start | name, version | ✅ |
| `lean_node_start_time_seconds` | Gauge | Start timestamp | On node start | | ✅ |

On Linux the endpoint also serves the `prometheus` crate's process collector,
read from `/proc/self` at each scrape: `process_resident_memory_bytes`,
`process_virtual_memory_bytes`, `process_cpu_seconds_total`,
`process_open_fds`, `process_max_fds`, `process_threads` and
`process_start_time_seconds`. They are not part of the leanMetrics spec, and
other platforms do not export them.


## PQ Signature Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Buckets | Supported |
|--------|-------|-------|-------------------------|--------|---------|-----------|
| `lean_pq_sig_attestation_signatures_total` | Counter | Total number of individual attestation signatures | On each attestation signing | | | ✅ |
| `lean_pq_sig_attestation_signatures_valid_total` | Counter | Total number of valid individual attestation signatures | On each attestation signature verification | | | ✅ |
| `lean_pq_sig_attestation_signatures_invalid_total` | Counter | Total number of invalid individual attestation signatures | On each attestation signature verification | | | ✅ |
| `lean_pq_sig_attestation_signing_time_seconds` | Histogram | Time taken to sign an attestation | On each attestation signing | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |
| `lean_pq_sig_attestation_verification_time_seconds` | Histogram | Time taken to verify an attestation signature | On each attestation signature verification | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |
| `lean_pq_sig_aggregated_signatures_total` | Counter | Total number of aggregated signatures | On aggregated signature production | | | ✅ |
| `lean_pq_sig_aggregated_signatures_valid_total` | Counter | Total number of valid aggregated signatures | On aggregated signature verification | | | ✅ |
| `lean_pq_sig_aggregated_signatures_invalid_total` | Counter | Total number of invalid aggregated signatures | On aggregated signature verification | | | ✅ |
| `lean_pq_sig_attestations_in_aggregated_signatures_total` | Counter | Total number of attestations included into aggregated signatures | On aggregated signature production | | | ✅ |
| `lean_pq_sig_aggregated_signatures_building_time_seconds` | Histogram | Time taken to build an aggregated attestation signature | On aggregated signature production | | 0.1, 0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 4 | ✅ |
| `lean_pq_sig_aggregated_signatures_verification_time_seconds` | Histogram | Time taken to verify an aggregated attestation signature | On aggregated signature verification | | 0.1, 0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 4 | ✅ |

## Block Production Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Buckets | Supported |
|--------|-------|-------|-------------------------|--------|---------|-----------|
| `lean_block_aggregated_payloads` | Histogram | Number of `aggregated_payloads` in a block | On block production | | 1, 2, 4, 8, 16, 32, 64, 128 | ✅ |
| `lean_block_building_payload_aggregation_time_seconds` | Histogram | Time taken to build `aggregated_payloads` during block building | On block production | | 0.1, 0.25, 0.5, 0.75, 1, 2, 3, 4 | ✅ |
| `lean_block_building_time_seconds` | Histogram | Time taken to build a block | On block production | | 0.1, 0.25, 0.5, 0.75, 1, 2, 4, 8 | ✅ |
| `lean_block_building_success_total` | Counter | Successful block builds | On block production | | | ✅ |
| `lean_block_building_failures_total` | Counter | Failed block builds (error building the block, signing the block root, or processing it locally) | On block production failure | | | ✅ |
| `lean_block_proposal_attestation_build_phase_seconds` | Histogram | Phase-level time in block proposal: attestation selection, compaction, state transition, then the seal (proposer signature, type-1 wrap, type-2 merge) | On block production | phase=select_payloads,compact,stf_simulate,sign_proposer,wrap_proposer,merge_type2 | 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8 | ✅ |
| `lean_block_proposal_attestation_builds_total` | Counter | Attestations selected during block-proposal selection (one per selection-loop round that picks an `AttestationData`) | On each attestation selection | | | ✅ |
| `lean_block_proposal_child_payloads_consumed_total` | Counter | Child aggregated payloads selected during greedy proof picking (before compaction) | On block production | | | ✅ |
| `lean_block_proposal_attestation_data_selected` | Histogram | Distinct `AttestationData` entries in the proposal block body | On block production | | 0, 1, 2, 4, 8, 16, 32 | ✅ |
| `lean_block_proposal_aggregates_selected` | Histogram | Aggregated signature proofs in the proposal result after compaction | On block production | | 0, 1, 2, 4, 8, 16, 32, 64, 128 | ✅ |

> `lean_block_building_time_seconds` intentionally deviates from the leanMetrics bucket
> set, which tops out at 1s. Real builds on our devnets routinely run past that, so every
> sample landed in `+Inf` and `histogram_quantile` reported a flat 1s ceiling. The range
> now covers the same span as the `lean_block_proposal_attestation_build_phase_seconds`
> phases it contains.

## Fork-Choice Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Buckets | Supported |
|--------|-------|-------|-------------------------|--------|---------|-----------|
| `lean_head_slot` | Gauge | Latest slot of the lean chain | On get fork choice head | | | ✅ |
| `lean_current_slot` | Gauge | Current slot of the lean chain | On scrape | | | ✅(*) |
| `lean_safe_target_slot` | Gauge | Safe target slot | On safe target update | | | ✅ |
|`lean_fork_choice_block_processing_time_seconds`| Histogram | Time taken to process block | On fork choice process block | | 0.005, 0.01, 0.025, 0.05, 0.1, 1, 1.25, 1.5, 2, 4 | ✅ |
|`lean_attestations_valid_total`| Counter | Total number of valid attestations | On validate attestation | | | ✅ |
|`lean_attestations_invalid_total`| Counter | Total number of invalid attestations | On validate attestation | | | ✅ |
|`lean_attestation_validation_time_seconds`| Histogram | Time taken to validate attestation | On validate attestation | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |
| `lean_fork_choice_reorgs_total` | Counter | Total number of fork choice reorgs | On fork choice reorg | | | ✅ |
| `lean_fork_choice_reorg_depth` | Histogram | Depth of fork choice reorgs (in blocks) | On fork choice reorg | | 1, 2, 3, 5, 7, 10, 20, 30, 50, 100 | ✅ |
| `lean_tick_interval_duration_seconds` | Histogram | Elapsed time between clock ticks in seconds | At the start of each tick interval | | 0.4, 0.6, 0.75, 0.8, 0.805, 0.81, 0.815, 0.82, 0.825, 0.85, 0.9, 1.0, 1.2, 1.6 | ✅ |
| `lean_gossip_signatures` | Gauge | Number of gossip signatures in fork-choice store | On gossip signatures update | | | ✅ |
| `lean_latest_new_aggregated_payloads` | Gauge | Number of new aggregated payload items | On `latest_new_aggregated_payloads` update | | | ✅ |
| `lean_latest_known_aggregated_payloads` | Gauge | Number of known aggregated payload items | On `latest_known_aggregated_payloads` update | | | ✅ |
| `lean_committee_signatures_aggregation_time_seconds` | Histogram | Time taken to aggregate committee signatures | On committee signatures aggregation | | 0.05, 0.1, 0.25, 0.5, 0.75, 1, 2, 3, 4 | ✅ |
| `lean_node_sync_status` | Gauge | Node sync status | On node sync status change | status=idle,syncing,synced | | ✅ |

## State Transition Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Buckets | Supported |
|--------|-------|-------|-------------------------|--------|---------|-----------|
| `lean_latest_justified_slot` | Gauge | Latest justified slot | On state transition | | | ✅ |
| `lean_latest_finalized_slot` | Gauge | Latest finalized slot | On state transition | | | ✅ |
| `lean_justified_slot` | Gauge | Current justified slot | On state transition | | | ❌ |
| `lean_finalized_slot` | Gauge | Current finalized slot | On state transition | | | ❌ |
| `lean_finalizations_total` | Counter | Total number of finalization attempts | On finalization attempt | result=success,error | | ✅ |
|`lean_state_transition_time_seconds`| Histogram | Time to process state transition | On state transition | | 0.25, 0.5, 0.75, 1, 1.25, 1.5, 2, 2.5, 3, 4 | ✅ |
|`lean_state_transition_slots_processed_total`| Counter | Total number of processed slots | On state transition process slots | | | ✅ |
|`lean_state_transition_slots_processing_time_seconds`| Histogram | Time taken to process slots | On state transition process slots | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |
|`lean_state_transition_block_processing_time_seconds`| Histogram | Time taken to process block | On state transition process block | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |
|`lean_state_transition_attestations_processed_total`| Counter | Total number of processed attestations | On state transition process attestations | | | ✅ |
|`lean_state_transition_attestations_processing_time_seconds`| Histogram | Time taken to process attestations | On state transition process attestations | | 0.005, 0.01, 0.025, 0.05, 0.1, 1 | ✅ |

## Validator Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Buckets | Supported |
|--------|-------|-------|-------------------------|--------|---------|-----------|
|`lean_validators_count`| Gauge | Number of validators managed by a node | On scrape |  | | ✅(*) |
|`lean_is_aggregator`| Gauge | Validator's `is_aggregator` status. True=1, False=0 | On node start | | | ✅ |
|`lean_attestations_production_time_seconds`| Histogram | Time taken to produce attestation | On attestation production | | 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1 | ✅ |

## Network Metrics

| Name   | Type  | Usage | Sample collection event | Labels | Supported |
|--------|-------|-------|-------------------------|--------|-----------|
|`lean_attestation_committee_count`| Gauge | Number of attestation committees | On node start | | ✅ |
|`lean_attestation_committee_subnet`| Gauge | Node's attestation committee subnet | On node start | | ✅ |
|`lean_aggregation_window_width`| Histogram | Width in subnets of the subnet window derived for one aggregation candidate | On each aggregation candidate | | ✅ |
|`lean_aggregation_skipped_redundant_total`| Counter | Candidates this aggregator sat out because the redundancy-skipping rotation gave their level to another duty subnet | On each skipped aggregation candidate | | ✅ |
|`lean_aggregation_window_fallback_total`| Counter | Merges the subnet window would have dropped, recovered by retrying selection at the full committee set | On each aggregation candidate the full-width retry recovers | | ✅ |
|`lean_connected_peers`| Gauge | Number of connected peers | On scrape | client=ethlambda,grandine,lantern,lighthouse,qlean,ream,zeam | ✅(*) |
|`lean_gossip_mesh_peers`| Gauge | Number of peers in the gossipsub mesh | On scrape | client=`<name>_<N>`,unknown (ex. zeam_0) | ✅(*) |
|`lean_peer_connection_events_total`| Counter | Total number of peer connection events | On peer connection | direction=inbound,outbound<br>result=success,timeout,error | ✅ |
|`lean_peer_disconnection_events_total`| Counter | Total number of peer disconnection events | On peer disconnection | direction=inbound,outbound<br>reason=timeout,remote_close,local_close,error | ✅ |

> All three are emitted only by aggregators, once per candidate `AttestationData` per interval-2 session. `lean_aggregation_window_width` has buckets 1, 2, 4, 8, 16, 32, 64 and climbs from 1 as the aggregator's anchor proof climbs the reduction tree; it is capped at `lean_attestation_committee_count`, so samples pinned there mean the window no longer restricts selection. Compare against that gauge rather than reading the buckets alone: at a committee count that is not a power of two, two different widths can share a bucket. A width stuck at 1 while the network is aggregating means the pool holds nothing on this node's duty subnet, so it is only aggregating its own raw signatures; check the duty subnet against the aggregator placement. `lean_aggregation_skipped_redundant_total` only increments with `--skip-redundant-aggregation`, once per candidate handed to another duty subnet; read it against `lean_aggregation_window_width_count` for the share of candidates sat out. `lean_aggregation_window_fallback_total` counts recoveries, not attempts: it increments only when a windowed selection produced no viable job and the full-committee-width retry did. Candidates that are non-viable whatever the window, a lone raw signature or a group with a single proof, never reach the retry and never increment it, so a sparse (strided) aggregator placement across subnets is the only expected cause and the counter should stay at or near zero on a well-tiled deployment. It stays flat entirely under `--skip-redundant-aggregation`, which disables the fallback.

## Custom Metrics (non-leanMetrics)

The metrics below are not part of the [leanMetrics specification](https://github.com/leanEthereum/leanMetrics/blob/2719baad8351c9ad5eaf3c8621f33fcec20a1dc7/metrics.md). They are ethlambda-specific observability around on-wire message sizes and post-quantum aggregated proof sizes.

### PQ Signature Sizes

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_aggregated_proof_size_bytes` | Histogram | Bytes size of an aggregated signature proof's `proof_data` field | On aggregated signature production | | 1024, 4096, 16384, 65536, 131072, 262144, 524288, 1048576 |

### Network Sizes

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_gossip_block_size_bytes` | Histogram | Bytes size of a gossip block message (raw SSZ or snappy on-wire) | On gossip block send/receive | compression=raw,snappy | 10000, 50000, 100000, 250000, 500000, 1000000, 2000000, 5000000 |
| `lean_gossip_attestation_size_bytes` | Histogram | Bytes size of a gossip attestation message (raw SSZ or snappy on-wire) | On gossip attestation send/receive | compression=raw,snappy | 512, 1024, 2048, 4096, 8192, 16384 |
| `lean_gossip_aggregation_size_bytes` | Histogram | Bytes size of a gossip aggregated attestation message (raw SSZ or snappy on-wire) | On gossip aggregation send/receive | compression=raw,snappy | 1024, 4096, 16384, 65536, 131072, 262144, 524288, 1048576 |
| `lean_reqresp_request_size_bytes` | Histogram | Bytes size of a req/resp request (raw SSZ or snappy on-wire) | On req/resp request send/receive | protocol=status,blocks_by_root<br>compression=raw,snappy | 64, 128, 256, 512, 1024, 4096, 16384, 65536 |
| `lean_reqresp_response_chunk_size_bytes` | Histogram | Bytes size of a single req/resp response chunk (raw SSZ or snappy on-wire) | On req/resp response chunk send/receive | protocol=status,blocks_by_root<br>compression=raw,snappy | 128, 1024, 10000, 100000, 500000, 1000000, 5000000, 10000000 |

### Peer Discovery

See [Peer discovery](./discovery.md), which is always on for `beacon` and
opt-in (`--discovery.enable`) for `node`. Counts dials
discovery initiated, as opposed to
the static bootnode dials every node makes. Connection outcomes are not repeated
here: a discovery dial that succeeds or fails shows up in
`lean_peer_connection_events_total` like any other.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_discovered_peers_dialed_total` | Counter | Peers dialed as a result of discv5 discovery | On dialing a discovered peer | |
| `lean_discovery_subnet_hunt_peers_total` | Counter | Peers found by discv5 subnet hunts, for subscribed attestation subnets short of peers | On each subnet hunt, by the peers it handed the dial loop | |

### Transport Mix

Which transport actually carried each established connection, read off the
connection's own multiaddr rather than off the address we dialed: libp2p races a
peer's QUIC and TCP addresses within one dial, so the answer is not knowable
before the connection exists. `tcp` counts are what say the fallback in
[Peer discovery](./discovery.md) is doing work rather than merely being
advertised.

Counts connections rather than peers, so it can exceed
`lean_peer_connection_events_total{result="success"}`, which fires only on a
peer's first connection. `unknown` covers a multiaddr naming neither transport,
which nothing ethlambda binds produces.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_peer_connections_by_transport_total` | Counter | Established peer connections by the transport that carried them | On connection established | direction=inbound,outbound<br>transport=quic,tcp,unknown |

### Why Peers Leave

`lean_peer_disconnection_events_total` above is leanMetrics-specified down to
its `reason` values, and those four cannot carry this: measured on the mainnet
follower, 92% of outbound closes land in `error`, which says only that libp2p
handed back a cause. These two split that bucket without widening the specified
metric, the same way the transport counter above sits beside the specified
connect counter rather than inside it.

`lean_peer_goodbye_total` is the only one of the three that is not an
inference. A `goodbye` is the peer stating why it is dropping us, and the two
readings that matter are indistinguishable from the socket alone:
`too_many_peers` means the peer had no room, while `bad_score`, `banned` and
`banned_ip` mean it decided against *this node*, and those call for opposite
responses. It has no `direction` label because `goodbye/1` is registered
inbound-only; ethlambda never sends one. The reason is a `u64` off the wire, so
the labels are a fixed set with `other` as the residue: a remote must not be
able to choose this node's metric cardinality.

`lean_peer_disconnect_cause_total` covers the closes that carry no `goodbye`,
read off the `ConnectionError` variant and the error types inside it. It is
charged on the same event as the specified counter, once per peer fully
disconnecting rather than once per connection, so the two total to the same
number and can be read against each other directly. `clean_close` is libp2p
reporting no error at all, which for a beacon peer is the ordinary shape of a
deliberate disconnect and should be read beside `lean_peer_goodbye_total`.

An I/O close almost always arrives as `ErrorKind::Other` with the muxer's own
error inside, so the label comes from that inner error. The `quic_*` values
are QUIC's close reasons: `quic_application_close` is the peer's application
closing (libp2p's normal close after a `goodbye`, and go-libp2p's connection
gater), `quic_transport_close` a transport-level close. TCP closes resolve to
the socket error beneath the muxer where there is one (`unexpected_eof`,
`connection_reset`), otherwise `yamux_closed` for a clean yamux shutdown.
`io_other` is the residue and should stay near empty; the `Peer connection
closed` line at `DEBUG` prints the full cause for whatever lands there.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_peer_goodbye_total` | Counter | Goodbye messages received, by the reason code the peer sent | On receiving a `goodbye/1` | reason=unknown,client_shutdown,irrelevant_network,fault,unable_to_verify_network,too_many_peers,bad_score,banned,banned_ip,other |
| `lean_peer_disconnect_cause_total` | Counter | Closed peer connections by the cause libp2p reported for the close | On a peer's last connection closing | direction=inbound,outbound<br>cause=clean_close,keep_alive_timeout,connection_reset,connection_aborted,broken_pipe,not_connected,timed_out,unexpected_eof,quic_application_close,quic_transport_close,quic_reset,quic_timed_out,quic_local_close,quic_other,yamux_closed,yamux_other,mplex_other,io_other |

Reason codes 1, 2 and 3 are the only ones
[the spec](https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/p2p-interface.md)
names; it reserves `[4, 127]` and leaves 128 and up to each client. The four
above 127 follow lighthouse's `GoodbyeReason`, which is what mainnet peers
actually send.

### Peer Supply

Who this node is connected to, and whether those peers can serve what it needs.
All three are set from a full re-count of the state that decides them rather
than incremented and decremented per event: a gauge meant to reveal a leak must
not be able to leak itself.

`lean_peers_by_direction` read against `lean_swarm_established_connections` is
that leak check. The first counts peers this node believes it holds; the second
libp2p's own counters, which the connection limits in
[discovery.md](./discovery.md) are enforced against. A persistent gap is a
connection charged to the cap that no live peer is using.

`lean_custody_column_peers` is the supply side of the data-availability gate: a
fulu block is held until every column this node custodies arrives, so a column
sitting at zero connected custodians is a stall waiting to happen, and it is
invisible in a total peer count. Only the columns this node samples get a
series, since publishing all 128 would bury the ones that can actually block an
import. Read it beside `lean_blocks_held_for_columns`. Beacon-only; a lean node
samples nothing and publishes no series here.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_peers_by_direction` | Gauge | Connected peers by the direction the connection was opened in | On every connection established and closed | direction=inbound,outbound |
| `lean_swarm_established_connections` | Gauge | Established connections as libp2p itself counts them | On the swarm's own metric tick | direction=inbound,outbound |
| `lean_custody_column_peers` | Gauge | Connected peers known to custody each data column this node samples | On every connection established and closed, and whenever a peer's custody is recorded from its `metadata/3` answer or its ENR `cgc` | column=`<index>` |
| `lean_sync_peers_held_back` | Gauge | Peers whose `Status` head does not count towards the sync gate's network head: suspects (range blocks that never imported, or range requests that kept failing) peers cooling down from a failed range request, and connected peers whose latest `Status` head sat past the wall clock (each peer under one reason). Suspects and cooling peers include peers since disconnected, whose history outlives the connection. A count that keeps climbing while the node reads as syncing is fresh identities claiming a lead; `future` for most connected peers points at this node's own clock running slow | On every publish of the network head, at least once a slot | reason=suspect,cooling,future |

### Block Import Timing

These record where a block's time goes between coming off the wire and having a post-state, which is the question `lean_fork_choice_block_processing_time_seconds` cannot answer: it starts inside `store::on_block`, so the mailbox hop, the holds, the head update and the per-table size estimates every import pays for all fall outside it. The sections here are the same ones the `Block import timing` log prints as a tree, and a test asserts the two lists stay identical.

One histogram carries every section, including `total` for a whole import and the sections an arrival is charged once for. They share a unit and a bucket set, and the query that matters is `rate(..._sum[5m])`, seconds spent per second, which does not divide by an event count and so does not care that some sections are counted per block and others per arrival. `lean_block_import_cascade_blocks` is what relates the two counts when you do need them.

`total` is written only when the block actually imported. A held block publishes every section it crossed and no total, because its import has not finished: that is what keeps a block that waited two slots for its parent out of the import-cost percentiles, and why there is no `outcome` label to filter on.

`parent_wait` and `columns_wait` are separate sections rather than one "pending", so a block held for its parent and a block held for its custody columns never collapse into the same number. An absent `columns_wait` still has two readings, and only the log separates them: its `da_complete_on_arrival` field says whether the columns were never missing, or landed while the block was held for its parent.

The bookkeeping an import triggers (chain-event emission, the finality eviction sweep, the gauge refresh including a RocksDB size estimate per table) has no section of its own. It is charged to the section it follows, which is `fc_head` on lean and `block_atts` on beacon. Those three were sections once: across 5248 imports on a mainnet follower none of them reached a millisecond, so they were three rows that never moved in every tree and three label values that never said anything. The work is still counted, just where it happens.

`decode` is a gossip-only section, so `queue` is the only one a fetched block crosses before the chain actor. The req/resp codec has already turned the bytes into a block before any handler sees one, leaving no decode boundary to take; the path reports nothing rather than a zero, since a zero reads as free work rather than as unmeasured work and would drag the decode histogram down with samples that measured nothing. Two consequences: `decode` is a gossip population even though the `source` label allows `sync`, and a fetched block's `total` starts later in its life than a gossiped block's, having never counted the request round trip at all.

On the beacon wire, `decode` for `source="gossip"` spans more than its name says. `BlockArrival::decode_start` is still the wire arrival, but `handed_off` is stamped only once the block has a gossip verdict, so the section also covers the cheap, stateless checks, the stateful check's own `spawn_blocking` task, and the verdict's trip back through the p2p actor's mailbox. There is no wait for a free validation slot to attribute here either: `try_acquire_owned` never blocks, and a message arriving with none free is reported `Ignore(Overloaded)` rather than queued. A block reported that way never reaches the chain actor, so it contributes no import timing at all. A rising `decode` on the beacon wire alone therefore does not mean decoding got slower; check `lean_beacon_gossip_validation_seconds` before assuming so.

`el_wait` and `fcu` are execution-client waits. They are I/O waits rather than work, so a node whose import time is dominated by them is waiting on its execution client, not spending CPU. `el_wait` is only the part of the `engine_newPayload` question the import could not hide behind its own state transition: building the request (a copy of the payload), plus whatever of the round trip was left once that transition finished. For a block whose answer arrived first it is the request's construction alone; how often that is the case depends on the execution client being faster than the transition. The round trip itself is `lean_engine_new_payload_seconds`. The transition that ran meanwhile is `cl` whether or not the import used it, and the log line's `speculation` field says which (`used`, `discarded_invalidated`, `discarded_held` or `discarded_mismatch`), so a block whose `store` holds a second transition says so.

Before lambdaclass/ethlambda#917 a beacon block reported `engine` where it now reports `el_wait`, and one `stf` section where it now reports `cl` and `store` (`stf` was `cl` plus `store`, less `writer_wait`). A query over both needs both names; lean's `stf` is unchanged.

The `source` label has two values, `gossip` and `sync` (req/resp backfill). Two populations are deliberately absent. A block re-delivered to itself because its slot had not started reports under the source it first arrived on, since the hold is already visible as its `defer` section and a third label value would take the block out of the population it belongs to for every section it has left. A block this node built itself is not measured at all: it crossed no wire, so it has no `decode` and an empty `queue` taken when the import began. Both still appear in the log, which names them `deferred` and `local`.

Series appear as blocks arrive rather than being seeded, since a third of the phases are beacon-only and a lean node can never write to them.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_block_import_phase_seconds` | Histogram | Time one section of a block's import, or of the arrival carrying it, took | Per section that ran, on each import, hold or failure | phase (see below); source=gossip,sync | 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 4, 6, 8, 12, 16, 32 |
| `lean_engine_speculation_total` | Counter | State transitions the chain actor ran while the `engine_newPayload` round trip was in flight, by what became of them | Per beacon block asked of an execution client that has its parent's post-state and passes the checks `on_block` makes before its transition (not from the future, past the finalized epoch's start, on the finalized chain); a block refused by one of those is asked about but gets no speculation and is not counted | outcome=used,discarded_invalidated,discarded_held,discarded_mismatch | |
| `lean_engine_new_payload_seconds` | Histogram | Time the execution client took to answer `engine_newPayload*`, from the request to the answer, retry ladder included: a pre-gloas block's payload, or from gloas on the payload an envelope reveals. For a block the import runs the state transition meanwhile, so this is the execution client's processing time, not what the import waited (the `el_wait` phase) | Per request sent: each pre-gloas beacon block, and each gloas envelope that passed its consensus checks | outcome=valid,optimistic,invalidated,no_verdict (`no_verdict`: the whole retry ladder with no answer, or one attempt answered with a JSON-RPC error, which is not retried) | 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 4, 6, 8, 12, 16, 32 |
| `lean_block_import_cascade_blocks` | Histogram | Blocks one arrival put through the import path (attempts, so a block that ends held or pended counts) | Once per arriving block message | | 1, 2, 3, 5, 8, 16, 32, 64, 128 |

Per-block phases, in the order a block crosses them, plus `total` for a completed import:

| Phase | What it covers | Chain |
|-------|----------------|-------|
| `decode` | Snappy decompression, SSZ decode and the root the p2p handler computes; on the beacon wire this also spans gossip validation. Gossip only; see above | both |
| `queue` | The wait in the chain actor's mailbox | both |
| `defer` | Held because the block's own slot had not started yet | beacon |
| `guards` | Finality and future-slot checks, the already-imported check, the parent-state lookup | both |
| `preamble` | The checks `store::on_block` makes before verifying: parent state load, duplicate attestation data scan | lean |
| `parent_wait` | Held because the parent had no post-state | both |
| `cascade_wait` | Between the parent's import finishing and this block being popped off the cascade queue | both |
| `da_check` | The custody-column availability check itself, not the wait | beacon |
| `columns_wait` | Held because custody columns had not all arrived | beacon |
| `cl` | Beacon: the block's state transition, computed ahead of `fork_choice::on_block`, during the `engine_newPayload` round trip when there is one. It counts a transition that was then discarded (an `INVALIDATED` verdict, which makes `store` run it again) or whose block was held. At an epoch's first block it also builds the new checkpoint's balances and the unslashed target balances, which `store` would otherwise build | beacon |
| `el_wait` | What the `engine_newPayload` question cost beyond the state transition that ran meanwhile: building and sending the request (a copy of the payload), and the wait for the verdict left once that transition finished. Observed as `0` for every block with no request to send (no execution client, pre-merge, gloas), and as the request's construction alone for a block whose answer was in before the transition finished. Larger when the execution client was slower than the transition, or gave no answer (the rest of its retry ladder, block held) | beacon |
| `verify_struct` | Participant bounds checks and pubkey resolution | lean |
| `verify_crypto` | The leanVM multi-message aggregate verification | lean |
| `stf` | Lean: the state transition | lean |
| `store` | Beacon: `fork_choice::on_block` given the `cl` transition, after the verdict: the block, its post-state and its fork-choice node written to the store, timeliness and the proposer boost, gloas's payload attestations, the checkpoints and the unrealized justification. Excludes `writer_wait`, which is nested inside it | beacon |
| `writer_wait` | Beacon only: the importer's blocking hand-off of the post-state to the storage crate's background writer, which waits while the writer's queue is full. Subtracted from `store`, so `store` and `writer_wait` do not overlap | beacon |
| `db_write` | The block write and handing the post-state off to the storage crate's background writer; the state's own encode/diff/commit cost is `lean_state_write_seconds` instead, not this row | lean |
| `fc_head` | `update_head` | lean |
| `block_atts` | Replaying the block's own attestations and slashings into fork choice | beacon |
| `total` | The whole import, wire to post-state, spanning any holds. Only on a completed import | both |

Per-arrival phases, charged once per arriving message however many blocks its cascade imported:

| Phase | What it covers |
|-------|----------------|
| `arrival` | The whole handler call: the cascade plus everything after it |
| `cascade` | The block drain alone |
| `prune` | `prune_old_data` after the cascade (lean) |
| `get_head` | `fork_choice::get_head` (beacon) |
| `fcu` | The `engine_forkchoiceUpdated` round trip (beacon) |

### Block Telemetry

Present only with `--telemetry.clickhouse-url`; see [Block telemetry](./telemetry.md). Both series are published at zero at startup, so a node whose inserts never succeed shows a rising failure count next to zero inserted rows instead of no series.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_telemetry_rows_total` | Counter | `block_events` rows, by what became of them | On every successful insert, and on every row dropped (channel full, backlog past its cap, a batch ClickHouse refused, or rows the shutdown flush could not deliver) | outcome=inserted,dropped |
| `lean_telemetry_insert_failures_total` | Counter | Failed ClickHouse insert attempts, refusals included | On every failed insert; a failed best-effort schema statement alone is not counted | |

### Gossip Arrival Timing

These histograms record the absolute distance between a gossip message's arrival and the start of the interval it was due in, so an arrival that is early by some amount and one that is late by the same amount land in the same bucket; the counters' `position` label is what tells them apart. `inside` means the message arrived within the interval it was due in, not merely somewhere in the right slot: an attestation for slot 10 that lands during slot 10's interval 2 is `after`, not `inside`, since it missed the AttestationProduction interval it was actually due in.

The bucket boundaries are the interval and slot edges of the default 4-second cadence. Prometheus fixes buckets when a histogram is registered, so a network that sets `MILLISECONDS_PER_SLOT` reads these histograms against the default grid rather than its own; the `position` label still follows the configured interval width.

Blocks anchor to interval 0 of their own slot and attestations to interval 1 of their data slot; both are unbounded above, so a message that never arrives close to real time can be arbitrarily late. Aggregates anchor instead to the most recent aggregation-interval boundary rather than their own data slot, since a stale-group catch-up aggregate can carry a `data.slot` several slots in the past; anchoring to the latest boundary bounds the delay to one slot and rules out `before` entirely.

Only gossip-received blocks are sampled here: blocks fetched via req/resp during sync are excluded, since sync backfill delivers blocks long after they were due and would swamp these histograms with catch-up noise rather than gossip-health signal.

The aggregate metrics do include an aggregator's own freshly produced aggregates, which never come back over gossip; without them an aggregator would report an empty aggregate profile. The two populations are not quite the same measurement: delivery of a locally produced aggregate is held until the interval-2 boundary, so it lands near zero unless proving overran the interval, whereas a received one adds propagation on top of whenever the producer managed to publish it.

In practice the distribution is bimodal and dominated by production rather than propagation: a mode in the lowest bucket for aggregates that made their interval, plus a tail for those whose proving overran it. A late aggregate is late for every node at once, so that tail shows up on receivers too and is not evidence of a slow network. Read a rising tail as aggregation cost, and cross-check `lean_pq_sig_aggregated_signatures_building_time_seconds` and `lean_committee_signatures_aggregation_time_seconds` to confirm.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_gossip_block_arrival_delay_seconds` | Histogram | Absolute delay between a gossip block's arrival and the start of the interval it was due in | On gossip block receipt, before import | | 0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.4, 4, 8, 16 |
| `lean_gossip_attestation_arrival_delay_seconds` | Histogram | Absolute delay between a gossip attestation's arrival and the start of the interval it was due in | On gossip attestation receipt | | 0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.4, 4, 8, 16 |
| `lean_gossip_aggregation_arrival_delay_seconds` | Histogram | Absolute delay between an aggregate becoming available (gossip receipt, or local production) and the most recent aggregation-interval boundary at or before it | On gossip aggregated-attestation receipt, or on local aggregate production | | 0.05, 0.1, 0.2, 0.4, 0.8, 1.2, 1.6, 2.4, 4, 8, 16 |
| `lean_gossip_block_arrival_total` | Counter | Gossip blocks by arrival position relative to the interval they were due in | On gossip block receipt, before import | position=before,inside,after | |
| `lean_gossip_attestation_arrival_total` | Counter | Gossip attestations by arrival position relative to the interval they were due in | On gossip attestation receipt | position=before,inside,after | |
| `lean_gossip_aggregation_arrival_total` | Counter | Aggregates by arrival position relative to the most recent aggregation-interval boundary | On gossip aggregated-attestation receipt, or on local aggregate production | position=inside,after | |

### Storage

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_table_bytes` | Gauge | Estimated byte size of a storage table (key + value bytes) | After each processed block (one update per table); retains its previous value on empty slots | table=`<table_name>` |
| `lean_state_write_queue_depth` | Gauge | States handed to the background writer but not yet committed | On every hand-off and on every commit | |
| `lean_state_write_seconds` | Histogram | Time the background writer spends encoding, diffing and committing one state | Per state written | |
| `lean_state_cache_lookups_total` | Counter | State cache lookups, by the `Store` method that made them, the kind of state asked for, and whether the cache held it | On every `get_state` (and the writer's own parent read), `has_state` and `cached_state` call | method=get_state,has_state,cached_state<br>kind=block,checkpoint<br>result=hit,miss |
| `lean_state_rebuilds_total` | Counter | Block states read back from storage after missing the cache and the write buffer, by whether the read did the rebuild or waited on one already under way for that root | On every `get_state` miss (and the writer's own parent read) that reads a state back from storage, or takes the state a rebuild under way read; a miss that finds no state, finds it cached by the time it leads, or fails counts as neither. Both roles are seeded at zero | role=led,joined |
| `lean_beacon_proto_array_rebuilds_total` | Counter | Full rebuilds of the cached beacon fork-choice weights, by what made the cache stale | On a head computation that found the cache stale or not following its inputs | reason=unbuilt,prune,removal,balances,rules,coverage,link,underflow |
| `lean_beacon_proto_array_rebuild_seconds` | Histogram | Time to rebuild the cached beacon fork-choice weights from every latest message | Per rebuild | |

**`lean_beacon_proto_array_rebuilds_total` should move about once per epoch.**
The beacon head computation reads vote weights the store keeps current as votes
arrive, and rebuilds them from every latest message only when its inputs move
under it: `balances` when the justified checkpoint moves, `prune` when finality
prunes the block index (the two usually land together, and one rebuild covers
both), `unbuilt` once per process. `removal` follows a payload invalidation or the
restart head repair, `rules` the gloas fork boundary. `coverage` means a block
reached the index without `Store::insert_fork_choice_node`: `on_block` always
inserts one, so outside tests and bootstrap a steady rate of it is worth a look
(an API read racing a block import can cost one now and then). `underflow` is a
bug: the cache repaired itself, and a warning in the log names the validator.

**On a beacon follower, watch `lean_table_bytes{table="data_columns"}`.** Every
other table's series either stays flat or is bounded by pruning; `data_columns`
backs `Table::DataColumns`, the one table with no pruning rule (see
[data_storage.md](./data_storage.md#datacolumns)), so this is the disk-growth
trajectory for the whole node. Budget roughly 360 KB per slot across the
columns this node custodies at the blob cap, nearer 1 GB per day at current
mainnet blob counts, and size the disk against however long the node is meant
to run before a pruner exists.

**`lean_state_write_queue_depth` is the early warning for a slow disk.** Up to
three states can be in flight without the importer ever blocking — two queued
plus the one the writer thread is currently encoding, diffing and committing —
so a depth resting at or below three is healthy overlap. A depth climbing past
three means `insert_state` blocked on the full channel waiting for the writer,
and `lean_state_write_seconds` says whether that time went into the encode or
the commit. A depth that stays at zero means the writer has nothing
outstanding.

**Read `lean_state_cache_lookups_total` per `method`, not summed.**
`cached_state` with `kind="block"` is gossip validation's lookup of the voted
or parent block's state, made once per attestation and aggregate, so it runs far
more often than the other two and a summed rate is mostly its own. A `get_state`
or `has_state` miss means the state was not resident and came from the writer's
buffer or RocksDB. A `cached_state` miss with `kind="checkpoint"` means fork
choice's `checkpoint_state` rebuilt the state, running `process_slots` up to the
epoch boundary when the checkpoint's block precedes it.

**`lean_state_rebuilds_total{role="led"}` is the number of states actually
read and decoded from storage.** A beacon rebuild costs about a second of CPU
and several hundred megabytes at its peak, so this is the series to watch for
resident-memory spikes. `role="joined"` counts misses that found a rebuild of
the same root already under way and took the state it read instead, so every
join has the lead it waited on beside it. A lookup that finds no state for
its root, or fails, counts under neither, and so does a lead that finds the
state already cached by a rebuild that settled since its own miss, along with
whoever waited on it. A burst of joins next to a single lead is the pattern a
late block's custody columns produce, each gossiped one that gossip queued
checked on its own task against a parent state that has left the cache.

### Beacon Gossip Validation

Every beacon gossip message gets a verdict before gossipsub forwards it
(`validate_messages()` is on for the beacon wire only), `beacon_aggregate_and_proof`
and `beacon_attestation_{subnet_id}` included: both are validated the same way
blocks and columns are, in `ethlambda_state_transition::beacon::gossip::{aggregate,attestation}`.
See [beacon_wire.md](./beacon_wire.md#gossip) for the flow and
[beacon_wire.md](./beacon_wire.md#aggregate-attestations) for the two topics'
own section. These are ethlambda-specific, not part of the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_gossip_validation_total` | Counter | Verdicts, by topic kind, outcome and reason | On every verdict reported to gossipsub | kind, outcome=accept,queue,ignore,reject, reason | |
| `lean_beacon_gossip_validation_seconds` | Histogram | Time from a message's arrival to its verdict | On every verdict reported to gossipsub | kind | 0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8 |
| `lean_beacon_gossip_verdict_expired_total` | Counter | Verdicts that arrived after gossipsub evicted the message, so an Accept propagated nothing | When `report_message_validation_result` returns `false` | kind | |
| `lean_beacon_gossip_parked_votes_total` | Counter | Subnet attestations and aggregates whose verdict waited for their block's post-state, by what happened to them | When a vote is parked, refused by the full queue (or by the half of it votes for a block not stored yet may take), checked again, or past its deadline. `rechecked` and `expired` also count a vote checked again at once because its block was announced before its first verdict arrived, which is never `parked` | kind, result=parked,full,rechecked,expired | |
| `lean_beacon_gossip_parked_votes` | Gauge | Votes parked right now | On every park, release and sweep | | |

`kind` is the topic kind, with every `data_column_sidecar_{subnet}` sharing the
label `data_column_sidecar`, every `beacon_attestation_{subnet_id}` sharing
`beacon_attestation` and every `sync_committee_{subnet_id}` sharing
`sync_committee`. The gloas topics `execution_payload`,
`payload_attestation_message`, `execution_payload_bid` and
`proposer_preferences` are labelled by their own name. `queue` means
IGNORE to gossipsub while the chain actor still receives the object and parks
it; of the gloas topics only `execution_payload` answers it, for an envelope
whose block is not known yet (`block_unknown`), has no post-state yet
(`block_not_ready`), or has one that is not in the cache the checks read
(`state_not_cached`, as when the block was imported moments ago; the actor
verifies the signature itself, so the envelope is forwarded rather than dropped).
`beacon_block` answers `queue` for an unknown parent (`parent_unknown`), a
parent without a cached post-state (`parent_not_ready`), a slot past the parent
state's lookahead (`shuffling_unavailable`) and, from gloas, a block built on
its parent's FULL payload before the parent's envelope is verified
(`parent_payload_unverified`): the chain actor holds that block until the
envelope verifies. When the execution client has found that parent's payload
invalid, nothing will verify it, and the block is ignored instead
(`parent_payload_invalid`). The aggregate, attestation,
`payload_attestation_message`, `execution_payload_bid` and `proposer_preferences`
topics never answer `queue`. An aggregate or a subnet attestation whose vote
block is not stored yet, or has no cached post-state yet
(`IgnoreReason::UnknownBlock`/`StateUnavailable`), is held anyway, though not
as `queue`: its verdict is withheld while it waits for the block's import, then
its checks run again, on a permit pool of their own (`pool="recheck"`)
(`lean_beacon_gossip_parked_votes_total`, and
`crates/net/p2p/src/beacon/parked_votes.rs`). A vote whose block was imported
but whose state has left the cache is checked once more at once and not held. A vote counted under those two
reasons is one still waiting at its deadline, 2.5 s after it arrived, one the
full queue refused, or one whose second check still found its block or state
missing. Its time to verdict includes the wait, so
`lean_beacon_gossip_validation_seconds` for these two kinds reads up to that
deadline. **`verdict_expired_total` should stay at
zero**: a rising count means validation is too slow for gossipsub's message
cache.

The two topics add reasons the others do not, all `reason` label values on
`lean_beacon_gossip_validation_total`: `outside_epoch_window`, `covered_bits`
(aggregate only), `unknown_block`, `state_unavailable`,
`finalized_not_ancestor`, `ancestry_unknown`, `payload_envelope_unseen` and
`payload_optimistic` (gloas only) on the ignore side;
`epoch_mismatch`, `no_participants` (aggregate only), `non_zero_data_index`,
`committee_bits` (aggregate only), `committee_index`, `bits_length` (aggregate
only), `not_aggregator` (aggregate only), `not_in_committee`,
`unknown_validator`, `selection_proof` (aggregate only),
`aggregator_signature` (aggregate only), `aggregate_signature` (aggregate
only), `target_not_ancestor`, `wrong_subnet` (attestation only), and gloas's
`data_index_out_of_range`, `same_slot_payload_flag` and `payload_invalid` on the
reject side. The builder market topics add, on the ignore side,
`pre_gloas_slot`, `not_current_or_next_slot`, `not_highest_bid`,
`beyond_lookahead`, `preferences_unseen`, `fee_recipient_mismatch`,
`parent_payload_unknown`, `gas_limit_incompatible`, `not_on_head_branch`,
`builder_cannot_cover`, `builder_may_exit`, `slot_started` and
`impossible_dependent_root`, and on the reject side `execution_payment_nonzero`,
`block_hash_equals_parent`, `prev_randao`, `unknown_builder`,
`not_payload_builder`, `inactive_builder` and `dependent_root_too_late`; a bid
over its size cap is `malformed`.
The sync committee topics add `sync_committee_unavailable` (the head
state's committees cannot answer for the message's period) on the ignore side
and `subcommittee_index` (contribution only) on the reject side; they reuse
`not_current_slot`, `already_seen`, `covered_bits`, `no_participants`,
`not_aggregator`, `not_in_committee`, `unknown_validator`, `selection_proof`,
`aggregator_signature`, `aggregate_signature`, `wrong_subnet` and
`bad_signature`. `already_seen`, `overloaded` and `unsupported_fork` are shared with the
other topics: `unsupported_fork` is an ignore reason for a message of a fork this
build has no gossip rules for, so an honest peer past the fork epoch is not
scored as a bad decoder. Gloas blocks, data columns, aggregates and attestations
are validated, so they carry their own verdict reasons instead.

`beacon_block` has one ignore reason of its own, `signature_unverified`: a
block whose parent has no post-state yet, and whose proposer signature no
cached state could check (no head state cached, or a proposer newer than the
head state). It is dropped rather than queued, so it never reaches the chain
actor. A resumed node caches its head state at startup, so a restart alone
does not produce it.

Four permit pools bound the blocking-thread half of validation:
`gossip_validation_permits` for blocks, columns and envelopes,
`attestation_validation_permits` for aggregates, subnet attestations and
payload votes, `operation_validation_permits` for the slashing, exit and BLS
change topics, and `builder_validation_permits` for bids and proposer
preferences. They are deliberately separate: a mainnet slot's worth of aggregates and backbone
attestations arrives every slot, not only during a range sync, and sharing one
pool would let that burst answer `Ignore(Overloaded)` for a block or a column
instead. `sync_validation_permits` (sync committee messages and contributions)
is a fifth, and `column_check_permits` bounds the checks on fetched columns and
envelopes, which await a permit instead of failing. A permit exhausted on a
gossip pool shows up as `outcome="ignore",reason="overloaded"` on
`lean_beacon_gossip_validation_total` and, per pool, on
`lean_beacon_validation_permit_exhausted_total` below.

#### Validation contention

These answer whether validation competes with block import and epoch precompute
for CPU. They only measure: no pool size, schedule or verdict depends on them.
ethlambda-specific, not part of the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_validation_permits_in_use` | Gauge | Permits held per pool: blocking tasks queued or running | A permit is acquired / released | pool=gossip,attestation,operation,builder,sync,column_check,recheck | |
| `lean_beacon_validation_permit_exhausted_total` | Counter | Objects reported `Ignore(Overloaded)` because their pool had no free permit | On each failed `try_acquire` | pool=gossip,attestation,operation,builder,sync | |
| `lean_beacon_validation_queue_seconds` | Histogram | Time from `spawn_blocking` being called to the closure starting (tokio blocking-pool queueing) | When the closure starts | kind | 0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4 |
| `lean_beacon_validation_run_seconds` | Histogram | Run time of the closure itself. A batch of up to 64 parked votes checked again is one closure, timed under `beacon_attestation_recheck` or `beacon_aggregate_and_proof_recheck` | When the closure ends (panic included) | kind | same as above |
| `lean_beacon_column_check_permit_wait_seconds` | Histogram | Time a block's fetched or replayed columns (their prechecks, or a further KZG sub-batch) or a fetched envelope waited for a `column_check` permit | When the permit is granted | kind=column_check,envelope_check | same as above |
| `lean_beacon_epoch_precompute_running` | Gauge | 1 while an epoch precompute worker runs its advance | Worker start / end | | |

`kind` on the queue and run histograms is the gossip topic kind above for gossip
validation. `column_check` and `envelope_check` are the tasks of
`check_and_forward` (fetched and replayed columns) and of the envelope checks:
their queue delay is measured from `spawn_blocking`, after the permit wait, which
has its own histogram, so the two add up. `column_check` covers both stages of a
block's columns (see [Data column sidecars](beacon_wire.md#data-column-sidecars)):
its prechecks, which wait for the group's permit, and each KZG sub-batch. The
first sub-batch runs on the permit the prechecks held, so it has no permit wait of
its own; each further one waits for its own. The run histogram therefore mixes
the two stages, and the prechecks' share of a permit hold is not measured on its
own. The in-use gauge counts a task from its
permit being taken, so one waiting in the blocking pool counts too; it is a count
of admitted work, not of busy threads. A block's columns hold one permit from
their prechecks through their first sub-batch, so between the two the gauge counts
a permit no thread is using. Only
`lean_beacon_validation_queue_seconds` isolates time spent waiting for a thread.

`lean_beacon_epoch_precompute_running` is set when the worker's closure starts
and cleared when it ends, so the interval matches
`lean_beacon_epoch_precompute_seconds` (which gives a duration, not an overlap
with other series). At most one worker runs at a time.

Block import needs no new series: `lean_block_import_phase_seconds{phase="queue"}`
is already the wait in the chain actor's mailbox before the import starts (see
Block Import Timing).

**Does validation compete with import?** Plot these on one panel:

```promql
# Validation work admitted, waiting for a thread, and refused
sum(lean_beacon_validation_permits_in_use)
histogram_quantile(0.99, sum by (le) (rate(lean_beacon_validation_queue_seconds_bucket[5m])))
sum by (pool) (rate(lean_beacon_validation_permit_exhausted_total[5m]))

# Against import's state transition
histogram_quantile(0.99, sum by (le) (rate(lean_block_import_phase_seconds_bucket{phase="cl"}[5m])))

# Precompute overlap: fraction of the window a worker ran
avg_over_time(lean_beacon_epoch_precompute_running[5m])
```

Reading it: if STF p99 rises in the windows where queue-delay p99 or in-use
rises, the two share threads (the tokio blocking pool, or cores). If queue delay
stays near zero and STF p99 still moves, suspect cores instead: validation's CPU
share is roughly `sum(rate(lean_beacon_validation_run_seconds_sum[5m]))`, in
cores. To see whether precompute hurts import, compare STF p99 in windows where
`lean_beacon_epoch_precompute_running` is 1 against windows where it is 0.

### Beacon Peer Scoring

Gossipsub peer scoring runs on the beacon wire only; see
[beacon_wire.md](./beacon_wire.md#peer-scoring) for the parameters and the
mesh-delivery gate. These are ethlambda-specific, not part of the leanMetrics
spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_gossipsub_peers_by_score` | Gauge | Gossipsub peers by score band | Every 10 s, in the swarm task | band=non_negative,negative,below_gossip,below_publish,below_graylist | |
| `lean_gossipsub_score_disconnects_total` | Counter | Peers disconnected for a gossipsub score below the graylist (-16000) | When a Reject takes a peer there, or the 10 s check finds one | | |
| `lean_gossipsub_ip_bans_total` | Counter | IPs banned for ten minutes after three different peer ids were evicted from them, within ten minutes, for scores below the graylist | When the third eviction is counted | | |
| `lean_gossipsub_banned_ip_disconnects_total` | Counter | Connections closed for being opened from a banned IP | When such a connection is established | | |
| `lean_gossipsub_departed_peer_evictions_total` | Counter | Peers whose eviction was counted against their IP after their last connection closed, for Rejects reported once they had left | When a departed peer's score falls below the graylist, or the Rejects reported since it left add up to the graylist's penalty (thirteen on one scored topic) | | |
| `lean_gossipsub_refused_peer_disconnects_total` | Counter | Connections closed for being opened by a peer id whose eviction was counted after it left, inside its ten-minute ban | When such a connection is established | | |
| `lean_gossipsub_slow_peer_disconnects_total` | Counter | Peers disconnected for failing to take gossipsub messages in every 10 s check for a minute (a dead gossipsub stream pins its send queue in memory). A report counts only above `SLOW_PEER_REPORT_THRESHOLD` failures, and one check disconnects at most `MAX_SLOW_PEER_DISCONNECTS_PER_CHECK` peers | When the 10 s check disconnects one | | |
| `lean_gossipsub_mesh_delivery_scoring` | Gauge | 1 while mesh message deliveries (P3) are scored, 0 while the head lags the wall clock or is warming up after catching up | Every slot, on the scoring refresh | | |

The bands are mutually exclusive and split at the gossip (-4000), publish
(-8000) and graylist (-16000) thresholds, so they add up to the peers
gossipsub knows. `below_graylist` counts the peers that same pass is about to
disconnect, so it should not hold a value across passes. A persistent
`below_gossip`/`below_publish` population points at slow peers first: a full
send queue costs a peer 10 points per dropped message.

### Beacon Block Publication

`POST /eth/v2/beacon/blocks` computes every blob's cells and batch-verifies all
its cell proofs on a blocking thread before it gossips anything, then builds the
block's data column sidecars; at the blob cap that is thousands of cells on the
proposal's critical path. See [rpc.md](./rpc.md#validator-endpoints). This is
ethlambda-specific, not part of the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_publish_data_columns_seconds` | Histogram | Time to compute and verify a published block's cells and build its data column sidecars | On every published block that carries blobs and whose cells verify | | 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5 |
| `lean_beacon_builder_request_seconds` | Histogram | Time a builder API call took | On every `getHeader`, `registerValidator`, `submitBlindedBlockV2` and `status` call to the configured builder | call=get_header,register_validators,submit_blinded_block,status<br>outcome=ok,no_bid,timeout,unreachable,bad_request,unexpected_status,unexpected_success,redirected,invalid_response,unsupported_fork,encode | 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 0.75, 1, 2, 5, 10 |
| `lean_beacon_builder_registrations_total` | Counter | Validator registrations received, by what became of them (`duplicate`: superseded by a newer registration of the same validator in the request) | On every `register_validator` request | outcome=forwarded,failed,dropped,duplicate | |
| `lean_beacon_builder_bid_rejections_total` | Counter | Builder bids refused before selection, by reason | On every bid that fails validation or the state transition | reason=parent_hash,prev_randao,timestamp,block_number,withdrawals,too_many_blobs,blob_gas,gas_limit,signature,state_transition | |
| `lean_beacon_builder_payload_source_total` | Counter | Blocks produced with a builder configured, by where the payload came from | On every produced block when `--builder` is set | source=local,builder | |
| `lean_beacon_builder_fallback_total` | Counter | Proposals the circuit breaker kept from the builder, by reason | On every proposal by a registered proposer that the breaker trips for | reason=syncing,optimistic_head,no_finality,consecutive_skips,skips_per_epoch | |

### Beacon Committee Cache

`ethlambda beacon` derives an epoch's attester committees with one whole-epoch
shuffle and keeps the result in `CommitteeCache`, keyed by epoch and the block
that decided the shuffling. The cache itself lives in the `Store`
(`crates/storage/src/committee_cache.rs`), shared by both actors: the chain
actor's own attestation processing and p2p's gossip validation for
`beacon_aggregate_and_proof`/`beacon_attestation_{subnet_id}` read the same
entries rather than each keeping a copy, which is what lets a validation task
and the actor race a shuffle at an epoch boundary and have only the first one
pay for it. `CommitteeCacheExt` in
`crates/blockchain/state_transition/src/beacon/helpers/accessors.rs` is the
consensus-logic wrapper (`ShufflingKey` derivation, the shuffle itself) around
the storage-side container. This is ethlambda-specific, not part of the
leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_beacon_committee_cache_lookups_total` | Counter | Committee lookups, by whether the cache served them | On every `CommitteeCacheExt::committees` call: the state transition's, fork choice's and p2p's gossip validation's attestation processing | result=hit,miss,unkeyable |
| `lean_beacon_signature_batch_disagreements_total` | Counter | Signature batches that failed although the set the search for the failing one narrowed to verifies on its own: a bug in the batch check. The block is rejected anyway, so any non-zero value means valid blocks may be refused | When a block's deferred signature batch fails and the set its bisection lands on passes alone | |

**Read the miss rate against the epoch rate, not the hit rate.** A follower on
one chain misses about once per epoch, when the first block of a new epoch asks
for that epoch's shuffling, and hits on everything else. Misses that track
imports instead mean entries are being evicted and rebuilt, which happens when
more branches are being imported at once than the cache has room for; each miss
is a registry scan plus a whole-epoch shuffle on the import thread. `unkeyable`
is a lookup the cache could not key at all, mostly the genesis state asking
about its own first epochs, and should be zero on a checkpoint-synced follower.

### Beacon Total Active Balance Cache

The total active balance (the divisor of every attestation's base reward and of
the sync aggregate's rewards) is one registry pass, and an ordinary block asks
for it about nine times. `ActiveBalanceCache` in the `Store` keeps it per epoch,
keyed by the epoch and the block root that fixes it. This is ethlambda-specific,
not part of the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_beacon_total_active_balance_lookups_total` | Counter | Total active balance lookups, by whether the cache served them | On every `ActiveBalanceCacheExt::total_active_balance` call: block processing's attestations, sync aggregate and exit/consolidation churn | result=hit,miss,unkeyable |
| `lean_beacon_pubkey_index_lookups_total` | Counter | Pubkey to validator-index lookups in block processing, by whether the pubkey index cache served them | Per sync committee seat, and per pubkey of a withdrawal or consolidation request; `fallback` is a registry search (also counted when the pubkey is not registered) | result=hit,fallback |

Expect one miss per epoch per chain, and hits otherwise. `unkeyable` is the
genesis state asking about its own epoch, and should be zero on a
checkpoint-synced follower.

### Beacon Justified Balances

Beacon fork choice weighs every vote by the voter's effective balance at the
justified checkpoint. `justified_balances` (in
`crates/blockchain/state_transition/src/beacon/fork_choice.rs`) flattens that
state into one array, keyed by the justified checkpoint and rebuilt on the first
`get_head` after the checkpoint moves. This is ethlambda-specific, not part of
the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_beacon_justified_balances_lookups_total` | Counter | Snapshot lookups, by whether the cached snapshot served them | On every `justified_balances` call: `get_head`'s weights, the proposer boost, and the reorg helpers | result=hit,miss |
| `lean_beacon_justified_balances_build_seconds` | Histogram | Time to build one snapshot from the checkpoint state | On every miss, around the registry pass (the checkpoint state lookup is not included) | |

**Read the miss rate against the justified-checkpoint rate**: about one miss
per justified checkpoint change, so a handful per hour on a healthy chain.
Misses that track `get_head` calls mean the justified checkpoint is flapping
between branches, or the snapshot is being replaced between two readers.

### Beacon Epoch Precompute

The beacon chain actor advances the head state across the next epoch boundary
ahead of time, so the first block of an epoch does not run `process_epoch` on
the import path. See "Epoch-transition precompute" in
[`beacon_stf.md`](beacon_stf.md). This is ethlambda-specific, not part of the
leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_epoch_precompute_lookups_total` | Counter | Epoch-crossing block transitions, by whether a precomputed boundary state was cached | On each state transition of a block whose parent is before the block's epoch start and whose block is at or after it. Usually once per import; twice when the import runs the transition again (a speculation computed during the `engine_newPayload` round trip and then discarded for an `INVALIDATED` verdict, or re-checked in a debug build), and once for a block held after its speculation ran | result=hit,miss | |
| `lean_beacon_epoch_precompute_seconds` | Histogram | Worker time to advance, flush and hash one state | When a precompute worker finishes | | 0.1, 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 4, 8 |
| `lean_beacon_committee_key_sums_warm_seconds` | Histogram | Worker time to sum one epoch's committee keys, off the import path: the sums alone, not the committees they are built from | When a warm-up that built sums finishes; a warm-up that finds them resident records nothing | | 0.05, 0.1, 0.25, 0.5, 1, 2, 4, 8, 16 |
| `lean_beacon_epoch_precompute_started_total` | Counter | Workers started, by trigger | When a worker is spawned | trigger=head,timer | |

**Read the hit ratio against epochs.** On a synced follower nearly every
epoch-crossing import should hit. Misses mean the worker had not finished (the
block raced it, see `lean_beacon_epoch_precompute_seconds` against the slot
duration), the node was syncing, or the entry was evicted from the state cache.
A `timer` start with no matching `head` start means the last slot was skipped.

### Beacon State Transition Phases

Where the time of one beacon state transition goes. `lean_block_import_phase_seconds{phase="cl"}`
says how long an import's transition took; this says which step.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_stf_phase_seconds` | Histogram | Time one step of the beacon state transition took | Once per step per transition, when the step finishes (a step that did not run writes nothing) | context=import,other; phase (see below) | 0.0001, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2, 4 |

`phase` is one of `BEACON_STF_PHASES` (`crates/blockchain/state_transition/src/metrics.rs`):

| Phase | Covers |
|-------|--------|
| `process_slots` | Advancing the state to the block's slot, **excluding** epoch work: per-slot root bookkeeping, fork upgrades, the closing flush |
| `process_epoch` | The epoch transition, once per boundary crossed (a long skip observes it several times) |
| `block_signature` | The proposer's signature over the block, when the caller asked for result validation |
| `block_header` | The header check, including the hash of the block body it commits to |
| `randao` | The mix update and the building of the reveal's signature set; the reveal (and, on gloas, the bid pending before it) is verified in `batch_signatures` |
| `eth1_data` | The eth1 vote |
| `execution_payload` | Withdrawals and the execution payload; gloas: the parent payload, then the withdrawals and the bid, two observations per block |
| `proposer_slashings`, `attester_slashings`, `attestations`, `deposits`, `voluntary_exits`, `bls_to_execution_changes`, `payload_attestations` | One observation per block for the whole list, absent when the list is empty; the fork must have the list. Through fulu, `attestations` includes the one proposer lookup the whole list shares |
| `execution_requests` | Electra and fulu's requests of the execution layer |
| `sync_aggregate` | The sync aggregate, altair onward |
| `batch_signatures` | The random-weight check of every signature the block's steps deferred (RANDAO reveal, attestations, slashings, exits, BLS changes, sync aggregate). The steps' own phases cover building those signature sets, not verifying them. Observed once per check, so a block can observe it more than once: the reveal's check also verifies whatever is still pending (gloas: the bid), and a slashing, exit or BLS change verifies before it writes. A check that runs inside another phase is taken out of that phase, so the phases do not double count |
| `state_root` | The post-state flush and `hash_tree_root` that checks `block.state_root`; only observed when the caller validates the result |

**`context` keeps background work out of an import's numbers.** The epoch
precompute worker runs `process_epoch` on its own thread while an import runs,
so one series would charge the worker's seconds to whichever import was in
flight. `context="import"` is written only by the import path
(`fork_choice::on_block`'s transition, including the speculative one an import
runs while `engine_newPayload` is in flight; a build with debug assertions also
observes the second transition that checks a used speculation); every other
caller (the precompute worker, checkpoint-state advances, block production,
gossip validation) writes `context="other"`. A dashboard that wants an
import's cost reads `context="import"`; one that wants the precompute worker's
reads `other`, which also holds the other callers, so
`lean_beacon_epoch_precompute_seconds` is the cleaner series for the worker
alone.

### Beacon Pubkey Cache

Every BLS signature check `ethlambda beacon` runs (block import, fork choice,
gossip validation) resolves its signers' compressed public keys to validated
curve points through one process-wide cache: an index table for keys read from
the registry by validator index, and a map keyed by the compressed bytes for
every other key. See `PubkeyCache` in `crates/common/crypto/src/bls.rs`. This is
ethlambda-specific, not part of the leanMetrics spec.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_beacon_pubkey_cache_lookups_total` | Counter | Public keys resolved for a signature check, by whether the cache already held them | Once per signature check, counting every signer | result=hit,miss |
| `lean_beacon_pubkey_cache_entries` | Gauge | Validated public keys the cache holds, by structure: `table` for keys looked up by validator index, `map` for keys looked up by bytes. A key reached both ways is counted in both. It was one unlabeled series before the label existed; a dashboard or alert reading it needs `sum(lean_beacon_pubkey_cache_entries)` now | On each key added; the cache never removes one | structure=map,table |
| `lean_beacon_pubkey_cache_index_chunks` | Gauge | Chunks of the index table allocated. The table's memory follows this rather than its entry count, since a chunk is allocated in full on its first key | On each chunk allocated; chunks are never freed | |

**Misses should fall to near zero within an epoch of a start**, once every
active validator has signed something the node checked. A steady miss rate
after that means keys the cache is refusing to hold: either the entry bound is
reached (the gauge stops rising), or the keys are invalid, which are never
cached and pay the full check every time. `entries{structure="map"}` is the
map's memory footprint, roughly a decompressed point plus its compressed key per
entry. The table's is `index_chunks` times a chunk's size, since a chunk is
allocated whole and a registry's exited validators leave slots in it empty.

### Data Column Sidecars (Fulu DAS)

`ethlambda beacon` is a fulu data-availability-sampling custodian: it derives
a slice of the column matrix from its own discv5 node id (see
[beacon_wire.md](./beacon_wire.md#data-column-sidecars)), verifies what gossip
and req/resp deliver for that slice, stores what verifies, serves it back to
peers, and refuses to import a fulu block until every column it owes for that
block is on hand. These are ethlambda-specific, not part of the leanMetrics
spec.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_data_columns_stored_total` | Counter | Data column sidecars verified and written to `Table::DataColumns` | On the chain actor storing a sidecar the p2p layer verified | | |
| `lean_data_columns_rejected_total` | Counter | Sidecars the p2p layer's chain checks dropped, by reason | On each drop in `beacon::column_checks`, except an already stored sidecar | reason=already_seen,malformed,future_slot,finalized,not_after_parent,unknown_proposer,bad_signature,wrong_proposer,finalized_not_ancestor,parent_not_ready,inclusion_proof,kzg,internal | |
| `lean_data_column_kzg_verify_seconds` | Histogram | Time spent in one KZG cell-proof batch verification: one sidecar's cells in gossip validation, one sub-batch of at most 16 of one block's sidecars in the chain checks, which for every sub-batch after a block's first is how long it holds its `column_check_permits` permit (see [Data column sidecars](beacon_wire.md#data-column-sidecars)), plus one observation per sidecar if that batch fails and each is re-verified alone | On each KZG batch verification, in gossip validation or the chain checks | | 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0 |
| `lean_data_column_fetch_failures_total` | Counter | `DataColumnsByRoot` lookups this node gave up on, by reason | On lookup abandonment | reason=no_peers,max_retries,peers_exhausted,no_custodian | |
| `lean_blocks_held_for_columns` | Gauge | Blocks held out of fork choice pending their custody columns | On every hold, release, and finality eviction of the held-block set | | |
| `lean_beacon_blocks_refused_before_waiting_total` | Counter | Blocks the chain actor refused instead of parking them for their parent or holding them for their columns, by the precheck rule they broke | On each refusal in `precheck_before_waiting`, whatever path delivered the block. A block waiting for its parent is checked against the head's state for its signature only, and one whose proposer that state does not hold is parked, not counted | reason=not_after_parent,wrong_proposer,unknown_proposer,bad_signature, wait=parent,columns (`wait=parent` only ever has `reason=bad_signature`) | |
| `lean_sidecars_awaiting_parent` | Gauge | Sidecars parked until their block's parent has a post-state | On every park, replay, and finality eviction of the parked set | | |
| `lean_envelopes_awaiting_block` | Gauge | Gloas execution payload envelopes held until their block is imported | On every hold, release, and finality eviction of the held envelopes | | |
| `lean_envelopes_awaiting_columns` | Gauge | Gloas execution payload envelopes held until every sampled column is stored | On every hold, release, and finality eviction of the held envelopes | | |
| `lean_blocks_awaiting_parent_payload` | Gauge | Gloas blocks held until their FULL parent's payload envelope is verified | On every hold, release, and finality eviction of the held blocks | | |
| `lean_engine_get_blobs_total` | Counter | `engine_getBlobsV2` attempts for held fulu blocks, by outcome | On each answer of the one attempt made at a block's first hold | outcome=hit,miss,error | |
| `lean_engine_get_blobs_skipped_total` | Counter | Held fulu blocks not asked about because the ask budget was spent | On a hold that would otherwise ask, before its precheck | reason=slot_budget,in_flight | |
| `lean_engine_get_blobs_duration_seconds` | Histogram | Time for one `engine_getBlobsV2` round trip | On each attempt, whatever its outcome | | 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0 |
| `lean_engine_blobs_to_columns_seconds` | Histogram | Time to build custody data column sidecars from execution-client blobs | On each build that reaches the cell computation, off the actor thread | | 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0 |
| `lean_engine_blob_columns_refused_total` | Counter | Data columns built from execution-client blobs that the chain checks refused, so neither published nor stored | On each built column refused, once; a column another route stored meanwhile is not counted | reason=kzg,wrong_proposer,inclusion_proof,... (the refusing rule's label) | |
| `lean_data_columns_from_execution_layer_total` | Counter | Data column sidecars built from the execution client's blobs, by what p2p did with them | On each hand-over, once per result, incremented by the column count | result=published,no_digest,already_seen,not_custody | |

`lean_engine_get_blobs_total` and its siblings cover the execution-client path
(`docs/beacon_engine.md`, "Blobs from the execution client"). A high `miss`
share means the execution client's blob pool lacks the blobs, which is normal
for a syncing execution client; `already_seen` in
`lean_data_columns_from_execution_layer_total` counts columns gossip delivered
first.

`lean_data_columns_rejected_total` counts the chain checks, which run in the
p2p layer on every sidecar gossip did not accept: every fetched sidecar, a
gossiped one reported `Queue` or `Ignore(Overloaded)`, and a parked one sent
back once its parent imported. A gossiped sidecar is judged first by the
gossip rules and counted in
`lean_beacon_gossip_validation_total{kind="data_column_sidecar"}`; the reasons
here are that counter's reason labels, except `already_seen`, which here
counts a sidecar repeating a block and column index already in the same call
(one peer's answer, say), dropped without being judged. `internal` also counts
the sidecars a panic inside the checks cost, which are dropped (each one
whose own checks panicked, or a whole group or KZG sub-batch whose task did).
The chain actor stores what reaches it without checking it again.

**Watch `lean_blocks_held_for_columns`.** It is the first symptom of a stalled
availability gate, and a healthy node returns it to zero within a slot or two
of a hold: fetch or gossip should complete well inside the retry ladder
`lean_data_column_fetch_failures_total` counts down. A gauge that sits above
zero for several slots means either the fetch is failing — check whether
`lean_data_column_fetch_failures_total`'s `no_peers`, `max_retries` or
`peers_exhausted` reason is climbing (the last: every connected peer failed a
request or sent an invalid sidecar in one lookup) — or no reachable peer
actually serves the missing columns, which
the `no_custodian` reason counts: a lookup that ends without finding anyone
connected holding the missing columns, because none is known to custody them
or every peer asked after the block's slot answered without them.
Short of that, only finality passing the held block's slot clears it, which
can be minutes away.

**Read `lean_sidecars_awaiting_parent` beside it.** A sidecar whose block's
parent has no post-state yet is parked rather than dropped, and a held block is
precisely a block with no post-state, so the two gauges rise together while the
gate waits: held blocks on one, their children's columns on the other. Both
returning to zero is a recovered hold. `lean_sidecars_awaiting_parent` climbing
without coming back down while `lean_blocks_held_for_columns` stays above zero
is the signature of a gate that is not recovering. The parked queue is
uncapped, so that gauge is also the only warning that a peer is parking
sidecars under parents it never means to supply: each one holds a
`Table::PendingDataColumns` row until finality passes its slot.

### Beacon Aggregate Attestations

`ethlambda beacon` applies `beacon_aggregate_and_proof` to fork choice, which is
how it sees votes for the current head rather than only the votes a block body
carries (see
[beacon_wire.md](./beacon_wire.md#aggregate-attestations)). These are
ethlambda-specific, not part of the leanMetrics spec, and lean nodes never emit
them.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_aggregate_decode_seconds` | Histogram | Time the p2p actor spent decoding one aggregate off the wire | On each successful decode in the gossip handler | | 0.0001, 0.00025, 0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05 |
| `lean_beacon_aggregate_mailbox_wait_seconds` | Histogram | Time an already-verified aggregate spent in the chain actor's mailbox | On the chain actor taking one off the mailbox | | 0.0005 … 2.5 |
| `lean_beacon_aggregate_processing_seconds` | Histogram | Time the chain actor spent applying one already-verified aggregate (`apply_verified_aggregate` plus the applied-bits gate) | On each aggregate the actor processed, applied or not | | 0.0005 … 2.5 |
| `lean_beacon_aggregate_end_to_end_seconds` | Histogram | Wire to fork choice, for aggregates applied on arrival | On applying an aggregate that was not deferred | | 0.0005 … 2.5 |
| `lean_beacon_aggregate_total` | Counter | Aggregates by outcome | On each aggregate reaching a verdict | outcome=applied,invalid,known_subset,queue_full | |
| `lean_beacon_aggregates_deferred` | Gauge | Aggregates held until their own slot has passed | On every defer and every per-slot drain | | |

`decode` is the only one of the four histograms still timing what it always
did. The other three no longer include gossip validation: committees, all
three signature checks and the specification's own seen sets moved to p2p
(`lean_beacon_gossip_validation_seconds{kind="beacon_aggregate_and_proof"}`
covers that half now), so `processing` and `end_to_end` read a great deal
lower than before this change, and a comparison against an older deployment's
values is comparing two different things. What is left for these three to
measure is real, though: `validate_on_attestation_indexed` and the applied-bits
gate still cost a `Table::LiveChain` scan and a hash-map lookup per aggregate,
so a slow chain-actor number still points at the store rather than at
cryptography.

**Watch `lean_beacon_aggregate_mailbox_wait_seconds`.** It is the failure mode
this path introduces and the one no other timing can show: a mainnet slot
carries up to `MAX_COMMITTEES_PER_SLOT * TARGET_AGGREGATORS_PER_COMMITTEE`
aggregates, and if they queue behind block imports their votes arrive too late
to move the head while every per-aggregate timing still looks healthy.

**Read `lean_beacon_aggregate_total{outcome}` as a ratio, not a rate.**
`known_subset` is the actor's own applied-bits gate now, not the specification's
seen set (that one is p2p's, and a duplicate or already-covered aggregate is
refused there, under `lean_beacon_gossip_validation_total`, before it ever
reaches this counter). `known_subset` dominating is still the design working:
a committee's aggregators mostly converge on the same votes, and each one the
running union already covers is dropped before another
`apply_verified_aggregate` call. `applied` falling toward zero while
`known_subset` stays high means the node is seeing only aggregates it has
already covered, which is normal; `invalid` climbing means aggregates gossip
already accepted are failing `apply_verified_aggregate` regardless, most often
because this node has not imported the block being voted for, or has since
finalized past its target.

**`queue_full` should be zero.** The deferral queue holds two slots' worth, and
reaching its cap means aggregates are arriving faster than the once-per-slot
drain clears them. Read it beside `lean_beacon_aggregates_deferred`, which sits
near one slot's worth in the steady state and near the cap when the drain is
falling behind.

### Attestation Aggregate Coverage

Observability into how many validators/subnets are covered by the attestations the node has aggregated, broken down by pipeline section (the `section` label). The slot is the X-axis. These are sampled roughly once per slot, but emission is gated by the section's source data, so a gauge can retain its previous value:

- `timely`, `late`, `block`, `combined` and the `diff_validators` directions are emitted on block import, and **only when the canonical head block carries that round's votes** (otherwise the round is skipped and prior values are kept).
- `agg_start_new` is emitted at interval 2, right before fork-choice aggregation runs.
- `proposal_combined` is emitted only when this node proposes a block.

| Name | Type | Usage | Sample collection event | Labels |
|------|------|-------|-------------------------|--------|
| `lean_attestation_aggregate_coverage_validators` | Gauge | Validator coverage in attestation aggregate reports | Per round, per section (see note above) | section=timely,late,block,combined,agg_start_new,proposal_combined<br>subnet=combined,subnet_0,subnet_1,…,subnet_N-1 |
| `lean_attestation_aggregate_coverage_subnets` | Gauge | Number of covered subnets in attestation aggregate reports | Per round, per section (see note above) | section=timely,late,block,combined,agg_start_new,proposal_combined |
| `lean_attestation_aggregate_coverage_diff_validators` | Gauge | Validators in the symmetric difference between block-included aggregates and locally-aggregated timely aggregates for the same slot | On block import, when the head carries the round's votes (see note above) | direction=block_only,timely_only |

### Measurement Exporter Health (`--telemetry-events`)

When `ethlambda beacon` or `ethlambda validator` is started with `--telemetry-events`, `ethlambda_telemetry::pq_events` registers and zero-initializes the `EXPORTER_HEALTH.md` operational counters on that process's Prometheus `/metrics` endpoint for every event either family can emit, whichever families are on (a fixed superset): the ten `pq.*` events (`pq.context`, `pq.aggregate_received`, `pq.aggregate_processed`, `pq.aggregate_publication`, `pq.validation_batch`, `pq.operation_admitted`, `pq.operation_completed`, `pq.duty_scheduled`, `pq.duty_completed`, `pq.aggregate_traffic`) and the five `eth.cl.*` events (`eth.cl.context`, `eth.cl.object_publication`, `eth.cl.object_received`, `eth.cl.object_processed`, `eth.cl.object_stage`). The `pq_measurement_` names are kept for both families, as the spec allows. A failed call is one export request at the exporter's own boundary; a retryable failure (no connection, a timeout, a transport error, gRPC `CANCELLED`, `DEADLINE_EXCEEDED`, `ABORTED`, `OUT_OF_RANGE`, `UNAVAILABLE` or `DATA_LOSS`, HTTP 429/502/503/504) is retried twice (250 ms, then 500 ms) and each failed attempt counts once. The shutdown deadline cuts off the drain and any export already in flight: a call it cuts off counts as a failed call, and every record it cuts off is a `shutdown` drop.

| Name | Type | Usage | Labels |
|------|------|-------|--------|
| `pq_measurement_generated_total` | Counter | Logical PQ telemetry records generated, excluding OTLP transport retries | `event` |
| `pq_measurement_dropped_total` | Counter | Logical PQ telemetry records terminally discarded locally or rejected by the collector | `event`, `reason=queue_full,record_invalid,record_too_large,export_rejected,export_failed,shutdown,other` |
| `pq_measurement_export_errors_total` | Counter | OTLP Logs export requests failing or exceeding their timeout | |
| `pq_measurement_export_unconfirmed_total` | Counter | PQ telemetry records acknowledged by the OTLP endpoint without rejection (durable collector storage unconfirmed) | `event` |
| `pq_measurement_summary_evictions_total` | Counter | Correlation or traffic-summary observations lost before record generation due to bounded state eviction or non-blocking lock contention | `event` |
| `pq_measurement_observation_losses_total` | Counter | `cl` observations lost before a record could be built (units: lost observations): `contention`: a receipt, publication or stage correlation the family's state could not take without waiting, and, conservatively, every processing attempt open when any update to the state was refused, each discarded rather than emitted with part of its observations (so one refused update can count several attempts); a receipt, attempt or publication the full budget refused (`capacity`), a stage whose owning attempt's correlation was retired past the 64-slot window (`expired`), a first observation withheld after a tracking loss (`withheld`), or a forwarded object whose attempt was not open at its verdict (`other`). Counted apart from `summary_evictions`; the two are not to be added | `event=eth.cl.object_received,eth.cl.object_processed,eth.cl.object_publication,eth.cl.object_stage`, `reason=contention,capacity,expired,withheld,other` |
| `pq_measurement_export_rejected_total` | Counter | Record submissions rejected in valid OTLP `partial_success` responses | `event` |
| `pq_measurement_export_warnings_total` | Counter | OTLP export requests acknowledged with a `partial_success` warning message and zero rejected records | |

### PQ Aggregation Timing

On a network that schedules the PQ fork, `ethlambda beacon` proves its
aggregators' committees with leanVM, merges the proofs a block packs into one,
and verifies the proofs other nodes made (see
[beacon_pq.md](./beacon_pq.md#validator-duties)). These time each of those, and
when in the slot votes reach the node. They are ethlambda-specific, appear only
once the node has done the work they measure, and lean nodes never emit them.

| Name | Type | Usage | Sample collection event | Labels | Buckets |
|------|------|-------|-------------------------|--------|---------|
| `lean_beacon_pq_committee_proof_seconds` | Histogram | Time leanVM took to prove one committee's aggregate | On each committee proof an aggregator seat of this node made, late ones included | position=0..3 | 0.05, 0.1, 0.2, 0.3, 0.4, 0.6, 0.8, 1, 1.2, 1.6, 2, 2.4, 3.2, 4.8, 8 |
| `lean_beacon_pq_committee_proof_ready_offset_seconds` | Histogram | How far into its slot the proof was ready | Same | position=0..3 | 1, 2, 2.4, 3, 3.6, 4.2, 4.8, 5.1, 5.4, 5.7, 6, 6.3, 6.6, 6.9, 7.2, 7.8, 8.4, 9, 10, 12 |
| `lean_beacon_pq_committee_proof_signatures` | Histogram | Signatures the proof proves | Same | | 1, 2, 4, … 4096 (powers of two) |
| `lean_beacon_pq_committee_proof_size_bytes` | Histogram | Bytes size of the proof | Same | | 131072, 163840, 196608, 229376, 262144, 327680, 393216, 524288, 786432, 1048576 |
| `lean_beacon_pq_committee_proofs_total` | Counter | Committee aggregates an aggregator seat of this node was due to prove, by what became of them | Once per seat, when its proving pass ends | position=0..3, outcome=proved,late,failed,already_proven,unproved,no_inputs | |
| `lean_beacon_pq_committee_signatures_left_out_total` | Counter | Signatures a committee collected that its proof left out, so that the proof was ready by its seat's broadcast time | Once per seat, when its proving pass ends | position=0..3 | |
| `lean_beacon_pq_merge_seconds` | Histogram | Time leanVM took to merge a block's attestation proofs into one | When a merge ends, in time or not | phase=ahead,production | 0.1, 0.2, 0.4, 0.6, 0.8, 1, 1.5, 2, 3, 4, 6, 8, 12 |
| `lean_beacon_pq_merge_children` | Histogram | Child proofs the merge folded | Same | | 2, 3, 4, 6, 8, 12, 16, 24, 32, 48, 64 |
| `lean_beacon_pq_merged_proof_size_bytes` | Histogram | Bytes size of the merged proof | When a merge ends with a proof | | 131072, 163840, 196608, 229376, 262144, 327680, 393216, 524288, 786432, 1048576 |
| `lean_beacon_pq_merges_total` | Counter | Packings with several proofs to merge, by what became of the merge | Once per such packing | phase=ahead,production, outcome=merged,failed,late,skipped | |
| `lean_beacon_pq_proof_verification_seconds` | Histogram | Time to verify one attestation proof | On each aggregate that reached the proof check, and each block with attestations whose transition ran | kind=aggregate,block | 0.001, 0.0025, 0.005, 0.0075, 0.01, 0.015, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2 |
| `lean_beacon_pq_gossip_arrival_offset_seconds` | Histogram | How far into its vote's slot an attestation or aggregate arrived on gossip | On each one gossip validation accepted | kind=beacon_attestation,beacon_aggregate_and_proof | 0.25, 0.5, 0.75, 1, 1.5, 2, 3, 4, 4.8, 6, 7.2, 7.5, 7.8, 8.1, 8.4, 8.7, 9, 9.5, 10, 12, 24 |

**Committee proofs.** `position` is the aggregator's seat in its committee's
aggregation committee. Seat `p` stops collecting at 40% + `p` × 5% of the slot
and broadcasts at 60% + `p` × 5%, so each has a fifth of a slot to prove in:
2.4 s of a 12-second slot, which is where the bucket bounds of the two offset
histograms come from (cutoffs at 4.8, 5.4, 6.0 and 6.6 s, broadcasts at 7.2,
7.8, 8.4 and 9.0 s). Read `committee_proof_seconds` against that window and
`ready_offset` against the seat's broadcast time. The proving time includes
any wait for a proof leanVM was already making, since it makes one at a time:
a block-proof merge running at a seat's cutoff shows up here.

`committee_proofs_total` is the ledger. Its unit is the aggregate: one
committee's signatures on one vote, which is what one proof covers. A
committee whose attesters all vote alike is due one; one whose attesters
disagree within the slot (some saw the block, some did not) is due one per
vote, each proved on its own, so the outcomes of a seat can add up to more than
its committees. `proved` plus `late` is the sample count of
`committee_proof_seconds`. `late` is a proof finished after its seat's
broadcast time, which is discarded; `unproved` is an aggregate the seat ran out
of time before starting, or had less time left for than a proof takes; `already_proven` is one an earlier seat of this node
proved in full, or as much of as this seat's time holds, which is the
staggered design working and not a miss;
`no_inputs` is a committee that had collected no signature at the seat's
cutoff, counted once, so there was nothing to prove. `late` or `unproved`
climbing means the host's prover does not keep up with its committees:
`ethlambda pq-prover-check` measures the same proof offline. `no_inputs`
climbing means the committee's attestations are not reaching this node by the
cutoff (the attestation subnet, or the attesters themselves), which no prover
speed fixes.

**Merges.** `phase` is `ahead` for the packing the chain actor starts a third
of a slot before this node's proposal, and `production` for one block
production runs itself when that result cannot be used. A packing with one
proof has nothing to merge and counts nowhere here. Every outcome but `merged`
means the block packed one committee's attestation in place of everything
selected: `skipped` is no time left or another merge holding leanVM, `late` a
merge that outlived its budget (its duration is still observed when it ends),
`failed` a leanVM error.

**Verification.** `aggregate` is one committee's proof, from gossip or from
this node's validator client through the Beacon API, which runs the same
rules; a proof that does not verify is observed too, and a gossip one is
counted by `lean_beacon_gossip_validation_total{reason="aggregate_proof"}`.
`block` is a block's merged proof in `process_stark`: at import, and when the
node computes the state root of a block it produces. A block without
attestations is not a sample.

**Arrival.** Measured from the start of the vote's own slot, at the instant
gossipsub delivered the message (not the later one of its verdict), so an
aggregate that arrives a slot late reads over 12 s. It covers the attestations
and aggregates gossip validation accepted, and only those: the slot is the one
the message names, so a message that was merely decoded could claim any slot
and write any sample, at no cost to the peer sending it. An accepted vote is
in the current or the previous epoch, signed by its validator and the first for
its key. What is left out is therefore every vote ignored or rejected: a
duplicate, an aggregate whose attesters an earlier one already covered, a vote
whose block never imported, and all of them while the node is syncing. None of
this node's own are samples either: gossip never hands a node its messages
back. The time from arrival to verdict is
`lean_beacon_gossip_validation_seconds`, under the same `kind` values.

---

✅(*) **Partial support**: These metrics are implemented but not collected "on scrape" as the spec requires. They are updated on specific events (e.g., on tick, on block processing) rather than being computed fresh on each Prometheus scrape.

## Validator client

Served by `ethlambda validator` on its own `--metrics-port`, separate from the
node's. Prefixed `ethlambda_validator_` rather than `lean_`, because this
process follows the beacon chain and a `lean_` series here would be misleading
on a shared dashboard.

Every series is registered at startup rather than on first use, so each reads
zero from the moment the process is up. That matters for alerting: a rule on
"attestations stopped" cannot fire against a series that does not exist yet,
and absent is not the same as zero.

| Metric | Type | Description |
|---|---|---|
| `ethlambda_validator_validators_loaded` | Gauge | Validator keys this client holds, local and remote, the count `/health` reports as `validators.loaded`. Set at startup and again on every scrape, so keys imported or deleted through the keymanager API show up |
| `ethlambda_validator_validators_resolved` | Gauge | Loaded keys that have an index on chain, out of `validators_loaded`. A persistent gap means validators are deposited but not yet activated |
| `ethlambda_validator_validators_slashed` | Gauge | Loaded keys the chain reports slashed (their `validator.slashed`), as of the last epoch refresh. Should read zero forever: a slashed key gets no more proposer, attester or aggregation duties, and its setup is likely to put the other keys at risk. See [Slashed validators](./cli.md#slashed-validators) |
| `ethlambda_validator_duties_held` | Gauge | Attester duties currently scheduled |
| `ethlambda_validator_attestations_published_total` | Counter | Attestations a beacon node accepted |
| `ethlambda_validator_attestation_failures_total` | Counter | Slots whose attestation duty failed and returned |
| `ethlambda_validator_attestation_deadline_missed_total` | Counter | Slots whose duty never returned in time and was abandoned. Points at a slow or hung beacon node rather than a rejected attestation |
| `ethlambda_validator_attestations_refused_total` | Counter | Signatures deliberately not attempted, because slashing protection judged the attestation unsafe or could not record it. Should normally read zero |
| `ethlambda_validator_signing_failures_total` | Counter | Signatures attempted and failed |
| `ethlambda_validator_blocks_proposed_total` | Counter | Blocks signed and accepted by a beacon node |
| `ethlambda_validator_blocks_broadcast_not_imported_total` | Counter | Blocks a node broadcast but could not import into its own database, which is what a 202 means. A subset of `blocks_proposed_total`, not a failure: the block reached the network. Points at that node's execution layer |
| `ethlambda_validator_blocks_refused_total` | Counter | Blocks deliberately not signed, because slashing protection judged the block unsafe or could not record it. Should normally read zero |
| `ethlambda_validator_block_proposal_failures_total` | Counter | Proposal duties that did not end in a published block, including ones abandoned for overrunning |
| `ethlambda_validator_envelopes_published_total` | Counter | Execution payload envelopes a beacon node accepted for blocks this client proposed (gloas) |
| `ethlambda_validator_envelope_failures_total` | Counter | Proposed gloas blocks whose self-built envelope was not published. The block is out and the proposal counts as made, but the slot's payload is withheld, so this is the failure that costs the payload. Should read zero |
| `ethlambda_validator_payload_attestations_published_total` | Counter | Payload timeliness committee votes a beacon node accepted (gloas) |
| `ethlambda_validator_payload_attestation_failures_total` | Counter | Slots whose payload timeliness committee duty did not result in published votes. A vote withheld because every node's last sync probe said syncing or optimistic is not counted |
| `ethlambda_validator_sync_committee_messages_published_total` | Counter | Sync committee messages a beacon node accepted |
| `ethlambda_validator_sync_committee_failures_total` | Counter | Slots whose sync committee message duty ended in an error or ran past its slot. A head the node reports optimistic, or every node's last sync probe saying syncing or optimistic, is not a failure: nothing is signed |
| `ethlambda_validator_sync_contributions_published_total` | Counter | Sync committee contributions this client published as an aggregator. Bursty, like `aggregates_published_total` |
| `ethlambda_validator_sync_contribution_failures_total` | Counter | Sync aggregation duties that ended in an error or ran past their slot. A subnet with no contribution to fetch is skipped and not counted |
| `ethlambda_validator_sync_duties_held` | Gauge | Sync committee duties held for the current period |
| `ethlambda_validator_attestation_outcomes_total` | Counter | Attestation duties by `validator` and `outcome` (`published`, `failed`). See [Per-validator outcomes](#per-validator-outcomes) |
| `ethlambda_validator_proposal_outcomes_total` | Counter | Proposal duties by `validator` and `outcome` (`published`, `failed`) |
| `ethlambda_validator_sync_committee_message_outcomes_total` | Counter | Sync committee message duties by `validator` and `outcome` (`published`, `failed`) |
| `ethlambda_validator_payload_attestation_outcomes_total` | Counter | Payload timeliness committee votes by `validator` and `outcome` (`published`, `failed`) (gloas) |
| `ethlambda_validator_proposal_checks_total` | Counter | Blocks this client handed to a beacon node, by `validator` and by which block the canonical chain held at their slot four slots later: `result` is `canonical`, `replaced`, `orphaned` or `unknown` |
| `ethlambda_validator_doppelganger_detecting` | Gauge | Keys doppelganger protection still withholds signatures for (`--enable-doppelganger-protection`). Non-zero for two to three epochs after a start or an import, then zero; a key that stays here has no validator index yet, or its beacon nodes keep failing the liveness query. Always zero with the protection off |
| `ethlambda_validator_doppelganger_check_failures_total` | Counter | Doppelganger checks (one a slot while any key is withheld) that got no liveness answer, because a query failed or every beacon node was syncing. Only a failure at an epoch's last slot costs anything: it pushes the withheld keys' first signature back an epoch, and is logged at error. A count that climbs every slot is a beacon node that does not serve `/eth/v1/validator/liveness`, or one that is down |
| `ethlambda_validator_aggregates_published_total` | Counter | Aggregates accepted by a beacon node. Bursty rather than steady: a validator is selected a few times a day, so hours at zero are normal for a small deployment |
| `ethlambda_validator_aggregation_failures_total` | Counter | Aggregation duties that ended in no published aggregate, including ones abandoned for overrunning the slot |
| `ethlambda_validator_fee_recipient_mismatches_total` | Counter | Blocks paying execution rewards to an address this client did not request. Should read zero forever; a non-zero value means every proposal is paying somewhere else |
| `ethlambda_validator_builder_registrations_sent_total` | Counter | Builder registrations a beacon node accepted (`--builder-proposals`) |
| `ethlambda_validator_builder_registration_failures_total` | Counter | Registration batches no beacon node accepted. A missed registration costs at most a builder block, never a duty |
| `ethlambda_validator_proposer_preferences_published_total` | Counter | Signed proposer preferences a beacon node accepted, counted once per preference, when the first node accepts it (re-sends to nodes that missed it do not count). Published for every proposal from the epoch before gloas, whether or not `--builder-proposals` is set |
| `ethlambda_validator_proposer_preferences_failures_total` | Counter | Proposer preference sends some beacon node refused or did not answer (one count per preference per attempt, re-sends included, so a node that keeps refusing shows up here even while another accepts). After a restart with other settings, a node holding the preference signed before it refuses the new one every slot until the slot starts, so a steady climb then is expected rather than a fault. So is one while the beacon nodes follow different heads: a node whose dependent root differs from the one the duties came from refuses the preference until the root changes or the slot starts. The next slot retries; a node that misses a preference never gossips it, and until some node accepts it, builders' bids for its slot are ignored. A send whose slot started before the nodes answered is not counted |
| `ethlambda_validator_proposer_preferences_duty_fetch_failures_total` | Counter | v2 proposer-duty fetches no beacon node answered (one count per target epoch per attempt). Without the duties no preference is signed for that epoch; a syncing node, or one without the v2 endpoint, shows up here |
| `ethlambda_validator_blinded_blocks_proposed_total` | Counter | Blinded blocks a beacon node handed to its builder. A subset of `blocks_proposed_total` |
| `ethlambda_validator_blinded_blocks_unconfirmed_total` | Counter | Blinded blocks the beacon node did not confirm (a 5xx other than 503, or no answer once connected), which the relay may still have published. Not retried, since a second block for the slot would be an equivocation |
| `ethlambda_validator_block_publication_delay_seconds` | Histogram | Slot start to block accepted. Its buckets are tighter than the attestation histogram's, because a block is due at the slot boundary rather than a third of the way in |
| `ethlambda_validator_slots_skipped_syncing_total` | Counter | Slots in which nothing was signed because every beacon node that answered the slot's sync probe (`/eth/v1/node/syncing`, a sixth of a slot before the boundary) reported syncing or optimistic. Should read zero once the nodes are synced; a steady climb is a node that stays syncing or on an optimistic head, usually because its execution client is behind. Nodes that did not answer are not counted against the slot, so this stays flat while every node is down. See [The per-slot sync check](./cli.md#the-per-slot-sync-check) |
| `ethlambda_validator_beacon_node_available` | Gauge | 1 when at least one configured beacon node answered its latest sync probe neither syncing nor optimistic, and that probe is at most two slots old. 0 before the first probe answers, and while every node is down, syncing or optimistic, which includes every slot the sync check withholds. Set on every scrape from the per-node probe records `/health` reads, so it follows the nodes rather than the last duty: a failed attestation no longer sets it to 0, and a node that comes back sets it to 1 within a slot, without waiting for the next epoch's refresh |
| `ethlambda_validator_healthy` | Gauge | 1 when `/health` answers `200`, 0 when it answers `503`: the client has run a duty refresh whose attester schedule reaches the current epoch, at least one beacon node is usable, and the last slashing-protection write went through. Set on every scrape from the same report `/health` answers with, so an alert on it and a probe of the endpoint cannot disagree. 0 while the client is starting. See [Metrics](./cli.md#metrics) for the checks |
| `ethlambda_validator_beacon_node_clock_offset_seconds` | Gauge | Each beacon node's clock minus this client's, labelled `node` by its position in `--beacon-nodes` (from 0), so positive means this client's clock is behind. Set from every answer to the sync probe: the median of the node's last three `Date` header samples once three are kept from the last six slots, good to about a second. When the node's `head_slot` and `sync_distance` put it in another slot than this client, the value is held to at least the offset that allows, so a `Date` written by something else (a reverse proxy) cannot hide it; that offset is also the value until three samples are kept, or for a node that sends no `Date`. Otherwise 0. Every node the client warns about reads at least 1.5 in absolute value on 12 s slots, so alert there: a `Date` warning needs 2, and a warning from the slots alone shows the least offset they prove, which for this client being behind is about the probe's lead before the boundary less the round trip (about 1.9 s; a sixth of a slot in general, so lower the threshold on shorter slots). A synced node's `Date` estimate stays within about a second. Unlike the other series, a node's is absent until its first answer, and again from a probe it does not answer until one it does. See [Clock checks](./cli.md#clock-checks) |
| `ethlambda_validator_clock_steps_total` | Counter | Steps of half a second or more, forward or back, of this client's wall clock against its monotonic clock, checked once per pass of the duty loop and each logged at warn with its size. A host suspended under the client counts as a forward step. Should read zero once time sync has settled |
| `ethlambda_validator_signing_duration_seconds` | Histogram | Time a duty waited for its batch of signatures. With local keys that is the signing itself. With keys in a remote signer it is the batch's slowest answer, round trip and verification included, and at most the 2 s signing budget, so a sample in the top bucket means a signer that did not answer in time |
| `ethlambda_validator_remote_signer_request_duration_seconds` | Histogram | Time one signing request to a remote signer took, from sending it to its answer or failure, not counting the wait for one of the signer's 64 request slots. The number to watch for a slow signer; empty when every key is local |
| `ethlambda_validator_slashing_protection_write_seconds` | Histogram | Time to durably write the slashing-protection record, once per slot's attestation batch and once per block, before signing. Milliseconds on a local disk; worth an alert above about a second, since the duty waits for it and a write held past 3 s is refused |
| `ethlambda_validator_slashing_protection_write_failures_total` | Counter | Slashing-protection writes that failed, each leaving its messages unsigned. Should read zero; anything else points at the disk under `--validators-dir` |
| `ethlambda_validator_publication_delay_seconds` | Histogram | Slot start to attestations accepted. The headline health number: it should sit shortly after the slot's block arrives, and no later than just past the one-third-slot duty offset, where it sits for a slot whose block came late or not at all, or with `--disable-event-stream`. From PQ, where a slot's votes go out as each is signed, it is the last vote's |
| `ethlambda_validator_attestation_vote_delay_seconds` | Histogram | Slot start to each attestation accepted, one observation per vote. Before PQ every vote of a slot goes out together, so it matches `publication_delay_seconds` weighted by votes. From PQ a leanXMSS signature costs about 0.3 s of a core and votes go out as they are signed, spread over a second or more, and this one's median is the median vote's, the number Dora's attester view compares clients by |
| `ethlambda_validator_duty_triggers_total` | Counter | What started each slot's duty, once per duty per slot. `duty`: `attestation`, `sync_committee_message`, `payload_attestation`. `trigger`: `event` (a beacon node's `head` for the slot, or its `execution_payload_available` for the vote, borne out by the node's answer), `deadline` (no event for the slot before the offset: every slot with `--disable-event-stream` or the streams down) or `mismatch` (an event the node's answer did not bear out, or had not answered by the offset, so the duty waited for its offset after all). A steady `mismatch` share points at beacon nodes that disagree with each other, or payloads announced and not seen present |
| `ethlambda_validator_event_streams_open` | Gauge | Beacon node event streams open: one per node for `head`, and one more per node for `execution_payload_available` on a network that schedules gloas. A stream missing from that count costs its node's early starts, not a duty |

Three of these distinguish failures that look alike on a dashboard but have
different causes, and the distinction is the reason they are separate series:
`attestation_failures_total` is a duty that ran and failed,
`attestation_deadline_missed_total` is one that never finished, and
`attestations_refused_total` is one deliberately not attempted. A rise in the
second points at the beacon nodes; a rise in the third points at the clock or
the duty schedule and is worth investigating even though the attestation was
correctly suppressed.

The proposal series split the same way, plus two that are neither a success nor
a failure. `blocks_proposed_total` counts blocks a node accepted;
`block_proposal_failures_total` counts duties that produced none;
`blocks_refused_total` counts blocks deliberately not signed. Between them,
`blocks_broadcast_not_imported_total` counts blocks that did reach the network
but that the node answering could not import, which is a beacon-node fault
rather than a validator one and is why it is not folded into either.
`blinded_blocks_unconfirmed_total` is the other: a blinded block the node did
not confirm, which the relay may still have published. It is not in
`blocks_proposed_total` nor in the publication delay histogram, and it is not a
failure either.

Gloas adds two pairs. A gloas proposal ends in a block and then an envelope,
and the envelope's failure does not fail the proposal: `blocks_proposed_total`
counts the block, and `envelope_failures_total` the reveal that did not follow.
The committee vote has the same split as the attestation's: `payload_attestations_published_total`
counts votes accepted and `payload_attestation_failures_total` the slots whose
duty produced none. A slot where the node knows no block for the committee to
vote on is neither, since there was nothing to sign.

Two series should read zero for the life of a healthy deployment, and are the
ones worth alerting on at any non-zero value rather than on a rate:
`attestations_refused_total` and `blocks_refused_total` mean this client's own
guards caught a duty they judged unsafe, and `fee_recipient_mismatches_total`
means blocks are being proposed that pay someone else. `envelope_failures_total`
belongs with them on a gloas network.

### Per-validator outcomes

Five series carry a `validator` label: the four `*_outcomes_total` and
`proposal_checks_total` (`crates/validator/src/performance.rs`). Each duty a
service takes up counts once, as `published` when a beacon node accepted the
message, and as `failed` otherwise: the node refused it or did not answer, the
signature failed, slashing protection refused it, or the duty ran past its
deadline. What the unlabelled series count as neither is neither here too: a
duty doppelganger protection withholds, an attestation for a key deleted since
the schedule was fetched (once the slot's attestation data was fetched; a
failed fetch, or one still out at the end of the slot, counts every duty of
the slot `failed`), every duty of a slot the per-slot sync check withholds
(`slots_skipped_syncing_total`), a sync committee message or payload vote
when no beacon node has a head that is not optimistic,
a payload vote for a slot the node knows no block for, and a blinded block the
node did not confirm.

The label is the validator's index for the first 64 validators an outcome is
recorded for, which keep it for the life of the process, and `other` for every
validator after them. A client with thousands of keys therefore has at most 65
series per outcome, and `sum without (validator) (...)` is always the client's
total. The `other` series exist from startup. A validator's own are all created
at zero when it takes its label, with its first outcome, so every outcome after
that one is an increase `rate()` and `increase()` see; the first is the series'
starting value. Past 64 keys, which validators get their own label depends on
which had a duty first, so it can change from one run to the next. A label is
never given back: a key the keymanager deletes keeps its own, and once 64
validators have had one, a key imported later is counted under `other` until
the client restarts.

A batch a node accepted only in part is counted under `other`: its accepted part
as `published`, the rest as `failed`. The node's answer names the positions it
refused, which the client logs, but `submit_attestations` and its sync committee
and payload vote counterparts return a count, so no validator is credited with
an outcome that may be another's.

`proposal_checks_total` counts one check of each block this client handed to a
node, made when the fourth slot after the block's starts, through
`GET /eth/v1/beacon/headers/{slot}`. That includes an unconfirmed blinded block,
a blinded block still publishing when the proposal stopped waiting unless the
node then refused it, and a full block whose publish ran past the proposal's
deadline. It runs on a task of its own, so it never delays a duty. `canonical`
means the canonical chain holds this block at the slot, `replaced` another
block, `orphaned` none (a 404, or a node answering with the block before the
slot), and `unknown` that no node answered. The first node to answer is believed, so a node four
slots behind the chain that does not report itself syncing reads as `orphaned`.
Each check is also logged, at info when canonical and at warn otherwise.

These series count what the client attempted, not what the chain did with it:
an accepted attestation that was never included, or was included with the wrong
head, reads `published`. That answer needs the standard rewards endpoints
(`/eth/v1/beacon/rewards/attestations/{epoch}`), which ethlambda's beacon node
does not serve yet.

The same cap governs the log. When the first outcome of an epoch is recorded,
every earlier epoch is summarized at info: one `Validator epoch summary` line
per labelled validator with an outcome in it, each duty as `published/attempted`,
and one more line for `other` when it has any. Its `validators` field counts the
validators `other` covers: those past the cap, and those of a batch accepted in
part. So a client writes at most 65 of these lines an epoch however many keys it
holds.

## Troubleshooting

### Docker Desktop on MacOS

lean-quickstart uses the host network mode for Docker containers, which is a problem on MacOS.
To work around this, enable the ["Enable host networking" option](https://docs.docker.com/enterprise/security/hardened-desktop/settings-management/settings-reference/#enable-host-networking) in Docker Desktop settings under Resources > Network.
