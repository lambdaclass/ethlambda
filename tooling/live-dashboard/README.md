# live-dashboard

A public, live view of one `ethlambda beacon` node, and of how it compares with
another client on a matching host.

The look and the motion are those of [silver.gattaca.com](https://silver.gattaca.com):
parts of `web/` are adapted from [gattaca-com/silver](https://github.com/gattaca-com/silver)
(MIT, `web/LICENSE-silver`), and charts are drawn by [uPlot](https://github.com/leeoniya/uPlot)
1.6.32 (MIT, `web/vendor/`), kept in the tree so the page loads nothing from elsewhere.

| Pane | Shows | Read from |
| --- | --- | --- |
| Home | Import times and the live charts of the other panes | all of the below |
| Slots | The current slot filling in; each block's import, step by step | `/eth/v1/events`, `/metrics` |
| Peers | Directions, transports, scores, custody columns, goodbyes | `/eth/v1/node/peers`, `/metrics` |
| Gossip | Per topic: verdicts, traffic within the slot, and where messages end up | `/metrics` |
| Data flow | Messages between the node's parts, and how long each part takes; Silver's beside it, on the same scales | `/metrics`, `silver_telemetry` |
| vs … | Both clients' votes live, who has each new head first, CPU, memory, API times | `/eth/v1/events` of both, Prometheus |

Gossip traffic is drawn in bytes when the node exports `gossipsub_topic_msg_*_bytes_total`,
with a switch to messages, and in messages otherwise. The two count differently:
bytes include repeated copies and every peer sent to, messages only first copies.

One collector follows the node and serves every browser from memory, so viewers
add no load to the node. Peer addresses and IDs are never sent to browsers, which
get a random label per peer instead. It is its own Cargo workspace and depends on no ethlambda crate.

## Run

```bash
cp config.example.toml config.toml
$EDITOR config.toml
cargo run --release
# open http://127.0.0.1:8090
```

It exits if the node cannot be reached at startup, so run it under a supervisor
that restarts it. After that it reconnects by itself.

**Run it on the node's host, or next to it.** Events are timed as the collector
hears them. Over a remote link they arrive late and in batches, by up to 800 ms
through our SSH tunnel, and the live comparison then draws the link rather than
the client: Silver's votes, all in by 4 s on its host, trickled in until 8 s.
Blocks are moved back using the time taken on the node's host, when the Compare
pane is configured. Step lengths are the node's own and are exact either way.

## The Compare pane

The live votes come from both Beacon APIs (`api_url`). The rest reads a Prometheus that scrapes the same exporters on both hosts, each series
carrying a `client` label:

- `cl_obs_*`: an observer on each host that times the client's Beacon API `head`
  and `block` events and a few API calls;
- `namedprocess_namegroup_*`: process-exporter, with the consensus client in
  group `cl`;
- `eth_con_*`, `eth_disk_*`: ethereum-metrics-exporter, with the client's data in
  `/var/lib/cl`;
- `newpayload_ingress_to_response_ms_*`: ethrex.

Only slots measured on both hosts count. Reorgs are left out because Silver does
not offer the `chain_reorg` topic, so its observer would always count zero.

## Silver's data flow

Silver's Beacon API says nothing of what goes on inside it. Its own
`silver_telemetry`, run on the same host, reads the node's shared memory and
sends `silver_observe_wire` datagrams over UDP to `telemetry_listen`. The
collector decodes them and passes on only message counts, times and busy shares:
the feed also carries peer addresses.

`silver_telemetry` must be built from the commit the node was built from. It
opens the node's queues for writing, and by default *replaces* any whose layout
does not match, so ours is built with flux's `MappedQueueReplacement::Panic`.
The node's shared memory must also outlive ssh logins: run `loginctl
enable-linger` for its user, or set `RemoveIPC=no`, before starting it.

Without the feed the pane says so and the rest of the page is unaffected.

## How it moves

The collector reads `/metrics` every `metrics_interval_ms` (200 by default) and
streams the counters that changed; the browser redraws 10 times a second. A read
cost our node 0.75 ms of CPU, so the default is about 0.4% of a core. No motion is
made up. What a counter grew by between two reads is spread evenly over the 100 ms
bins in between, and a feed that stops leaves a gap.

The attestation deadline drawn is the one the node names for the fork of each slot.

## How a block's steps are recovered

The node exports cumulative histograms, whose sums are exact. They are read far
more often than blocks arrive, so the growth between two reads that hold one
import is that block's own breakdown. When two imports fall between reads,
neither is shown.
