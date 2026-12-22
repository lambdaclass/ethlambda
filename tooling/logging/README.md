# ethlambda-logging

`ethlambda-logging` attaches independently filtered console, file, and flight-recorder layers to one `tracing` subscriber.
An event keeps the same process-wide `seq` across its admitted sinks, including [nested dispatches](src/causal.rs#L532).

Persistent logging is opt-in through `--log.dir`. The crate has no consensus or execution crate dependencies.
`RuntimePolicy::Shadow` disables logging threads, flight recording, signal handlers, and OSC terminal sequences; its optional file sink writes synchronously.

## Why

Consider an Engine API outage (`W-EL-001`) followed by a missed proposal (`W-VAL-001`), while slow peers produce gossipsub and req/resp warning bursts.
Searching the final warning alone misses the first execution failure, intervening block processing, validator duties, and recovery.

The console coalesces selected peer warnings; the file sink retains admitted repeats, subject to its bounded queue.
The recorder captures selected recent events independently of the console level; an incident opening records already-open incidents as `upstream_incidents`, establishing overlap without proving causation.

| Property | `ethlambda-logging` | Plain `tracing_subscriber::fmt` + `grep`/`jq` | Loki / Prometheus / Grafana |
|---|---|---|---|
| Engine outage investigation | Diagnostic catalog, incident transitions, correlation IDs, local state and dumps | Operator supplies queries and joins events | Requires collection and queries configured for the emitted fields |
| Context before a trigger | Bounded in-process ring includes selected DEBUG events | DEBUG must already reach retained output | Only previously collected data is available |
| Ad hoc investigation | Fixed parsers, filters, summaries, and resource limits | **Wins for arbitrary transformations** over retained text or JSON | Loki supports queries over collected logs |
| Fleet-wide investigation | One process's local directory; no shipping or fleet index | Requires additional scripts and collection | **Wins for centralized logs and dashboards** |
| Long-term metrics and alerting | Local vitals and drift incidents; no time-series database | Requires another system | **Wins for metrics history, alerting, and dashboards** |
| Small application setup | Adds this subsystem and its runtime machinery | **Wins when formatting and a few shell queries suffice** | Requires external services |

## What changes when you turn it on

`ethlambda` integrates logging into `beacon`, Lean `node`, and `validator`; `--log.dir` enables persistence at runtime.
Without it, the file sink and flight recorder stay off; console formatting, diagnostic events, and Standard-policy vitals remain available.

- Console defaults: `auto` selects `pretty` on a TTY and `compact` otherwise.
- Pretty writes routine `INFO` events and uncoded `WARN`/`ERROR` events as one line behind a fixed 27-column gutter (`14:35:21.815Z INF beacon │ `), with every field and every value whole; only 32-byte hashes and roots are shortened at INFO and above. Sub-lines under the gutter carry the rest: coded `WARN`/`ERROR` events are diagnostic cards with one field per row, hints go on wrapped `╰ hint:` rows, and `DEBUG`/`TRACE` fields that do not fit the terminal go on continuation rows. Block imports form a table under a dim header that returns after another table's header, a date row, or 25 console lines.
- File defaults: `compact`, 100 MiB rotation threshold, seven retained segments. Rotation also occurs on a UTC day boundary.
- Files use `ethlambda_<command>_<start>.log` and numbered segments; state uses `node_state.json`; dumps go under `incidents/`.
- [`LogOptions` tests](../../bin/ethlambda/src/logging.rs#L430) check defaults; [parser tests](../../bin/ethlambda/src/logging.rs#L484) reject unsupported formats, including `pretty` for files.

[Cargo.toml](Cargo.toml) declares five cross-platform runtime dependencies: `serde`, `serde_json`, `tracing`, `tracing-subscriber`, and `unicode-width`. Unix adds `libc` and `signal-hook-registry`; `tempfile` is test-only.
There are zero dependencies on consensus, validator, P2P, storage, RPC, Engine API, or `ethrex-*` workspace crates. Turning persistence off does not remove these dependencies from the binary.

The original [Unicode startup banner](../../bin/ethlambda/assets/ethlambda_banner.txt), [ASCII startup banner](../../bin/ethlambda/assets/ethlambda_banner_ascii.txt), and [Glamsterdam banner](../../crates/blockchain/assets/glamsterdam_banner.txt) remain byte-identical.
Pretty consoles retain banner art, including [under a strict level filter](src/lib.rs#L1110).
Compact, logfmt, JSON, and file output carry structured startup/fork events instead of art; [JSON sink tests](tests/global_subscriber.rs#L38) check that output remains parseable.

The [node filter](src/lib.rs#L168) starts at INFO with `GOSSIPSUB_LOG_CAP = "libp2p_gossipsub=error"`. An `include-ethrex` build adds `EMBEDDED_ETHREX_LOG_CAP = "ethrex=warn"`, while `CL_DISCOVERY_TARGET = "ethrex_p2p::discovery"` follows the active floor.
Tests cover the [gossipsub default](src/lib.rs#L1177), [explicit overrides](src/lib.rs#L1197), and [discovery exception](src/lib.rs#L1230).
`RUST_LOG` retains `EnvFilter` semantics: a named directive replaces that target's default; a bare `debug` leaves specific caps intact. A target-only value such as `RUST_LOG=ethlambda_p2p=debug` replaces the INFO floor rather than preserving INFO elsewhere.

[Command wiring](../../bin/ethlambda/src/logging.rs#L1) sends `node`, `beacon`, and `validator` logs to stdout; `benchmark`, `keygen`, `voluntary-exit`, `slashing-protection`, and `replay-era` log to stderr.
`explain` and `logs` install no subscriber, open no output log file, start no logging thread, and reserve stdout for their result.

With `--features shadow-integration`, the binary selects [`RuntimePolicy::Shadow`](../../bin/ethlambda/src/logging.rs#L185): no logging panic hook, signal handlers, vitals task, recorder, or OSC sequences.
The [Shadow integration test](tests/shadow_policy.rs#L53) asserts `LoggingGuards::background_threads() == 0` and immediate file writes on the logging thread.

## Status

The package version is 2.0.1, with edition 2024 and Rust 1.97.1 inherited from the [workspace](../../Cargo.toml).
It belongs to CI's [`test-node` workspace partition](../../Makefile#L113); CI also checks all-target compilation and clippy.

| Platform | Library tests | Integration tests across 11 suites | Total |
|---|---:|---:|---:|
| macOS | 568 | 22 | 590 |
| Linux x86_64 | 566 | 22 | 588 |

The suites cover formatting, filtering, bounded storage, redaction, incident ordering, signals, panic dumps, offline parsing, and MCP.
macOS adds extended-ACL refusal tests. The [RSS availability assertion](src/state.rs#L1989) checks Linux reporting and absence elsewhere.
These are behavioral and resource-bound tests; no standalone logging microbenchmark establishes a latency claim.

## Run it

Run from the repository root with the [workspace prerequisites](../../README.md#prerequisites). The `release-fast` profile uses optimized code because unoptimized workspace cryptographic verification tests can overflow their stacks.

```sh
cargo test --locked --profile release-fast -p ethlambda-logging
cargo clippy --locked --profile release-fast -p ethlambda-logging --all-targets -- -D warnings
cargo build --locked --profile release-fast -p ethlambda
./target/release-fast/ethlambda explain --list
./target/release-fast/ethlambda explain W-EL-001 --json
```

The catalog contains 24 diagnostic codes. Explanation commands need neither a running node nor a log directory.
CI also runs `make prost-limit-check` against `prost/no-recursion-limit` and `serde_json/unbounded_depth`, and `make inert-paths-check` against compile-time includes of documentation-only paths.

This example starts a mainnet beacon follower and downloads a checkpoint on first startup. The default-feature build above has no embedded execution client; without external Engine API flags, it does not validate execution payloads or support validator duties.
See the [workspace startup instructions](../../README.md#quickstart) for execution-client pairing.

```sh
cd "$(pwd -P)"
./target/release-fast/ethlambda beacon \
  --network mainnet \
  --checkpoint-sync-url https://beaconstate.ethstaker.cc \
  --data-dir ./beacon-data \
  --log.format compact \
  --log.dir ./run-a \
  --log.file-format json \
  --log.file-max-size 100 \
  --log.file-max-files 7 \
  --log.flight-recorder-mb 4
```

Use a directory path without symbolic-link components. The same logging options apply to Lean `node` and `validator`.

| Flag | Environment variable | Default | Values / effect |
|---|---|---|---|
| `--log.format` | `ETHLAMBDA_LOG_FORMAT` | `auto` | `auto`, `pretty`, `compact`, `logfmt`, `json` |
| `--log.color` | `ETHLAMBDA_LOG_COLOR` | `auto` | `auto`, `always`, `never`; auto considers TTY, `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR_FORCE` |
| `--log.dir` | `ETHLAMBDA_LOG_DIR` | unset | Enables files, persisted state, and the configured recorder |
| `--log.file-format` | `ETHLAMBDA_LOG_FILE_FORMAT` | `compact` | `compact`, `logfmt`, `json`; rejects `pretty` |
| `--log.file-max-size` | `ETHLAMBDA_LOG_FILE_MAX_SIZE` | `100` | MiB per segment |
| `--log.file-max-files` | `ETHLAMBDA_LOG_FILE_MAX_FILES` | `7` | Retained segments, subject to safe-pruning checks |
| `--log.osc` | `ETHLAMBDA_LOG_OSC` | `auto` | `auto`, `always`, `never`; pretty-console title and progress |
| `--log.hyperlinks` | `ETHLAMBDA_LOG_HYPERLINKS` | `auto` | `auto`, `always`, `never`; pretty-console OSC 8 links |
| `--log.ascii` | `ETHLAMBDA_LOG_ASCII` | `false` | ASCII glyphs and banner |
| `--log.flight-recorder-mb` | `ETHLAMBDA_LOG_FLIGHT_RECORDER_MB` | `4` | Requires `--log.dir`; `0` disables recording |

After startup, request snapshots from another terminal using the process's PID:

```sh
printf 'Node PID: '
read -r log_pid
kill -USR1 "$log_pid"  # Vitals snapshot
kill -USR2 "$log_pid"  # Manual recorder dump
# macOS/BSD alternative for vitals: kill -INFO "$log_pid"
```

These signals require the Standard-policy handlers; `SIGINFO` also corresponds to Ctrl+T on supported terminals. During slow startup, the recorder writer polls manual dump requests every 250 ms; once vitals run, they refresh state before requesting the dump.

Read the collected directory while the process runs or after stopping it:

```sh
./target/release-fast/ethlambda logs state --log-dir ./run-a
./target/release-fast/ethlambda logs digest --log-dir ./run-a \
  --since 15m --focus engine --format markdown --budget 4000
./target/release-fast/ethlambda logs mcp --log-dir ./run-a
```

`mcp` serves requests until stdin closes. For a comparison, collect another run by repeating the beacon command with `--log.dir ./run-b`, then:

```sh
./target/release-fast/ethlambda logs diff ./run-a ./run-b --format json --budget 4000
```

`digest` accepts exactly one of `--log-dir` and `--file`; `diff` accepts directories or individual files. Both support `markdown`, `json`, and `columnar`, with budgets from 400 through 128000, default 4000.
`--since 15m` means 15 minutes before the newest log timestamp; RFC 3339 timestamps are also accepted.

## How it works

The subscriber topology follows [the crate-level diagram](src/lib.rs#L9):

```text
tracing events -> Registry
                  |
                  +-- console: EventFormatter
                  |     level AND DedupFilter
                  |     summaries bypass level; pretty handles banners/card
                  |
                  +-- file: EventFormatter -> bounded queue -> rotating files
                  |     level filter; no coalescing summaries or banner art
                  |
                  +-- flight recorder: bounded in-memory ring -> incident dumps
                        independent FlightRecorderFilter
```

[`causal`](src/causal.rs) maintains a per-thread dispatch-frame stack backed by a process-wide sequence counter. Each admitted sink holds the event's frame while writing; nested events receive their own frame and `seq`.
`corr_id` connects related block, slot, validator-duty, or sync-session events.

[`dedup`](src/dedup.rs) coalesces console WARN events over 10 seconds, with at most 256 fingerprints.
Allowed target prefixes are `ethlambda_p2p::req_resp`, `ethlambda_p2p::discovery`, `ethlambda_p2p::beacon::handler`, and `ethrex_p2p::discovery`; allowed code prefixes are `W-P2P-*`, `W-GOSSIP-*`, and `W-DA-*`.
Other levels and `dedup_bypass = true` pass through. Summary previews redact before truncating to 160 characters.
The [burst test](tests/console_dedup.rs#L47) checks one console occurrence against every admitted repetition in the file.

[`writer`](src/writer.rs) queues at most 4096 records under Standard policy; when disk throughput falls behind and the queue fills, it drops new records and later reports the count instead of making the producer thread wait for disk.
Shutdown waits at most two seconds for the file writer to drain. Keep `LoggingGuards` alive until logging finishes.

[`flight_recorder`](src/flight_recorder.rs) defaults to a 4 MiB ring, with a 64 KiB minimum for an enabled recorder. Its heap accounting includes owned text and flat-slice fields; oversized events are rejected and older events make room for newer ones.
The ring budget does not include queued dump snapshots, serialization buffers, or the file queue.

The recorder admits WARN/ERROR and ethlambda INFO/DEBUG after applying [`EXCLUDED_TARGETS`](src/flight_recorder.rs#L151).
Exclusions apply even at ERROR: recorder internals, crypto, SSZ trees, state transitions, types, req/resp codec, `libp2p_*`, `quinn*`, `yamux`, `hyper*`, `h2`, `rustls`, `ethrex_levm`, and `ethrex_vm`.
TRACE and excluded callsites receive `Interest::never` from the recorder filter; [tests exercise every excluded level](src/flight_recorder.rs#L3025).

Seven trigger classes cover eight `TriggerKind` variants:

1. Admitted ERROR events, excluding incident lines handled by the incident trigger.
2. `W-FORK-001` reorgs at least two slots deep.
3. Missed local proposals: `W-VAL-001` with `duty = "proposal"`, or proposal ERROR events.
4. Slashing refusals (`W-GUARD-001`) and doppelganger detection (`E-GUARD-001`), represented separately.
5. Newly opened incidents.
6. Panics.
7. Manual `SIGUSR2` requests.

Automatic triggers have a 60-second cooldown per kind/code-or-target key, with at most 256 tracked keys; panics and manual requests bypass it. At most four dumps wait or reserve queue slots; a writer handles accepted snapshots.
Normal retention targets 20 dumps. A panic writes on the panicking thread, waits at most 50 ms for a busy ring or state lock, and performs no pruning.
The [global recorder integration test](tests/flight_recorder_global.rs#L85) covers incidents, signals, and panics.

[`state`](src/state.rs) publishes `node_state.json` atomically using schema v1; Standard-policy vitals refresh it every 10 seconds. Reads add `age_secs` and mark it stale after more than 60 seconds unless its health is `stopped`.
[`incident`](src/incident.rs) emits `opened`, `updated`, `ongoing`, and `resolved` transitions, with five-minute reminders and five recent resolutions.
State transitions use a mutex; the emission drainer holds no lock while logging. Its pending queue caps at 256 emissions.

[`anomaly`](src/anomaly.rs) detects sustained latency drift (`A-PERF-001`), RSS growth (`A-MEM-001`), and sync throughput collapse (`A-SYNC-001`). RSS readings come only from Linux `/proc/self/status`; other platforms cannot produce live memory-growth incidents.
The [anomaly integration test](tests/anomaly_incident.rs#L83) checks the warning, persisted state, and opening dump.
[`disk`](src/disk.rs) samples the data volume through Unix `statvfs` and fits a growth trend after at least ten minutes. Warnings start at <=25 GiB free, >=95% used, or <=7 days' runway when >=80% used or <=50 GiB free; critical state starts at <=5 GiB free or >=98% used.

Offline readers parse compact, logfmt, and JSON through the same bounded representation; [integration tests](tests/log_tools.rs#L388) compare digest, diff, and MCP behavior across layouts.
Digests cluster incidents and retain source pointers; diffs compare identity, progress, latency, codes, and observed divergence. Detected loss or incomplete input makes `coverage_complete = false`; diff also sets `divergence_inconclusive = true`.

[`mcp`](src/mcp.rs) serves newline-delimited JSON-RPC 2.0 on stdio as `ethlambda-logs`, supporting protocol revisions `2024-11-05` and `2025-03-26`.
The lifecycle is `Uninitialized -> AwaitingInitialized -> Ready`; tools remain unavailable until a valid initialized notification.
Requests cap at 1 MiB per line and batches at 32 items; argument validation rejects unknown fields, wrong types, and out-of-range values. All six tools read inside the configured directory; they expose no mutation or command-execution operation.

| Tool | Inputs and bounds | Default budget |
|---|---|---:|
| `get_node_state` | `budget` | 8000 |
| `get_incidents` | `limit` 1..50, default 20; bare `dump` filename; `events_limit` 0..200, default 50 | 4000 |
| `get_log_digest` | `file`, `since`, `focus`, `format`, `budget` | 4000 |
| `query_events` | `file`, `level`, `min_level`, `component`, `code`, `corr_id`, `event_id`, `contains`, `since`; `limit` 1..200, default 50 | 8000 |
| `explain_code` | `code` or catalog listing through `list`; `budget` | 32000 |
| `diff_logs` | `run_a`, `run_b` relative to the configured directory; `format`, `budget` | 4000 |

MCP tool budgets range from 400 through 32000; CLI digest/diff budgets extend to 128000. Both use UTF-8 byte count as a conservative byte-level BPE token upper bound, not a model-specific tokenizer.

## Trust boundaries and negative tests

The process account and instrumentation define the local trust boundary. Peer/service text, directory entries, persisted documents, and MCP arguments remain untrusted; Unix descriptor confinement does not protect against a hostile process with the same account privileges.

| Boundary | Enforced behavior | Executable assertions |
|---|---|---|
| Directory handles versus mutable paths | Unix `openat`/`renameat`/`linkat`/`unlinkat`/`mkdirat` stay relative to opened descriptors; entry opens use `O_NOFOLLOW` | [Link/FIFO refusal](src/fs_at.rs#L1172), [renamed-directory listing](src/fs_at.rs#L1236) |
| Offline source paths | Refuse symlinks and FIFOs without blocking, including intermediate components | [FIFO reader test](src/log_parser.rs#L3366), [component traversal test](src/log_parser.rs#L3951) |
| Staging and destructive retention | Private staging uses `0o700`; pruning requires effective-user ownership and `mode & 0o022 == 0` | [Retention permissions](src/writer.rs#L2641), [dump retention permissions](src/flight_recorder.rs#L2605) |
| macOS extended ACLs | [`acl_get_fd_np`](src/fs_at.rs#L249) rejects extended ACLs or unreadable ACL status before private staging/pruning | [ACL refusal](src/fs_at.rs#L1489), [inherited ACL cleanup](src/fs_at.rs#L1516) |
| Dump publication | Hard-link-only publication exposes a completed file without overwriting an existing dump; unsupported filesystems publish nothing | [Error classification](src/flight_recorder.rs#L2494), [failed publication leaves nothing](src/flight_recorder.rs#L2520) |
| Panic path | Writes its dump without deleting older files | [No panic pruning](src/flight_recorder.rs#L2120) |
| External text and credentials | [`taint`](src/taint.rs) quarantines known external fields and `untrusted_` fields; [`sanitize`](src/sanitize.rs) strips controls and recognized credentials before previews, lengths, and hashes | [Both sinks](tests/redaction.rs#L39), [secret-only changes leave output unchanged](tests/redaction.rs#L292) |
| Adversarial text size | Credential scans avoid repeated suffix rescanning | [Assignment scanning](src/taint.rs#L3758), [JWT scanning](src/sanitize.rs#L2093), [URL/bearer scanning](src/sanitize.rs#L2125) |
| Ring memory | A counting global allocator checks retained and peak ring allocations against the configured budget | [Heap-budget test](tests/flight_recorder_heap.rs#L89) |
| Reentrant logging | Incident emission releases the state lock; a line logged from inside any pretty console's write takes no console lock, so a thread holds at most one and consoles logging to each other cannot deadlock; nested dispatch preserves outer-event sequence identity | [Incident reentrancy](tests/incident_reentrancy.rs#L55), [console writer reentrancy](tests/console_reentrancy.rs#L53), [cross-console writes](src/writer.rs#L1518), [transition order](tests/incident_order.rs#L64), [nested `seq`](src/causal.rs#L532) |
| Shadow runtime | No logging background threads; files write synchronously | [Shadow policy](tests/shadow_policy.rs#L53) |
| MCP lifecycle and budgets | Malformed initialization cannot enable tools; output respects the smallest accepted budget | [Malformed notification](src/mcp.rs#L1947), [lifecycle](src/mcp.rs#L1990), [MCP budgets](src/mcp.rs#L2525), [digest budgets](src/digest.rs#L3022) |
| Incomplete comparisons | Missing evidence cannot establish a conclusive first divergence | [Coverage gaps](src/diff.rs#L2530), [symlink](src/diff.rs#L2644), [FIFO](src/diff.rs#L2655), [code overflow](src/diff.rs#L2749) |

## Limitations

- **Local scope:** one process's `--log.dir`; no shipping, fleet aggregation, remote access service, or distributed trace store.
- **Non-Unix confinement:** `fs_at` falls back to path-based `lstat` checks. It cannot pin directories or establish Unix ownership/mode guarantees for staging and retention. Disk-space queries return unsupported.
- **Linux-only RSS:** [`current_rss_bytes()`](src/state.rs#L1090) reads `VmRSS` on Linux and returns `None` elsewhere, including macOS.
- **Filesystem requirements:** symbolic links anywhere in `--log.dir` are refused. Dumps require hard links; unsupported filesystems produce no dump.
- **Retention is conditional:** group/other-writable directories, ownership mismatches, macOS extended ACLs, and locked files can prevent pruning. Panic dumps skip pruning. Retention counts are not absolute disk-space ceilings.
- **Loss under pressure:** the 4096-record file queue drops new lines when full; shutdown draining is bounded. Dump queues and incident-emission queues are also bounded.
- **Recorder coverage:** TRACE and excluded targets never enter the ring, even if an excluded event is ERROR. Finite ring history cannot reconstruct an entire run.
- **Parser bounds:** 64 KiB per line, 32 MiB per dump, 200 parsed dump events, 64 fields, JSON depth 16, 512 discovered log files, 256 discovered dumps, and 10000 scanned directory entries.
- **Coverage reports describe detected gaps:** discarded history or events never captured cannot be recovered. `coverage_complete` does not prove that the retained files contain every event the process produced.
- **Redaction depends on recognized fields and syntax:** callers must identify external values; arbitrary secrets in unmarked fields are outside that contract.
- **Shadow exclusions:** no flight recorder, periodic vitals, logging signal handlers, logging panic hook, or OSC output. Synchronous file logging can wait for disk.
- **Resource scope:** the ring's MiB budget is not a process-wide memory cap, and the file queue does not make console output or all instrumentation non-blocking.

## Where things are

| Path | Role |
|---|---|
| [src/lib.rs](src/lib.rs), [src/config.rs](src/config.rs) | Subscriber assembly, guards, filtering defaults, configuration and runtime policy |
| [src/causal.rs](src/causal.rs), [src/subsystem.rs](src/subsystem.rs) | Event sequence/correlation IDs and component classification |
| [src/formatters.rs](src/formatters.rs) | Pretty, compact, logfmt, and JSON event rendering |
| [src/palette.rs](src/palette.rs), [src/widgets.rs](src/widgets.rs), [src/osc.rs](src/osc.rs) | Colors, glyphs, formatting widgets, and terminal sequences |
| [src/startup.rs](src/startup.rs) | Startup summaries and banner emission |
| [src/dedup.rs](src/dedup.rs), [src/writer.rs](src/writer.rs) | Console warning coalescing and bounded rotating file sink |
| [src/fs_at.rs](src/fs_at.rs) | Confined filesystem operations, staging, and deletion checks |
| [src/flight_recorder.rs](src/flight_recorder.rs) | Ring storage, trigger selection, dump publication, signals, and panic handling |
| [src/incident.rs](src/incident.rs), [src/observe.rs](src/observe.rs) | Incident transitions and bounded observations from node components |
| [src/state.rs](src/state.rs), [src/vitals.rs](src/vitals.rs) | State schema/persistence, latency windows, daily digests, and status signals |
| [src/anomaly.rs](src/anomaly.rs), [src/disk.rs](src/disk.rs) | Online drift detectors and disk-space forecasts |
| [src/sanitize.rs](src/sanitize.rs), [src/taint.rs](src/taint.rs) | Credential/control removal and external-data quarantine |
| [src/explain.rs](src/explain.rs) | Diagnostic-code catalog |
| [src/log_parser.rs](src/log_parser.rs) | Bounded readers, format parsing, source confinement, and coverage accounting |
| [src/digest.rs](src/digest.rs), [src/diff.rs](src/diff.rs) | Budgeted summaries and run comparisons |
| [src/mcp.rs](src/mcp.rs) | Read-only stdio protocol and tool validation |
| [tests/global_subscriber.rs](tests/global_subscriber.rs), [tests/console_dedup.rs](tests/console_dedup.rs) | Sink compatibility and console-only coalescing |
| [tests/flight_recorder_global.rs](tests/flight_recorder_global.rs), [tests/flight_recorder_heap.rs](tests/flight_recorder_heap.rs) | Global triggers and counting-allocator checks |
| [tests/incident_reentrancy.rs](tests/incident_reentrancy.rs), [tests/incident_order.rs](tests/incident_order.rs) | Reentrant emission and transition ordering |
| [tests/console_reentrancy.rs](tests/console_reentrancy.rs) | Console writers that log while writing |
| [tests/anomaly_incident.rs](tests/anomaly_incident.rs), [tests/shadow_policy.rs](tests/shadow_policy.rs) | Anomaly lifecycle and Shadow execution policy |
| [tests/redaction.rs](tests/redaction.rs), [tests/log_tools.rs](tests/log_tools.rs) | Cross-sink redaction and offline-tool consistency |
| [../../bin/ethlambda/src/logging.rs](../../bin/ethlambda/src/logging.rs) | `--log.*` options, initialization, and offline command implementations |
| [../../bin/ethlambda/src/command.rs](../../bin/ethlambda/src/command.rs) | `explain` and `logs` argument definitions |
| [../../bin/ethlambda/src/vitals.rs](../../bin/ethlambda/src/vitals.rs) | Periodic node/validator vitals orchestration |

## License

Dual-licensed under [MIT](../../LICENSE-MIT) or [Apache-2.0](../../LICENSE-APACHE), at your option.
