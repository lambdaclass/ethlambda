# Side by side

Runs several Beacon clients next to each other on one machine, following the
same public network without validators, and compares what they use and how late
they see each block. Its most common use is two builds of ethlambda, `main`
against a pull request. For when to reach for it rather than
`ethlambda benchmark`, and what its numbers cannot tell, see
[Benchmarking](../../docs/benchmarking.md#side-by-side-with-other-clients).

Needs Python 3.11 and a local Docker 25 or newer (Linux or Docker Desktop); no
Python packages. It finds the daemon the way the `docker` command does, through
`DOCKER_HOST` or the current context, and refuses a remote one.

## Running it

Copy [`example.toml`](example.toml), which documents every key, and edit it.

```bash
cd tooling/side-by-side
./side_by_side.py start --config my.toml
./side_by_side.py measure --config my.toml --seconds 3600   # writes a JSON file
./side_by_side.py stop --config my.toml
./side_by_side.py report side-by-side-*.json                 # Markdown on stdout
```

| Command | What it does |
| --- | --- |
| `sync` | One client at a time from an empty directory: seconds from container start until its head is within a slot of the reference, which is the wall clock's slot or `reference_url`'s head |
| `start` | Pulls missing images and starts every client at once, from a checkpoint |
| `measure` | Waits until every client is at the head, warms up (`--warmup`, 300 s), then measures all of them over one window |
| `stop` | Removes the run's containers, volumes and network. `--keep-execution-data` leaves the execution clients' volumes for the next `start` |
| `report` | Renders one or more result files |

An image that is already present is used as is, so a local build works and a
moving tag such as `unstable` needs a `docker pull` first. The result records
the digest that ran.

## Clients

A client is a name, an image and a `kind`, which picks its arguments from the
templates at the top of `side_by_side.py`: `ethlambda`, `lighthouse`, `teku`,
`nimbus`, `lodestar`, `prysm`, `grandine`. Beyond the paths, addresses and ports
the setup needs, they leave every default alone. `extra_args` appends to a
template, `args`, `engine_args` and `entrypoint` replace parts of it, and
`kind = "custom"` runs a client that has none.

**Execution clients.** A beacon node gets one of its own from
`[client.execution]`, or none. Two beacon nodes on one engine would fight over
its fork choice, so the config cannot express that. ethlambda, Nimbus and
Grandine follow the chain without one. Lighthouse and Teku refuse to start,
and on a gloas network Lodestar and Prysm start but stay where they are, so the
config refuses all four. A run without execution clients is quick to set up and
fine for comparing two builds of ethlambda, but leaves out payload validation,
and the report says so at the top. An execution client's first sync can take
hours.

| Template | Tried on Sepolia, December 2026 |
| --- | --- |
| `ethlambda` 3.0.0-rc.4, `nimbus` v26.12.0, `grandine` 3.0.0-rc.5 | Synced and measured, without an execution client |
| `lighthouse`, `teku`, `lodestar`, `prysm` | Started from development images with an execution client that was still syncing, and answered the Beacon API; never followed to the head |
| `geth`, `ethrex` | Started and served the Engine API; never synced |

## What it measures

- **CPU**: the container's CPU nanoseconds at both ends of the window, from the
  Docker Engine API. 100% is one core.
- **Memory**: the cgroup's `anon` bytes, sampled every `--interval` seconds.
  `docker stats` adds page cache, which grows with the database and is not the
  client's. A database a client maps into memory does not count either.
- **Traffic**: bytes the container received and sent. A client receiving far
  more than the others is most likely still backfilling history.
- **Disk**: the size of its volume after the window. Docker can only size all
  volumes together, so this step can take a while.
- **Lateness**: when each client's event stream announced a slot's block, head
  and payload (`execution_payload_available`, from gloas on), counted from the
  slot's start. Every event is stamped on arrival with this host's clock, so the
  clients' own clocks play no part. Only slots wholly inside the window count,
  and one is missed if another client announced it.
- **Conditions**: image digests, exact arguments, versions, peers, CPU model,
  cores, and the load average at both ends. Warnings point out what makes a run
  unfair: peer counts far apart, a client that fell behind, a busy machine, a
  short window.

The JSON file keeps every sample and event. It also keeps the arguments as they
were, including any key in a checkpoint URL, so look before publishing one.

## What it touches

Everything it creates is named `side-by-side-<run>-…` and labelled
`io.lambdaclass.side-by-side=<run>`, and `stop` removes only what carries that
label. Data lives in Docker volumes, not host directories, because clients run
as root in their containers and would leave files behind that you cannot delete.
A beacon client only ever starts on a new volume; an execution client also on
one that this tool labelled. Volumes are on the disk of Docker's data directory.

Beacon APIs are published on a free port of 127.0.0.1 and Engine APIs not at
all. P2P ports are published only with `publish_p2p`.

## Example report

**Not a benchmark.** This shows the format: a 72-second window on a laptop that
was compiling at the time, minutes after the clients started. ethlambda and
Nimbus were most likely still downloading history, going by the Received column, so even
their order means nothing.

### try: sepolia, 72 s from 2026-12-24 14:52 UTC

**No client had an execution client.** None of them validated a payload, which leaves out work a real node does, and these kinds cannot take part that way: lighthouse, teku, lodestar, prysm.

**Warnings**

- The window was 72 s. Under ten minutes says little: clients do work once per epoch, and still backfill or look for peers just after starting.
- Peer counts differ a lot (ethlambda 30, nimbus 3, grandine 12), and with them the traffic each client handled.
- The machine was busy at the start: load average 192.9 on 11 cores, of which the clients used 1.6.
- The machine was busy at the end: load average 187.2 on 11 cores, of which the clients used 1.6.
- Docker ran in a virtual machine (Docker Desktop, 11 cores), not on the host.

| Client | Version | CPU (100% = one core) | Memory, median | Memory, max | Disk | Received | Sent | Peers | Synced |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ethlambda | ethlambda/v3.0.0-rc.4-4393e17/aarch64-unknown-linux-gnu/rustc-v1.97.1 | 112.8% | 988 MiB | 1361 MiB | 3.13 GiB | 11973 KiB/s | 167 KiB/s | 30 | 9/9 |
| nimbus | Nimbus/v26.12.0-51b25e-stateofus | 33.1% | 229 MiB | 230 MiB | 0.37 GiB | 5094 KiB/s | 41 KiB/s | 3 | 9/9 |
| grandine | Grandine/3.0.0-bfbabc40/aarch64-linux | 9.3% | 340 MiB | 344 MiB | 0.50 GiB | 153 KiB/s | 26 KiB/s | 12 | 9/9 |

Seconds into the slot at which each client announced it, over the 5 whole slots of the window. Missed counts slots another client announced.

| Client | block median | block p95 | block missed | head median | head p95 | head missed | payload median | payload p95 | payload missed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| ethlambda | 0.98 | 1.82 | 0/5 | 0.94 | 1.40 | 0/4 | 1.87 | 2.44 | 0/5 |
| nimbus | 1.52 | 2.63 | 0/5 | 0.97 | 2.63 | 0/4 | 2.67 | 4.05 | 0/5 |
| grandine | 1.37 | 2.27 | 0/5 | 0.93 | 1.43 | 0/4 | 2.04 | 2.42 | 2/5 |

**Conditions**

- Apple M3 Pro, 11 cores, macOS-27.3-arm64-arm-64bit-Mach-O; Docker 29.10.2 (Docker Desktop, 11 cores, 16 GiB); load average 192.9 at the start, 187.2 at the end
- 30 s of warm-up after all were synced; P2P ports not published, so every client only dialled out

A real report ends with every client's image digest and full command line.

## Tests

The arithmetic, the config checks and the report have unit tests, which need
neither Docker nor a network. CI does not run them. From the repository root:

```bash
python3 -m unittest discover tooling/side-by-side
```
