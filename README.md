<p align="center">
  <img src="assets/ethlambda_banner.png" alt="ethlambda banner" width="300">
</p>

# ethlambda

A minimalist, modular Rust client implementing the Ethereum Beacon Chain (Phase0 through Gloas), a standalone validator client, an optional in-process execution layer, and Ethereum's post-quantum Lean consensus protocol.

[![Telegram Chat](https://img.shields.io/badge/telegram-ethlambda-26A5E4?logo=telegram)](https://t.me/ethlambda)
[![Docs](https://img.shields.io/badge/docs-ethlambda.xyz-0969da)](https://docs.ethlambda.xyz)
[![Releases](https://img.shields.io/github/v/release/lambdaclass/ethlambda?include_prereleases&color=2ea44f)](https://github.com/lambdaclass/ethlambda/releases)
[![License: MIT / Apache-2.0](https://img.shields.io/badge/license-MIT%20%2F%20Apache--2.0-blue)](./LICENSE-MIT)

[Beacon Chain](#1-ethereum-beacon-chain--phase0-through-gloas) · [Embedded ethrex](#2-one-binary-full-node--embedded-ethrex-or-any-external-el) · [Validator & APIs](#3-standalone-validator-client--openapi-verified-apis) · [Soundness](#4-soundness-engineering--layered-verification) · [Lean Consensus](#5-post-quantum-lean-consensus) · [Architecture & Releases](#6-modular-rust-architecture--attested-releases) · [Getting Started](#getting-started) · [Scope & Comparison](#scope--comparison)

---

## What makes ethlambda different?

Running Ethereum consensus typically forces a trade-off between legacy codebases with years of accumulated complexity, separate consensus/execution plumbing, and isolated post-quantum prototypes. **ethlambda** brings six capabilities into one clean Rust binary:

1. **Full Beacon Chain through Gloas** — Checkpoint-synced consensus node for Mainnet, Sepolia, Hoodi, and Platåberget, with Fulu PeerDAS `--supernode` reconstruction and Gloas ePBS.
2. **One-binary full Ethereum node** — Default releases embed [`ethrex`](https://github.com/lambdaclass/ethrex) in-process for direct Engine API calls with no JWT or socket setup — or pair with Reth, Geth, Nethermind, Besu, or external ethrex via `--execution-endpoint`.
3. **Standalone validator client & OpenAPI-verified APIs** — `ethlambda validator` with durable EIP-3076 slashing protection, multi-node failover, MEV-Boost/builder support, all 86 Beacon API paths (2 returning `501`), and 100% Keymanager API coverage checked against official OpenAPI specs.
4. **Enforced soundness engineering** — 35 registered invariants backed by 357 exact-named tests, 289 planted-bug mutation patches, 9 fuzz targets, and a lexer-locked budget of 8 production `unsafe` occurrences.
5. **Post-quantum Lean consensus (`ethlambda node`)** — Hash-based XMSS signatures, off-loop recursive `leanVM` proof aggregation, 3SF-mini finality, and LMD-GHOST fork choice on `pq-devnet-5`.
6. **Simple actor architecture & attested releases** — Two Erlang-style actors over shared RocksDB storage, shipped as verified Linux/macOS binaries, multi-arch Docker images, and Homebrew formulas.

---

## 1. Ethereum Beacon Chain — Phase0 through Gloas

`ethlambda beacon` follows Ethereum networks from a verified checkpoint anchor with no external config files required — network configs, genesis parameters, and bootnodes are compiled into the binary:

- **Built-in networks & custom devnets:** Supports `mainnet`, `sepolia`, `hoodi`, and `plataberget` (Glamsterdam/Gloas testnet) out of the box, plus any custom network directory (`--network <dir>`).
- **Fulu PeerDAS & `--supernode` mode:** Custodies its slice of the data column matrix by default (validator custody scales at 1 group per 32 ETH up to 128, taking effect above the startup sampling size at the next restart), or pass `--supernode` to subscribe to all 128 custody subnets, serve every column, and reconstruct missing columns from half of them.
- **Gloas ePBS ready:** Accepts Gloas checkpoint anchors, imports execution payload envelopes, handles builder bids, proposer preferences, and Payload Timeliness Committee (PTC) duties, and enforces EIP-8560 from `GLOAS_FORK_EPOCH` (opt-out via `--disable-eip-8560`).
- **Verified against specs & real history:** Checked against official Ethereum Foundation `consensus-specs` (`v1.7.1`, both `mainnet` and `minimal` presets), BLS/KZG `cryptography-specs`, and real Mainnet, Sepolia, and Hoodi `.era` files via [`ethlambda replay-era`](./docs/era_replay.md).

---

## 2. One-Binary Full Node — Embedded ethrex or Any External EL

Standard Ethereum setups require managing two binaries, a shared JWT secret, and an authenticated HTTP bridge. Default `ethlambda` releases remove that plumbing when you want one process, while keeping full Engine API separation when you don't:

- **In-process execution by default:** Default binaries (`ethlambda-<platform>`), Docker images, and the `ethlambda` Homebrew formula embed [`ethrex`](https://github.com/lambdaclass/ethrex). Omit `--execution-endpoint` and `newPayload`, `forkchoiceUpdated`, and `getPayload` run as direct typed Rust calls in the same process — no JWT file, no HTTP/JSON framing, and no exposed Engine API port.
- **Standard Engine API with any client:** Both the default and `-minimal` builds take `--execution-endpoint` and `--execution-jwt-secret` to pair with **ethrex, Reth, Geth, Nethermind, or Besu** — all five execution clients are tested weekly against `ethlambda` in multi-EL Kurtosis + Assertoor devnets. Without those flags, a `-minimal` build (or a plain `cargo build --release` without `--features include-ethrex`) runs without payload validation and answers validator production routes with `503`.
- **Explicit embedded scope:** Embedded `ethrex` supports `--ethrex.*` flags (including optional execution JSON-RPC via `--ethrex.http-port`), and omits ethrex's WebSocket server, IPC socket, CORS headers, and external Auth-RPC port ([`docs/ethrex.md`](./docs/ethrex.md#not-included)).

```bash
# Single-binary Ethereum Mainnet node (embedded ethrex — no JWT or second process)
ethlambda beacon \
  --network mainnet \
  --checkpoint-sync-url https://beaconstate.ethstaker.cc \
  --data-dir ./beacon-data/db \
  --discovery.advertise-ip "$(curl -s https://ifconfig.me)"
```

---

## 3. Standalone Validator Client & OpenAPI-Verified APIs

`ethlambda validator` runs as a separate process over the standard Beacon API, working with `ethlambda beacon` or any conformant beacon node:

- **Fail-closed slashing protection:** Checks every block and attestation against durable EIP-3076 watermarks before signing, with an exclusive directory lock so two clients cannot share `--validators-dir`. Unknown keys are refused at startup unless `--init-slashing-protection` is passed explicitly (for fresh keys that have signed nothing anywhere for at least two epochs), offline import/export runs via `ethlambda slashing-protection`, and interchange rules are tested against `slashing-protection-interchange-tests v5.3.0`.
- **Failover, builders & clean shutdown:** Ranks multiple `--beacon-nodes` each slot and skips signing if every answering node is syncing or optimistic. Supports pre-Gloas MEV-Boost via `--builder-proposals` (paired with `--builder` on the beacon node), Gloas p2p bids (`--builder-boost-factor`, `--builder-min-bid`), `--self-build-only`, opt-in doppelganger protection (`--enable-doppelganger-protection`), and graceful `SIGTERM`/`SIGINT` draining.
- **OpenAPI-verified Beacon & Keymanager APIs:** Registers all 86 Beacon API paths (`/eth/*` on `:5052`, JSON and SSZ, including light client, rewards, blobs/columns, Gloas envelopes, and SSE events; 2 paths answer `501`) plus Prometheus metrics (`:5054`) and optional ClickHouse telemetry. CI checks every route against pinned official OpenAPI specs (`beacon-APIs v5.0.0-beta.0` and `keymanager-APIs v1.2.0-alpha.0`, with 100% Keymanager path coverage).

```bash
# Run the validator client against a local beacon node
# (pass --init-slashing-protection once for brand-new keys with no prior signing history)
ethlambda validator \
  --beacon-nodes http://127.0.0.1:5052 \
  --validators-dir ./validators \
  --secrets-dir ./secrets \
  --suggested-fee-recipient 0x<your-address>

# Check beacon sync progress (caught up when sync_distance is near 0)
curl -s http://127.0.0.1:5052/eth/v1/node/syncing
```

---

## 4. Soundness Engineering & Layered Verification

A consensus client is only as trustworthy as the failures it rejects under adversarial peers, malformed API requests, and crashes. `ethlambda` keeps its verification harness isolated in [`soundness/`](./soundness/README.md) (never compiled into shipped binaries) alongside fuzzing and multi-client devnets:

- **35 enforced invariants & planted-bug kills:** [`soundness/invariants.toml`](./soundness/invariants.toml) tracks 35 invariants across networking, P2P admission, PeerDAS custody, Beacon/Keymanager APIs, light client proofs, rewards, storage, and fork choice (25 Beacon, 10 Shared; 8 linked to Lean 4 models in EthLib). They are backed by **357 exact-named tests** and **289 planted-bug patches**, each applied in a disposable worktree and required to make a named test of its invariant fail.
- **Explicit evidence status:** `verify.sh` and the drift guard are currently run manually (PR CI gating is planned under S4). A full combined `verify.sh --full` pass ran green across 27 invariants (261 tests, 234/234 patches killed at `1b39b5cf`); the 8 newest invariants (7 S2, 1 S1) have their tests and patches checked in with a combined 35-invariant full run pending ([`soundness/ROADMAP.md`](./soundness/ROADMAP.md)).
- **Lexer-locked `unsafe` budget:** [`soundness/unsafe_baseline.toml`](./soundness/unsafe_baseline.toml) enforces an exact per-file count with a Rust lexer — only **8 `unsafe` occurrences exist in production code** (OS FFI for `rlimit`, `gethostname`, directory `fsync` for slashing-protection durability, `jemalloc` profiling, and `getrusage`; 20 more are test-only and 1 is for the Shadow simulator). Any unreviewed `unsafe` fails the drift guard.
- **9 differential & coverage-guided fuzz targets:** [`fuzz/`](./fuzz/README.md) fuzzes SSZ roundtrips across 37 container types (Phase0–Gloas), gossip and req/resp decoders, RPC/keymanager parsers, state transitions, light client proofs/ranking, rewards, and fork choice. Every committed seed replays on stable Rust in CI, requiring at least one deep-execution seed per corpus.
- **Multi-client devnets & supply-chain checks:** Kurtosis + Assertoor devnets test mixed `ethlambda` + `lighthouse` beacon/validator pairs across finality, proposals, blobs, supernode custody (`cgc=128`), exits, EIP-7251 consolidations, and Commit-Boost, alongside weekly reproducible-build verification of the amd64 minimal binary and image CVE scans.

```bash
# Run structural drift guards (invariants, unsafe baseline, lockfile parity, spec refs)
./soundness/verify.sh --structural

# Replay every committed fuzz corpus on stable Rust
cargo test --locked --manifest-path fuzz/Cargo.toml --profile release-fast
```

---

## 5. Post-Quantum Lean Consensus

Alongside Ethereum's Beacon Chain, `ethlambda node` implements Ethereum's post-quantum **Lean consensus** protocol from the same binary (`node` is the default subcommand when bare flags are passed, preserving existing devnet scripts and Docker entrypoints):

- **Hash-based XMSS & off-loop proof aggregation:** Advances one-time slot-bound XMSS signing keys per slot and runs the slot's recursive `leanVM` aggregation session on a dedicated blocking worker with soft-deadline cancellation and early aggregation (block building and up to four inline reaggregation splits on import still run on the chain actor).
- **3SF-mini finality & LMD-GHOST fork choice:** Implements the `pq-devnet-5` specification (Docker tag `devnet5`), `leanMetrics`, and a built-in interactive D3.js fork-choice visualizer at `/lean/v0/fork_choice/ui`.
- **Cross-client devnets & offline benchmarks:** Tested alongside Zeam, Ream, Qlean, Grandine, Gean, and Lantern via `lean-quickstart`, and ships reproducible offline block-building benchmarks (`ethlambda benchmark synthetic`, supporting both `--mock-crypto` and real XMSS/leanVM proving).

---

## 6. Modular Rust Architecture & Attested Releases

- **Two-actor concurrency model:** Built on LambdaClass's [`spawned`](https://blog.lambdaclass.com/introducing-spawned-erlang-style-actors-for-rust/) library, a running node splits into `BlockChainServer` (sole writer of consensus state) and `P2PServer` (gossip, req/resp, sync) communicating over typed messages above a shared RocksDB `Store` ([`docs/architecture.md`](./docs/architecture.md)).
- **Pre-built binaries, Docker & Homebrew:** Ships Linux (`x86_64` AVX2 / glibc 2.35+, `aarch64`) and macOS (Apple silicon) binaries, multi-arch images at `ghcr.io/lambdaclass/ethlambda`, and Homebrew formulas (`lambdaclass/homebrew-tap`) — each in both default (embedded ethrex) and `-minimal` (no ethrex) variants.
- **Attested artifacts:** Every release publishes `SHA256SUMS` and GitHub build provenance attestations tying binaries and images back to their workflow run and commit ([`RELEASE.md`](./RELEASE.md)).

---

## Getting Started

> **Disk space:** Running a Mainnet node with an execution client (embedded or external `ethrex`) requires at least 500 GB of disk (1 TB recommended; see [ethrex hardware requirements](https://docs.ethrex.xyz/getting-started/hardware_requirements.html)).

### Install a pre-built release

```bash
# macOS / Linux via Homebrew (default embeds ethrex; use ethlambda-minimal without it)
brew install lambdaclass/tap/ethlambda

# Or pull the Docker image (also available with the -minimal suffix)
docker pull ghcr.io/lambdaclass/ethlambda:latest

# Or download a Linux x86_64 binary directly and verify its provenance attestation
curl -LO https://github.com/lambdaclass/ethlambda/releases/latest/download/ethlambda-linux-x86_64
curl -LO https://github.com/lambdaclass/ethlambda/releases/latest/download/SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
gh attestation verify ethlambda-linux-x86_64 --repo lambdaclass/ethlambda
chmod +x ethlambda-linux-x86_64 && mv ethlambda-linux-x86_64 ethlambda
```

### Run with Docker (embedded ethrex)

```bash
mkdir -p beacon-data
PUBLIC_IP=$(curl -s https://ifconfig.me)

docker run -d --name ethlambda --stop-timeout 60 \
  -p 9000:9000/udp -p 9001:9001/udp -p 9001:9001/tcp \
  -p 30303:30303 -p 30303:30303/udp \
  -p 127.0.0.1:5052:5052 \
  -v "$PWD/beacon-data:/data" \
  ghcr.io/lambdaclass/ethlambda:latest beacon \
  --network mainnet \
  --checkpoint-sync-url https://beaconstate.ethstaker.cc \
  --data-dir /data/db \
  --http-address 0.0.0.0 \
  --discovery.advertise-ip "$PUBLIC_IP"
```

<details>
<summary>Pairing with an external execution client (Engine API + JWT)</summary>

Both the default and `-minimal` builds pair with any external execution client over the authenticated Engine API when `--execution-endpoint` and `--execution-jwt-secret` are passed:

```bash
mkdir -p beacon-data ethrex-data
openssl rand -hex 32 > jwt.hex

# Terminal 1: execution client serving the Engine API on 127.0.0.1:8551
ethrex --network mainnet --datadir ./ethrex-data --authrpc.jwtsecret ./jwt.hex

# Terminal 2: ethlambda beacon pointed at the execution client
ethlambda beacon \
  --network mainnet \
  --checkpoint-sync-url https://beaconstate.ethstaker.cc \
  --data-dir ./beacon-data/db \
  --discovery.advertise-ip "$(curl -s https://ifconfig.me)" \
  --execution-endpoint http://127.0.0.1:8551 \
  --execution-jwt-secret ./jwt.hex
```

Omitting `--execution-endpoint` on a `-minimal` build (or a source build without `--features include-ethrex`) follows the chain without validating payloads and answers validator production routes with `503`.

</details>

During initial catch-up, inspect `sync_distance` in `/eth/v1/node/syncing` rather than `is_syncing` or `/eth/v1/node/health`, which can fluctuate while syncing.

### Build from source or run a local Lean devnet

```bash
# Build from source (without --features include-ethrex, beacon mode has no embedded EL)
cargo build --release --features include-ethrex
make test

# Start a multi-client local Lean consensus devnet (requires Docker and yq)
make run-devnet
```

For full CLI flags (`node`, `beacon`, `validator`, `slashing-protection`, `voluntary-exit`, `replay-era`, `benchmark`), key generation, embedded `ethrex` flags, and release details, see [`docs/cli.md`](./docs/cli.md), [`docs/keygen.md`](./docs/keygen.md), [`docs/ethrex.md`](./docs/ethrex.md), and [`RELEASE.md`](./RELEASE.md).

---

## Scope & Comparison

| Dimension | ethlambda | Established Beacon clients (Lighthouse, Prysm, Nimbus, Teku, Lodestar) | Dedicated Lean consensus clients (Zeam, Ream, Qlean, Gean, Lantern) |
| --- | --- | --- | --- |
| **Beacon Chain (Phase0–Gloas + PeerDAS)** | Checkpoint-synced node, `--supernode` reconstruction, Gloas ePBS, standalone validator client | Full mainnet Beacon + validator stack | Lean consensus only |
| **Single-binary CL + EL** | Optional in-process `ethrex` (`include-ethrex`), or standard Engine API with 5 ELs | Separate CL and EL processes over HTTP/JWT | N/A (execution integration in early prototyping) |
| **Post-quantum Lean consensus** | Same binary (`ethlambda node`, `pq-devnet-5`, XMSS + `leanVM`) | Primary focus is the Beacon Chain (some teams experiment with Lean separately) | Primary focus |
| **Enforced soundness harness** | Isolated registry (35 invariants, 289 planted-bug patches, 9 fuzz targets, 8 prod `unsafe`) | Mature fuzzing and audit histories; varies by client | Early-stage test suites and `leanSpec` fixtures |
| **Mainnet validator mileage & archive depth** | Early production readiness; checkpoint-synced, minimal EIP-3076 watermarks | **Multi-year mainnet validator track record, full historical/archive state serving, broad tooling ecosystem** | Devnets only |

**Known boundaries & current limitations:**
- **Slashing protection history:** `ethlambda validator` stores EIP-3076 minimal watermarks rather than full signing history ([`docs/spec_deviations.md`](./docs/spec_deviations.md#the-validator-client-keeps-eip-3076s-minimal-watermarks-not-full-history)).
- **Gloas builder bids:** Bids arrive over p2p gossip and API only — no external HTTP Builder API is queried for Gloas bids ([`docs/spec_deviations.md`](./docs/spec_deviations.md#builder-bids-gossip-and-api-only-no-builder-api)).
- **Lean spec-test targets:** The four Lean consensus fixture targets are currently disabled (`test = false`) while upstream `leanSpec` fixtures fail to decode ([`docs/development.md`](./docs/development.md)).
- **Era replay limits:** Phase0 epoch reward processing is quadratic in validator count (Mainnet era 290 is excluded from CI; Altair onward is unaffected), and Sepolia's pre-spec-fix Gloas boundary (`1379+1380` chained) does not replay together ([`docs/era_replay.md`](./docs/era_replay.md#known-limits)).
- **Planned soundness milestones:** Lean-chain invariants, TLA+ trace-refinement models (S3), and PR CI gating + scheduled soak burn-in (S4) are planned, not yet enforced ([`soundness/ROADMAP.md`](./soundness/ROADMAP.md)).
- **Documented deviations:** Every deliberate divergence from `consensus-specs` or `leanSpec` is catalogued in [`docs/spec_deviations.md`](./docs/spec_deviations.md).

---

## Philosophy & Design Principles

Long-established clients accumulate complexity over time. Our philosophy is rooted in simplicity — minimal code, clear actor boundaries, and vertical integration — so we can ship verifiable consensus without bloat. Read more [on the LambdaClass blog](https://blog.lambdaclass.com/lambdas-engineering-philosophy/).

- Simple setup and explicit defaults across Linux, macOS, and container deployments.
- Minimal dependencies and narrow crate boundaries, keeping verification harnesses (`soundness/`, `fuzz/`) completely outside shipped builds.
- Simple types, readable Rust, and concurrency isolated to two actors and bounded off-loop workers.
- Registered Beacon and shared invariants backed by exact-named tests, planted-bug checks, and documented spec deviations (Lean-chain invariants are planned).

---

## 🗺️ Roadmap & Documentation

- **[Documentation](https://docs.ethlambda.xyz)** — Hosted book covering architecture, Beacon STF, mainnet wire, embedded ethrex, CLI, HTTP API, metrics, and benchmarks (source in [`docs/`](./docs)).
- **[Soundness Roadmap](./soundness/ROADMAP.md)** — Enforced S0–S1 and in-progress S2 invariants, plus planned S3 (TLA+ trace refinement) and S4 (PR CI gate and soak burn-in).
- **[Spec Deviations](./docs/spec_deviations.md)** & **[Release Process](./RELEASE.md)** — Explicit protocol differences, release tags, and provenance verification.
- **Near-term Lean & protocol roadmap** ([blogpost](https://blog.lambdaclass.com/ethlambda-devnet-5-and-beyond/)): `pq-devnet-6` consensus prototyping ([Goldfish + RLMD-GHOST + BFT](https://github.com/lambdaclass/ethlambda/pull/434)), Lean execution-layer integration ([first prototype](https://github.com/lambdaclass/ethlambda/pull/367)), `ethp2p` migration, [ZK proving of the STF](https://github.com/lambdaclass/ethlambda/issues/156), and [Lean 4 STF formalization](https://github.com/lambdaclass/ethlambda/pull/269).

## 📚 References and Acknowledgements

The following projects, specifications, and teams have shaped ethlambda; we have learned a great deal from their work:

- [Ethereum](https://ethereum.org/en/)
- [LeanEthereum](https://github.com/leanEthereum)
- [ethrex](https://github.com/lambdaclass/ethrex)
- [Zeam](https://github.com/blockblaz/zeam)
- [Lantern](https://github.com/Pier-Two/lantern)
- [Ream](https://github.com/ReamLabs/ream)
- [Qlean](https://github.com/qdrvm/qlean-mini)
- [Grandine](https://github.com/grandinetech/lean/tree/main/lean_client)
- [Gean](https://github.com/geanlabs/gean)

If we forgot to include anyone, please file an issue so we can add you.

## Community

- **Website:** [ethlambda.xyz](https://ethlambda.xyz)
- **Telegram:** [ethlambda group](https://t.me/ethlambda) for daily updates and technical discussion.
- **X (Twitter):** [@ethlambda_lean](https://twitter.com/ethlambda_lean) for project updates.
- **Weekly community call:** Fridays, streamed live on [@class_lambda](https://x.com/class_lambda) (link posted on Telegram beforehand).
- **Ecosystem coordination:** [PQ Interop calls](https://github.com/ethereum/pm/issues?q=is%3Aissue+%22PQ+Interop%22+in%3Atitle) on `ethereum/pm`.

## Security

We take security seriously. If you discover a vulnerability in this project, please report it responsibly:

- Report directly via the **[GitHub "Report a Vulnerability" feature](../../security/advisories/new)**, or
- Email **[security@lambdaclass.com](mailto:security@lambdaclass.com)**.

See our [Security Policy](./.github/SECURITY.md) for details.

## Contributing

We welcome contributions! Check out [CONTRIBUTING.md](./CONTRIBUTING.md) for setup instructions and PR guidelines.

## License

Dual-licensed under [MIT](./LICENSE-MIT) or [Apache-2.0](./LICENSE-APACHE), at your option.
