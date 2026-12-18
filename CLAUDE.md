# ethlambda Development Guide

Development reference for ethlambda - minimalist Beacon Chain and Lean Chain client.
The two are different protocols sharing one binary: `ethlambda beacon` follows the
Ethereum Beacon Chain (AKA Eth2), and `ethlambda node` runs Lean consensus.

## Quick Reference

**Main branch:** `main`
**Rust version:** 1.97.1 (edition 2024)
**Test fixtures release:** Download latest production fixtures from leanSpec releases

## Codebase Structure (17 workspace crates)

```
bin/ethlambda/              # Entry point, CLI, orchestration
  ├─ src/main.rs            # run_node: one entry point for both chains (see below)
  ├─ src/cli.rs             # Options { common, network: Lean | Mainnet }
  ├─ src/command.rs         # Sub-command dispatch + default-subcommand injection
  ├─ src/beacon.rs          # Beacon wire params derived from a resolved network: epoch, fork digest
  ├─ src/checkpoint_sync.rs # Checkpoint sync for both chains (lean's `/lean/v0/...`, beacon's Beacon API)
  ├─ src/network/           # --network resolution: built-in name vs. directory of published files
  │   └─ built_in.rs        # Built-in chains (mainnet, sepolia, hoodi, plataberget) and their genesis constants
  ├─ assets/{mainnet,sepolia,hoodi,plataberget}/  # config.yaml + bootstrap_nodes.yaml (each publisher's files)
  ├─ tests/fixtures/networks/mainnet/genesis.ssz  # Mainnet genesis state, test-only
  └─ src/version.rs         # Build-time version info (vergen-git2)
crates/
  blockchain/               # State machine actor (GenServer pattern)
    ├─ src/lib.rs           # BlockChain actor, tick events, validator duties
    ├─ src/store.rs         # Fork choice store, block/attestation processing
    ├─ src/block_builder.rs # Block assembly (pre-built at previous slot's interval 4)
    ├─ src/aggregation.rs   # Interval-2 signature aggregation worker
    ├─ src/reaggregate.rs   # Re-aggregation of block-borne votes on import
    ├─ src/sync_status.rs   # Sync-gate tracker (suppresses duties while syncing)
    ├─ src/key_manager.rs   # Validator key management and signing
    ├─ src/metrics.rs       # Blockchain-level Prometheus metrics
    ├─ fork_choice/         # [crate] LMD GHOST implementation (3SF-mini)
    └─ state_transition/    # [crate] STF: process_slots, process_block, attestations
        ├─ src/justified_slots_ops.rs  # Relative-index helpers for justified_slots
        └─ src/metrics.rs   # State transition timing + counters
  common/
    ├─ types/               # Core types (State, Block, Attestation, Checkpoint)
    ├─ crypto/              # XMSS sign/verify + aggregation (leanVM wrapper)
    ├─ ssz-tree/            # Persistent Merkle tree (List/Vector) behind the beacon registry and balances
    ├─ metrics/             # Prometheus re-exports, TimingGuard, gather utilities
    ├─ telemetry/           # ClickHouse block_events rows + OTLP pq.* telemetry events (opt-in)
    └─ test-fixtures/       # Spec-fixture loading (prod dep of rpc's Hive test driver)
  execution/
    └─ ethrex/              # [include-ethrex] ethrex in-process: bootstrap, --ethrex.* flags, eth_ server (docs/ethrex.md)
  net/
    ├─ api/                 # Actor protocol traits wiring BlockChain ↔ P2P, plus the shared sync-gate thresholds (`sync.rs`)
    ├─ engine/              # Engine API client: JSON-RPC over HTTP, or typed in-process ethrex calls (include-ethrex)
    ├─ p2p/                 # libp2p: gossipsub + req-resp (Status, BlocksByRoot, BlocksByRange, gloas envelopes)
    │   ├─ src/gossipsub/   # Topic encoding, message handling
    │   ├─ src/req_resp/    # Request/response codec and handlers
    │   └─ src/metrics.rs   # Peer connection/disconnection tracking
    └─ rpc/                 # Axum HTTP: API server + metrics server (independent ports)
  storage/                  # RocksDB backend (`rocksdb` feature), in-memory for tests
    └─ src/api/             # StorageBackend trait + Table enum
```

## Key Architecture Patterns

### Actor Concurrency (spawned-concurrency)
- **BlockChain**: Main state machine (GenServer pattern)
- **P2P**: Network event loop with libp2p swarm
- Communication via `mpsc::unbounded_channel`
- Shared storage via `Arc<dyn StorageBackend>` (clone Store, share backend)

### Tick-Based Validator Duties (5 intervals per slot; 4-second slots by default)
```
Interval 0: Block published (at the slot boundary). The build+publish code path is merged into the previous slot's interval 4 (see below) and aligned to publish here; no attestation acceptance happens at interval 0.
Interval 1: Attestation production (all validators, including proposer)
Interval 2: Aggregation (aggregators create proofs from gossip signatures)
Interval 3: Safe target update (fork choice)
Interval 4: Accept accumulated attestations; build the NEXT slot's block and publish it aligned to that slot's interval 0 (build and publish merged into this tick)
```

### Attestation Pipeline
```
Gossip → Signature verification → new_payloads (pending)
  ↓ (intervals 0/4)
promote → known_payloads (fork choice active)
  ↓
Fork choice head update
```
(Store buffer fields are `new_payloads`/`known_payloads`; the accessors are named
`extract_latest_new_attestations`/`extract_latest_known_attestations`.)

### State Transition Phases
1. **process_slots()**: Advance through empty slots, update historical roots
2. **process_block()**: Validate header → process attestations → update justifications/finality
3. **Justification**: 3SF-mini rules (delta ≤ 5 OR n² OR n(n+1))
4. **Finalization**: Source with no unjustifiable gaps to target

## Development Workflow

### Before Committing
```bash
make fmt                                     # Format code (cargo fmt --all)
make lint                                    # Clippy with -D warnings
make test                                    # All tests + forkchoice spec tests
```

`make test` is `test-consensus` plus `test-node`, two halves CI runs as separate
jobs so they build and run in parallel (the split was first forced by an older
runner's disk, which no longer binds), plus `test-ethrex`, the embedded execution
client's tests with the `include-ethrex` feature on (a third job).
`CONSENSUS_CRATES` in the Makefile names the first half; `test-node` is the
workspace minus it and `ETHREX_CRATES`. Run one part directly when iterating on
it. `test-node` also runs the benchmark smoke test
(`bin/ethlambda/tests/benchmark_smoke.rs`), which drives the built binary.
`test-consensus` also runs the PQ fork's end-to-end leanVM prover test by
name (`leanvm_proofs_merge_and_verify`, ignored by a plain `cargo test`,
which spends minutes on it unoptimized).

### Docs-only changes skip CI

`ci.yml`'s `detect-changes` job skips every CI job for a pull request or merge
group whose changed files are all documentation or repository metadata
(`docs/**`, `theme/**`, `book.toml`, `**/*.md`, `LICENSE`, `**/.gitignore`,
`.claude/**`; the list lives in `.github/actions/detect-changes`). That rests on
nothing in a build or a test reading those paths. A crate that starts to (a
`#![doc = include_str!("../README.md")]`, a test that loads a `.md` fixture, a
`build.rs` that reads one or names it in `cargo:rerun-if-changed`) must take the
path off the list, or a change to that file merges untested. The one build
script today, `bin/ethlambda/build.rs`, reads git and `Cargo.lock` only.
`make inert-paths-check` (run by `make lint` and CI's Lint job) enforces the
compile-time half: it fails on an `include_str!`/`include_bytes!` naming one of
those paths. It reads the macro line and the two after it, so rustfmt's split
form is caught; a path assembled further away (a long `concat!`, a
`macro_rules!` argument), read by a build script or opened at run time gets
past it.

### Common Operations
```bash
rm -rf leanSpec && make leanSpec/fixtures                # Download latest released test fixtures
make update UPDATE_ARGS="-p <crate>"                     # Bump deps under the 14-day publish-age cooldown (nightly resolver)
make cooldown-check                                      # Fail if a lockfile pins crates younger than the cooldown (same as CI)
make docker-build                                        # Build Docker image (DOCKER_TAG=local)
make run-devnet                                          # Run local devnet with lean-quickstart
```

### Testing with Local Devnet

See `.claude/skills/devnet-runner/SKILL.md` for running a local multi-client devnet
(node roster, image tags, pause/unpause instability testing) and
`.claude/skills/devnet-log-review/SKILL.md` for analyzing the dumped logs.

The kurtosis + assertoor battery (ethlambda beacon and validator next to lighthouse, run on
every push to `main`) is in `tooling/kurtosis-assertoor/README.md`.

## Important Patterns & Idioms

### Trait Implementations
```rust
// Prefer From/Into traits over custom from_x/to_x methods
impl From<u8> for ResponseCode { fn from(code: u8) -> Self { Self(code) } }
impl From<ResponseCode> for u8 { fn from(code: ResponseCode) -> Self { code.0 } }

// Enables idiomatic .into() usage
let code: ResponseCode = byte.into();
let byte: u8 = code.into();
```

### Ownership for Large Structures
```rust
// Prefer taking ownership to avoid cloning large data (signatures ~2.5KB)
pub fn insert_signed_block(&mut self, root: H256, signed_block: SignedBlock) { ... }

// Add .clone() at call site if needed - makes cost explicit
store.insert_signed_block(block_root, signed_block.clone());
```

### Formatting Patterns
```rust
// Extract long arguments into variables so formatter can join lines
// Instead of:
batch.put_batch(Table::X, vec![(key, value)]).expect("msg");

// Prefer:
let entries = vec![(key, value)];
batch.put_batch(Table::X, entries).expect("msg");
```

### Error Handling Patterns

**Use `inspect` and `inspect_err` for side-effect-only error handling:**
```rust
// ✅ GOOD: Use inspect_err when only logging or performing side effects on error
result
    .inspect_err(|err| warn!(%err, "Operation failed"));

// Extract complex expressions to variables for cleaner formatting
let response = Response::success(ResponsePayload::BlocksByRoot(blocks));
server.swarm.behaviour_mut().req_resp.send_response(channel, response)
    .inspect_err(|err| warn!(%peer, ?err, "Failed to send response"));

// ✅ GOOD: Use inspect + inspect_err when both branches need side effects
operation()
    .inspect(|_| metrics::inc_success())
    .inspect_err(|_| metrics::inc_failed());

// ❌ AVOID: Using if let Err when only performing side effects
if let Err(err) = result {
    warn!(%err, "Operation failed");
}

// ❌ AVOID: Using if/else for both success and error side effects
if let Err(err) = operation() {
    metrics::inc_failed();
} else {
    metrics::inc_success();
}
```

**When NOT to use `inspect_err`:**
```rust
// Use if let Err or match when:
// 1. Early return needed
if let Err(err) = operation() {
    error!(%err, "Fatal error");
    return false;
}

// 2. Error needs transformation (use map_err + ?)
let result = operation()
    .map_err(|err| CustomError::from(err))?;
```

### Metrics Patterns

**Registration with `LazyLock`:**
```rust
// Module-scoped statics (preferred for state_transition metrics)
static LEAN_STATE_TRANSITION_TIME_SECONDS: LazyLock<Histogram> = LazyLock::new(|| {
    register_histogram!("lean_metric_name", "Description", vec![...]).unwrap()
});

// Function-scoped statics (used in blockchain metrics)
pub fn update_head_slot(slot: u64) {
    static LEAN_HEAD_SLOT: LazyLock<IntGauge> = LazyLock::new(|| {
        register_int_gauge!("lean_head_slot", "Latest slot").unwrap()
    });
    LEAN_HEAD_SLOT.set(slot.try_into().unwrap());
}
```

**RAII timing guard (auto-observes duration on drop):**
```rust
let _timing = metrics::time_state_transition();
```

**All metrics use `ethlambda_metrics::*` re-exports** — the `ethlambda-metrics` crate re-exports
prometheus types (`IntGauge`, `IntCounter`, `Histogram`, etc.) and provides `TimingGuard` + `gather_default_metrics()`.

**Naming convention:** Node metrics use the `lean_` prefix (e.g., `lean_head_slot`, `lean_state_transition_time_seconds`); the validator client's (`crates/validator`) use `ethlambda_validator_` (e.g., `ethlambda_validator_validators_slashed`).

### Logging Patterns

**Use tracing shorthand syntax for cleaner logs:**
```rust
// ✅ GOOD: Shorthand for simple variables
let slot = block.slot;
let proposer = block.proposer_index;
info!(
    %slot,              // Shorthand for slot = %slot (Display)
    proposer,           // Shorthand for proposer = proposer
    block_root = %ShortRoot(&block_root.0),  // Named expression
    "Block imported"
);

// ❌ BAD: Verbose
info!(
    slot = %slot,
    proposer = proposer,
    ...
);
```

**Standardized field ordering (temporal → identity → identifiers → context → metadata):**
```rust
// Block logs
info!(%slot, proposer, block_root = ..., parent_root = ..., attestation_count, "...");

// Attestation logs
info!(%slot, validator, target_slot, target_root = ..., source_slot, source_root = ..., "...");

// Consensus events
info!(finalized_slot, finalized_root = ..., previous_finalized, justified_slot, "...");

// Peer events
info!(%peer_id, %direction, peer_count, our_finalized_slot, our_head_slot, "...");
```

**Root hash truncation:**
```rust
use ethlambda_types::ShortRoot;

// Always use ShortRoot for consistent 8-char display (4 bytes)
info!(block_root = %ShortRoot(&root.0), "...");
```

### Relative Indexing (justified_slots)
```rust
// Bounded storage: index relative to finalized_slot
actual_slot = finalized_slot + 1 + relative_index
// Helper ops in justified_slots_ops.rs
```

## Cryptography & Signatures

**XMSS (eXtended Merkle Signature Scheme):**
- Post-quantum signature scheme
- Two schemes share the name. Lean consensus signs with leanVM's XMSS
  (BLAKE2s, below). The Beacon Chain's PQ fork signs with leanXMSS over
  Keccak-256 truncated to 160 bits (`ethlambda_crypto::lean_xmss`, leanVM's
  `lean_xmss` crate at `bindings-v0.24.0`, `8b49ee6b`: one tree of height 32,
  40-byte keys and messages, 2264-byte signatures that start with their leaf
  index, any leaf verifying; a testnet key is pruned to a range of leaves),
  and proves many signatures at once through `ethlambda_crypto::stark`: the
  specification's reference (the signatures concatenated), or real leanVM
  proofs made in process (`stark::leanvm`, the same leanVM revision, the
  release pq-devnet-5 runs for signer, prover and verifier; `lean_vm` with its
  experimental prover). `run_node` installs leanVM as soon
  as `--network` resolves to a network that schedules PQ, on
  `--pq-prover-threads` threads (0: one per core, never more than the
  cores); the reference is then only what the spec tests run. Setup ends
  with a self-check (one signature proved and verified) that fails startup,
  and every call into leanVM is wrapped in `leanvm::guarded`, since a panic
  there would otherwise unwind into the chain actor importing a block: it
  reads as a proof that does not verify, or was not made. The image builds
  the prover with leanVM's CPU tiers (`leanvm-cpu-tiers` feature plus
  leanVM's `scripts/tier-rustc` as `RUSTC_WRAPPER`, fetched by the
  Dockerfile at the pinned revision), picked at run time; a plain `cargo
  build` has no tiers and proves on `.cargo/config.toml`'s baseline.
  `ethlambda pq-prover-check` measures the prover on a host against a
  seat's 2.4 s proving window. v0.17.0 removed pq-devnet-0's
  `leanvm-sidecar`, so the image builds none, and `ethlambda-pq`
  (`bin/ethlambda/pq/`) is now a shim that execs `ethlambda`, kept for
  launchers that still call it. A proof from a leanVM revision with another
  `PROTOCOL_VERSION` does not verify (Silver's `bindings-v0.24.0-beta.1`
  shares 0.24.0's, 9), and nothing on the wire says why; the root `leanvm-revision` file
  names the pin (a test holds it equal to the manifest's `rev`s, and the
  Dockerfile reads it). The two encodings do not verify each other's proofs.
  Never pass one scheme's key to the other
- Wire sizes: `PUBLIC_KEY_SIZE` (`common/types/src/state.rs`) and `SIGNATURE_SIZE`
  (`common/types/src/attestation.rs`), static-asserted against leanVM's scheme
  constants in `common/crypto/src/signature.rs`
- Epoch-based to prevent reuse
- Signing, verification, and aggregation all come from leanVM, which internalized
  XMSS in its own `xmss` crate; there is no external leanSig dependency
- BLAKE2s over binary fields, not Poseidon over KoalaBear: a leanVM `main` bump
  across that rewrite invalidates every genesis key and every stored proof, even
  when the wire sizes happen to match
- `ethlambda_crypto::init_leanvm(use_arena)` must run once at startup, before any
  proving or proof decoding. `--prover-arena` opts into leanVM's bump arena,
  which recycles the prover's large buffers across proofs instead of re-faulting
  them, so its pages stay resident for the node's lifetime
- Every proof runs on one dedicated `leanvm-prover` thread (`prove` in
  `ethlambda-crypto`). The arena pins a slab to each thread that ever drives a
  proof, so proving from the calling thread (tokio's blocking pool, the actors)
  grew RSS one proof peak per new thread until aggregators were OOM-killed.
  `tests/arena_slabs.rs` guards this
- `ethlambda keygen` generates genesis validator keys through the same
  `ValidatorSecretKey` the node loads them with, so a key set cannot be built
  against a different leanVM than the client reading it. Keys are only usable by
  a client on the matching revision, and no file size changes when the scheme
  does, so the manifest records `leanvm_rev`. See [`docs/keygen.md`](docs/keygen.md)

**Aggregation shape (one leanVM `AggregateSignature`, grouped by `(epoch, message)`):**
- Type-1 and Type-2 are the same object: one `XmssGroup` per `(epoch, message)`
  pair, carrying that group's sorted, deduplicated keys
- **A slot can carry several messages.** Validators attesting moments apart
  disagree within a slot, so two distinct `AttestationData` at one slot is
  ordinary rather than equivocation and a block routinely carries both. The
  groups are sorted on the whole pair: with two of them at one slot, sorting on
  the epoch alone rebuilds a different signer set and fails a valid proof
- **The binding is off the wire.** `to_bytes_without_pubkeys()` carries neither
  the keys nor the `(slot, message)` pairs, so every decode rebuilds the whole
  signer set from a `SignerSet` per claim. A wrong set, message or slot decodes
  fine and fails inside the SNARK verifier, so there is no cheap binding check
- Narrowing replaces splitting: re-aggregate the parent with a `declare` naming
  the group to keep (`split_type_2_by_message`)

**Signature Aggregation (Two-Phase):**
1. **Gossip signatures**: Fresh XMSS from network → aggregate via leanVM
2. **Fallback to proofs**: Reuse previous block proofs for missing validators

## Networking (libp2p)

### Protocols
- **Transport**: QUIC over UDP (TLS 1.3), plus TCP (noise, then yamux or mplex) on the same port number as a fallback: a peer whose advertised `quic` doesn't answer can still be reached over TCP. Both addresses go into one dial, `quic` first, and `DIAL_ADDRESS_CONCURRENCY` pins `dial_concurrency_factor` to one, so the order is a real preference and TCP is tried only after the QUIC attempt fails. Mainnet beacon peers answer `na` to a yamux-only proposal, so TCP connections negotiate mplex (see the `muxers` module doc), which is expensive: preferring QUIC is how that cost is avoided where the peer allows it
  - Binding TCP puts `--gossipsub-port` in the HTTP servers' namespace, so it must now differ from `--api-port`/`--metrics-port` too. `Options::validate_ports` rejects every clash before anything binds
- **Gossipsub**: Blocks + Attestations (snappy raw compression)
  - Topic: `/leanconsensus/{fork_digest}/{block|aggregation|attestation_N}/ssz_snappy`
  - `fork_digest` is a 4-byte hex string (no `0x` prefix); currently the dummy `12345678` agreed across clients
  - Mesh size: 8 (6-12 bounds), heartbeat: 700ms
  - Subscription filter (`p2p/src/subscription_filter.rs`): gossipsub stores a peer's subscription only for a topic on the allowlist, which bounds what one peer holds, so a peer cannot grow this node's memory with topics of its own. The allowlist is every kind and every column, attestation and sync committee subnet under every digest still held at the startup digest's first epoch (`held_at`) and every later digest of the `ForkSchedule` (`beacon::topics::every_topic`; lean: its three kinds and every committee subnet below `VALIDATOR_REGISTRY_LIMIT`, plus the ones it was told to join), built at startup. The rollover adds a digest to it before joining one that is not listed (`Allowlist::list`), which only a clock stepped back makes it do: the filter gates this node's own joins too, and a refused join would leave the node deaf while it recorded the digest as held. Every subnet is on it, joined or not, because fanout publishing picks its peers from the stored subscriptions. The same filter gates this node's own `subscribe`, so a new subnet family has to be added to `every_topic` or the node cannot join it (a new global kind comes through `BeaconTopics::for_fork`). There is no count limit, per peer or per RPC (`MaxCountSubscriptionFilter`): a refused join is never resent, a peer's held digests depend on its own client's join and leave timing, and gossipsub logs every over-limit RPC at `ERROR` with no penalty, which a peer could repeat at will; gossipsub does not export the `Subscription` type a quieter filter of our own would need. See [`docs/beacon_wire.md`](docs/beacon_wire.md#which-subscriptions-are-kept)
  - Beacon wire: `validate_messages()` is on, so every beacon message waits for a verdict (~4.2s before gossipsub's cache evicts it). Rules in `state_transition::beacon::gossip` (cheap half inline, stateful half on a bounded `spawn_blocking` task); plumbing in `p2p/src/beacon/verdict.rs`. Lean gossip still auto-forwards
  - A subnet attestation or aggregate whose vote block is not imported yet (`UnknownBlock`/`StateUnavailable`) is parked with its verdict withheld (`p2p/src/beacon/parked_votes.rs`, lighthouse's reprocess queue) and checked once more when the chain actor's import sends `block_state_ready`; past 2.5 s, or with 16,384 held (parked, or released and not checked again yet; 2,048 of them aggregates; votes for a block not stored yet, whose root any peer can make up, at most half of each), it gets its first verdict instead. Rechecks run on their own permit pool (`recheck_permits`), not the attestation pool
  - Beacon peer scoring: lighthouse's parameters ported in `p2p/src/beacon/scoring.rs` (block, aggregate, 64 attestation subnets, exits, slashings; columns and sync contributions unscored), refreshed every slot from the head's active validator count. Mesh-delivery scoring (P3) is gated off while the head lags more than 4 slots and for an epoch after, because a catching-up node `Ignore`s every aggregate and would otherwise graylist its own mesh. Every held fork digest is parametrized before `transition::apply` joins it (gossipsub never scores a mesh grafted before its topic had parameters); the previous digest's weights are zeroed at the switch, and the switch restarts the P3 warmup. The swarm disconnects a peer below the graylist (-16000) as the Reject that took it there is reported and any other every 10 s, bans for ten minutes an IP three different peer ids were evicted from that way within ten (`IpBans` in `swarm_adapter.rs`; a score is per peer id, and a new id is free; addresses are kept per connection, and a peer that left before its verdicts has its eviction counted once the Rejects reported since add up to the graylist's penalty, by topic as gossipsub counts them and decayed as it decays them (thirteen on one scored topic, none for an unscored one), since leaving ahead of the verdicts would otherwise keep the address clean; that peer id is then refused for ten minutes, gossipsub holding nothing against it; a connection refused for its IP or its id is closed as it opens and recorded nowhere, and a banned IP is counted nothing until its ban ends), and every 10 s disconnects peers gossipsub reported as `SlowPeer` in every check for a minute (a disabled gossipsub handler never drains its send queue, so the queue's message copies stay in memory until the connection closes). Gossipsub reports an expired forward like a full queue, so our own saturated uplink makes every peer look slow: a report counts only above `SLOW_PEER_REPORT_THRESHOLD` failures (Lighthouse's cut), and one check disconnects at most `MAX_SLOW_PEER_DISCONNECTS_PER_CHECK` peers. Lean runs unscored. See [`docs/beacon_wire.md`](docs/beacon_wire.md#peer-scoring)
  - Data columns: every check runs in p2p. A column gossip did not accept (`Queue`/`Overloaded`), every fetched column, and parked columns replayed after their parent imports go through the chain checks in `p2p/src/beacon/column_checks.rs`, grouped by block with each `(block, index)` kept once. A group's rules before the KZG proofs run through one `column::ChainPrechecks`, which judges what the block's sidecars share (the fulu signed header's rules, the gloas block lookup) once; the proofs then go through `column::kzg_verdicts` in sub-batches of at most 16 columns, each on its own `column_check_permits` permit, a failed batch re-verified column by column. Each sidecar gets the verdict `column::chain_checks_for` gives it alone. The chain actor stores what it gets unchecked; only debug builds re-run `chain_checks_for` there. A gloas sidecar gossip queued keeps its gossipsub verdict held (`p2p/src/beacon/deferred_columns.rs`) until these checks decide, so a late `Accept` relays it, as gloas's deferred-validation rule asks (a late `Reject` charges no one, column topics being unscored); past the 3.5 s gossipsub is sure to hold a message it is reported with its `Queue`. A held fulu block's custody columns, and the sampled columns a gloas envelope waits on, can also come from the execution client (`engine_getBlobsV2`, `crates/blockchain/src/beacon_blobs.rs`; asked only for a block at most `MAX_ASK_AGE_SLOTS` behind the clock, so not during range sync; gloas asks on the envelope's first column hold, with the bid's commitments), put through the same `ChainPrechecks` and `kzg_verdicts` in the chain actor's blocking task (the spec lets a node skip that, this one does not: a stored column keeps every other copy out, and import trusts it), and handed to p2p as `SidecarOrigin::ExecutionLayer` through `check_data_column_sidecars`, which records them seen, publishes them on their subnets and forwards them; see `docs/beacon_engine.md`
  - Beacon subscribes seven global topics plus two node-id-derived subnet families: custody
    columns and backbone attestation subnets. One of the seven is
    `sync_committee_contribution_and_proof`; the four `sync_committee_{0..3}` subnets are
    joined on demand only (a validator client's `sync_committee_subscriptions`, held
    until its `until_epoch`, under every held digest) and advertised in MetaData
    `syncnets`, never the ENR. Messages and contributions validate in p2p on their own
    permit pool (`gossip::sync_committee`, `p2p/src/beacon/sync_committee.rs`), and
    accepted ones go into the shared `SyncCommitteePool`. Gloas digests add four more topics,
    `execution_payload`, `payload_attestation_message`, `execution_payload_bid` and
    `proposer_preferences` (`BeaconTopics::for_fork`; earlier digests never carry them).
    Bids and preferences are validated in p2p against one shared `BuilderMarket`
    (`state_transition::beacon::builder_market`) and never reach the chain actor, except that an
    accepted preference (gossip or API) is reported to it by proposal slot alone
    (`new_proposer_preferences`), for `payload_attributes`. The four gloas topics' own publishes
    read gossipsub's answer back (`SwarmHandle::publish_reporting`): `info` only once a peer has
    the message, `warn` when none was handed it. A proposer preference publish waits for a peer,
    as Prysm's does: in the epoch before a fork the node joins the new digest's topics at the same
    moment as everyone else joining an epoch ahead, so its first publish can find no peer. The
    market remembers what no peer was handed (`publish_owed`) and publishes it when a peer joins
    its own topic under a held digest (gossipsub `Subscribed`, `on_peer_subscribed`) and at the
    digest switch, while its slot is ahead. A
    preference that reached one peer is never sent again (gossipsub's duplicate cache, `seen_ttl`
    two epochs), so peers joining the topic later (Lighthouse before v8.3.0, two slots ahead)
    get it only by relay, if at all. Gloas has its own rules for `beacon_block`,
    `data_column_sidecar` (fork enum `DataColumnSidecar`, fork from the topic's digest),
    aggregates (`SignedAggregateAndProof::Gloas`, aggregation-bits length bounded before
    expansion) and attestations (`verify_attestation_payload_status`). Deliberate
    departures: with no bad-block cache a block seen without a post-state is queued or
    ignored where the spec rejects; an envelope whose block state is not cached is queued and
    forwarded to the actor (which verifies every envelope) rather than dropped; payload votes
    are applied without a second signature check. `beacon_aggregate_and_proof` and
    `beacon_attestation_{subnet_id}` validate in p2p like blocks/columns, with their own
    permit pool. The actor applies only accepted aggregates (gossip's, plus the Beacon API's
    own validated `aggregate_and_proofs` submissions), attesting indices already
    verified, held one slot per `validate_on_attestation`'s `current_slot >= data.slot
    + 1`; subnet attestations are verified and relayed but never applied. See
    [`docs/beacon_wire.md`](docs/beacon_wire.md)
  - Fork-digest rollover happens at runtime (`ForkSchedule`, `beacon::transition`): the next
    digest's topics are joined `SUBSCRIBE_LEAD_EPOCHS` before its boundary and the previous
    one's left `UNSUBSCRIBE_LAG_EPOCHS` after, blob-parameter (BPO) boundaries included.
    **Known gap**: ethrex's `DiscoveryServer` has no message that edits the served ENR (its one
    consumer-driven edit, the `fork_id` watch, writes `eth`, not `eth2`), so its `eth2` entry
    keeps the startup digest until a restart; peers discovering the node after a boundary
    reject the record. See `discovery::update_served_enr`
  - Validator custody (fulu `validator.md`; `p2p/src/beacon/validator_custody.rs`): the Beacon
    API records every validator index named to `beacon_committee_subscriptions` and
    `prepare_beacon_proposer` in `AttachedValidators` (`net/api`; expires after two silent
    epochs), and the p2p actor, once an epoch, has a `spawn_blocking` task compute
    `das::get_validators_custody_requirement` off the latest finalized state, as the spec
    says (not the head: the record never falls, so a reorged-out branch must not raise it;
    the balances come from the fork choice's `JustifiedBalances` snapshot for the
    finalized checkpoint when cached, else the state it is built from (`checkpoint_state`,
    advanced to the epoch's first slot, so both agree), which may need a rebuild, hence off
    the actor; the outcome returns as `ValidatorCustodyComputed`). None with no attached
    validators, so a plain follower is never raised to 8. Unknown indices add no balance
    but still require the validator custody floor (consensus-specs #5918). It records the
    highest count in `Metadata` (`Store::raise_validator_custody_count`, never lowered).
    `beacon::startup_custody` starts the node at the larger of `--custody-group-count` and
    that record. **The custody set is fixed per process** (`BeaconWire::custody_columns`, the
    chain actor's, rpc's `CustodyColumns`): at runtime only `MetaData` v3's
    `custody_group_count` rises (seq bump), never past the startup `sampling_size`, and a
    larger requirement waits for a restart, so the node never advertises what it does not
    hold. Same **known gap** as `eth2`: the ENR's `cgc` keeps its startup value. A start that
    holds more groups than the directory's `CustodyRecord` moves `Status`'s
    `earliest_available_slot` to the slot after the highest stored block (no backfill); the
    record is written just before the chain actor spawns, so a failed start leaves it alone
  - `voluntary_exit`, `proposer_slashing`, `attester_slashing` and `bls_to_execution_change`
    validate in p2p like aggregates (`gossip::operations`, against the unadvanced head state,
    which must be electra, fulu, gloas or heze) and feed `Store::operation_pool`; the attestation
    pool is in `Store` too. Both are in memory, and block production (fulu and later, bid
    blocks included) packs the operation pool through `pack_operations`. A gloas attester
    slashing has electra's fields, SSZ bytes and index bound; its progressive
    `IndexedAttestation` changes the merkle root. So it is decoded by the topic digest's fork,
    held in electra's shape everywhere (`BeaconOperation`), published in those same bytes
    and converted to gloas's container for a gloas or heze body
- **Waggle** (`/waggle/1.0`, `p2p/src/waggle/`): PQ aggregates only, per EIP-8529 (WOOF v1, `2d8a5963`) over waggle v1 (libp2p/specs#732), pq-devnet-5's only aggregate transport (this code came from `pq-devnet-2-wap`), so a PQ digest has **no gossipsub `beacon_aggregate_and_proof` topic** (`PQ_TOPIC_KINDS`); the topic of that name is a Waggle one. The aggregator signs an `AggregateHeader` (the proof replaced by the root of its 64 chunks), the validator client still posts a `SignedAggregateAndProof` whose signature is over that header, and `p2p/src/beacon/waggle_aggregates.rs` pushes, announces and requests chunks (no announcement goes to a peer that said it holds all 64, which has nothing left to request or push). The header is judged when it arrives with a chunk (`gossip::pq::aggregate_header_checks`, sender penalized), the vote and proof once all chunks are held (`aggregate_completion_checks`, nobody penalized). `PUSH_PHASE` and `REQUEST_DELAY` there are 0 / 0 (only the aggregator's node pushes, and every other node announces and is asked; pq-devnet-5 leaves the values open, and `pq-devnet-2-waggle` ran 250 ms / 100 ms), and telemetry's `pq.context` states them (`aggregate_transports.waggle.dissemination_policy`). The service owns telemetry's receive tracker and publication record of each aggregate (`pq_events::waggle`, wire 0.6): a new place that stops tracking an aggregate must end its tracker. See [`docs/beacon_pq.md`](docs/beacon_pq.md#aggregates-over-waggle)
- **Req/Resp**: Status, BlocksByRoot, BlocksByRange (snappy frame compression + varint length)
  - Beacon adds `beacon_blocks_by_{range,root}/2` alongside its Status/Ping/MetaData/Goodbye set.
    Both serve from the checkpoint-anchored store, and `build_status` advertises it
    (head, finalized checkpoint, and as `earliest_available_slot` the anchor's slot, or the
    later slot a custody set grown at startup is complete from), so peers
    have a reason to ask. Asking runs too: a peer's Status starts a range session from the
    higher of `P2PServer::range_fetched_through` (the highest slot a range answer handed to
    the chain actor, since the store's head trails a delivered batch by the whole actor
    mailbox) and the store's head (which gossip imports move and the watermark never sees).
    Fetched blocks reach the actor as `BlockSource::Sync`.
  - Gloas adds `execution_payload_envelopes_by_{range,root}/1`. Server: canonical FULL
    envelopes only, and the head's envelope only when the head node is FULL. Either answer
    stops once its byte budget (`ENVELOPES_BY_RANGE_BYTE_BUDGET`, 16 MiB of SSZ, and
    `ENVELOPES_BY_ROOT_BYTE_BUDGET`, the same) has gone out, always carrying the first
    envelope, and is never in memory whole: the handler plans it and the codec reads each
    row as it writes that chunk (`EnvelopeAnswer`). A row of either answer is decoded
    before it goes out, and the range plan starts at gloas's first slot: planning decodes each next
    block for its bid, and a pre-gloas block carries its whole payload. A by-root request's
    repeated root is answered once. Client: by root
    on `needs_envelope` (same dedup and retry ladder as block fetches) and on a gossip vote
    for a payload not verified here (at most once a slot per root), by range after a
    gloas span's blocks were handed to the actor, with range sync holding the next batch
    until the envelope answer is forwarded (the actor keeps unmatched envelopes only briefly);
    the span ends at the batch's highest delivered block, and an answer that stops short of it
    is followed by a request for the slots after its last envelope, the batch still held, for
    up to `ENVELOPE_FOLLOW_UP_WINDOW` (30 s).
    The reader stops at `ENVELOPE_RESPONSE_BYTE_BUDGET` (16 MiB) too, so a peer's longer
    answer reads as a short one rather than being held whole.
    Their chunks carry four `<context-bytes>` (the block's own epoch's fork digest), which is why
    `BeaconWire` and the codec carry `genesis_validators_root`. See [`docs/beacon_wire.md`](docs/beacon_wire.md)

### Peer Discovery (discv5)
- Always on for `beacon` (mainnet bootnode ENRs are not statically dialable, so a crawl is its only way to find a peer); opt-in for `node` behind the lean-only `--discovery.enable`, off by default, so a lean node peers from `--bootnodes` alone and binds no discovery socket. `Network::discovery_enabled` is the one answer; `P2P::spawn` takes `Option<DiscoverySpawnConfig>` and `P2PServer.discovery` is an `Option`, `None` leaving the dial loop unscheduled
- Where it runs: `DEFAULT_DISCOVERY_PORT` (9000) unless `--discovery.port` says otherwise (own UDP socket, must differ from `--gossipsub-port`; checked once by `Options::validate_ports`, which skips the discovery rules when it is off). Co-located nodes that run discovery must each pass `--discovery.port`
- Reuses ethrex's `DiscoveryServer` with discv4 disabled, pinned to a commit of ethrex's `feat/discv5-predicate-queries` (on top of ethrex PR #7217) until both are in a release; `spawn` takes the prepared lean ENR. ethrex re-signs it on IP voting and mirrors it into the `SharedLocalNode` it was spawned with; `discovery::LocalEnr` reads that mirror, so `/eth/v1/node/identity` reports the record discv5 currently serves, and the multiaddrs it advertises. Read-only: nothing written there reaches discv5
- ENR follows the beacon phase0 spec: `ip`/`udp`/`quic`/`tcp`/`secp256k1`/`eth2`/`attnets`
- Admission mirrors lighthouse: `eth2.fork_digest` must match, `next_fork_*` may differ, a `quic` or `tcp` entry required. Handed to discovery as `LeanFilter: PeerFilter`, so records are judged on arrival, not at dial time; a reject is re-judged on a higher-`seq` ENR
- The filter files each admitted peer in `DialTargets`, since discovery hands back a `Node` that carries no `quic`/`tcp`/`attnets`; the dial loop looks the node id back up there through `LeanFilter::dial_target_for`, which judges the filed record again under the current policy: discovery re-runs the filter only on a higher `seq`, so a fork boundary leaves peers still on the old digest marked as passing. A record older than the one filed neither replaces nor removes it: discovery runs the filter on every sighting of a node it holds no contact for, whatever the `seq`. `DialTargets` holds 10,000 targets and evicts the oldest; a node evicted while discovery still offers it is filed again from discovery's own copy of its record (`dial::refile_from_discovery`), since discovery will not run the filter on a record it has judged
- Connections are reported with `DiscoveryHandle::record_peer_event`, which is what lets discovery pace its lookups: every one against `--discovery.target-peers` on lean, only outbound ones against the outbound reservation on beacon (`dial::paces_lookups`, `dial::lookup_target`), so a table full of inbound peers does not slow the crawl the dial loop feeds on. A peer is reported once, at the first connection that counts, which on beacon may be its second (it dialed us while our dial was in flight), and the report is taken back when the last connection that counts closes, though an inbound one may stay (`dial::report_connection_closed`)
- Candidates ranked by custody gaps, then the subnet hunt's wanted subnets, then uncovered attestation subnets. The queue holds a peer once and at most `MAX_QUEUED_CANDIDATES` (`dial::keep_the_best`): the hunt's finds, unlike the contact poll's, arrive whatever the queue already holds
- Subnet hunt (`discovery/subnets.rs`): subscribed subnets with fewer than `TARGET_SUBNET_PEERS` (3) connected peers advertising them are searched with `DiscoveryHandle::records_matching` (at most `MAX_CACHED_OFFERS`, half a hunt) then `find_nodes` (ethrex's predicate queries), which runs every hunt so held records that cannot be connected to never keep the walk from running, one hunt at a time on its own task; finds join the dial loop's candidate queue. The hunt is told of every connection (`SubnetHunt::peer_connected`) and hands over no peer already connected, since on beacon discovery itself only knows the outbound ones. A peer's subnets are its record's `attnets` at dial time, replaced by its `MetaData` answer (`dial::record_peer_attnets`), which is what counts a beacon peer that dialed us, and which is asked for again when the peer's ping names a later sequence number, or finds the peer has not answered yet (`beacon::handler::refresh_metadata_if_newer`, at most once per `METADATA_REFRESH_INTERVAL`). The claim is not checked against the peer's gossipsub subscriptions. Duty subnets from `beacon_committee_subscriptions` are not fed to it. See [`docs/discovery.md`](docs/discovery.md)

### Retry Strategy on Block Requests
- Exponential backoff: doubling from `INITIAL_BACKOFF_MS` (5ms → 2560ms)
- Max `MAX_FETCH_RETRIES` (10) attempts, random peer selection on retry

### Message IDs
- 20-byte truncated SHA256 of: domain (valid/invalid snappy) + topic + data

## One startup path for both chains (`bin/ethlambda/src/main.rs`)

`ethlambda node` and `ethlambda beacon` are the same entry point. Each parses
into one `cli::Options { common, network }`, where `network` is
`Network::Lean(LeanOptions)` or `Network::Mainnet { mainnet, execution }`. Each
variant carries that chain's own flags, so a flag one chain does not take is
unreachable on the other's path by construction rather than by an `Option`
nobody unwraps. `MainnetOptions` holds the flags `beacon` has of its own, among
them `--custody-group-count`, `--safe-slots-to-import-optimistically`, the
`--builder*` flags, `--bootnodes` (a list here; `LeanOptions` has `node`'s
file), and `--network` (default `mainnet`). The last is carried unresolved:
`run_node` is where a bad value is reported.

`run_node` owns everything that is not chain-specific, in order: the discv5
port check, metrics registration, the banner and version log, the
`RLIMIT_NOFILE` raise, the `HIVE_LEAN_TEST_DRIVER` early return (lean-only, and
it must still precede key loading), resolving `--network` into a
`NetworkSource` (mainnet only; must precede the next step, since `beacon`'s
`--bootnodes` entries are added to the network's own bootnode list), reading
`--bootnodes` (`node`: a file of ENRs; `beacon`: an ENR/multiaddr list),
building the aggregator, sync-status and event handles, opening `--data-dir`'s
RocksDB backend, and `--node-key` resolution. That last one comes after the
open because, without `--node-key`, the identity is `<data-dir>/node.key`,
generated and stored on the directory's first start, and RocksDB's lock is
what keeps two processes on one directory from racing to write it.

It then branches **once**, on `network`, both arms inline, each evaluating to a
`ChainSetup`: the wire configuration, the ENR entries that describe it, the
`Store` the req/resp handlers answer from, the node-name roster, and a
`ChainActor` saying what to spawn this chain's actor with (lean's validator
keys and `BlockChainConfig`, or beacon's `Beacon` marker). The rest of the
discv5 configuration is the node key, the ports, the bootnodes and the peer
target, which are operator input (the bootnodes resolved per chain, but above
the match), so `run_node` fills those in once below the match rather than
having each arm repeat them.
Everything after that match is shared again: one `build_swarm`, one
`P2P::spawn`, one `start_rpc_server`, and one chain actor, since `ChainActor`
selects between `BlockChain::spawn` and `BlockChain::spawn_beacon` rather than
between spawning one and not. The `InitP2P`/`InitBlockChain` wiring and
`wait_for_shutdown` are then shared too.

`ChainSetup` is a data bag, not an abstraction. The match that fills it stays
inline, because moving it into a method would relocate the branch rather than
remove it.

Two consequences of "one call site" worth knowing. `P2P::spawn` now runs
*before* `BlockChain::spawn`, so gossip arriving in between hits a `P2PServer`
whose `blockchain` is still `None` and is dropped; every access is an `if let
Some`, and the window is a handful of statements. And `beacon` now binds
`--api-port` off a real, DB-backed anchored `Store`, not an empty in-memory
placeholder: checkpoint sync or resume gives it one, the same way `node` gets
its own, and it serves the **Beacon API** off it rather than the lean-shaped
`/lean/v0/...` routes, which read metadata keys and state variants a beacon
directory never carries. Which surface a node serves follows from
`Store::chain()`, not from the sub-command, so the two cannot disagree; a
`/lean/v0` path on a `beacon` run is a 404 rather than the panicked request it
used to be.

`RunningNode.blockchain` is a plain `BlockChain`, not an `Option`: the beacon
follower runs a chain actor too, so there is always exactly one to stop and
join, and `run_node` spawns and wires it before building the struct. Mainnet
therefore gets the same graceful shutdown, metrics bootstrap and fd-limit raise
lean does (it used to park on `std::future::pending()`).

`docs/cli.md` has the step-by-step table.

### Built-in networks

`beacon` takes a `--network` flag (built-in name `mainnet` (default),
`sepolia`, `hoodi` or `plataberget`, or a path to a directory of published network files)
and resolves it into a `NetworkSource` before doing anything else; see
`bin/ethlambda/src/network/`. `genesis_time` and `genesis_validators_root`,
which the fork digest keying every gossip topic, the ENR `eth2` entry and
discv5 admission are computed from, come from that resolved network.

Every built-in chain is a `network::built_in::EmbeddedChain`: its
`eth-clients` repo's `config.yaml` and `bootstrap_nodes.yaml` byte for byte
(Platåberget's come from `ethpandaops/glamsterdam-devnets`'
`network-configs/devnet-8`) (`bin/ethlambda/assets/<name>/`), parsed through the same
`ConfigFile::parse`/bootnode reader a directory goes through, plus the two
genesis values as constants. None carries a **genesis state**: a built-in
network never anchors at genesis, and the states are 5 MB (mainnet) to 150 MB
(Hoodi). The constants are checked offline (mainnet's against
`tests/fixtures/networks/mainnet/genesis.ssz`, eth-clients' file, whose SHA-256
`beacon::tests::the_fixture_state_is_eth_clients_file` pins; Sepolia's,
Hoodi's and Platåberget's against fork digests published in their own bootnode ENRs), and at
runtime by checkpoint sync and resume, which both check the anchor state
against them. `beacon::tests::the_built_in_network_derives_what_it_always_did`
pins the parsed mainnet config to `Config::mainnet()`, so the file and the
Rust constant cannot drift apart. Sepolia's config schedules gloas: its
`GLOAS_*` keys are claimed (`ForkName::Gloas` exists, and `Config` carries the
fork's schedule, timing and churn fields), and the live follower follows it
(`ForkName::Gloas.is_followed()`): the chain actor imports gloas blocks and
their payload envelopes, the p2p layer delivers both and the payload votes, and
the follower crosses `GLOAS_FORK_EPOCH` without a restart (fork-digest
rollover, see Networking). `refuse_unfollowable_fork` in `main.rs` and
`network::warn_if_unfollowed_fork_scheduled` (shared by
`BuiltInNetwork::resolve` and a loaded `NetworkDir`) are inert guards for the
next fork the node cannot follow (every modelled fork, heze included, is
followed): the first refuses such an anchor with
`UnsupportedFork`, the second warns once per scheduled fork for which
`ForkName::is_followed` answers no (the one place that says which forks the
node follows). `HEZE_FORK_VERSION`/`HEZE_FORK_EPOCH` are claimed, each in a
`Metadata` row of its own like `GAS_LIMIT_SCHEDULE` below, so claiming them
bumped no `DB_VERSION`. The ignored-keys warning names what no modelled fork
carries: `INCLUSION_LIST_DUE_BPS` and EIP-7805's other keys. `GAS_LIMIT_SCHEDULE` (EIP-8261) is a `Config` field
served on `/eth/v1/config/spec` and stored in a `Metadata` row of its own
(`config_gas_limit_schedule`), not in `Metadata["config"]`'s encoding, where it
takes zero bytes. `MIN_TRANSACTION_GAS` (consensus-specs v1.7.0-beta.6) is
stored the same way (`config_min_transaction_gas`). That is the pattern for every `Config` key added after
`DB_VERSION` 10 (`CONFIG_ROWS` in `store.rs`): no version bump, and a directory
that predates the key resumes, with a beacon resume adding the config file's
value (`Store::fill_missing_config_keys`) instead of failing. `ConfigFile::parse`
refuses a schedule with an entry before `GLOAS_FORK_EPOCH`, two at one epoch,
or more than 32 entries.
Platåberget (the Glamsterdam testnet) is already past its `GLOAS_FORK_EPOCH`,
so its checkpoint anchor is a gloas state: it is accepted, starts with no
payload known (head EMPTY), and its first FULL child is held until the anchor's
envelope arrives (best-effort from the checkpoint URL's
`execution_payload_envelopes` endpoint, else the by-root request). Its
file says `CONFIG_NAME: 'testnet'` (a placeholder for Prysm), so
`BuiltInNetwork::resolve` sets every built-in's `CONFIG_NAME` to its
`--network` name.

A loaded network decodes its own `genesis.ssz` instead, at whatever fork its
own schedule names for epoch 0. Every `config.yaml`, built-in or loaded, goes
through two checks as soon as it parses, and a failure is a hard startup
error. For a directory they run before its `genesis.ssz` is decoded, since
the preset sets that state's container bounds:

- `select_preset`: `PRESET_BASE` (`mainnet` or `minimal`) becomes the
  process's preset (`Preset::select`, see "Beacon Chain types"). Missing or
  unknown is refused, and so is a preset other than one something already
  read, which would be a startup-ordering bug.
- `check_constants`: every key the node runs on a compile-time constant for
  instead of reading `Config` (the custody counts, subnet counts,
  `MAX_REQUEST_*`, `MAX_PAYLOAD_SIZE`, the snappy message domains,
  `MAXIMUM_GOSSIP_CLOCK_DISPARITY`, `MIN_TRANSACTION_GAS`) must equal that
  constant.
  `/eth/v1/config/spec` reports these keys off the stored `Config`, so this is
  what keeps it from reporting a value the node does not use. A new such
  constant needs a line in `check_constants`.
  `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` is read from `Config`
  instead (the chain actor's availability boundary,
  `da_check_required_for_slot`), so a network may shorten it, as pq-devnet-2
  does to 256. Nothing prunes `DataColumns` yet, so a shorter window changes
  which blocks are held for their columns, not what the node keeps.

Two consequences, on the built-in arm. `beacon` takes **no genesis**
configuration of its own the way `node` does: `genesis_time` and
`genesis_validators_root` need nothing from the command line beyond
`--network`. And every built-in network runs the mainnet preset, since each
declares `PRESET_BASE: mainnet`; a minimal-preset network (an
ethereum-package devnet with `preset: minimal`) is always a loaded directory,
and runs on the same binary and image.

`--checkpoint-sync-url` is no longer merely accepted-but-unused on `beacon`:
the anchor work has landed, and this flag is now how `beacon` fetches its
finalized `BeaconState` and anchor block from a standard Beacon API server.
The full anchor precedence is a resumable data directory, then this URL, then,
for a loaded network only, the resolved network's own `genesis.ssz`, then
abort. The URL is therefore required on a fresh data directory only for the
built-in networks, since they alone have no genesis-sync path (see
`docs/checkpoint_sync.md`).

These genesis values used to come from a Beacon API's `/eth/v1/beacon/genesis`,
which made a `beacon` run depend on a checkpoint provider being reachable. They
are properties of the chain, not of a provider. Checkpoint sync itself is a
separate concern, and now runs on both chains: lean still fetches a
*finalized* anchor, which genuinely has no local source, and `beacon` fetches
one too. The URL cleaning, base-URL trim and first-success fan-out that the
old genesis-fetching path and lean's checkpoint sync once shared through a
`checkpoint_common` module live in `checkpoint_sync.rs`, which today serves
both chains' anchor fetches rather than lean's alone.

## HTTP Servers (API + Metrics)

The RPC crate serves the API router (`--api-port`, default 5052) and the metrics/debug routers
(`--metrics-port`, default 5054). When the two ports differ it binds two independent Axum servers;
when they are equal it merges all three routers onto a single listener, so pointing both flags at
one port is supported and not a misconfiguration.

Both sub-commands bind from one site in `run_node`, which picks the API router by
`Store::chain()` rather than by sub-command, so the surface and the data behind it cannot
disagree. `node` calls `start_rpc_server` and gets `/lean/v0`; `beacon` calls
`start_beacon_rpc_server` and gets the **Beacon API** under `/eth/v1` and `/eth/v2`
(`crates/net/rpc/src/beacon/`, one file per endpoint group). Both reach it with real
handles: the DB-backed anchored `Store` the `P2PServer` already holds, plus a clone of the
same `SyncStatusController` the chain actor writes to. The beacon arm takes no
`AggregatorController`, because a follower has no aggregator duty to toggle, but it does
take the same `EventBus` lean does, for `GET /eth/v1/events`, and shares its `FeeRecipients`
map with the chain actor, which publishes `payload_attributes` a third of a slot ahead for the
proposers named there (every proposer with `--always-prepare-payload`), from the same
preparation `produceBlockV3`/`V4` uses (`ethlambda_blockchain::payload_attributes`). It also takes the P2P
actor's `RpcToP2PRef` (`crates/net/api`), the one path by which this node gossips on the
beacon wire: `POST /eth/v2/beacon/pool/attestations` validates a validator client's
attestations and publishes them through it.

The two API routers are alternatives, never merged. A `/lean/v0` path on a `beacon` run is
a 404: those handlers read lean state variants and metadata keys a beacon directory never
carries, so serving both off one store would answer lean questions with beacon data, or
panic trying. `crates/net/rpc/tests/http_servers.rs` pins both halves of that.
`start_http_servers(config, api_router, shutdown)` still takes `api_router` as an `Option`
and that test still covers the `None` arm, which is now the test-driver-less shape rather
than the beacon one.

Encoding differs between the two surfaces, deliberately. The Beacon API serves **JSON by
default** and SSZ on `Accept: application/octet-stream`, quotes every integer, and tags
fork-versioned responses with `Eth-Consensus-Version`. The lean surface keeps **SSZ as the
default** on its two SSZ endpoints and bare integers in JSON, because
`checkpoint_sync.rs` and other clients' lean sync read those bytes and may send no
`Accept` at all; `/lean/v0/blocks/finalized` now answers JSON when asked for it by name.

With `--builder`, the beacon surface also runs the **fulu builder flow
(MEV-Boost)**. `register_validator` forwards registrations to the builder
(`beacon/registrations.rs`, client in `beacon/builder_client/`).
`produceBlockV3` asks for the builder's bid alongside the local build and
serves a blinded block when the bid passes its checks and wins on value
(`beacon/builder_flow/`: bid checks, circuit breaker, boost-factor choice).
`blinded_blocks` hands the signed block back for the builder to publish, with
no local fallback, since a second block for the slot would be an equivocation. Gloas
has no blinded blocks; its builder market is separate (the **Gloas** bullet
under Beacon Chain STF).

See [`docs/rpc.md`](docs/rpc.md) for the full reference: CLI flags and defaults, the lean API endpoints (health, finalized state/block, justified checkpoint, blocks by root/slot, fork-choice tree + D3.js UI, runtime aggregator toggle), the Beacon API endpoints and the three ids they refuse, the metrics/debug endpoints (Prometheus `/metrics`, the raw jemalloc heap dump that `tooling/heap-profile` converts offline), the Hive test-driver endpoints, plus request/response shapes, status codes, and content types.

## Block telemetry (`crates/common/telemetry`)

`--telemetry.clickhouse-url` writes `block_events` rows in Silver's table layout (one per
section start or end in a block's life, `<section>_start`/`<section>_end`, and per data column)
to ClickHouse over HTTP. A global sink, installed in `run_node`
before `P2P::spawn`; `ethlambda_telemetry::emit(|| ...)` builds nothing when it is off. Rows
come from `BlockImportReport::telemetry_events` (final pass only, `imported_here`),
`CascadeTelemetry` (arrival rows, and beacon `fc_head_*` at the per-arrival head
recomputation), and p2p's column rows: `column_checks::column_rows` (after the check), and
`passed_rows` called directly by the gossip-accept path and by this node's own fulu columns. See
[`docs/telemetry.md`](docs/telemetry.md).

## Beacon Chain types (`crates/common/types/src/beacon/`)

`ethlambda-types` carries the **Ethereum Beacon Chain** containers (phase0
through heze) alongside lean's own types. The Beacon Chain is a different
protocol from the Lean consensus this repo implements; the types share a crate
so that one `BlockChainServer` can dispatch on a single state type instead of
existing once per chain.

- `BeaconState` has a **`Lean` variant holding lean's `State`**, and `ForkName`
  a matching `Lean`. Only `fork_name()` and `from_ssz()` handle it; every other
  beacon accessor answers `unreachable!()` naming itself. The guarantee is the
  single `match` at the top of each handler, not the type system, so a lean
  state reaching a beacon accessor should fail as a named panic rather than a
  silent wrong answer.
- **`ForkName::Lean` is deliberately absent from `ForkName::ALL`.** `ALL` is
  what `parse`, `previous` and `next` search, so its absence keeps
  `parse("lean")` at `None` and `Pq.next()` at `None`, meaning a fork upgrade
  cannot walk off the end into lean. Lean is not a point on the Beacon Chain's
  fork timeline. `Lean` is declared *last* so the derived `Ord` puts it after
  every beacon fork, which is what `fork >= ForkName::X` gating reads.
- **Heze is followed and proposed on** (`ForkName::Heze.is_followed()`).
  `containers/heze.rs` has its containers at consensus-specs `v1.7.0-beta.6`,
  with pq-devnet-5's post-quantum material sizes (80 bytes for a validator, 40
  for a builder, the first 40 unique: leanVM 0.24's 40-byte key and VRF root,
  consensus-specs #5987, where the release has #5980's 72 and 36)
  (EIP-8015, EIP-8365, EIP-8483): the state and block body without the eth1
  bridge's fields, which keep their positions as inactive `active_fields` bits,
  and the post-quantum registration containers with the wider
  `ExecutionRequests` and payload envelope. Its state transition is written
  (`stf/heze.rs`, `upgrade_to_heze`; see the **Heze** bullet under Beacon
  Chain STF), and the node follows a heze chain: gossip, fork choice, the
  chain actor, storage, req/resp and the engine request take a heze block and
  its envelope. It proposes on one too: `produceBlockV4`, the block and
  envelope publish endpoints, the duties and vote endpoints and the validator
  client serve a heze slot with heze's containers. Things to know when
  touching it:
  - **The payload envelope is fork-tagged**:
    `containers::SignedExecutionPayloadEnvelope` is `Gloas(..)` or `Heze(..)`,
    since heze's `ExecutionRequests` is wider and the two containers share no
    encoding. Nothing in the bytes says which one they are, so the fork comes
    from context: a gossip topic's digest, a response chunk's context bytes,
    the anchor block's fork, and in storage the fork tag of the block the row
    is keyed by. An envelope is only valid for a block of its own fork
    (`verify_execution_payload_envelope` and the gossip rule both say so; the
    bid's commitment to the requests root would tell them apart anyway).
  - **So is what a proposer signs** (`containers::proposal`): `ProposedBlock`
    (the unsigned block) and the unsigned `ExecutionPayloadEnvelope`. Block
    production (`gloas_block_production.rs`) builds whichever the state's
    fork is, from one code path: the requests travel as `ProposalRequests`
    (heze's container, which gloas's widens into losslessly), and the body
    and envelope are the fork's own. On the Beacon API the fork is the
    slot's, named in `Eth-Consensus-Version` both ways; the validator client
    decodes, signs and publishes as the fork the node names, which must be
    the slot's (`ProducedBlock::from_gloas_ssz`, `EnvelopeBody`).
  - The eth1 accessors (`eth1_data`, `eth1_data_votes`, `eth1_deposit_index`
    and their `_mut`s) return `Result`, and are `UnsupportedForFork` at heze.
  - `BeaconState::gloas_family`/`gloas_family_mut` (`containers/gloas_family.rs`)
    borrow the fields gloas and heze share at one type, and
    `SignedBeaconBlock::execution_payload_bid` the bid both carry. Code that
    still pattern-matches `BeaconState::Gloas(..)` or compares
    `== ForkName::Gloas` does not see a heze value; the compiler only flags
    the exhaustive matches. Ask `fork.has_payload_envelopes()` for "gloas or
    later". One known leftover: the `execution_payload_bid`,
    `payload_attestation_message` and `proposer_preferences` event streams
    are tagged `gloas` at a heze slot too (`Versioned::gloas`; the event bus
    has no schedule to ask).
  - `beacon::heze_test_chain` (`test-utils` feature) builds a signed heze
    chain by hand: an anchor, blocks and their envelopes, real signatures
    and block hashes. The gossip, fork choice and chain actor tests use it
    alongside the pinned release's heze fixtures.
- **The preset is a runtime choice, one per process** (`beacon::preset`), like
  Lighthouse's or Teku's: one binary and one image run mainnet and a
  minimal-preset devnet alike. `ethlambda beacon` selects its network's
  `PRESET_BASE` in `select_preset` (network resolution, before any decode);
  `ethlambda validator` and `voluntary-exit` adopt their beacon node's
  (`adopt_preset`, right after `/eth/v1/config/spec`). `Preset::select`
  stores it in a process-wide atomic, and **the first read freezes it**: a
  later select of the other preset fails rather than mixing container shapes,
  so a startup path that reads a preset value before selecting fails loudly.
  - Values both presets share stay constants (`preset::MAX_ATTESTATIONS`),
    each compile-asserted equal in both (`shared!`). Values they disagree on
    are functions (`preset::slots_per_epoch()`, `per_preset!`); `mainnet::`
    and `minimal::` keep every literal. A value that starts to differ in a
    spec release breaks the build at its `shared!` assertion and has to move.
  - A container bound the presets disagree on cannot be a const generic. It is
    a `Length` marker type (`preset::SyncCommitteeSize`, whose `get()` reads
    the active preset), on `beacon::preset_sized::{PresetList, PresetVector,
    PresetBitlist, PresetBitvector}` (libssz's four, with `N` read at runtime;
    no serde of their own, like libssz's) or on `ethlambda_ssz_tree`'s
    `ListOf`/`VectorOf` (`List<T, N>`/`Vector<T, N>` are aliases over
    `Const<N>`). The spec suites' `ssz_static` cases are what check their
    encodings and roots against the specification's, under both presets.
  - Because a const-context value cannot read the preset, anything derived
    from a differing value is a function too (`max_aggregates_per_slot()`,
    `sync_subcommittee_size()`, ...).
  - The `preset-minimal` feature only changes `Preset::DEFAULT`, the preset of
    a process that never selects one, which is a unit-test binary: it is how
    CI runs the `--lib` tests under minimal. The binary never enables it.
  - Lean code reads none of the beacon preset, so the choice cannot change
    lean behavior; a lean data directory records the default (mainnet).
- Per-fork containers are plain structs behind an enum, so SSZ stays derived:
  two of phase0's fields are *replaced* in altair, one field changes type in
  five separate forks, and the state's merkle tree gains a level at electra.
  Gloas's big containers and most lists are progressive (EIP-7688), in
  `containers/gloas.rs`, with their own `SignedBeaconBlock::Gloas` body; a
  progressive container has no fixed depth.
  `crates/common/types/src/beacon/bounded_progressive.rs` supplies
  `BoundedProgressiveList` and `BoundedProgressiveBitlist`: consensus-specs
  #5642's limits are enforced on SSZ and JSON input without changing the
  progressive roots, and #5979's `ssz_limit` cases check them. Lists with
  `LIMIT = None` stay unbounded. Appending or wrapping a libssz value is
  unchecked, so values built in memory still need their callers' limits.
- PTC vote thresholds use `constants::PAYLOAD_TIMELY_THRESHOLD_DENOMINATOR`
  and `constants::DATA_AVAILABILITY_THRESHOLD_DENOMINATOR`, both 2
  (consensus-specs #5974). Fork choice requires more than
  `preset::ptc_size()` divided by the corresponding denominator in matching
  votes; the old preset-sized threshold values are gone.
- **`beacon::primitives::Root` *is* `primitives::H256`**, not a second 32-byte
  hash converted at the boundary, and `beacon::primitives::HashTreeRoot`
  re-exports lean's convenience trait rather than declaring its own. The
  primitive family a beacon container needs beyond that is two newtypes,
  `H160` and `U256`, so the crate declares them instead of depending on
  `ethereum-types`. Two consequences worth knowing:
  - `U256` holds the **32 little-endian bytes SSZ encodes it as**, so its
    stored byte order is the reverse of its numeric one and `Ord` is written
    out by hand. Do not derive it: a derived `Ord` compares the least
    significant byte first, which would silently invert
    `terminal_total_difficulty` comparisons.
  - `H160` writes out `libssz_merkle::HashTreeRoot` because the derive drops
    `is_basic_type`, and at 20 bytes wide that answer changes the merkle tree
    of any list or vector of addresses. Everything else here is 32 bytes,
    where packing and per-element padding coincide, so the derive is fine.
- **Requires mutable element access on `SszList`**, which no published libssz
  release has, so all four libssz crates are **git dependencies** on
  `lambdaclass/libssz` (for lambdaclass/libssz#33), pinned by `rev` rather than
  tracking `main`: this is the SSZ encoder and merkleizer behind every
  `hash_tree_root`, so a routine `cargo update` must not be able to move it.
  Return them to a crates.io version once a release carries #33 and #37. A git dependency rather than a
  `[patch.crates-io]` override because nothing outside this workspace depends on
  libssz, so there is no second copy to unify; that also keeps the manifest free
  of a `[patch]` table, which `shadow/cargo-patch.toml` would collide with.
- **The participation lists and `pending_deposits` are tree-backed too** (`EpochParticipation`, `PendingDeposits`; progressive from gloas), reached through `altair_validator_lists` (`ParticipationRef`, no slice) and `epoch_participation_mut`; scan with `ParticipationRef::iter`, not `get(i)`.
- **`Validators` and `Balances` are `ethlambda_ssz_tree::List`s** (gloas:
  `ethlambda_ssz_tree::ProgressiveList`, same method set), persistent
  Merkle trees that cache node hashes and share unchanged subtrees between
  states through `Arc`; they have no slices and no `iter_mut` (a pass that
  rewrites most of a list uses the lazy copy-on-write cursor, `iter_cow` /
  `try_update_each`, with `BeaconState::registry_mut` for disjoint borrows of
  both lists). The registry is
  therefore reached through element-level `BeaconState` accessors
  (`validator`/`validator_mut`, `balance`/`balance_mut`, `push_validator`,
  `iter_validators`/`iter_balances`, `validator_count`, `validators_root`), so
  no accessor has to return two list types. A leaf holds a page-sized run of
  elements rather than one chunk, and an inner node a page of child pointers
  spanning several binary levels, so a lookup crosses a handful of nodes and a
  rebuilt leaf or node copies one page. Writes are
  buffered until `BeaconState::apply_pending_mutations`, which the state
  transition calls before every state-root computation. A state decoded from
  storage is rebased onto a cached one (`Store::get_state`).
  - **`state.validator(i)` and `state.balance(i)` are tree descents, not array
    indexing.** A loop over the registry should walk `iter_validators()`
    (zipped with `iter_balances()` where it needs both), not index per
    validator: helpers that build the active-index `Vec` and then read each
    index back were the largest cost left in the import profile
    (`docs/beacon_stf.md`, "Registry and balances").
- **`beacon::builder` holds builder-specs containers** (`ValidatorRegistrationV1`,
  `BuilderBid`, `BlindedBeaconBlock`), not consensus ones: the MEV-Boost relay
  flow's wire types. `BlindedBeaconBlock`'s root equals the full block's, which
  is what lets a validator sign a block whose payload it never sees. Electra and
  fulu shapes only. Tests decode builder-specs' own examples, vendored under
  `crates/common/types/tests/fixtures/builder_specs/`.

## Beacon Chain STF (`crates/blockchain/state_transition/src/beacon/`)

The **Ethereum Beacon Chain** consensus specs (phase0 through heze), a different
protocol from the Lean consensus the rest of this repo implements, live in the
`beacon` module of `ethlambda-state-transition` beside lean's own state
transition. The module holds the *behavior* (state transition, fork choice,
helpers, BLS and KZG); the containers, presets, configuration and primitives it
transitions are in `ethlambda-types`, per the section above. Nothing above
`beacon` reads anything inside it, and nothing inside it reads lean's modules.

- **`blst` and `c-kzg` are now on the lean binary's dependency path**, since
  `ethlambda-blockchain`, `ethlambda-rpc` and `ethlambda-test-fixtures` all
  depend on this crate. That is the cost of one crate holding both chains'
  rules; the module is not feature-gated.
- The BLS wrapper lives in `ethlambda_crypto::bls` and is re-exported as
  `beacon::bls`, so p2p's operation validation and `ethlambda-rpc` can verify
  signatures without depending on this crate: `ethlambda-storage`'s attestation
  pool (now owned by `Store`) aggregates signatures, and storage cannot depend
  on `ethlambda-state-transition`.
- The `beacon_aggregate_and_proof`/`beacon_attestation_{subnet_id}` gossip rules
  (committees, `is_aggregator`, all the signatures) live in
  `gossip::{aggregate,attestation}`, validated in `ethlambda-p2p` off the vote
  block's own cached post-state, not the chain actor. `aggregate.rs` keeps only
  what the actor's applied-bits gate still needs (`is_non_strict_superset`,
  `MAX_AGGREGATES_PER_SLOT`); `fork_choice::apply_verified_aggregate` is
  apply-only, no committee lookup or signature check left in it. `das.rs` is
  the one module still holding `p2p-interface.md` rules here rather than in
  p2p: it needs no state, but the `networking` fixture suite has handlers for
  `get_custody_groups` and `compute_columns_for_custody_group`, and that runner
  lives in this crate's `tests/beacon_spec/`. The attestation-subnet backbone's
  own subnet-selection math is neither, so it lives with the wire code it
  serves, in `ethlambda-p2p`'s
  `beacon::subnets`.
- Tests: `make test-beacon` (one build, run once per preset: the spec binary
  selects `BEACON_SPEC_PRESET` at startup), or `test-beacon-mainnet` /
  `test-beacon-minimal` for one. CI runs the two as a job each, so they run
  concurrently. `make test` covers the whole
  workspace, in two halves plus `test-ethrex`, and still needs no fixture download: the
  `beacon_spec_tests` target declares `required-features = ["beacon-spec-tests"]`
  so `cargo test` skips it, and the BLS and KZG fixture vectors, which are unit
  tests inside the module, are `#[cfg_attr(not(feature = ...), ignore)]` so they
  report as ignored rather than silently absent. Turning the feature on is what
  `make test-beacon-mainnet` does, and it runs `--lib` too so those 15 are not
  missed.
  `ethlambda-blockchain` has its own `beacon-spec-tests` feature gating the
  fixture-driven chain-actor tests (the gloas envelope cases in its `--lib`
  target, which read `consensus-spec-tests`); `make test-beacon-mainnet` runs
  them, and without the feature they report as ignored, so a plain `cargo test`
  needs no download.
- Signature checks are never switched off, in the node or in a test: do not
  add a cargo feature, flag or thread-local that skips them, even a test-only
  one. It could easily end up skipping checks in a production build (feature
  unification, or one mistaken call). To test the other checks without
  signatures, split the code into a signature-checking half and the rest, so
  a test calls only the half it needs and production calls both (fork
  choice's `verified_attesting_indices`/`attesting_indices` already work this
  way; block processing does not yet). Until then, a fixture generated with
  BLS ignored (`bls_setting: 2`, whose blocks carry stub signatures) is
  reported as ignored by name instead of run; at v1.7.0-beta.6 that is every
  `fast_confirmation` case.
- Every fixture case is its own test, named `<runner>/<fork>/<handler>/<suite>/<case>`,
  so a failure names the case and not the suite around it. The spec binary
  therefore supplies its own harness (`harness = false`), since a case is only
  known once the fixture tree is walked. A substring filter selects a whole
  suite or one case: `cargo test -p ethlambda-state-transition --test
  beacon_spec_tests --features beacon-spec-tests -- electra/attester_slashing`.
- Fixtures: `make consensus-spec-tests`, pinned to consensus-specs
  `v1.7.0-beta.6` (`Makefile`: `CONSENSUS_SPEC_TESTS_VERSION ?= v1.7.0-beta.6`).
  The tree is stamped with the version *and* the configs it holds, so changing
  either wipes and re-downloads rather than leaving the old cases in place and
  silently green, or marking a partial tree complete.
  `CONSENSUS_SPEC_TESTS_CONFIGS` narrows the download: a run reads its own
  preset's tree and nothing else, which is what each CI job sets. The BLS and
  KZG vectors are a separate, preset-independent download,
  `make cryptography-specs`, pinned to an `ethereum/cryptography-specs`
  release: consensus-specs shipped them itself, under a `general` config,
  through v1.7.0-alpha.12, but v1.7.0-alpha.13 (consensus-specs #5398) moved
  them out.
- The preset is selected once per process at runtime (see "Beacon Chain
  types"), and fork scheduling is runtime configuration because the
  `transition` suite moves fork epochs per case.
- Per-fork containers are plain structs behind an enum, so SSZ stays derived. See
  [`docs/beacon_stf.md`](docs/beacon_stf.md) for why, including the fork-by-fork
  field counts and the merkle depth change at electra.
- The types are re-exported at their old paths (`crate::beacon::containers`,
  `crate::beacon::preset`, `crate::beacon::config`, ...), so a use site inside
  the module reads as if they were local, and
  `ethlambda_state_transition::beacon::containers::X` and
  `ethlambda_types::beacon::containers::X` name one type. Two things do move the
  other way: `fork_choice` re-exports `LatestMessage` and `PowBlock` from types
  (`ethlambda-storage` persists them), and `helpers::misc` re-exports
  `compute_fork_data_root` (the networking crate needs the fork digest built on
  it).
- **`BeaconState` and `ForkName` carry a `Lean` variant**, so every match on
  either needs an arm for it. Nothing here can transition a lean value, so those
  arms panic through `lean_state_unreachable`/`lean_fork_unreachable`
  (`src/beacon/lean_boundary.rs`, same names and wording as `ethlambda-types`'
  own `pub(crate)` pair) rather than widening a signature to a `Result` no
  correct caller would see. Functions, not a macro, and `#[cold]` +
  `#[track_caller]` so the panic still reports the arm that was reached rather
  than `lean_boundary.rs`. In the spec tests the same arms call
  `lean_is_not_a_fixture_fork`, which is `#[track_caller]` for the same reason,
  since a case's fork is parsed from a directory name and `ForkName::ALL` has no
  lean entry. Both are named arms rather than a
  catch-all `_`, so a real new fork still breaks every match that must grow one.
- **Needs mutable element access on `SszList`/`SszVector`**, which no published
  libssz release has yet. Nothing extra is required here: the workspace already
  tracks all four libssz crates from git at `5cb1437` for the beacon containers
  in `ethlambda-types` (see the section above), and that rev is the `0.3.0`
  release plus `DerefMut`/`IndexMut` on `SszList` (lambdaclass/libssz#33),
  `as_chunks` in the merkleize fold loop (#35), and the same `DerefMut`/
  `IndexMut` for `ProgressiveList` (#37, an unmerged PR branch head for now).
  This module needs the `SszList` commit (#33) for the same reason, and gloas's
  progressive lists need #37.
- **Status:** all nine forks phase0 through heze have containers, fork
  upgrades, state transitions, and epoch processing, and every fixture case
  that is not ignored passes on both presets at consensus-specs
  `v1.7.0-beta.6`. On main `make test-beacon-minimal` passes 60,062 tests
  (10,245 heze) and `make test-beacon-mainnet` 10,656 (1,629 heze), including
  both `--lib` suites, with 0 failures. pq-devnet-5's wider heze material
  takes the cases holding a registration out (1,553 on minimal, 134 on
  mainnet), so here minimal passes 58,509 (8,692 heze) and mainnet 10,624
  (1,495 heze), with 0 failures. The breakdown lives in the
  Status section of [`docs/beacon_stf.md`](docs/beacon_stf.md).
  Fork choice is fixture-verified too, including bellatrix's terminal-PoW
  validation, deneb's and fulu's data availability, and gloas's and heze's
  payload-aware suites.
- **Heze** is gloas with three EIPs, and its state transition is the gloas
  code plus what they change, in `stf/heze.rs` and `upgrade_to_heze`. Its
  fixtures run across the consensus spec runners:
  `HIGHEST_IMPLEMENTED_FORK` is `ForkName::Heze`. Gossip runs gloas's rules
  on a heze block and envelope, with the two registration request lists'
  limits enforced at decode and checked for values built in memory; the
  engine is asked about a heze payload with `engine_newPayloadV5` and
  request types `0x05`/`0x06` in the list.
  - The gloas block and epoch code runs on every gloas-family state through
    `helpers::gloas::gloas_state`/`gloas_state_ref`, which hand out the
    gloas-family view (`containers::GloasFamily`), not a `gloas::BeaconState`.
    `PendingQueueFields::Gloas` and `ChurnCursorsMut::Gloas` hold that view
    too, and serve a heze state.
  - EIP-8015: `stf::heze::process_block` has no `process_eth1_data`,
    `process_operations` takes the body's lists as `stf::gloas::Operations`
    (no `deposits` for heze), and the shared epoch driver
    (`stf::epoch::gloas::process_epoch`) skips `process_eth1_data_reset` at
    heze.
  - EIP-8365: `apply_pending_deposit` creates no validator with `0x00`
    credentials at heze, ahead of the signature check.
  - EIP-8483: the parent payload's two registration lists are bounded and
    processed in `stf::heze::apply_parent_execution_payload`. A full parent
    from before the fork is verified against gloas's `ExecutionRequests`
    (`process_parent_execution_payload`). A registration is removed where an
    exit starts: at the end of `helpers::electra::initiate_validator_exit`,
    in `process_consolidation_request`, and in `process_builder_exit_request`
    (`helpers::mutators::remove_{validator,builder}_pq_registration`, which do
    nothing before heze).
  - The rules follow consensus-specs `v1.7.0-beta.6`: a validator with
    `0x01` credentials may register (#5975), and may replace the rest of
    its material under its own key (#5956).
- **PQ** (consensus-specs' `pq` branch feature fork, pinned at `4aa9b2e5`,
  pq-devnet-5's spec; `X_MAX_COMMITTEE_COUNT_PER_SLOT` is one per process,
  selected with the preset: absent it is the preset's
  `MAX_COMMITTEES_PER_SLOT_PQ`, above that it is refused at startup) is
  `ForkName::Pq`, declared after heze (selector 9; heze is 8), and **builds
  on heze**: `upgrade_to_pq` takes a heze state, applies the EIP-8483
  registrations heze collected and drops the registration lists, so the
  eth1 fields heze drops are gone at PQ too. pq-devnet-2's separate
  `ForkName::Eip8483` (upgrading from gloas) is gone. A `fork >=
  ForkName::Heze` gate also holds at PQ, so heze-only rules are matched on
  `ForkName::Heze` by name. EIP-8530's changes are in: leaves are no longer
  tied to slots (the validator client signs at its next unused leaf, the
  leaf counter, recorded before release), attestation gossip and block
  attestations use the vote block's committees (`on_block_attestation`
  checks the dependent roots), PTC votes are `PTC_SIZE_PQ` long
  (`preset::ptc_size_for`), `SUBNETS_PER_NODE_PQ` subnets among
  `ATTESTATION_SUBNET_COUNT_PQ`, and `metadata/4` drops `syncnets`. It is
  implemented in the state transition and fork choice
  (`stf/pq.rs`, `stf/epoch/pq.rs`, `helpers/pq.rs`, `upgrade_to_pq`)
  and PQ's gossip rules (`gossip/pq.rs`, `p2p/src/beacon/pq.rs`: a PQ digest's
  reshaped topics decode by the digest and are judged with XMSS signatures
  and STARK proofs). **The node follows PQ** (`ForkName::is_followed`): PQ
  blocks and envelopes import from gossip and req/resp, accepted PQ
  aggregates and payload attestations reach fork choice, and envelopes of
  every fork travel as the fork-tagged `containers::SignedExecutionPayloadEnvelope`
  (storage decodes one by its slot's fork, req/resp by the chunk's context
  bytes, the engine gets each fork's typed requests list). It runs next to
  other clients' PQ branches on PQ-at-genesis devnets (ethpandaops/ethereum-package's
  `pq` branch, see `docs/beacon_pq.md`, "Running a devnet"),
  with its own validators: the validator client derives each
  validator's leanXMSS key and VRF seed from its BLS key
  (`ethlambda_crypto::pq_keys`) and attests (each vote published as soon as
  it is signed, `pq::sign_each`, not once the batch is), aggregates (staggered by its seat
  in the aggregation committee, each seat on its own; the node skips a seat's
  proof when an earlier seat of its own already proved every vote collected, and
  proves only as many of a committee's signatures as fit the time left before
  the seat's broadcast, at the rate its earlier proofs ran at, since a late
  proof is discarded: `signatures_that_fit` in `rpc/src/beacon/pq_aggregation.rs`),
  casts PTC votes and proposes, each signature at the key's next unused leaf.
  Keys and VRF trees cover a range of leaves and slots (ethereum-package's
  `0:1048575` for both): the range comes from the `--xmss-cache-url` and
  `--vrf-state-url` files' headers, else from the trees stored in the
  validators directory, and a key derived from its seed alone needs one of
  them. The VRF tree (`ethlambda_crypto::lean_vrf`, shake256, each leaf
  committing to its slot's secret) is built by a background thread after
  startup when no `--vrf-state-url` record is given (in a rayon pool of its
  own: on the global one it starves every leanXMSS signature until done) and
  stores its upper nodes in `<validators-dir>/pq_vrf_trees/`; a proposal
  before its key's tree is ready is missed. Every leaf signed is recorded
  durably, per key, in the slashing-protection database
  (`<validators-dir>/slashing_protection.sqlite`, table `leanxmss_leaves`,
  the next leaf per 40-byte key) before its signature exists, a block's and an
  attestation batch's in the transaction that records their watermarks; a key
  whose range is spent signs nothing. Each key's tree cache is stored in
  `<validators-dir>/pq_xmss_trees/` and read first at startup. Interop is
  checked against Silver (`pq-devnet-5`, `e935ae67`). The beacon node builds PQ blocks through `POST
  /eth/v1/validator/pq_blocks/{slot}` (`rpc/src/beacon/pq_proposal.rs`,
  `pq_block_production.rs`), packing attestations from the validated
  aggregates in `Store::pq_aggregate_pool` with their proofs merged by
  leanVM under a deadline (one unmerged attestation when it misses), and
  proves its aggregators' committees ahead (`rpc/src/beacon/pq_aggregation.rs`,
  `Store::pq_signature_pool`). Blobs travel as in gloas: the node keeps the
  blobs of the payload it built and the envelope endpoint publishes their
  data columns. The
  gloas rules run on all three gloas-family states (gloas, heze, PQ) through
  `GloasFamily(Mut)`, which carries only the fields all three share (no eth1
  fields, no sync committees)
  (`containers/gloas_family.rs`, returned by `helpers::gloas::gloas_state(_ref)`),
  and the PQ registry holds each XMSS key in its 48-byte request form (8 zero
  bytes, then the 40-byte key; the spec reads `pubkey[8:]`) so the
  registry accessors keep handing out the shared `Validator` (in memory only:
  the Beacon API names a PQ key by its 40 bytes, `states::ApiPubkey` in
  `rpc/src/beacon/states.rs`, and the validator client reads either width). No release ships
  its fixtures; see [`docs/beacon_pq.md`](docs/beacon_pq.md) for the design,
  how to generate them, and what remains.
- **Gloas** lives in `stf/gloas.rs`, `stf/epoch/gloas.rs`, `helpers/gloas.rs`,
  the gloas section of `fork_choice.rs`, and `containers/gloas.rs` in
  `ethlambda-types`. **The live follower follows gloas.** The chain actor's
  envelope path is `beacon_envelope.rs`: an envelope waits for its block's
  post-state, then for every sampled column when the bid has commitments
  (data availability moves from the block to the envelope), then goes to
  `on_execution_payload_envelope`; a block whose parent is FULL with an
  unverified payload is held until that envelope verifies. All queues are
  capped and swept at finality, and an envelope for a block not seen yet also
  ages out after two slots; a block held for its parent's payload has no age
  limit, so a payload never revealed holds it, and its parent envelope is
  re-asked, until finality. A missing parent envelope is re-asked
  once a slot (`FetchRequest.needs_envelope`, asked at once when the block is
  held, whatever its source, since `BlockSource::Sync` also covers by-root
  answers), an envelope for a block that is stored but not imported is checked
  against that block's bid and held outside the per-arrival-slot cap
  (`awaiting_import`, which range catch-up needs), and `beacon_columns.rs` bounds
  the parking of gloas column sidecars (they carry no signature). Fork-choice
  events are timed at arrival, not at the slot tick, and the head's payload
  status is kept with its root (`Store::head_payload_status`, recomputed after
  a restart). The node also serves gloas validator duties and the builder market:
  it validates, pools and relays gossip bids and proposer preferences, serves
  `POST /eth/v1/beacon/execution_payload_bids` and `/proposer_preferences` plus the
  builder endpoints, and `produceBlockV4` weighs the best pooled p2p bid against
  the local build per `BuilderConfig` (`min_bid`, `builder_boost_factor`; the local
  build wins a tie). A winning bid returns the block only. The builder API (relay
  or `builder_pubkeys` bids) is phase 2; see `docs/spec_deviations.md`.
  `state_transition/src/beacon/gloas_block_production.rs` assembles the block and
  its envelope (`gloas_payload_inputs`, `parse_gloas_execution_requests`,
  `pack_gloas_attestations`, `pack_payload_attestations`, `assemble_gloas_block`,
  `gloas_data_column_sidecars`); `rpc/src/beacon/gloas_proposal.rs` serves
  `produceBlockV4` and the envelope endpoints (cache of the current and previous
  slot's builds; the envelope POST waits up to 4 s for its block, then gossips
  the envelope and all column sidecars through `RpcToP2P`, relying on gossipsub
  fanout for subnets the node does not subscribe to) and `rpc/src/beacon/ptc.rs`
  the PTC duties, payload attestation data and pool. One
  `SharedPayloadAttestationPool` is shared by p2p (filled on accepted gossip) and
  rpc. The store keeps an in-memory envelope-arrival record
  (`insert_beacon_envelope_seen`, keyed by root, pruned with the el-hash cache,
  not persisted) that `payload_present` reads against
  `fork_choice::get_payload_due_ms`; `helpers::gloas::get_ptc_assignments` backs
  the duties. `attestation_data.index` at a gloas slot comes from
  `Store::head_payload_status`.
  With `--execution-endpoint`, an envelope that passes the consensus checks is
  judged by `engine_newPayloadV5` (INVALID with a null `latestValidHash` is a
  hash mismatch that refuses only that envelope; INVALID with one condemns the
  payload via the execution-chain walk; an engine error keeps the envelope and
  retries once a slot, probing with the oldest), and a gloas head sends
  `engine_forkchoiceUpdatedV4` with the custody columns (head hash by the head
  node's FULL or EMPTY status, finalized from the finalized block's and safe
  from the Fast Confirmation Rule's confirmed block's `bid.parent_block_hash`).
  Building
  a gloas payload for `produceBlockV4` uses `PayloadAttributesV4` (V3's fields
  plus `slot_number` and `target_gas_limit`, the parent bid's gas limit) through
  `forkchoice_updated_v4_with_attributes` and `get_payload_v6`
  (`BuiltGloasPayload`, `ExecutionPayloadV4`). See
  [`docs/beacon_engine.md`](docs/beacon_engine.md).
  The validator client (`crates/validator`) at a gloas slot runs: propose at the
  boundary (block published bare, then the proposer-signed envelope with
  `Eth-Blob-Data-Included: true`; the envelope signed and published on its own
  task until `PAYLOAD_ATTESTATION_DUE_BPS`, only its key looked up within the
  proposal's attester-offset budget, since the node verifies the blobs' cell
  proofs first; an envelope failure is logged and counted, not a failed proposal),
  attest on the slot's block (a node's `head` event) or at `ATTESTATION_DUE_BPS_GLOAS`
  at the latest, aggregate at `AGGREGATE_DUE_BPS_GLOAS`, and, beside those rather
  than after them, the PTC vote on its payload (`execution_payload_available`) or at
  `PAYLOAD_ATTESTATION_DUE_BPS` at the latest (`crate::head_monitor`; see
  `docs/cli.md`, "Duties start on the block"). Sync committee duties
  (`SyncCommitteeService`, `crates/validator/src/sync_committee.rs`) run at every fork:
  one message per validator over the head root, on the block or at
  `SYNC_MESSAGE_DUE_BPS(_GLOAS)` at the latest
  (refused while the head is optimistic), then contributions for each selected
  (validator, subnet) pair at `CONTRIBUTION_DUE_BPS(_GLOAS)`, with subscriptions
  re-sent every epoch for the current and next period. The node pools the messages
  and a block at slot N packs only `(N-1, parent_root)`, replaced by the empty
  aggregate when `verified_sync_aggregate` fails (see `docs/spec_deviations.md`).
  `SlotClock` picks the
  offsets by each slot's own fork, and `/eth/v1/config/spec` supplies them. With
  `--builder-proposals`, pre-gloas slots register validators with the node's builder
  and may sign a blinded block, published to the producing node only. From the
  epoch before gloas it signs proposer preferences every slot for its proposals in
  the current and next epoch (`PreferencesService`, v2 duties, signed at the
  proposal epoch's fork version as consensus-specs v1.7.0-beta.4 and every other
  client do), unconditionally, re-sending each kept one once an epoch (a node
  holds them in memory only), and `produceBlockV4` carries the boost factor and
  `--builder-min-bid` with or without `--builder-proposals` (default 100 and 0,
  so p2p bids compete at par, as in Lighthouse, Teku and Nimbus).
  `--self-build-only` (Lodestar's `executiononly`) sends 0 and `u64::MAX`
  instead (`ProposalService::bid_terms`) and refuses, before slashing
  protection records the slot, a gloas block whose bid is not
  `BUILDER_INDEX_SELF_BUILD` (`ProposalService::produce_and_sign`).
  `--gas-limit` sets the target gas limit the preferences
  carry, which the node's own gloas payload is built toward; without it, the
  one the beacon node's `GAS_LIMIT_SCHEDULE` names for the proposal's epoch,
  else 60M (the chain check re-reads the schedule every round from the first usable
  node that serves a non-empty one, and hands it to `ProposerSettings`; an unusable
  schedule is ignored with a warning, not an error that costs the node).
  Every slot it probes each beacon node's `/eth/v1/node/syncing` a sixth of a
  slot before the boundary, on its own task (`beacon_node::health`, records
  in `NodeHealth`, shared by the fallback): a slot in which every node that
  answered is syncing or optimistic signs nothing and skips the epoch refresh,
  only the fee recipient re-send going on (a node that did not answer does not
  count, so the duty endpoints' 503 stays the backstop); requests walk the
  nodes by `health::Tier` (synced; optimistic or `el_offline`; syncing or
  `sync_distance` > 8; unprobed; failing), `--beacon-nodes` order breaking
  ties, and a request that timed out or could not connect ranks its node
  failing until a probe sent after it answers; and the head root and PTC data are
  never asked of a node whose last probe said syncing or optimistic, or got
  no answer. No rule that stops a duty reads the head's age. `--broadcast`
  (`fallback::Broadcast`) sends attestations, blocks (envelopes producer
  first) or sync committee messages to every node, failing-ranked nodes only
  if none accepted.
  It keeps EIP-3076 minimal-watermark slashing protection in
  `--validators-dir/slashing_protection.sqlite` (`crate::slashing_protection`,
  a rusqlite database, one transaction per write; import and export stay
  EIP-3076 JSON, EIP-8559 for leanXMSS keys), durable before every block
  (blinded ones included) and attestation signature; schema version 201
  (main's is 1, without the leaves table, so either refuses the other's);
  `slashing_protection.json`, where earlier builds kept the record, is moved
  into the database at the first start and replaced by a marker those builds
  refuse;
  PTC votes have an in-memory `(validator, slot)` dedup only, and envelopes are
  unguarded. The client checks every beacon node against the chain it runs on
  (`chain_check`, `FallbackBeaconNode::establish`/`check_nodes`): the reference is
  the first node that answers at startup (startup waits, retrying every 2 s,
  while none does). Optional `--network` (resolved by the binary's `network`
  module, as `beacon --network` is, into a `chain_check::ExpectedNetwork`)
  narrows that to the first node on the named network by
  `first_identity_difference` (preset, genesis, slot duration, genesis fork
  version; `establish_on`), failing when every node answered off it; the fork
  schedule is never held to it, only compared once an epoch
  (`warn_if_schedule_differs`), so a stale binary cannot go offline at a fork.
  A node whose genesis, preset, slot
  duration or any active fork's epoch and version differs is skipped by every call
  until a later check finds it compatible again. A background task re-asks
  every node every slot, judging and merging each answer as it arrives, at the
  epoch read then, so a hung node holds back only its own.
  Every round follows a fork the compatible nodes newly
  schedule, merged from what each usable node last served
  (`FallbackBeaconNode::served_configs`; only nodes that answered one of their last
  `MISSES_BEFORE_SAY_IS_LOST` (3) checks have a say, so one timeout cannot hand the
  schedule to another node: an unscheduled fork is taken only when all of them schedule
  it alike, a scheduled one moves only when every one scheduling it agrees, and
  is never unscheduled; only a fork still in the future may change), into the
  `SharedConfig` the slot clock and signing
  domains read, logging the change at `warn`. `Delivery::Everywhere` means every
  usable node; `BeaconNodeApi::readmissions` tells the preferences service, and
  the duty loop (subnet and sync subscriptions, builder registrations), to
  resend when a skipped node is let back in. The spec parser requires the slot duration and every altair
  to fulu epoch and version rather than defaulting them to mainnet.
  `--enable-doppelganger-protection` (`crate::doppelganger`,
  Lighthouse's rule) withholds a key's attestations, blocks, RANDAO reveals and
  aggregates from its registration epoch `E` (startup or keymanager import)
  until `/eth/v1/validator/liveness` shows `E + 1` clean at the last slot of
  `E + 2`, and stops the client if the key is seen live meanwhile; the duty
  loop drops those duties before slashing protection records anything, and
  `SigningContext` refuses the four signatures on its own too. At PQ
  `pq::claim_batch` refuses every leanXMSS signature of a withheld key, since
  each spends a one-time leaf. A key can live
  in a Web3Signer instead of the process (`SigningMethod::Web3Signer`,
  `keys/web3signer.rs`): every `SigningContext::sign_*` is async, resolves the
  signer under a read guard scoped to the lookup and signs after releasing it,
  and sends the remote signer the message in full so its own slashing
  protection applies on top of this client's record, which a remote key is
  registered in and checked against like a local one; the signature the
  signer returns is verified against the pubkey and root before it is used,
  on the blocking pool (`SigningContext::verified`), never inline on the duty
  task. Each duty signs its batch at once through
  `signing::sign_all`, every signature bounded by `SIGNING_BUDGET`, so one
  hung signer loses only its own keys' signatures, though the batch is
  published whole and so up to the budget late, local keys included; one
  signer is sent at most
  `MAX_CONCURRENT_REQUESTS` at a time. The epoch's subnet subscriptions, whose
  selection proofs are round trips for remote keys, are sent from a spawned
  task after the slot's proposal, not from `refresh_epoch`, with a longer
  budget of their own (`SUBSCRIPTION_SIGNING_BUDGET`). The epoch refresh
  itself runs after the epoch's first block, beside that slot's duties and cut
  off at the slot's end: from fulu the next epoch's proposers are fetched (v2)
  with the lookahead, so `ahead_of_block` asks for nothing then, and only the
  first slot served (no schedule held) refreshes in front of a block, uncut,
  so a hung first node cannot keep it from failing over. A refresh that finds
  the node syncing or optimistic stops proposals until one gets through.
  Between refreshes, every slot from fulu re-asks v2 proposer duties for this
  epoch and the next (`follow_dependent_roots`), whose root is the attester
  and PTC schedules' too, and refetches those (and resubscribes) only when a
  reorg moved it; no `head` event stream is read. Builder
  registrations and proposer preferences sign through the same path
  (`VALIDATOR_REGISTRATION`, told no fork; `PROPOSER_PREFERENCES`). A signer is known by
  `Web3Signer::normalize_url`'s rendering of its URL, which is what requests
  are built from and clients are keyed by. Remote keys are
  `type: web3signer`
  entries in `validator_definitions.yml` or `POST /eth/v1/remotekeys` (default signer
  `--web3signer-url`); `/keystores` and `/remotekeys` partition the store, and
  both deletes go through `keystores::delete_keys` (one read and one save of
  the definitions file per request, the store's write lock held only for the
  in-memory removals).
  `get_head_node` is one bottom-up walk for every fork, with
  the current slot's fork selecting the payload rules and the boost gate, so a
  follower on any network that schedules gloas (Sepolia does) pays work
  proportional to its votes plus blocks every slot and decodes no block in the
  ordinary case (each block's payload link is recorded at import; only the rare
  weak-parent equivocation scan and the one-time derivation of a link lost to a
  restart decode, see `docs/spec_deviations.md`). `compute_head` and the
  spec-literal `gloas_get_head` are the references its tests compare it with.
  [`docs/beacon_stf.md`](docs/beacon_stf.md) has the design and
  [`docs/spec_deviations.md`](docs/spec_deviations.md) the deliberate departures
  from the spec, in particular the fulu-to-gloas fork-choice boundary rule.
- **Fast Confirmation Rule** (`beacon/fast_confirmation.rs`, at the pinned
  release; its minimal `fast_confirmation` vectors are collected by
  `tests/beacon_spec/fast_confirmation.rs` but all ignored, being unsigned): run once per slot by the beacon
  actor's tick after the head recompute and before `forkchoiceUpdated` (not
  past the slot's attestation deadline; a run after a slot without one starts
  over like a restart, offering the last reported root to
  `get_restart_resilient_confirmed_root`, whose answer is reported but never
  written into the rule's own `confirmed_root`); its reported root is the
  engine's safe hash while it is on the head's chain, and feeds the
  `fast_confirmation` event. State lives in `Store` (`fast_confirmation`), per-run sums are shared
  in a `RunContext`. It runs on the actor, so it must stay about as cheap as
  `get_head`: it reads the fork choice's caches rather than the registry or
  every vote (balance sources from the per-checkpoint `JustifiedBalances`,
  attestation scores from the proto-array when the source is the justified
  checkpoint's), and `get_current_target_score` walks only current-epoch votes
  (an older vote's root may be below the live index, where each parent hop
  decodes a block). See [`docs/beacon_stf.md`](docs/beacon_stf.md#fast-confirmation-rule).
- Nothing is ignored for being unimplemented in the state transition or fork
  choice. Ignored cases are the `LightClient*` containers (a different layer,
  out of scope), `networking/gossip_*` cases outside what the node validates
  (every fork's cases for topics it has no validator for, cases from forks a
  validated topic's rules do not cover per `validated_forks`, and the vectors
  in `SKIPPED`, which assume a bad-block cache), and cases generated with BLS
  ignored (`bls_setting: 2`, every `fast_confirmation` case at
  v1.7.0-beta.6; see the signature-checks bullet above). On pq-devnet-5,
  heze cases holding EIP-8483 registrations at the release's 72/36-byte
  sizes are ignored too, each named in `carries_narrow_pq_material`
  (`tests/beacon_spec/mod.rs`): heze's containers follow the `pq` branch's
  80/40, so those fixtures do not decode, until heze fixtures are generated
  from that branch.
  `HIGHEST_IMPLEMENTED_FORK` is `ForkName::Heze`, so heze's cases run under
  the same exclusions. `UNMODELED_FORKS` is empty, and
  `fixture_forks/every_directory_is_accounted_for` fails on any fork directory
  that is neither parseable nor listed, so a new fork forces a decision.
- A fixture case with no `post` state asserts the input must be **rejected**. That
  rule lives in `check_transition`; do not add a runner that ignores it.
- **`assemble_blinded_block` does not use a blinded STF.** It runs `process_block`
  on a stand-in payload built from the builder's header, then patches the two
  post-state fields that depend on the payload itself
  (`latest_execution_payload_header`, `latest_block_header.body_root`). It
  also checks the header's `withdrawals_root` itself: the stand-in carries the
  expected withdrawals, so the STF's own withdrawals check passes trivially. Fulu
  only, since it is the last fork with blinded blocks. Read the function's doc
  before touching fulu's `process_block`;
  `blinded_and_full_blocks_reach_the_same_state_root` fails on any drift.

## Configuration Files

**Genesis:** `config.yaml` (YAML format, cross-client compatible)
```yaml
GENESIS_TIME: 1770407233
MILLISECONDS_PER_SLOT: 4000  # optional, defaults to DEFAULT_MILLISECONDS_PER_SLOT
GENESIS_VALIDATORS:
  - attestation_pubkey: "cd323f232b34ab26d6db7402c886e74ca81cfd3a..."  # XMSS pubkeys, hex, PUBLIC_KEY_SIZE bytes
    proposal_pubkey: "b7b0f72e24801b02bda64073cb4de6699a416b37..."
```
- Validator indices are assigned sequentially (0, 1, 2, ...) based on array order
- `MILLISECONDS_PER_SLOT` must be a multiple of `INTERVALS_PER_SLOT` and at least
  `MIN_MILLISECONDS_PER_SLOT`: the knob slows a network down, it does not speed one up,
  since timings fixed in milliseconds (`EARLY_AGGREGATION_WINDOW`) are sized for the spec
  cadence. It is persisted in the DB's `Metadata["config"]` and a resume with a different
  value is refused. Other clients ignore the key and stay at their compile-time 4s, so it
  only takes effect on an all-ethlambda network
- All genesis state fields (checkpoints, justified_slots, etc.) initialize to zero/empty defaults
- Matches Ream/Zeam format — no extra state fields in the config file

**Bootnodes:** ENR records (Base64-encoded, RLP decoded for the `quic`/`tcp`/`udp` ports + secp256k1 pubkey). A `0` port means absent everywhere, on read and on write. `build_swarm` dedups by `PeerId`: two entries naming one key merge into a single dial. `node --bootnodes` names a file of them; `beacon --bootnodes` is instead a comma-separated, repeatable list of ENRs and `/ip4|ip6/<ip>/<transport>/p2p/<peer-id>` multiaddrs (Lighthouse's `--boot-nodes`: `tcp/<port>` and `udp/<port>/quic-v1` are dialed, a bare `udp/<port>` only seeds discv5, and is refused under `/ip6` while discovery binds IPv4, checked against the bind address `run_node` passes in). Its entries are added to the network's own list rather than replacing it, and a bad one fails startup where the network's own bad entries are skipped with a warning (see `docs/cli.md`)

## Testing

### Test Categories
1. **Unit tests**: Embedded in source files
2. **Spec tests**: From `leanSpec/fixtures/consensus/`
   - `crates/blockchain/tests/forkchoice_spectests.rs` (uses `on_block_without_verification` via `spec_test_runner`)
   - `crates/blockchain/tests/signature_spectests.rs`
   - `crates/blockchain/state_transition/tests/stf_spectests.rs` (state transition)

### Era Replay
`ethlambda replay-era` replays real mainnet/Sepolia/Hoodi blocks from nimbus `.era` files through the beacon STF and compares the end of each era with the stored state. `.github/workflows/era_replay.yml` runs it on the published image after every push to `main` that touches the STF, types or ssz-tree. See [`docs/era_replay.md`](docs/era_replay.md).

### Running Tests
```bash
cargo test --workspace --profile release-fast                       # All workspace tests
cargo test -p ethlambda-blockchain --test forkchoice_spectests
cargo test -p ethlambda-blockchain --test forkchoice_spectests -- --test-threads=1  # Sequential
```

Tests run under `release-fast`: release-grade opt-level (needed to avoid stack
overflows in signature verification/aggregation) but no LTO, parallel codegen,
incremental, and line-tables-only debuginfo, so rebuilds are much faster than
`--release`. Artifacts land in `target/release-fast/`, separate from
`cargo build --release`.

## Common Gotchas

### Embedded ethrex (`include-ethrex`)
- In a feature build, `ethlambda beacon` without `--execution-endpoint` starts ethrex
  in-process; with the endpoint it uses HTTP as before. A feature build has no
  "no execution client" mode. See [`docs/ethrex.md`](docs/ethrex.md)
- One ethrex pin for the whole workspace (`[workspace.dependencies]`), shared with
  p2p's discovery: a commit of an ethrex branch until the discovery work it carries
  is in a release (the manifest says which), a release tag otherwise. Moving it
  means re-diffing ethrex's `init_l1`/`init_rpc_api`/`init_network`/`server_shutdown`
  against `crates/execution/ethrex/src/lib.rs`, which repeats them
- `make test-node` excludes `ethlambda-ethrex`; `make test-ethrex` (own CI job) runs
  it plus the engine and binary with the feature on
- Every release artifact embeds ethrex and has a `-minimal` twin without it:
  binaries `ethlambda-<platform>`/`ethlambda-minimal-<platform>` (each checked
  for the `--ethrex.*` flags, present or absent, before upload), images
  `<tag>`/`<tag>-minimal` (`release.yaml`, `release_promote.yaml` and
  `docker_publish.yaml` variants `default` and `minimal`, beside `shadow`), and
  Homebrew formulas `ethlambda`/`ethlambda-minimal` (`RELEASE.md`, step 6).
  Up to v1.0.0 every artifact was the build without ethrex. The crate's own
  default features stay without it, so `cargo build` and the test halves do
  not compile ethrex

### Aggregator Flag Required for Finalization
- At least one node **must** be started with `--is-aggregator` to finalize blocks
- Without this flag, attestations pass signature verification and are logged as "Attestation processed", but the signature is never stored for aggregation (the `is_aggregator` gate in `on_gossip_attestation`, `store.rs`), so blocks are always built with `attestation_count=0`
- The attestation pipeline: gossip → verify signature → store gossip signature (only if `is_aggregator`) → aggregate at interval 2 → promote to known → pack into blocks
- **Symptom**: `justified_slot=0` and `finalized_slot=0` indefinitely despite healthy block production and attestation gossip

### Runtime Aggregator Toggle (Hot-Standby Model)
- `POST /lean/v0/admin/aggregator` with `{"enabled": bool}` toggles the aggregator role at runtime without restart (ported from leanSpec PR #636)
- `GET /lean/v0/admin/aggregator` returns `{"is_aggregator": bool}`
- The CLI `--is-aggregator` flag **seeds** the initial value; runtime toggles are in-process only (not persisted across restarts)
- Runtime toggles do NOT resubscribe gossip subnets — those are frozen at startup by `build_swarm`. Toggling ON at runtime only activates aggregation logic for subnets the node was already subscribed to
- **Operational model**: standby aggregators should boot with `--is-aggregator=true` (so subscriptions are in place), then use the admin endpoint to rotate duties. A node booted with `--is-aggregator=false` and toggled ON later will have no extra subnets to aggregate

### Signature Verification
- Fork choice tests use `on_block_without_verification()` to skip signature checks
- Signature spec tests use `on_block()` which always verifies
- Crypto tests marked `#[ignore]` (slow leanVM operations)

### Storage

Blocks split across `BlockHeaders`/`BlockBodies`/`BlockProof`; states are
snapshot (`States`) + diff (`StateDiffs`) pairs; `BlockRoots` and `LiveChain`
index by slot for range serving and fork choice. Attestations and gossip
signatures are not persisted; they live in in-memory `Store` buffers consumed
during the tick pipeline. See [`docs/data_storage.md`](docs/data_storage.md)
for the full reference: what each of the thirteen tables holds and how it's
keyed, the snapshot/diff reconstruction algorithm, the block-import write
sequence, pruning rules, what never changes at runtime, and startup/restore
behavior.

- `ExecutionPayloadEnvelopes` (verified gloas envelopes, keyed by slot and
  root) and `BlockTimeliness` (the gloas part of `block_timeliness`) are
  reloaded on resume for the unfinalized window; the PTC vote vectors are
  reseeded empty and each payload gets a verdict seeded for the execution
  client to promote. Adding them did not bump `DB_VERSION`.
- `Metadata` keys `validator_custody_count`, `custodied_group_count` and
  `custody_since_slot` (validator custody, see Networking) are optional rows:
  absent in an older directory, read as nothing recorded. Adding them did not
  bump `DB_VERSION` either.
- A restart of a beacon data directory currently hits
  `SpecAssert("block_root in store.unrealized_justifications")` in head
  computation until lambdaclass/ethlambda#628 (persists unrealized
  justifications) lands; that is not gloas-specific.
- `BlockProof` is the only pruned block table (below the finalized
  boundary); `get_signed_block` returns `None` for a pruned finalized block.
- `States`/`StateDiffs` are pruned below the finalized block's snapshot interval
  by `prune_finalized_states` (lean: in `prune_old_data`; beacon: in
  `evict_held_blocks_at_or_below_finality`), watermarked by
  `KEY_STATES_PRUNED_BELOW` so ranges are adjacent and never overlap.
- A `StateDiff` omits `config` and `validators`, trusting they never mutate;
  breaking that invariant would silently corrupt every reconstructed state.
- `Metadata["config"]` is written at bootstrap; it doubles as the DB's
  genesis-time fingerprint on resume. A beacon resume also refuses a config
  file that changes a chain value in it (`first_config_difference`: slot time,
  `PRESET_BASE`, churn limits, ...), but only warns about a changed
  `CONFIG_NAME`, a label with no consensus effect. The fork schedule and
  `BLOB_SCHEDULE` may change ahead of the chain: a change is refused only when
  its old or new epoch is at or before the latest epoch the directory
  processed, so a network scheduling a fork does not cost its nodes their
  directories. A resume that passes writes the file's config over the stored
  one (`Store::replace_config`), since the node runs on the stored config.
- `PendingDataColumns` holds *unverified* sidecars parked until their block's
  parent has a post-state. `data_column_indices_for` reads `DataColumns` only,
  which is what keeps a parked column from satisfying the availability gate.
  Its only index is the chain actor's in-memory `sidecars_awaiting_parent`, so
  `start_actor` clears the whole table at startup.
- `BeaconUnrealizedJustifications` (root -> `(slot, Checkpoint)`) persists the
  beacon store's per-block unrealized justified checkpoint
  (consensus-specs' `store.unrealized_justifications`), which used to live
  only in an in-memory `BeaconScratch` map. A restart emptied that map with
  nothing to refill it, so `get_voting_source` hit a hard `SpecAssert` on the
  first pre-restart leaf from an older epoch and `get_head` froze. The
  in-memory map stays as a write-through cache in front of the table. Pruned
  on finalization to the same horizon as `LiveChain` (the finalized block's
  own slot, keeping that block's own entry).
- `DB_VERSION` is 11 (pq-devnet-5): `Config` loses EIP-8483's fork version
  and epoch and gains `SUBNETS_PER_NODE_PQ`, and PQ states and keys changed
  shape (PQ on heze, 40-byte keys and VRF roots), so a version 10 directory
  decodes into the wrong fields. (10 (pq-devnet-1) gave `Config` PQ's
  aggregation timing (`AGGREGATION_CUTOFF_BPS`, `AGGREGATE_DUE_BPS_PQ`,
  `AGGREGATOR_DELAY_BPS`) again and `X_MAX_COMMITTEE_COUNT_PER_SLOT`, so a
  pq-devnet-0 (version 9, without the timing keys) directory's stored config
  decoded into the wrong fields; 9 dropped the timing keys for pq-devnet-0's `2f43bc0f`; 8 gave
  `Config` the EIP-8483 and PQ fork versions and epochs,
  `UNREGISTERED_VALIDATOR_WITHDRAWABILITY_DELAY`, the timing keys and
  `ATTESTATION_SUBNET_COUNT_PQ`; 7 moved `States`
  and `StateDiffs` from root keys to slot||root keys, the block's slot looked
  up from `BlockHeaders` by readers, so `Store::prune_finalized_states` can
  range-delete finalized states; 6 was
  the gloas schedule, timing and churn keys in `Config`, which is SSZ-encoded
  under `KEY_CONFIG`; 5 was the unrealized-justifications table, since a
  directory written before it has no row there for any block it already
  imported; 4 was `PRESET_BASE`/`CONFIG_NAME` at the front of `Config`; 3 was
  the runtime keys a `config.yaml` supplies.) `Store::from_db_state` refuses
  any other version outright; there is no migration.
- `PQ_STATE_REVISION` (`Metadata["pq_state_revision"]`, written by
  `init_beacon`) is the version of what a stored PQ state *means*, for a spec
  change that keeps its layout: 1 is preregistrations holding `expiry_epoch`
  where the same `uint64` was `expiry_slot`. A beacon resume refuses a
  directory whose chain has reached `PQ_FORK_EPOCH` and does not record it
  (`Store::verify_pq_state_revision`, before any fallback to checkpoint sync),
  and records it on one that has not. Bump it, not `DB_VERSION`, for the next
  such change: only directories holding PQ states pay.

### State Root Computation
- Always computed via `hash_tree_root()` after full state transition
- Must match proposer's pre-computed `block.state_root`

### Finalization Checks
- Use `original_finalized_slot` for justifiability checks during attestation processing
- Finalization updates can occur mid-processing

### `justified_slots` Window Shifting
- Call `shift_window()` when finalization advances
- Prunes justifications for now-finalized slots

## External Dependencies

**Critical:**
- `leanvm`: XMSS signatures and recursive aggregation, taken from leanVM's facade
  crate (which re-exports `xmss`, `rec_aggregation` and its `rand`) and pinned to
  one `main` revision (leanEthereum project)
- `libssz` / `libssz-derive` / `libssz-types`: SSZ serialization
- `libssz-merkle`: Merkle tree hashing (`hash_tree_root()`)
- `spawned-concurrency`: Actor model
- `libp2p`: P2P networking (upstream crates.io release)
- `vergen-git2`: Build-time git commit/branch info embedded in binary

**Heap profiling stays out of the node's graph:**
- The node only dumps jemalloc's raw heap profile (`tikv-jemalloc-ctl`,
  `/debug/jemalloc/heap`); `tooling/heap-profile` (its own workspace, like
  `tooling/event-monitor`) converts dumps to pprof or a flamegraph offline. Not
  `jemalloc_pprof` in the node: its `pprof_util` enables prost's
  `no-recursion-limit`, and Cargo unifies features, so that would change the
  defaults of every prost decoder in the binary, the Waggle codec's included.
  `make prost-limit-check` (in `make lint` and CI) refuses that flag and
  serde_json's `unbounded_depth` anywhere in the root workspace's graph, and
  `bin/ethlambda/tests/protobuf_nesting.rs` pins prost's defaults in the
  binary's feature set. A new dependency that trips the check needs the same
  treatment (keep it out of the node), not an exception

**Storage:**
- `rocksdb`: Persistent backend, behind `ethlambda-storage`'s `rocksdb` feature. Off by
  default, so the crates that only store through `InMemoryBackend` (the state transition,
  the chain actor, the consensus test half, both beacon spec-test builds) skip its C++
  build; `bin/ethlambda` turns it on. `cargo test -p ethlambda-storage` alone leaves the
  backend's own tests out: add `--features rocksdb`, or run them through the workspace
  (`make test-node`), where the binary turns the feature on
- In-memory backend for tests

## Resources

**Specs:** `leanSpec/src/lean_spec/spec/` (Python reference implementation; fork logic under `forks/<fork>/`, e.g. `forks/lstar/`)
**Devnet:** `lean-quickstart` (github.com/blockblaz/lean-quickstart)
**Docs:** `docs/` — `rpc.md`, `metrics.md`, `checkpoint_sync.md`, `3sf_mini.md`, `lmd_ghost.md` (mdbook via `make docs`)
**Releases:** See `RELEASE.md` for release process documentation

## Other implementations

- zeam (Zig): <https://github.com/blockblaz/zeam>
- ream (Rust): <https://github.com/ReamLabs/ream>
- qlean (C++): <https://github.com/qdrvm/qlean-mini>
- grandine (Rust): <https://github.com/grandinetech/lean/tree/main/lean_client>
- gean (Go): <https://github.com/geanlabs/gean>
- Lantern (C): <https://github.com/Pier-Two/lantern>
