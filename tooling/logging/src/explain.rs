//! Catalog of diagnostic codes (`W-EL-001`, `E-STORE-001`, ...) and the offline
//! text behind `ethlambda explain`.
//!
//! A code is `<severity>-<area>-<number>`: `W` for warnings, `E` for errors and
//! `A` for anomalies, a drift from the node's own baseline logged as a warning.
//! Log lines carry it in a `code` field, and `ethlambda explain <code>` prints
//! what it means and what to do without needing network access or the docs.
//! `ethlambda explain <code> --json` prints the same entry for tools and AI
//! agents: which commands it applies to (`modes`), where the condition is
//! detected, the invariants it breaks, the read-only checks that diagnose it
//! and, where one exists, how to reproduce it.
//!
//! The probes are HTTP `GET`s against the node's own Beacon API (`beacon`), its
//! lean API (`node`), the validator client's metrics port, or shell commands
//! that only read. None changes anything: `explain`'s tests refuse any probe
//! that names a write.

use std::fmt::Write;

use serde::Serialize;

use crate::palette::{BOLD, CHROME_STYLE, ERROR_STYLE, Glyphs, HINT_STYLE, RESET, WARN_STYLE};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub struct DiagnosticCode {
    pub code: &'static str,
    /// `WARN` for `W-` and `A-` codes, `ERROR` for `E-` codes.
    pub level: &'static str,
    /// The badge its log lines carry.
    pub subsystem: &'static str,
    /// The commands that can report it: `beacon`, `lean` (`ethlambda node`)
    /// and `validator`.
    pub modes: &'static [&'static str],
    pub title: &'static str,
    pub meaning: &'static str,
    pub impact: &'static str,
    pub causes: &'static [&'static str],
    pub remedies: &'static [&'static str],
    /// Repository files where the condition is detected or logged.
    pub source_locations: &'static [&'static str],
    /// The conditions that hold while the code is not reported. An invariant a
    /// log line names in its `invariant` field starts with that name.
    pub invariants: &'static [&'static str],
    /// Checks that change nothing: HTTP `GET`s against the node's own API
    /// (`GET <path>`) or another server (`curl -s <url>`), and shell commands
    /// that only read. `<...>` are placeholders.
    pub read_only_probes: &'static [&'static str],
    /// How to reproduce the condition, when it can be.
    pub repro_hint: Option<&'static str>,
}

const BEACON: &[&str] = &["beacon"];
const NODES: &[&str] = &["beacon", "lean"];
const VALIDATOR: &[&str] = &["validator"];
const DUTIES: &[&str] = &["validator", "lean"];
const EVERY_MODE: &[&str] = &["beacon", "lean", "validator"];

pub const CODES: &[DiagnosticCode] = &[
    DiagnosticCode {
        code: "W-EL-001",
        level: "WARN",
        subsystem: "engine",
        modes: BEACON,
        title: "Execution client unreachable",
        meaning: "An Engine API call (engine_newPayload, engine_forkchoiceUpdated or \
                  engine_getPayload) failed before the execution client answered: the \
                  connection was refused or timed out, or the client answered an HTTP error \
                  such as 401 for a rejected JWT. The beacon node learns whether a payload is \
                  valid only through these calls.",
        impact: "Blocks import optimistically or wait for a verdict, the head can be reported \
                 optimistic, and the node cannot build payloads for its validators' proposals.",
        causes: &[
            "The execution client is not running, or is still starting.",
            "--execution-endpoint names the wrong host or port.",
            "The two clients use different JWT secrets (the execution client answers HTTP 401).",
            "The execution client is overloaded and the calls time out.",
            "A firewall or container network blocks the authenticated port.",
        ],
        remedies: &[
            "Check that the execution client is running and read its logs.",
            "Point --execution-endpoint at its authenticated Engine API port (8551 by default).",
            "Give both clients the same secret file (--execution-jwt-secret here).",
            "Check the host's CPU, memory and disk load.",
        ],
        source_locations: &[
            "crates/net/engine/src/client.rs",
            "crates/net/engine/src/in_process.rs",
            "crates/blockchain/src/lib.rs",
        ],
        invariants: &[
            "el.reachable: every Engine API call gets an HTTP 200 answer within its timeout.",
        ],
        read_only_probes: &[
            "GET /eth/v1/node/syncing",
            "GET /eth/v1/node/health",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: Some(
            "start `ethlambda beacon` with --execution-endpoint pointing at a closed port",
        ),
    },
    DiagnosticCode {
        code: "W-EL-002",
        level: "WARN",
        subsystem: "engine",
        modes: BEACON,
        title: "Execution client has not validated the payload",
        meaning: "The execution client answered SYNCING or ACCEPTED: it cannot judge the \
                  payload yet. The block is imported optimistically and stays optimistic until \
                  a later VALID verdict covers it.",
        impact: "The Beacon API reports execution_optimistic = true, and validators attached to \
                 this node do not sign sync committee messages on an optimistic head.",
        causes: &[
            "The execution client is still syncing, for example after a checkpoint sync.",
            "The execution client restarted or lost its database.",
            "The execution client follows another network than the beacon node.",
        ],
        remedies: &[
            "Let the execution client finish syncing and watch its progress.",
            "Check that both clients run the same network.",
        ],
        source_locations: &[
            "crates/blockchain/src/lib.rs",
            "crates/storage/src/execution_optimistic.rs",
        ],
        invariants: &["head.validated: the head's payload has a VALID verdict."],
        read_only_probes: &[
            "GET /eth/v1/node/syncing",
            "GET /eth/v1/beacon/headers/head",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "E-EL-001",
        level: "ERROR",
        subsystem: "engine",
        modes: BEACON,
        title: "Execution client judged a payload INVALID",
        meaning: "engine_newPayload or engine_forkchoiceUpdated answered INVALID for a payload \
                  this node imported or was asked to import. Fork choice removes the branch \
                  from the latest valid ancestor on.",
        impact: "The invalid branch leaves fork choice. If most of the network follows it, \
                 this node forks off.",
        causes: &[
            "A faulty or malicious proposer built an invalid payload.",
            "A bug in the execution client (a consensus split between implementations).",
            "A corrupted execution client database.",
        ],
        remedies: &[
            "Read the execution client's logs for the reason it rejected the payload.",
            "Compare the block with nodes running another execution client.",
            "If the execution client's database is corrupted, resync it.",
        ],
        source_locations: &[
            "crates/blockchain/state_transition/src/beacon/fork_choice.rs",
            "crates/blockchain/src/lib.rs",
            "crates/blockchain/src/beacon_envelope.rs",
            "crates/blockchain/src/beacon_payloads.rs",
        ],
        invariants: &["payload.valid: every imported payload is VALID or not judged yet."],
        read_only_probes: &[
            "GET /eth/v1/debug/fork_choice",
            "GET /eth/v1/beacon/headers/head",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-P2P-001",
        level: "WARN",
        subsystem: "p2p",
        modes: NODES,
        title: "No peers",
        meaning: "The node has had no connected peer for a minute.",
        impact: "No gossip reaches the node and none leaves it: no new blocks, no sync, and \
                 its validators' messages are not published.",
        causes: &[
            "The bootnodes are unreachable or wrong, and discovery finds nobody.",
            "The QUIC/TCP port (--gossipsub-port) or the discovery port is blocked.",
            "The node follows another network or fork than its peers.",
            "The local clock is far off, so peers reject this node's messages.",
        ],
        remedies: &[
            "Open --gossipsub-port for UDP and TCP, and the discovery port for UDP.",
            "Check --bootnodes and the network the node runs.",
            "Check the clock (see W-CLOCK-001).",
        ],
        source_locations: &["crates/net/p2p/src/lib.rs", "bin/ethlambda/src/vitals.rs"],
        invariants: &["p2p.peers: at least one peer is connected."],
        read_only_probes: &[
            "GET /eth/v1/node/peer_count",
            "GET /eth/v1/node/identity",
            "GET /lean/v0/node/identity",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: Some("start a node with no bootnodes and discovery off"),
    },
    DiagnosticCode {
        code: "W-GOSSIP-001",
        level: "WARN",
        subsystem: "gossip",
        modes: NODES,
        title: "Gossip messages rejected",
        meaning: "Gossip validation rejected messages (a bad signature, a wrong subnet, a slot \
                  out of range) and penalized the peers that sent them. A steady stream means \
                  a peer, or this node, is out of step with the network.",
        impact: "Rejected messages are dropped and their senders lose score; peers that keep \
                 sending them are disconnected.",
        causes: &[
            "Peers on another fork or network.",
            "A skewed local clock, so valid messages look early or late.",
            "This node is behind and judges messages against an old state.",
        ],
        remedies: &[
            "Check the clock (see W-CLOCK-001).",
            "Check that the node is synced (see W-SYNC-001).",
            "Compare the fork digest with other nodes of the network.",
        ],
        source_locations: &[
            "crates/net/p2p/src/beacon/verdict.rs",
            "crates/blockchain/src/lib.rs",
            "bin/ethlambda/src/vitals.rs",
        ],
        invariants: &["gossip.valid: messages from connected peers pass gossip validation."],
        read_only_probes: &[
            "GET /eth/v1/node/peers",
            "GET /eth/v1/node/syncing",
            "GET /lean/v0/node/syncing",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-DA-001",
        level: "WARN",
        subsystem: "da",
        modes: BEACON,
        title: "Block waiting for data availability",
        meaning: "A block, or a gloas payload envelope, cannot be imported until the data \
                  column sidecars it samples are stored and verified, and they did not arrive \
                  in time or failed their KZG checks.",
        impact: "The block's import is delayed, or never happens, and the head lags.",
        causes: &[
            "Too few connected peers custody the columns this node samples.",
            "A slow or congested network.",
            "The execution client cannot serve the blobs (engine_getBlobs).",
            "Peers sent invalid sidecars.",
        ],
        remedies: &[
            "Check the peer count and raise --discovery.target-peers.",
            "Check the execution client's blob pool.",
            "Run as a supernode (--supernode) to custody every column and reconstruct.",
        ],
        source_locations: &[
            "crates/net/p2p/src/req_resp/handlers.rs",
            "crates/blockchain/src/beacon_reconstruction.rs",
        ],
        invariants: &[
            "da.available: every imported block's sampled columns are stored and verified.",
        ],
        read_only_probes: &[
            "GET /eth/v1/debug/beacon/data_column_sidecars/head",
            "GET /eth/v1/node/peers",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-SYNC-001",
        level: "WARN",
        subsystem: "sync",
        modes: NODES,
        title: "Sync stalled",
        meaning: "The node is syncing, but its head has not moved for a while.",
        impact: "Validator duties stay suspended while the node syncs, and the API serves an \
                 old head.",
        causes: &[
            "No connected peer serves the range the node needs.",
            "Peers follow another branch.",
            "The execution client holds imports back (see W-EL-001, W-EL-002).",
            "The host's disk or CPU cannot keep up.",
        ],
        remedies: &[
            "Check the peer count (see W-P2P-001).",
            "Check the execution client.",
            "Check the host's disk and CPU load.",
        ],
        source_locations: &[
            "crates/blockchain/src/sync_status.rs",
            "crates/net/p2p/src/req_resp/handlers.rs",
        ],
        invariants: &["sync.progress: while syncing, the head advances at least once a minute."],
        read_only_probes: &[
            "GET /eth/v1/node/syncing",
            "GET /lean/v0/node/syncing",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-CHK-001",
        level: "WARN",
        subsystem: "sync",
        modes: NODES,
        title: "Checkpoint sync provider failed",
        meaning: "One --checkpoint-sync-url did not serve a usable finalized state or block \
                  (unreachable, too slow, another network, or a body that does not decode), \
                  so the node turned to the next one.",
        impact: "Startup takes longer; if every provider fails, the node cannot start \
                 (E-CHK-001).",
        causes: &[
            "The provider is down or rate-limits the node.",
            "The URL is wrong.",
            "The provider serves another network.",
        ],
        remedies: &[
            "Check the URL by hand (see the probes).",
            "Give several providers, so one failure is not fatal.",
        ],
        source_locations: &["bin/ethlambda/src/checkpoint_sync.rs"],
        invariants: &[
            "checkpoint.provider: every configured provider serves this network's finalized state.",
        ],
        read_only_probes: &[
            "curl -s <checkpoint_sync_url>/eth/v1/beacon/genesis",
            "curl -s <checkpoint_sync_url>/eth/v1/node/syncing",
        ],
        repro_hint: Some(
            "start on a fresh --data-dir with --checkpoint-sync-url http://127.0.0.1:1 ahead of a working provider",
        ),
    },
    DiagnosticCode {
        code: "E-CHK-001",
        level: "ERROR",
        subsystem: "sync",
        modes: NODES,
        title: "Checkpoint sync failed",
        meaning: "No provider served an anchor the node accepts: every URL failed, or the \
                  state does not match the network's genesis or a fork the node follows.",
        impact: "The node cannot start on a fresh data directory.",
        causes: &[
            "Every provider is unreachable.",
            "The providers serve another network than --network.",
            "The anchor is at a fork this build cannot follow.",
        ],
        remedies: &[
            "Check the URLs and --network.",
            "Use another provider.",
            "Upgrade ethlambda if the anchor's fork is newer than this build.",
        ],
        source_locations: &[
            "bin/ethlambda/src/checkpoint_sync.rs",
            "bin/ethlambda/src/main.rs",
        ],
        invariants: &[
            "checkpoint.anchor: the anchor state's genesis validators root and fork match the network.",
        ],
        read_only_probes: &[
            "curl -s <checkpoint_sync_url>/eth/v1/beacon/genesis",
            "curl -s <checkpoint_sync_url>/eth/v1/config/fork_schedule",
        ],
        repro_hint: Some(
            "start `ethlambda beacon --network hoodi` on a fresh --data-dir with a mainnet --checkpoint-sync-url",
        ),
    },
    DiagnosticCode {
        code: "W-FORK-001",
        level: "WARN",
        subsystem: "fork",
        modes: NODES,
        title: "Chain reorganized",
        meaning: "The head moved to a block that does not descend from the previous head; \
                  `depth` slots of the old head's branch were left behind. A depth of 1 is a \
                  late block and ordinary; 2 or more also writes a flight recorder dump.",
        impact: "Blocks and attestations on the abandoned branch lose their weight; validators \
                 that attested to it can miss rewards.",
        causes: &[
            "Late blocks, or a proposer that equivocated.",
            "A network partition.",
            "This node saw blocks late: slow imports, few peers or a skewed clock.",
        ],
        remedies: &[
            "Check import times (A-PERF-001), the peer count and the clock.",
            "Compare the head with other nodes.",
        ],
        source_locations: &["crates/blockchain/src/events.rs"],
        invariants: &["head.descends: each new head descends from the previous one."],
        read_only_probes: &[
            "GET /eth/v2/debug/beacon/heads",
            "GET /eth/v1/debug/fork_choice",
            "GET /lean/v0/fork_choice",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-FIN-001",
        level: "WARN",
        subsystem: "fork",
        modes: NODES,
        title: "Finality is not advancing",
        meaning: "The finalized checkpoint trails the wall clock by more than 4 epochs \
                  (beacon) or 64 slots (lean).",
        impact: "Nothing new is final: on the beacon chain the inactivity leak starts after 4 \
                 epochs, and every node keeps an ever longer unfinalized chain in memory.",
        causes: &[
            "Less than two thirds of the stake attests on the same chain.",
            "This node is behind or on a minority fork.",
            "Lean: no node runs with --is-aggregator, so no attestation is aggregated.",
        ],
        remedies: &[
            "Compare the finalized checkpoint with other nodes.",
            "Lean: start at least one node with --is-aggregator.",
        ],
        source_locations: &["bin/ethlambda/src/vitals.rs"],
        invariants: &[
            "finality.progress: the finalized checkpoint is at most 4 epochs (beacon) or 64 slots (lean) behind the wall clock.",
        ],
        read_only_probes: &[
            "GET /eth/v1/beacon/states/head/finality_checkpoints",
            "GET /lean/v0/checkpoints/justified",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: Some("run a lean devnet where no node has --is-aggregator"),
    },
    DiagnosticCode {
        code: "W-HEAD-001",
        level: "WARN",
        subsystem: "fork",
        modes: NODES,
        title: "Head behind the wall clock",
        meaning: "The node is not syncing, yet its head trails the wall clock by more than 4 \
                  slots (beacon) or 8 slots (lean).",
        impact: "Validators attest to an old head and the API serves stale data.",
        causes: &[
            "Several proposers in a row missed their slots.",
            "Blocks arrive late or import slowly (see A-PERF-001).",
            "Few peers (see W-P2P-001), or the execution client holds imports back.",
        ],
        remedies: &[
            "Check import times, the peer count and the execution client.",
            "Compare the head with other nodes.",
        ],
        source_locations: &["bin/ethlambda/src/vitals.rs"],
        invariants: &[
            "head.recent: while synced, the head is at most 4 slots (beacon) or 8 slots (lean) behind the wall clock.",
        ],
        read_only_probes: &[
            "GET /eth/v1/node/syncing",
            "GET /lean/v0/node/syncing",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "E-FORK-001",
        level: "ERROR",
        subsystem: "fork",
        modes: NODES,
        title: "Fork choice could not compute a head",
        meaning: "Fork choice failed to find a head; the stored head stays where it was until \
                  a later recompute succeeds.",
        impact: "The head freezes and the node falls behind the network.",
        causes: &[
            "An inconsistent store, for example after an unclean shutdown.",
            "A bug in fork choice.",
        ],
        remedies: &[
            "Keep the flight recorder dump in <log.dir>/incidents/ and report it.",
            "Restart on a fresh --data-dir with checkpoint sync.",
        ],
        source_locations: &["crates/blockchain/src/lib.rs"],
        invariants: &["forkchoice.head: every head recompute finds a head."],
        read_only_probes: &[
            "GET /eth/v1/debug/fork_choice",
            "GET /lean/v0/fork_choice",
            "ls <log.dir>/incidents",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-VAL-001",
        level: "WARN",
        subsystem: "val",
        modes: VALIDATOR,
        title: "Validator duty missed",
        meaning: "A local validator's duty ran past its deadline and was abandoned; `duty` \
                  says which (`proposal` or `attestation`). A duty that failed outright is \
                  logged at ERROR instead, naming the same `duty`. Every missed proposal, \
                  either way and on lean too, writes a flight recorder dump.",
        impact: "Lost rewards; a missed proposal loses the block's reward and its fees.",
        causes: &[
            "No usable beacon node (see W-VAL-002).",
            "A slow or failing signer (see E-SIGN-001, A-PERF-001 remote_signer).",
            "The execution client could not build a payload (see W-EL-001).",
            "Slashing protection refused the signature (see W-GUARD-001).",
        ],
        remedies: &[
            "Check the beacon nodes' sync and health.",
            "Check the signer and the execution client.",
        ],
        source_locations: &["crates/validator/src/lib.rs"],
        invariants: &[
            "duty.done: every scheduled duty is signed and accepted before its deadline.",
        ],
        read_only_probes: &[
            "GET /health (validator metrics port)",
            "GET /metrics (validator metrics port)",
            "curl -s <beacon_node>/eth/v1/node/syncing",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-VAL-002",
        level: "WARN",
        subsystem: "val",
        modes: VALIDATOR,
        title: "No usable beacon node",
        meaning: "Every beacon node the client uses is syncing, optimistic, offline or on \
                  another chain, so duties that need one are skipped.",
        impact: "Every duty is missed while it lasts.",
        causes: &[
            "The beacon nodes are syncing.",
            "The beacon nodes are unreachable.",
            "The beacon nodes follow another network than the client expects.",
        ],
        remedies: &[
            "Check --beacon-nodes and each node's sync.",
            "Add a fallback beacon node.",
        ],
        source_locations: &[
            "crates/validator/src/beacon_node/fallback.rs",
            "crates/validator/src/beacon_node/health.rs",
            "bin/ethlambda/src/vitals.rs",
        ],
        invariants: &[
            "beacon_node.usable: at least one beacon node is reachable, synced and on the client's chain.",
        ],
        read_only_probes: &[
            "curl -s <beacon_node>/eth/v1/node/syncing",
            "curl -s <beacon_node>/eth/v1/node/health",
            "GET /health (validator metrics port)",
        ],
        repro_hint: Some("start `ethlambda validator --beacon-nodes http://127.0.0.1:1`"),
    },
    DiagnosticCode {
        code: "W-GUARD-001",
        level: "WARN",
        subsystem: "sign",
        modes: VALIDATOR,
        title: "Slashing protection refused to sign",
        meaning: "The local EIP-3076 slashing-protection record, or a remote signer's own \
                  protection (HTTP 412), refused a block or attestation that would conflict \
                  with one this key already signed. The protection is working: nothing \
                  slashable was signed. Each refusal writes a flight recorder dump.",
        impact: "That duty is skipped for that key.",
        causes: &[
            "The same key signs in another client or another ethlambda instance.",
            "An older slashing-protection record was restored.",
            "The clock jumped back.",
        ],
        remedies: &[
            "Make sure each key signs in exactly one client.",
            "Move a key only together with its slashing-protection history.",
            "Check the clock (see W-CLOCK-001).",
        ],
        source_locations: &[
            "crates/validator/src/attestation.rs",
            "crates/validator/src/proposal.rs",
            "crates/validator/src/keys/web3signer.rs",
        ],
        invariants: &["guard.no_conflict: no two messages a key signs conflict."],
        read_only_probes: &[
            "GET /eth/v1/keystores (keymanager API)",
            "GET /eth/v1/remotekeys (keymanager API)",
            "GET /metrics (validator metrics port)",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "E-GUARD-001",
        level: "ERROR",
        subsystem: "sign",
        modes: VALIDATOR,
        title: "Doppelganger detected",
        meaning: "Doppelganger protection (--enable-doppelganger-protection) saw a local key \
                  live on chain before this client signed anything for it: another instance \
                  runs the same key. The client stops.",
        impact: "The client exits, which is what keeps the key from being slashed.",
        causes: &[
            "The same key runs in another client.",
            "The key was moved here while the old client still runs.",
        ],
        remedies: &[
            "Find and stop the other instance before starting this one again.",
            "After moving a key, wait at least two epochs before starting it here.",
        ],
        source_locations: &["crates/validator/src/doppelganger.rs"],
        invariants: &["guard.unique: each key runs in exactly one validator client."],
        read_only_probes: &[
            "curl -s <beacon_node>/eth/v1/beacon/states/head/validators/<pubkey>",
            "GET /eth/v1/keystores (keymanager API)",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "E-SIGN-001",
        level: "ERROR",
        subsystem: "sign",
        modes: DUTIES,
        title: "Signing failed",
        meaning: "A signature could not be produced: the remote signer answered an error, or \
                  a signature that does not verify against the key, or a local key could not \
                  sign.",
        impact: "The duty that needed the signature is missed.",
        causes: &[
            "The remote signer is down, misconfigured, or does not hold the key.",
            "A key file is unreadable.",
            "Lean: the XMSS key cannot sign at this slot.",
        ],
        remedies: &[
            "Check --web3signer-url and the keys the signer holds.",
            "Check the key files and their permissions.",
            "Lean: generate keys that cover the slot range (`ethlambda keygen`).",
        ],
        source_locations: &[
            "crates/validator/src/attestation.rs",
            "crates/validator/src/aggregation.rs",
            "crates/validator/src/keys/web3signer.rs",
            "crates/blockchain/src/lib.rs",
        ],
        invariants: &["sign.ok: every signature the client produces verifies against its key."],
        read_only_probes: &[
            "curl -s <web3signer_url>/upcheck",
            "curl -s <web3signer_url>/api/v1/eth2/publicKeys",
            "GET /eth/v1/remotekeys (keymanager API)",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "E-STORE-001",
        level: "ERROR",
        subsystem: "store",
        modes: NODES,
        title: "Database write failed",
        meaning: "A write to the data directory's database failed.",
        impact: "Data may be lost and the store may be left inconsistent; the node may stop.",
        causes: &[
            "The disk is full (see W-DISK-001).",
            "Permissions on --data-dir changed.",
            "Filesystem errors or a failing disk.",
        ],
        remedies: &[
            "Free space on the volume.",
            "Check the data directory's permissions and the kernel log.",
            "If the store is damaged, restart on a fresh --data-dir with checkpoint sync.",
        ],
        source_locations: &[
            "crates/storage/src/beacon_api_index.rs",
            "crates/storage/src/execution_optimistic.rs",
            "crates/blockchain/src/lib.rs",
        ],
        invariants: &["store.commit: every database write commits."],
        read_only_probes: &[
            "df -h <data_dir>",
            "ls -ld <data_dir>",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-DISK-001",
        level: "WARN",
        subsystem: "store",
        modes: EVERY_MODE,
        title: "Low disk space",
        meaning: "The data directory's volume is running low: less than 25 GiB free, 95% or \
                  more in use, or, once 80% is used, less than 7 days of room at the current \
                  growth. The incident is updated when the volume becomes critically low (less \
                  than 5 GiB free, or 98% in use).",
        impact: "When the volume fills, database writes fail (E-STORE-001).",
        causes: &[
            "The chain's data grows.",
            "Log files or other data share the volume.",
        ],
        remedies: &[
            "Free space, or move --data-dir to a larger volume.",
            "Keep fewer log files (--log.file-max-files).",
        ],
        source_locations: &["tooling/logging/src/disk.rs", "bin/ethlambda/src/vitals.rs"],
        invariants: &[
            "disk.room: the data directory's volume has at least 25 GiB free and is less than 95% used.",
        ],
        read_only_probes: &[
            "df -h <data_dir>",
            "du -sh <data_dir>",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "W-CLOCK-001",
        level: "WARN",
        subsystem: "node",
        modes: VALIDATOR,
        title: "Local clock skewed",
        meaning: "The local clock differs from the beacon node's by more than 2 seconds, or \
                  jumped.",
        impact: "Duties run at the wrong time, and gossip from this host can fall outside the \
                 clock disparity peers accept.",
        causes: &[
            "Time synchronization (NTP) is off.",
            "A virtual machine's clock drifts.",
        ],
        remedies: &["Enable and check NTP (chrony, systemd-timesyncd)."],
        source_locations: &["crates/validator/src/clock_check.rs"],
        invariants: &["clock.sync: the local clock is within 2 seconds of the beacon node's."],
        read_only_probes: &["timedatectl status", "chronyc tracking", "date -u"],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "A-PERF-001",
        level: "WARN",
        subsystem: "perf",
        modes: EVERY_MODE,
        title: "Latency drifted above its baseline",
        meaning: "For three minutes in a row, the 95th percentile of one latency (the incident \
                  scope: beacon_import, lean_import, engine_new_payload, attestation_publish \
                  or remote_signer) was at least 2.5 times its learned baseline and at least \
                  100 ms. Each minute is its own window, so one slow block never opens it.",
        impact: "Imports, verdicts or signatures take longer than this host normally needs, \
                 which costs attestation timeliness and can make proposals late.",
        causes: &[
            "CPU, disk or memory pressure on the host.",
            "A slow execution client or remote signer.",
            "Heavier blocks than usual.",
        ],
        remedies: &[
            "Check the host's load and the component named by the scope.",
            "Read perf in node_state.json for the minute's percentiles.",
        ],
        source_locations: &[
            "tooling/logging/src/anomaly.rs",
            "bin/ethlambda/src/vitals.rs",
        ],
        invariants: &[
            "latency.baseline: each scope's minute p95 stays below 2.5x its baseline or 100 ms.",
        ],
        read_only_probes: &["cat <log.dir>/node_state.json", "GET /metrics", "uptime"],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "A-MEM-001",
        level: "WARN",
        subsystem: "node",
        modes: EVERY_MODE,
        title: "Sustained resident memory growth detected",
        meaning: "Over at least 30 minutes, resident memory grew by more than 256 MiB along a \
                  steady line (more than 50 MiB/h, R² at least 0.7), not in one step.",
        impact: "If it continues, the process runs out of memory and is killed.",
        causes: &[
            "A memory leak.",
            "A cache or queue that grows without bound.",
        ],
        remedies: &[
            "Watch resources.rss_bytes in node_state.json.",
            "Take a heap profile from the metrics port (/debug/jemalloc/heap) and report it.",
        ],
        source_locations: &[
            "tooling/logging/src/anomaly.rs",
            "bin/ethlambda/src/vitals.rs",
        ],
        invariants: &["memory.flat: resident memory has no sustained upward trend."],
        read_only_probes: &[
            "cat <log.dir>/node_state.json",
            "ps -o rss= -p <pid>",
            "GET /metrics",
        ],
        repro_hint: None,
    },
    DiagnosticCode {
        code: "A-SYNC-001",
        level: "WARN",
        subsystem: "sync",
        modes: NODES,
        title: "Sync throughput collapsed while peers remain available",
        meaning: "While syncing with enough peers (5 on beacon, 1 on lean), the head moved at \
                  less than a fifth of this sync phase's learned rate for three readings in a \
                  row.",
        impact: "Sync takes far longer than it should.",
        causes: &[
            "Disk or CPU saturation.",
            "Peers that serve ranges slowly.",
            "The execution client slows imports down.",
        ],
        remedies: &[
            "Check the host's disk throughput and CPU load.",
            "Check sync in node_state.json for the rate and target.",
        ],
        source_locations: &[
            "tooling/logging/src/anomaly.rs",
            "bin/ethlambda/src/vitals.rs",
        ],
        invariants: &[
            "sync.rate: while syncing with peers, the head moves at least a fifth as fast as the phase's baseline.",
        ],
        read_only_probes: &[
            "GET /eth/v1/node/syncing",
            "GET /lean/v0/node/syncing",
            "cat <log.dir>/node_state.json",
        ],
        repro_hint: None,
    },
];

/// Every known code, in catalog order.
pub fn all_codes() -> &'static [DiagnosticCode] {
    CODES
}

/// Looks a code up, ignoring case and surrounding whitespace.
pub fn lookup_code(code: &str) -> Option<&'static DiagnosticCode> {
    let code = code.trim();
    CODES
        .iter()
        .find(|entry| entry.code.eq_ignore_ascii_case(code))
}

fn level_style(level: &str) -> &'static str {
    if level == "ERROR" {
        ERROR_STYLE
    } else {
        WARN_STYLE
    }
}

struct Painter {
    color: bool,
}

impl Painter {
    fn paint(&self, out: &mut String, style: &str, text: &str) {
        if self.color {
            out.push_str(style);
            out.push_str(text);
            out.push_str(RESET);
        } else {
            out.push_str(text);
        }
    }
}

/// Full explanation of `code`, or `None` if the code is unknown.
pub fn render_explanation(code: &str, use_color: bool, ascii: bool) -> Option<String> {
    let entry = lookup_code(code)?;
    let glyphs = Glyphs::for_mode(ascii);
    let painter = Painter { color: use_color };
    let mut out = String::new();

    painter.paint(&mut out, level_style(entry.level), entry.code);
    out.push_str("  ");
    painter.paint(&mut out, level_style(entry.level), entry.level);
    out.push_str("  ");
    painter.paint(&mut out, CHROME_STYLE, entry.subsystem);
    out.push('\n');
    painter.paint(&mut out, BOLD, entry.title);
    out.push_str("\n\n");

    painter.paint(&mut out, BOLD, "What it means");
    let _ = write!(out, "\n  {}\n\n", entry.meaning);
    painter.paint(&mut out, BOLD, "Impact");
    let _ = write!(out, "\n  {}\n\n", entry.impact);

    painter.paint(&mut out, BOLD, "Likely causes");
    out.push('\n');
    for cause in entry.causes {
        out.push_str("  ");
        painter.paint(&mut out, CHROME_STYLE, glyphs.bullet);
        let _ = writeln!(out, " {cause}");
    }
    out.push('\n');

    painter.paint(&mut out, BOLD, "What to do");
    out.push('\n');
    for (index, remedy) in entry.remedies.iter().enumerate() {
        out.push_str("  ");
        painter.paint(&mut out, HINT_STYLE, &format!("{}.", index + 1));
        let _ = writeln!(out, " {remedy}");
    }
    Some(out)
}

/// The entry of `code` as pretty JSON, or `None` if the code is unknown.
pub fn render_explanation_json(code: &str) -> Option<String> {
    lookup_code(code).map(to_pretty_json)
}

/// Every entry, in catalog order, as a pretty JSON array.
pub fn render_code_list_json() -> String {
    to_pretty_json(CODES)
}

fn to_pretty_json<T: Serialize + ?Sized>(value: &T) -> String {
    // Static strings, slices and options: serializing them cannot fail.
    serde_json::to_string_pretty(value).unwrap_or_default()
}

/// Width of the code column of [`render_code_list`]: the longest code.
const CODE_COLUMN: usize = 12;

/// One line per code: code, level, subsystem, title.
pub fn render_code_list(use_color: bool, ascii: bool) -> String {
    let painter = Painter { color: use_color };
    let separator = Glyphs::for_mode(ascii).separator;
    let mut out = String::new();
    for entry in CODES {
        painter.paint(
            &mut out,
            level_style(entry.level),
            &format!("{:<CODE_COLUMN$}", entry.code),
        );
        out.push(' ');
        painter.paint(
            &mut out,
            level_style(entry.level),
            &format!("{:<5}", entry.level),
        );
        out.push(' ');
        painter.paint(&mut out, CHROME_STYLE, &format!("{:<6}", entry.subsystem));
        out.push(' ');
        painter.paint(&mut out, CHROME_STYLE, separator);
        let _ = writeln!(out, " {}", entry.title);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    const EXPECTED: [&str; 24] = [
        "W-EL-001",
        "W-EL-002",
        "E-EL-001",
        "W-P2P-001",
        "W-GOSSIP-001",
        "W-DA-001",
        "W-SYNC-001",
        "W-CHK-001",
        "E-CHK-001",
        "W-FORK-001",
        "W-FIN-001",
        "W-HEAD-001",
        "E-FORK-001",
        "W-VAL-001",
        "W-VAL-002",
        "W-GUARD-001",
        "E-GUARD-001",
        "E-SIGN-001",
        "E-STORE-001",
        "W-DISK-001",
        "W-CLOCK-001",
        "A-PERF-001",
        "A-MEM-001",
        "A-SYNC-001",
    ];

    #[test]
    fn the_catalog_holds_exactly_the_consensus_codes() {
        assert_eq!(all_codes().len(), EXPECTED.len());
        let codes: HashSet<&str> = all_codes().iter().map(|entry| entry.code).collect();
        assert_eq!(codes.len(), EXPECTED.len(), "codes are unique");
        for code in EXPECTED {
            assert!(codes.contains(code), "{code} missing");
        }
    }

    #[test]
    fn every_entry_is_complete_and_its_level_matches_its_prefix() {
        for entry in all_codes() {
            let expected_level = match entry.code.split_once('-').map(|(prefix, _)| prefix) {
                Some("E") => "ERROR",
                Some("W" | "A") => "WARN",
                other => panic!("{}: unknown severity prefix {other:?}", entry.code),
            };
            assert_eq!(entry.level, expected_level, "{}", entry.code);
            assert!(
                crate::subsystem::Subsystem::from_name(entry.subsystem).is_some(),
                "{}: {} is not a badge",
                entry.code,
                entry.subsystem
            );
            assert!(
                !entry.title.is_empty() && !entry.meaning.is_empty() && !entry.impact.is_empty(),
                "{}",
                entry.code
            );
            assert!(
                !entry.causes.is_empty() && !entry.remedies.is_empty(),
                "{}",
                entry.code
            );
            assert!(!entry.modes.is_empty(), "{}", entry.code);
            for mode in entry.modes {
                assert!(
                    ["beacon", "lean", "validator"].contains(mode),
                    "{}: unknown mode {mode}",
                    entry.code
                );
            }
        }
    }

    #[test]
    fn modes_say_which_command_reports_each_code() {
        let modes = |code| lookup_code(code).expect("known code").modes;
        for code in ["W-EL-001", "W-EL-002", "E-EL-001", "W-DA-001"] {
            assert_eq!(modes(code), ["beacon"], "{code}");
        }
        for code in ["W-VAL-002", "W-GUARD-001", "E-GUARD-001", "W-CLOCK-001"] {
            assert_eq!(modes(code), ["validator"], "{code}");
        }
        for code in [
            "W-P2P-001",
            "W-FORK-001",
            "W-FIN-001",
            "W-SYNC-001",
            "E-STORE-001",
        ] {
            assert_eq!(modes(code), ["beacon", "lean"], "{code}");
        }
        assert_eq!(modes("W-VAL-001"), ["validator"]);
        assert_eq!(modes("E-SIGN-001"), ["validator", "lean"]);
        for code in ["W-DISK-001", "A-PERF-001", "A-MEM-001"] {
            assert_eq!(modes(code), ["beacon", "lean", "validator"], "{code}");
        }
    }

    #[test]
    fn anomaly_codes_are_warnings_under_their_subsystems() {
        for (code, subsystem) in [
            ("A-PERF-001", "perf"),
            ("A-MEM-001", "node"),
            ("A-SYNC-001", "sync"),
        ] {
            let entry = lookup_code(code).expect("known code");
            assert_eq!(entry.level, "WARN", "{code}");
            assert_eq!(entry.subsystem, subsystem, "{code}");
            assert!(entry.repro_hint.is_none(), "{code}");
            assert!(
                entry
                    .source_locations
                    .contains(&"tooling/logging/src/anomaly.rs"),
                "{code}"
            );
        }
        // Every latency scope the detector reports is named in A-PERF-001.
        let perf = lookup_code("A-PERF-001").expect("known code");
        for scope in crate::anomaly::LatencyScope::ALL {
            assert!(perf.meaning.contains(scope.as_str()), "{}", scope.as_str());
        }
    }

    #[test]
    fn lookup_ignores_case_and_whitespace() {
        assert_eq!(lookup_code("w-el-001").map(|e| e.code), Some("W-EL-001"));
        assert_eq!(
            lookup_code("  E-STORE-001 ").map(|e| e.code),
            Some("E-STORE-001")
        );
        assert!(lookup_code("W-EL-999").is_none());
        assert!(
            lookup_code("W-ENG-001").is_none(),
            "an execution-client code"
        );
        assert!(lookup_code("").is_none());
    }

    #[test]
    fn explanations_render_with_and_without_color() {
        let plain = render_explanation("w-p2p-001", false, true).expect("known code");
        assert!(
            plain.starts_with("W-P2P-001  WARN  p2p\nNo peers\n"),
            "{plain}"
        );
        assert!(plain.contains("Likely causes\n  - "));
        assert!(plain.contains("What to do\n  1. "));
        assert!(!plain.contains('\x1b'));

        let colored = render_explanation("E-STORE-001", true, false).expect("known code");
        assert!(colored.contains("\x1b[1;31mE-STORE-001\x1b[0m"));
        assert!(colored.contains("•"));

        assert!(render_explanation("nope", false, false).is_none());
    }

    #[test]
    fn every_entry_is_machine_actionable() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for entry in all_codes() {
            assert!(!entry.source_locations.is_empty(), "{}", entry.code);
            for path in entry.source_locations {
                assert!(
                    repo_root.join(path).is_file(),
                    "{}: {path} does not exist",
                    entry.code
                );
            }
            assert!(!entry.invariants.is_empty(), "{}", entry.code);
            for invariant in entry.invariants {
                let (name, _) = invariant
                    .split_once(": ")
                    .unwrap_or_else(|| panic!("{}: unnamed invariant {invariant}", entry.code));
                assert!(
                    name.contains('.') && !name.contains(' '),
                    "{}: {name}",
                    entry.code
                );
            }
            assert!(!entry.read_only_probes.is_empty(), "{}", entry.code);
            for probe in entry.read_only_probes {
                assert_read_only(entry.code, probe);
            }
        }
    }

    /// Each code is emitted where its entry says: at least one of its source
    /// locations names it, as a `code` field or a constant.
    #[test]
    fn every_code_is_named_in_one_of_its_source_locations() {
        let repo_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        for entry in all_codes() {
            let named = entry.source_locations.iter().any(|path| {
                std::fs::read_to_string(repo_root.join(path))
                    .is_ok_and(|source| source.contains(&format!("\"{}\"", entry.code)))
            });
            assert!(
                named,
                "{}: none of {:?} names it",
                entry.code, entry.source_locations
            );
        }
    }

    /// A probe changes nothing: an HTTP GET against the node, a `curl` that
    /// only fetches, or a shell command that only reads.
    fn assert_read_only(code: &str, probe: &str) {
        const READERS: [&str; 11] = [
            "GET /",
            "curl -s ",
            "cat ",
            "ls ",
            "df ",
            "du ",
            "ps ",
            "date ",
            "uptime",
            "timedatectl status",
            "chronyc tracking",
        ];
        assert!(
            READERS.iter().any(|reader| probe.starts_with(reader)),
            "{code}: {probe} is not a known read-only probe"
        );
        // Placeholders (`<log.dir>`) are filled in by the reader, so their
        // brackets are not redirections.
        let mut bare = String::new();
        let mut rest = probe;
        while let Some(open) = rest.find('<') {
            bare.push_str(&rest[..open]);
            let close = rest[open..]
                .find('>')
                .unwrap_or_else(|| panic!("{code}: {probe} has an unclosed placeholder"));
            bare.push_str("PLACEHOLDER");
            rest = &rest[open + close + 1..];
        }
        bare.push_str(rest);
        let probe = bare.as_str();
        for mutating in [
            "POST",
            "PUT",
            "DELETE",
            "PATCH",
            "rm ",
            "mv ",
            "kill",
            "systemctl",
            "sudo",
            ">",
            "|",
            ";",
            "&&",
            "`",
            "$(",
            "admin",
            "slashing-protection",
            "voluntary-exit",
            "keygen",
        ] {
            assert!(
                !probe.contains(mutating),
                "{code}: {probe} contains {mutating:?}"
            );
        }
        // A curl that only fetches: short flags limited to silencing,
        // following and showing, and no long option at all.
        if probe.starts_with("curl") {
            for token in probe.split_whitespace().skip(1) {
                assert!(!token.starts_with("--"), "{code}: {probe} uses {token}");
                if let Some(flags) = token.strip_prefix('-') {
                    assert!(
                        !flags.is_empty() && flags.chars().all(|flag| "sSfLiv".contains(flag)),
                        "{code}: {probe} uses {token}"
                    );
                }
            }
        }
    }

    #[test]
    fn the_read_only_check_refuses_writes() {
        for probe in [
            "curl -s -X POST <beacon_node>/eth/v1/beacon/pool/voluntary_exits",
            "curl -s -d '{}' <url>",
            "rm -rf <data_dir>",
            "cat <log.dir>/node_state.json > /tmp/x",
            "curl -s -o /tmp/state <url>",
            "curl -s --data x <url>",
            "curl -sX POST <url>",
            "POST /lean/v0/admin/aggregator",
            "ethlambda slashing-protection export",
        ] {
            let refused = std::panic::catch_unwind(|| assert_read_only("TEST", probe));
            assert!(refused.is_err(), "{probe} was accepted");
        }
    }

    #[test]
    fn explanations_render_as_json() {
        let json = render_explanation_json(" w-el-001 ").expect("known code");
        assert!(json.contains('\n'), "pretty: {json}");
        let value: serde_json::Value = serde_json::from_str(&json).expect("valid JSON");
        assert_eq!(value["code"], "W-EL-001");
        assert_eq!(value["level"], "WARN");
        assert_eq!(value["subsystem"], "engine");
        assert_eq!(value["modes"], serde_json::json!(["beacon"]));
        for key in [
            "title",
            "meaning",
            "impact",
            "causes",
            "remedies",
            "source_locations",
            "invariants",
            "read_only_probes",
            "repro_hint",
        ] {
            assert!(value.get(key).is_some(), "{key} missing");
        }
        assert_eq!(
            render_explanation_json("W-FORK-001").map(|json| serde_json::from_str::<
                serde_json::Value,
            >(&json)
            .unwrap()["repro_hint"]
                .clone()),
            Some(serde_json::Value::Null)
        );
        assert!(render_explanation_json("W-NOPE-001").is_none());

        let list: serde_json::Value =
            serde_json::from_str(&render_code_list_json()).expect("valid JSON");
        let entries = list.as_array().expect("an array");
        assert_eq!(entries.len(), EXPECTED.len());
        let listed: Vec<&str> = entries
            .iter()
            .map(|entry| entry["code"].as_str().unwrap())
            .collect();
        assert_eq!(listed, EXPECTED);
    }

    #[test]
    fn code_list_has_one_aligned_line_per_code() {
        let list = render_code_list(false, true);
        assert_eq!(list.lines().count(), all_codes().len());
        assert!(list.lines().all(|line| line.contains(" | ")));
        assert!(!list.contains('\x1b'));
        // The longest code still leaves a space before the level.
        let widest = all_codes()
            .iter()
            .map(|entry| entry.code.len())
            .max()
            .unwrap();
        assert!(widest <= CODE_COLUMN, "{widest}");
        assert!(list.contains("W-GOSSIP-001 WARN "), "{list}");
    }
}
