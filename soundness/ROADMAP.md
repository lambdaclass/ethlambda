# Soundness roadmap

## Milestones

| Milestone | Scope | Status | Evidence |
|---|---|---|---|
| Foundation | `soundness/` workspace, invariant registry (with each invariant's chain: Beacon, Lean or Shared), drift guard, `unsafe` baseline, lockfile parity, planted-bug runner, `verify.sh` | done | `verify.sh --full` green with the 34 invariants before `FC-001`, `SYNC-002`, `STORE-003`, `EVENT-001`, `DA-004`, `FC-003`, `FC-004`, `FC-005`, `GOSSIP-002`, `DA-005`, `STORE-004`, `STORE-005`, `DA-006`, `DA-007`, `GOSSIP-003`, `GOSSIP-004`, `NET-007`, `API-012`, `NET-008`, `DA-008`, `API-011`, `PEER-008`, `GOSSIP-005`, `API-010`, `SYNC-003`, `FC-002`, `ERA-001`, `NET-006`, `SSZ-001`, `SYNC-004`, `SYNC-005`, `SYNC-006`, `VC-001`, `GOSSIP-006`, `PEER-009`, `API-013`, `SYNC-007`, `API-014`, `CFG-002`, `GOSSIP-007`, `SYNC-008`, `MET-001`, `STORE-006`, `DA-009` and `NET-009` at `197fd187` (a full run with all 79 is pending), before that with the 27 before `API-008`, `API-009`, `PEER-007`, `GOSSIP-001`, `STORE-001`, `CFG-001` and `NET-005` at `1b39b5cf`, and before that with all 26 at `cbd4ce53`, with all 25 at `8b71cb90`, with all 24 at `0d0af9cc`, with all 23 at `1a38037a` and with part of them at `903bf770`, `9e5ee06c`, `0c2fc8a6` and `a4b68e21`; see `CHANGELOG.md` |
| S0 — Bounded network processing and Beacon API resource use | `NET-001`, `NET-002`, `NET-003`, `CPU-001`, `STATE-001`, `SYNC-001`, `DA-001`, `DA-002`, `API-001`, `API-002`, `API-003`, `API-004`, `API-005`, `LC-003`, `NET-008`, `DA-008`, `API-011` | enforced | 79 registered tests pass by exact name, 57 of 57 planted patches killed, at `1b39b5cf`; `NET-008`, `DA-008`, `API-011`: 27 registered tests pass by exact name, 24 of 24 planted patches killed, full verification pending; see `CHANGELOG.md` |
| S1 — Peer lifecycle, connection admission and custody fairness | `PEER-001`, `PEER-002`, `PEER-003`, `PEER-004`, `PEER-005`, `PEER-006`, `PEER-007`, `DA-003`, `DA-004`, `PEER-008` | enforced | `PEER-001` to `PEER-007`, `DA-003`: 126 registered tests pass by exact name, 90 of 90 planted patches killed, at `197fd187`; one patch each for `PEER-002` and `DA-003` added since that run; `DA-004`: 32 registered tests pass by exact name, 26 of 26 planted patches killed; `PEER-008`: 5 registered tests pass by exact name, 5 of 5 planted patches killed; full verification of both pending; see `CHANGELOG.md` |
| S2 — Light client and rewards correctness, consensus, storage and upstream discovery hardening | `LC-001`, `LC-002`, `REW-001`, `API-006`, `API-007`, `NET-004`, `API-008`, `API-009`, `GOSSIP-001`, `STORE-001`, `CFG-001`, `NET-005`, `FC-001`, `SYNC-002`, `STORE-003`, `EVENT-001`, `FC-002`, `ERA-001`, `NET-006`, `FC-003`, `FC-004`, `FC-005`, `GOSSIP-002`, `DA-005`, `STORE-004`, `STORE-005`, `DA-006`, `DA-007`, `GOSSIP-003`, `GOSSIP-004`, `NET-007`, `API-012`, `GOSSIP-005`, `API-010`, `SYNC-003`, `SSZ-001`, `SYNC-004`, `SYNC-005`, `SYNC-006`, `VC-001`, `GOSSIP-006`, `PEER-009`, `API-013`, `SYNC-007`, `API-014`, `CFG-002`, `GOSSIP-007`, `SYNC-008`, `MET-001`, `STORE-006`, `DA-009`, `NET-009`; discv5 `PONG` and ENR handling in the pinned ethrex discovery (upstream), the remaining req/resp and gossip bounds, lean consensus invariants as first-class registry entries | in progress: `LC-001`, `LC-002`, `REW-001`, `API-006`, `API-007`, `NET-004`, `API-008`, `API-009`, `GOSSIP-001`, `STORE-001`, `CFG-001`, `NET-005`, `FC-001`, `SYNC-002`, `STORE-003`, `EVENT-001`, `FC-002`, `ERA-001`, `NET-006`, `FC-003`, `FC-004`, `FC-005`, `GOSSIP-002`, `DA-005`, `STORE-004`, `STORE-005`, `DA-006`, `DA-007`, `GOSSIP-003`, `GOSSIP-004`, `NET-007`, `API-012`, `GOSSIP-005`, `API-010`, `SYNC-003`, `SSZ-001`, `SYNC-004`, `SYNC-005`, `SYNC-006`, `VC-001`, `GOSSIP-006`, `PEER-009`, `API-013`, `SYNC-007`, `API-014`, `CFG-002`, `GOSSIP-007`, `SYNC-008`, `MET-001`, `STORE-006`, `DA-009`, `NET-009` enforced, the rest planned | `LC-001` to `NET-005` in the list: 133 registered tests pass by exact name, 130 of 130 planted patches killed, at `197fd187`; `FC-001`: 27 registered tests pass by exact name, and each of its 15 planted patches, applied by hand, fails its expected test; `SYNC-002`: 54 registered tests pass by exact name, 21 of 21 planted patches killed; `STORE-003`: 4 registered tests pass by exact name, 3 of 3 planted patches killed; `EVENT-001`: 7 registered tests pass by exact name, 4 of 4 planted patches killed; `FC-002`: 5 registered tests pass by exact name, and each of its 4 planted patches, applied by hand, fails its expected test; `ERA-001`: 7 registered tests pass by exact name, and each of its 6 planted patches, applied by hand, fails its expected test; `NET-006`: 3 registered tests pass by exact name, and each of its 3 planted patches, applied by hand, fails its expected test; `FC-003`, `FC-004`, `FC-005`, `GOSSIP-002`, `DA-005`, `STORE-004`, `STORE-005`: 45 registered tests pass by exact name, 34 of 34 planted patches killed; `DA-006`, `DA-007`, `GOSSIP-003`, `GOSSIP-004`, `NET-007`, `API-012`: 19 registered tests pass by exact name, 24 of 24 planted patches killed; `GOSSIP-005`, `API-010`, `SYNC-003`: 7 registered tests pass by exact name, 8 of 8 planted patches killed; `SSZ-001`: 15 registered tests and 7 planted patches; `SYNC-004`: 30 registered tests pass by exact name, 32 of 32 planted patches killed; `SYNC-005`: 3 registered tests and 2 planted patches; `SYNC-006`: 3 registered tests and 4 planted patches; `VC-001`: 2 registered tests and 2 planted patches; `GOSSIP-006`: 6 registered tests and 5 planted patches; `PEER-009`: 7 registered tests pass by exact name, 8 of 8 planted patches killed; `API-013`: 5 registered tests and 3 planted patches; `SYNC-007`: 3 registered tests and 4 planted patches; `API-014`: 3 registered tests and 5 planted patches; `CFG-002`: 3 registered tests and 4 planted patches; `GOSSIP-007`: 1 registered tests and 2 planted patches; `SYNC-008`: 1 registered tests and 2 planted patches; `MET-001`: 1 registered tests and 3 planted patches; `STORE-006`: 3 registered tests pass by exact name, 5 of 5 planted patches killed; `DA-009`: 1 registered tests pass by exact name, 3 of 3 planted patches killed; `NET-009`: 6 registered tests pass by exact name, 6 of 6 planted patches killed; full verification of these forty, with all 79, pending; see `CHANGELOG.md` |
| S3 — Protocol models (TLA+) and trace refinement | `PeerLifecycle.tla`, `CustodyLookup.tla`, `RangeSync.tla`, `ColumnParking.tla`, `StateCache.tla`, `ForkChoice.tla`, each checked against traces recorded from the code | planned | |
| S4 — Continuous resilience and interop burn-in | the soundness gates in CI, long-running multi-client devnet and mainnet follower soaks with the S0–S3 invariants watched | planned | |

### S0 — Bounded network processing and Beacon API resource use

Network processing:

- Cap one gossipsub RPC's control section far below the frame bound, on the
  swarm both chains build (`NET-001`).
- Stream block answers from the store one block at a time on both chains,
  each by-root root answered once and at most its protocol's request cap, and
  a lean range running past `u64::MAX` served up to that slot (`NET-002`).
- Hash gossiped blocks and beacon by-root answers off the P2P actor, and take
  a by-root answer only while its request is still the fetch's request on the
  wire (`NET-003`).
- Give attester slashing checks their own permits and their own two-thread
  pool, for gossip and Beacon API submissions alike (`CPU-001`).
- Advance a checkpoint state once per `(epoch, root)` however many callers
  ask, gossip checks a bounded number of keys at once, with the Beacon API's
  duty requests and the epoch precompute sharing the same advancements and
  never refused for that cap (`STATE-001`).
- Judge a fetched parent before its multi-slot state transition runs, and let
  only a parent fetched by root be vetoed by its children (`SYNC-001`).
- Check a column's own inclusion proof before its parent state is read, and
  bound how many cold parent states are rebuilt at once (`DA-001`).
- Verify a fulu column before it takes a parking place, and tell parked
  copies of one column apart (`DA-002`).
- Allocate, read and keep of what a peer sends only what its data can hold and
  its request asked for, up to a byte budget, resuming a block range cut there,
  and bound the fetch streams it may keep open (`NET-008`).
- Drop a gossiped column the validation pool, the held verdicts or the check
  queue has no room for, without holding back the ones asked for (`DA-008`).

Beacon API resource use:

- Bound the light client updates range to 128 consecutive periods, with its
  end computed without overflow (`API-001`).
- Keep a reward request's validator filter from widening to the whole
  registry when it names nothing the state holds (`API-002`).
- Tie a response body's memory permit to the allocation its chunks share, so
  a chunk the connection retains keeps it held (`API-003`).
- Bound the response caches by bytes and entries, and the shared flights by
  followers per key and in total, under one deadline per request (`API-004`).
- Answer PTC duties from the head advanced only to the first epoch whose
  window covers the one asked, under the duty gate, and list the payload
  attestation pool under the job and medium-response gates (`API-005`).
- Serve a repeated latest light client update from kept bytes, with no
  storage read, hashing or encoding (`LC-003`).
- Admit envelope publishes, builder registrations and proposer preferences
  before their work, read a published body only under a permit of its own, hold the long lists and envelopes under the medium gate,
  refuse an oversized peer id undecoded, and serve heap dumps only when asked
  to (`API-011`).

### S1 — Peer lifecycle, connection admission and custody fairness

- Bound the connections the swarm holds in every state, on both chains:
  inbound ones still in their handshake, dials in flight, established ones in
  total and per direction, and two per peer (`PEER-001`).
- Judge every beacon `Status` by the fork digest the wall clock calls for, and
  send a peer on another one a `Goodbye` before disconnecting it (`PEER-002`).
- Disconnect a peer that gives no `Status` in time, or answers none of three
  probe rounds, on both chains (`PEER-003`).
- Partition the dials in flight by purpose, pace their starts, and dial again
  a candidate or bootnode this node's own limits refused (`PEER-004`).
- Bound what one IPv4 address or IPv6 /64 may hold, over both transports
  (`PEER-005`).
- Count a beacon peer toward a subnet by the gossipsub subscriptions it is
  seen to hold, not by the `attnets` it advertises (`PEER-006`).
- Keep the beacon `MetaData` sequence number above every one served before a
  restart, and refuse to start on a record of it that cannot be read or
  written (`PEER-007`).
- Have a column's custodians take turns, and count one toward the column's
  redundancy only while it serves (`DA-003`).
- Ask one custodian about every block of a step in one bounded request, settle
  each block of its answer on its own, and leave nothing behind of a request
  that never went out (`DA-004`).
- Dial a discovered record only where its network's peers can be: at public
  addresses on a built-in network, at any that names a single host elsewhere
  (`PEER-008`).

### S2 — Light client and rewards correctness, consensus, storage and upstream discovery hardening

Enforced:

- Check every light client branch against its fork's generalized index and
  normalization padding, Altair through Gloas (`LC-001`).
- Hold `is_better_update` to the specification's precedence and tiebreakers
  as a strict weak ordering (`LC-002`).
- Check block, attestation and sync committee reward accounting against
  independent per-component calculations in every fork (`REW-001`).
- Check every pubkey of a remote key import or delete against the Keymanager
  API's pattern before the definitions lock is taken, refusing the whole
  request when one does not match; read both bodies only from JSON objects,
  refuse a `url` that is present but not a string, and refuse a body that is
  not UTF-8, its ignored members included, on every keymanager route that
  reads a JSON body: the four key routes and the four proposer setting routes
  (`API-006`).
- Refuse an index outside the head state's registry on attester and PTC
  duties; answer an `Accept` refusing JSON with a `406` on the validator
  routes that answer JSON, and `attestation_data` as SSZ when asked; refuse
  another `Content-Type` on their JSON bodies before reading them, and a body
  that is not UTF-8, its ignored members included, there and on the payload
  attestation and proposer preferences submissions; read subscription and
  preparation entries, payload attestations and signed proposer preferences
  only from JSON objects, each member named once, of quoted unsigned decimals
  and `0x`-prefixed hex of each field's width, and the `slot` and
  `committee_index` queries of the validator and gloas routes as one unsigned
  decimal each; refuse an unknown validator in a committee subscription before
  anything is recorded or joined, a second `Content-Type` line, a weight that
  is not a `qvalue`, more than `PTC_SIZE` payload attestations and preferences
  without `Eth-Consensus-Version`; answer a method a route does not serve with
  a `405`; keep no preferences whose publish failed, and take nothing else
  out with them; and take a poisoned payload attestation pool lock over
  rather than panic (`API-007`).
- Judge a data column or payload envelope answer whole, as received, against
  the request it answers, before any of it is checked, forwarded or credited:
  its count and the protocol's ceiling, the slots, columns and roots asked for,
  no item twice, and for a range strictly ascending order, one signed block per
  slot and one slot per block. Name a column range request's columns ascending
  and once each, and serve a block, column or envelope range running past
  `u64::MAX` up to that slot (`NET-004`).
- Answer a submitted sync contribution by what the network holds: published
  at most once, a success that publishes nothing when a contribution the
  network has, or one earlier in its request, covers its bits, and a
  `covered_bits` failure when only other requests' unsent submissions do
  (`API-008`).
- Take an envelope's body blobs from the cache, their proofs unverified, only
  when blobs and proofs both equal in full what this node's own production
  cached for the envelope's slot and block root, and verify any other blobs
  before anything is gossiped (`API-009`).
- Answer a vote's finalized ancestry however far finality lags behind it,
  past the vote state's `block_roots` window by a point walk down
  `LiveChain` whose settled answers are cached and forgotten with any row
  the walk could have read (`GOSSIP-001`).
- Keep a genesis-anchored directory's genesis block and state through every
  finality prune, on both chains, and never answer `genesis` with a
  checkpoint anchor (`STORE-001`).
- Read a network that does not name its gloas epoch or gas limit schedule as
  having none, never as having mainnet's, in a `config.yaml`, a lean chain's
  config and the validator client's reading of a beacon node's spec, which
  refuses a gloas epoch without its version (`CFG-001`).
- Hold outbound beacon requests to two open per peer and protocol, with the
  ones waiting bounded in number and in time (`NET-005`).
- Enforce EIP-8560 on every path an attester slashing takes once they are
  disabled: refuse a block carrying one, produce none that does, and ignore one
  on its own from a gossip clock disparity before that epoch, unless the
  operator opts out (`FC-001`).
- Recompute a beacon anchor's header `state_root` at its block's own slot,
  use the historical one past that slot, and refuse a zero historical root or
  a header ahead of its state, in checkpoint sync's pairing check and in
  `get_forkchoice_store`; refuse a lean anchor there, and forks that differ
  unless the schedule upgraded the state over the empty slots past its block;
  refuse an anchor whose times do not fit in milliseconds before the backend is
  touched, and write one whole or not at all; clear the root of lean's exported
  finalized state only at its block's own slot; pair a lean anchor state with a
  block at its own slot alone; fill in a lean snapshot's zero header root from
  its block before anything is written on it; write the first child of a lean
  state past its block as a snapshot, not a diff; and answer a state that is
  missing, cannot be read, has a header the state transition never leaves, or
  is stored under a header its block's root does not name, as another block's
  snapshot (its header not the block's) or as diffs that do not add up (a slot
  or base other than the block header's, a block header with a zero root, another
  block's snapshot under them, a cycle, a slot that does not advance, a history
  past its limit) with an error
  status rather than panic or serve it (`SYNC-002`).
- Tell whether a block was already imported from its state's own key, with the
  same answer as the lookup through its block row (`STORE-003`).
- Announce a validated head without waiting for `forkchoiceUpdated`, only when
  its answer can change no `execution_optimistic`, and correct a gloas head's
  payload status when its payload is refused (`EVENT-001`).
- Count a payload attestation on the chain actor without verifying its signature
  a second time, since gossip and the Beacon API each verify it before handing
  it over, and refuse one for another slot or from outside the committee
  (`FC-002`).
- Resume an era download that was cut short, and leave on disk only the bytes of
  one file, whole and in order (`ERA-001`).
- Serve gossip byte counters by topic kind, from a fixed set of labels, and
  count no topic this node did not join (`NET-006`).
- Hold an `INVALID` verdict that reaches finalized history to the unfinalized
  part of its branch, all of it, for blocks and gloas payloads alike
  (`FC-005`).
- Serve no block that was parked or taken out of fork choice, by request or by
  route, import neither one of the latter again nor a child of it, judge no
  column or envelope against it, publish no envelope for it, and drop what was
  waiting on it (`FC-003`).
- Report no optimistic block as fast confirmed, neither at an epoch's start nor
  after a restart (`FC-004`).
- Refuse a column whose parent is off the finalized chain before that parent is
  read or advanced, bound how far any parent but the head is advanced, and
  answer proposer preferences without a pass over the live index or an unbounded
  advance (`GOSSIP-002`).
- Take a gloas block's columns at its own slot whatever slot a sidecar claimed
  first, and ask by root for the ones that lost to it (`DA-005`).
- Take every branch the last shutdown left without states out of fork choice,
  whatever the head's state, in one batch (`STORE-004`).
- Answer a corrupt state delta, or a corrupt block row in an envelope request,
  with an error, never a panic, an endless walk or a multi-gigabyte allocation
  (`STORE-005`).
- Hold an envelope for its columns only once nothing else can refuse it, so a
  builder's second envelope cannot shut its first one out (`DA-006`), and serve
  by root only the columns of blocks this node has imported and not refused
  (`DA-007`).
- Judge a slashing, exit, credential change, payload attestation or sync
  committee vote that a head behind the clock cannot answer for as the head at
  the clock would, or ignore it, never reject it (`GOSSIP-003`), and reject a
  gloas sidecar no bid could make valid before the store is read
  (`GOSSIP-004`).
- Hold a block answer to the blocks and slots its request asked for, on both
  chains, and compute its roots off the P2P actor (`NET-007`).
- Serve no sync contribution and no gloas block from a node without an execution
  client (`API-012`).
- Give a flat participation list the root and encoding of its values, whatever
  writes, appends, clones and rebases came before, and refuse one past its limit
  (`SSZ-001`).
- Pool a backbone subnet's votes while an aggregator needs them, without
  joining or leaving the backbone's topic for it (`GOSSIP-005`).
- Build no payload, and collect none, on a head the execution client has not
  called `VALID` (`API-010`).
- Read a checkpoint peer's response up to a cap of its kind, and bound the
  whole request in time (`SYNC-003`).
- Take an empty range answer as its sender's word, which only a block that
  bears it out settles in its favour, and hold a peer to the batch it leaves a
  range session with (`SYNC-004`).
- Answer a scan that does not read to its end with an error, never with the rows
  before the failure, and an index row that does not decode with one too, never a
  panic or a missing row (`STORE-006`).
- Go on rebuilding new blocks' columns however long finality stands still
  (`DA-009`).
- Read what a remote signer, a telemetry server, the execution client, an era host
  or a benchmark's beacon node answers up to a bound, and report its text and a
  builder's on one line (`NET-009`).

Planned:

- discv5 in the pinned ethrex discovery: `PONG` and ENR update handling,
  bounded per peer (an upstream change, then a pin move).
- The req/resp and gossip paths not covered by S0, `NET-004` or `NET-005`, each
  with a stated bound.
- Lean consensus invariants (justification, finalization, attestation
  pipeline) registered and enforced like the beacon ones.

### S3 — Protocol models and trace refinement

TLA+ models of the peer lifecycle, custody lookups, range sync, column
parking, the state cache and fork choice, each with trace validation against
events the code records, so a model cannot drift from the implementation.

### S4 — Continuous resilience

- A CI job running the structural gates and the invariant tests on every pull
  request. Not added with S0: `.github/workflows/actions.lock` is generated by
  `gh actions-lock`, so a new workflow brings a regenerated lock entry to be
  reviewed with it, which is a change of its own.
- The planted-bug matrix on a schedule (it rebuilds the affected crates once
  per patch).
- Multi-client devnet and mainnet follower soaks with the invariants' metrics
  watched.

An invariant moves from planned to enforced once its tests exist and pass by
exact name and each of its planted patches is killed (see `README.md`,
"Adding an invariant").

## Invariant registry

Synced with `invariants.toml`; `soundness-registry check-roadmap` fails when
an id, milestone, chain or status here differs from the registry. Chain says
whose code an invariant holds for: Beacon (`ethlambda beacon`, the Beacon
Chain), Lean (`ethlambda node`, Lean consensus) or Shared (code both run, or a
rule each chain's own path enforces).

| Id | Milestone | Chain | Status | Invariant |
|---|---|---|---|---|
| `NET-001` | S0 | Shared | enforced | One gossipsub RPC carries a bounded control section |
| `NET-002` | S0 | Shared | enforced | Block answers are streamed from the store one block at a time |
| `NET-003` | S0 | Shared | enforced | Gossiped blocks and beacon by-root answers are hashed off the P2P actor |
| `CPU-001` | S0 | Beacon | enforced | Attester slashing checks have their own permits and threads |
| `STATE-001` | S0 | Beacon | enforced | A checkpoint state is advanced once, however many ask |
| `SYNC-001` | S0 | Beacon | enforced | A fetched parent is judged before its state transition runs |
| `DA-001` | S0 | Beacon | enforced | A column's own proof is checked before its parent state is read |
| `DA-002` | S0 | Beacon | enforced | A fulu column is integrity-checked before it takes a parking place |
| `API-001` | S0 | Beacon | enforced | A light client updates range is bounded and overflow-safe |
| `API-002` | S0 | Beacon | enforced | A reward validator filter never widens to the whole registry |
| `API-003` | S0 | Beacon | enforced | A response body holds its memory permit until its last chunk is dropped |
| `API-004` | S0 | Beacon | enforced | The response caches and shared flights stay within their bounds |
| `API-005` | S0 | Beacon | enforced | PTC duties advance at most to the lookahead boundary and run under RPC admission |
| `LC-003` | S0 | Beacon | enforced | A warm latest light client read does no storage, hashing or encoding |
| `NET-008` | S0 | Shared | enforced | What a peer declares or answers costs memory only for what it was asked |
| `DA-008` | S0 | Beacon | enforced | Gossiped columns the node has no room for are dropped, not queued |
| `API-011` | S0 | Shared | enforced | Every heavy Beacon API route and the heap dump are admitted before their work |
| `PEER-001` | S1 | Shared | enforced | Connections are bounded from their first byte |
| `PEER-002` | S1 | Beacon | enforced | A peer on another fork digest is told why and disconnected |
| `PEER-003` | S1 | Shared | enforced | A peer that says nothing is disconnected |
| `PEER-004` | S1 | Shared | enforced | Dials are budgeted by purpose, paced, and never lost to a refusal |
| `PEER-005` | S1 | Shared | enforced | One network prefix holds a bounded share of the connections |
| `PEER-006` | S1 | Beacon | enforced | Subnet coverage is judged by observed subscriptions |
| `PEER-007` | S1 | Beacon | enforced | The MetaData sequence number never falls below one already served |
| `DA-003` | S1 | Beacon | enforced | Custodians take turns, and count only while they serve |
| `DA-004` | S1 | Beacon | enforced | Combined column requests stay bounded and settle each block on its own |
| `PEER-008` | S1 | Shared | enforced | A discovered record is dialed only where its network's peers can be |
| `LC-001` | S2 | Beacon | enforced | Light client branches commit to their fork's generalized indices |
| `LC-002` | S2 | Beacon | enforced | Light client update ranking is a strict weak ordering |
| `REW-001` | S2 | Beacon | enforced | Reward accounting matches independent per-component calculations |
| `API-006` | S2 | Beacon | enforced | Keymanager key import and delete requests are validated whole before mutating state |
| `API-007` | S2 | Beacon | enforced | Beacon validator and Gloas routes enforce strict input, registry and media-type rules |
| `NET-004` | S2 | Beacon | enforced | Req/resp sidecar and envelope answers stay within request bounds and ordering |
| `API-008` | S2 | Beacon | enforced | A submitted sync contribution is answered by what the network holds |
| `API-009` | S2 | Beacon | enforced | Envelope blobs skip proof verification only when they are this node's own cached ones |
| `GOSSIP-001` | S2 | Beacon | enforced | A vote's finalized ancestry is answered past the block_roots window by a cached point walk |
| `STORE-001` | S2 | Shared | enforced | A genesis-anchored directory keeps its genesis block and state |
| `CFG-001` | S2 | Shared | enforced | Absent GLOAS schedule keys never inherit mainnet's schedule, Config::lean() stays unscheduled, and validator spec decoding fails closed on partial GLOAS |
| `NET-005` | S2 | Shared | enforced | Outbound beacon req/resp requests are capped at two concurrent per peer and protocol |
| `FC-001` | S2 | Beacon | enforced | EIP-8560: once disabled, attester slashings are refused in blocks and ignored outside them |
| `SYNC-002` | S2 | Shared | enforced | Anchor pairing and finalized state export preserve canonical header roots |
| `STORE-003` | S2 | Shared | enforced | Import finds a known block without a disk read for a new one |
| `EVENT-001` | S2 | Beacon | enforced | A head is announced early only when no verdict can change what it says |
| `FC-002` | S2 | Beacon | enforced | A payload attestation is counted only after its sender verified it, and is verified once |
| `ERA-001` | S2 | Beacon | enforced | A resumed era download is one file, whole and in order |
| `NET-006` | S2 | Shared | enforced | Gossip byte counters hold one series per known topic kind, whatever peers name |
| `FC-005` | S2 | Beacon | enforced | An INVALID verdict condemns exactly the unfinalized part of its branch |
| `FC-003` | S2 | Shared | enforced | A block out of fork choice is neither served nor built on |
| `FC-004` | S2 | Beacon | enforced | Fast confirmation never reports an optimistic block |
| `GOSSIP-002` | S2 | Beacon | enforced | No message picks how far a state is advanced or how much of the index is read |
| `DA-005` | S2 | Beacon | enforced | A forged slot cannot keep a gloas block's columns out |
| `STORE-004` | S2 | Shared | enforced | A restart leaves no stateless branch in fork choice |
| `STORE-005` | S2 | Beacon | enforced | A corrupt state delta or block row is an error, never a panic or an endless walk |
| `DA-006` | S2 | Beacon | enforced | An envelope waits for its columns only when nothing else can refuse it |
| `DA-007` | S2 | Beacon | enforced | A by-root answer carries no column of a block this node has not imported or has refused |
| `GOSSIP-003` | S2 | Beacon | enforced | A head behind the clock is not held against an honest peer |
| `GOSSIP-004` | S2 | Beacon | enforced | A gloas sidecar no bid could make valid is rejected before the store is read |
| `NET-007` | S2 | Shared | enforced | A block answer is held to its request and hashed off the P2P actor |
| `API-012` | S2 | Beacon | enforced | A node without an execution client serves no contribution and no gloas block |
| `GOSSIP-005` | S2 | Beacon | enforced | Votes on a backbone subnet are pooled for its aggregators |
| `API-010` | S2 | Beacon | enforced | No payload is built on a head the execution client has not validated |
| `SYNC-003` | S2 | Shared | enforced | A checkpoint peer's response is read up to a cap |
| `SSZ-001` | S2 | Beacon | enforced | A flat list has the root and encoding of the values it holds |
| `SYNC-004` | S2 | Shared | enforced | An empty range answer is its sender's word until a block bears it out |
| `SYNC-005` | S2 | Beacon | enforced | A network whose genesis is a gloas one is anchored at its own genesis block |
| `SYNC-006` | S2 | Beacon | enforced | Range sync fetches no further ahead of import than the chain actor can hold |
| `VC-001` | S2 | Beacon | enforced | A subnet subscription round names no duty whose slot has passed |
| `GOSSIP-006` | S2 | Beacon | enforced | An invalid data column costs every peer that sent it, and columns are scored for nothing else |
| `PEER-009` | S2 | Beacon | enforced | A peer that answers with an invalid column is not asked for columns for a while |
| `API-013` | S2 | Beacon | enforced | A block's graffiti names the clients unless the operator opted out |
| `SYNC-007` | S2 | Beacon | enforced | An envelope is checked against its block, not the empty slots after it |
| `API-014` | S2 | Beacon | enforced | Submitted proposer preferences have the node prepare for their proposer, gossiped ones do not |
| `CFG-002` | S2 | Shared | enforced | Moving the metrics server off loopback does not move the API |
| `GOSSIP-007` | S2 | Beacon | enforced | An unreadable parent state is read once per group of data columns |
| `SYNC-008` | S2 | Shared | enforced | A peer's head past the clock counts only while the report is fresh |
| `MET-001` | S2 | Shared | enforced | A resumed node's slot gauges start at its store's slots |
| `STORE-006` | S2 | Shared | enforced | An index row that does not read is an error, never a short answer or a missing row |
| `DA-009` | S2 | Beacon | enforced | A supernode rebuilds new blocks' columns however long finality stands still |
| `NET-009` | S2 | Shared | enforced | What a remote server answers is read up to a bound and reported on one line |
