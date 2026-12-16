# The PQ fork

consensus-specs' `pq` branch (pinned here at
`66f143ec87da07452e3059b0954584014043125e`, pq-devnet-2's spec) specifies an emergency fork that
replaces BLS with leanXMSS, a hash-based signature scheme believed secure
against a quantum adversary. It comes as two feature forks after gloas:

1. **EIP-8483** (`specs/_features/eip8483`): validators and builders register
   post-quantum material through two new execution-layer requests. A validator
   registers 64 bytes (an XMSS key and a VRF root), a builder 32 (an XMSS key).
   A validator needs compounding credentials to register, only the key half
   of its 64 bytes has to be new, and a registration is removed when its
   validator or builder initiates an exit, which also ends its right to
   register. Nothing else changes.
2. **PQ** (`specs/_features/pq`): every validator and builder adopts the key it
   registered, BLS signatures become XMSS ones, sync committees and the light
   client protocol go, RANDAO reveals become VRF proofs, attestations lose their
   signatures to a block-wide STARK proof, voluntary exits move to the execution
   layer, and deposits carry a VRF root instead of a signature, guarded by
   preregistrations (EIP-8205). A preregistration binds its key from the
   request until the epoch transition sweeps it, once the latest payload's
   epoch reaches its `expiry_epoch` (`PREREGISTRATION_EXPIRY_EPOCHS` after
   the epoch it was stored in); until then a second request for the key is a
   no-op, expired or not. A validator or builder that registered
   nothing takes `keccak256(pubkey + domain)` of its BLS key as its XMSS key
   (and, a validator, as its VRF root), against which nothing verifies, and
   is exited (`compute_legacy_xmss_pubkey`, `compute_legacy_vrf_root`; SHA-256
   before `4c296784`).

Both are `ForkName`s (`Eip8483`, `Pq`), declared after `Heze` and before
`Lean`, on-disk selectors 10 and 9 (heze's is 8). They coexist with heze
rather than building on it: EIP-8483 upgrades from the gloas state and PQ
from EIP-8483's, and both keep the eth1 fields heze drops. Neither is
scheduled on a public network. **The node
follows PQ** (`ForkName::is_followed`): it imports PQ blocks and envelopes
from gossip and req/resp, applies PQ aggregates and payload attestations to
fork choice, and asks its execution client about PQ payloads. It has run
next to other clients' PQ branches on PQ-at-genesis devnets (see
[Running a devnet](#running-a-devnet)). Its validator
client runs every PQ duty (attest, aggregate, the PTC vote, propose and
reveal the payload), and the beacon node builds PQ blocks with their
attestations' proofs merged: see [Validator duties](#validator-duties). It
does not follow EIP-8483 yet: see [What remains](#what-remains).

Each builds on the fork before it, like every other fork. EIP-8483 is gloas
plus its two requests and PQ is EIP-8483 with BLS replaced, so a rule gated
`fork >= ForkName::Gloas` holds at both and one gated `>= ForkName::Eip8483`
holds at PQ. Each upgrade takes only its predecessor's state, so
`process_slots` reaches PQ through EIP-8483 even when the two share an epoch.
The same holds in the Beacon API wherever the question is which rules apply
at a slot: an attestation's payload flag, the head's payload status, the PTC
window, a state's builders. Where the question is which container a version
names, the two stay apart from gloas. PQ replaces every signed container and
EIP-8483 the block and envelope, but EIP-8483's attestations, aggregates,
attester slashings and bids are gloas's own: gossip decodes the first three
as gloas's, while the Beacon API refuses the `eip8483` version header, since
the node does not follow the fork. Gossip's bid rules judge a gloas bid
against a gloas state and a PQ bid against a PQ state, and leave EIP-8483's
states out, because they read the parent's envelope, whose shape EIP-8483
changes.

## What is implemented

| Layer | Where | Status |
| --- | --- | --- |
| leanXMSS sign/verify | `ethlambda_crypto::lean_xmss` | KAT-pinned against consensus-specs and leanVM |
| Attestation proofs | `ethlambda_crypto::stark` | the specification's reference concatenation by default; leanVM proofs made in process (bindings v0.19.2) on a network that schedules PQ (see [Proofs](#proofs)) |
| Containers | `ethlambda_types::beacon::containers::{eip8483, pq}` | SSZ round trips, gaps per the spec; the maximal aggregate, attester slashing and bid encode to `pq.yaml`'s size bounds |
| Fork upgrades | `upgrade::{upgrade_to_eip8483, upgrade_to_pq}` | unit-tested |
| Block processing | `stf::{eip8483, pq}` | unit-tested with real XMSS keys |
| Epoch processing | `stf::epoch::pq` | unit-tested |
| Fork choice | `fork_choice` (`Attestation::Pq`, `AttesterSlashing::Pq`, `on_pq_payload_attestation_message`, no `notify_ptc_messages` for PQ blocks, `on_execution_payload_envelope` over any fork's envelope) | run on the devnet; no unit tests of its own |
| Envelopes | `containers::SignedExecutionPayloadEnvelope` (gloas, EIP-8483, PQ), `stf::gloas::verify_execution_payload_envelope` | each fork's signature and requests root; storage, req/resp, gossip, the chain actor and the engine take the fork-tagged envelope |
| Spec-fixture runners | `tests/beacon_spec` | wired, but no fixtures exist yet |
| PQ gossip | `gossip::pq`, `ethlambda_p2p::beacon::pq` | every reshaped topic's rules, XMSS signatures and STARK proofs unit-tested with real keys; an accepted aggregate's vote, a payload attestation and an envelope reach the chain actor, every Lighthouse message on the devnet was accepted |
| Engine | `beacon_engine::gloas_new_payload_request` | each fork's typed requests list to `engine_newPayloadV5`, `engine_forkchoiceUpdatedV4` for a PQ head |
| Genesis | `genesis_anchor_block` | the body carries the state's bid from gloas on, as the specification's genesis helper and ethpandaops' generator build it |
| EIP-8483 gossip | `gossip`, `ethlambda_p2p::beacon::decode` | attestations, aggregates and attester slashings decode and validate as gloas's; blocks, envelopes and columns are ignored |
| Block production | `pq_block_production`, `rpc::beacon::pq_proposal` | self-build; attestations packed from validated aggregates, their proofs merged under a deadline; pooled slashings packed (unit-tested, not yet seen in a devnet block); blobs, their columns gossiped with the envelope. Every block it built on the devnet was canonical on Lighthouse |
| VRF tree | `ethlambda_crypto::vrf` | the specification's Keccak-256 tree over all `2^31` leaves, each `keccak256(vrf_seed \|\| le64(slot))`; known answers from ethereum-package's published state. Restorable from a compact state (root and leaf 0's branch), which the package publishes for its genesis validators and `ethlambda pq-keys` writes |
| Validator client | `ethlambda_validator::pq` and the duty services | ERC-8517 account seeds (`m/5326/3600/<chain_id>/<role>/<account>`) loaded from ERC-8519 v5 `"leanxmss"` keystores, `--pq-mnemonic`, or `--pq-seeds-file`; attestations, aggregates, PTC votes, proposals and envelopes, each at its leaf; aggregators staggered by seat; run on devnets next to other clients' (see [Running a devnet](#running-a-devnet)) |
| Measurement telemetry | `ethlambda_telemetry::pq_events` | opt-in `--telemetry-events` (`eth.telemetry/0.6` / registry `0.12.0` OTLP Logs over `grpc` and `http/protobuf` plus `pq_measurement_*` Prometheus exporter-health counters): `pq` on `beacon` and `validator`, `cl` (blocks and payload envelopes) on `beacon` |
| Aggregation | `rpc::beacon::pq_aggregation`, `pools::{PqSignaturePool, PqAggregatePool}` | the node collects its aggregators' committees' signatures and proves ahead with leanVM, seat by seat |
| Beacon API | `rpc::beacon::{pool, pq_proposal, ptc, proposal}` | PQ attestations, aggregates (in and out), payload attestations, proposer and attester slashings (`rpc::beacon::operations`), blocks, envelopes and `POST /eth/v1/validator/pq_blocks/{slot}`; the other endpoints refuse PQ's signed containers |

## Gossip

A PQ digest's topics are `pq/p2p-interface.md`'s: gloas's set without
`voluntary_exit`, `bls_to_execution_change` and the sync committee topics
(`topics::PQ_TOPIC_KINDS`), and `ATTESTATION_SUBNET_COUNT_PQ` (16) attestation
subnets, of which the node backbones its own set
(`subnets::compute_subscribed_subnets_pq`, the specification's function over
16 subnets). `attnets` advertises that set while the current digest is PQ's.
The aggregator and sync committee subnets a validator client asks for come
from BLS duties, so they are never joined under a PQ digest.

Every reshaped topic decodes by its topic's digest into PQ's container
(`decode::decode_pq_gossip`, with the `MAX_*_SIZE_PQ` bounds) and is judged by
`state_transition::beacon::gossip::pq`:

| Topic | What PQ changes |
| --- | --- |
| `beacon_aggregate_and_proof` | the aggregator's XMSS signature at its slot's aggregate leaf; aggregators are the aggregation committee, not a selection proof; the aggregate's STARK proof proves its attesters' signatures. On this branch the topic is a Waggle one and the signature is over the aggregate's header: see [Aggregates over Waggle](#aggregates-over-waggle) |
| `beacon_attestation_{subnet_id}` | the XMSS signature at the target epoch's attestation leaf; the subnet is one of 16 |
| `proposer_slashing`, `attester_slashing` | XMSS header signatures; each indexed attestation's STARK proof |
| `payload_attestation_message` | the XMSS signature at the slot's PTC leaf |
| `execution_payload_bid`, `proposer_preferences` | gloas's rules over the PQ builder market, with XMSS signatures and the builder-exit key compared on its last 32 bytes |
| `execution_payload` | PQ's execution request limits and the envelope's XMSS signature |
| `beacon_block` | PQ's operation and request limits (`gossip::pq::block_cheap_checks`), behind the `is_followed` gate |

The rules are gloas's with only the `[Modified in PQ]` and `[New in PQ]` lines
applied; see `docs/spec_deviations.md`. A rule that needs a PQ state (every
stateful one) ignores the message when the state it reads is of another fork,
as around the boundary into PQ. An accepted message is relayed, recorded in
the seen caches the other forks share, and handed on: an aggregate to fork
choice and to the pool PQ block production packs from
(`Store::pq_aggregate_pool`), an attestation's signature to the committees
this node's aggregators registered (`Store::pq_signature_pool`), a payload
attestation or an envelope to the chain actor, and a bid or preferences to
the PQ builder market, which PQ block production does not read yet (it
self-builds). A slashing goes into the operation pool, held apart from the
other forks' (`OperationPool::pq_proposer_slashings`, `pq_attester_slashings`),
which PQ block production packs from. The attester slashings are capped at
`MAX_PQ_ATTESTER_SLASHINGS` (32, each up to 2.5 MiB): one that convicts nobody
the held ones do not is not kept, and a full pool never comes to convict
fewer: the newcomer replaces the held slashing the pool loses the fewest
validators without (those only it convicts, and the newcomer does not), and
only when the newcomer adds more validators than that. That exchange counts
only validators the head state can slash now (`is_slashable_validator`): the
gossip rules ask a slashing for one, so it may name any number already
slashed or never activated, which would otherwise let it push out the only
evidence against others. A held slashing with no such validator left is
spent; a head block that carried it may still be reorged out, so the eight
spent most recently are kept whatever arrives
(`PQ_ATTESTER_SLASHINGS_KEPT_SPENT`), and past eight a newcomer takes the
place of the one spent longest. While there is room the head is not asked. An attester slashing's validators are also reported to the
chain actor (`new_attester_slashing`), which marks them equivocating in fork
choice, as `on_attester_slashing` does for one a block carries. That rule
judges the slashing on the justified state where gossip judges it on the
head's, so the validators are reported only when the justified state gives
both proofs the statement the head state did (every attester under the same
key, the vote under the same domain: `attester_slashing_equivocators`), which
is when the proofs hold there, without verifying them twice. No accepted PQ
message raises an event. A message that does not decode as PQ's container is ignored, not
rejected, as on every topic of a fork the node does not follow.

Blocks, data column sidecars and the topic set the node holds keep the shared
path: a PQ block's columns are judged against its bid's commitments, as a
gloas block's are. A block of a fork the node does not follow is ignored
before any rule.

### Aggregates over Waggle

This branch is one arm of pq-devnet-2's transport comparison: three networks
with the same validators and node layout that differ only in how an
aggregate's proof travels. `pq-devnet-2` gossips aggregates,
`pq-devnet-2-waggle` broadcasts them over Waggle (EIP-8529, "WOOF"), and
`pq-devnet-2-wap` (Waggle, announce and pull) does the same with pushing left
to the aggregator. The transport is the branch's, not a flag's: an image built from
it broadcasts aggregates this way and no other.

A PQ digest therefore has no gossipsub `beacon_aggregate_and_proof` topic
(`PQ_TOPIC_KINDS`). The topic of that name is a Waggle one (`/waggle/1.0`,
`p2p/src/beacon/waggle.rs`, the transport in `p2p/src/waggle/`). The
aggregator signs an `AggregateHeader`, the `AggregateAndProof` with
`proof_chunks_root` (the root of the proof's 64 chunks) in place of the
proof, under the same domain and at the same leaf; the proof travels in
chunks, each checked on its own against that root, and the header goes with
the first chunk a peer is sent. A dissemination service per topic
(`waggle_aggregates.rs`, a port of Lighthouse's `aggregate.rs`) pushes,
announces and requests chunks.

Validation is split as the EIP splits it:

- **The header**, when it arrives with a chunk (`gossip::pq::aggregate_header_checks`):
  the slot's window, one committee, the bits' length, the aggregator's seat in
  the aggregation committee and its signature over the header. A
  fork-independent violation costs its sender a penalty; a valid header
  lets the node keep and forward the aggregate's chunks. The committee,
  its aggregators and their keys come from the head's state, as in
  consensus-specs' `beacon_aggregate_and_proof`, so a header ahead of its
  vote block is still forwarded.
- **The aggregate**, once all 64 chunks are held (`aggregate_completion_checks`):
  the seen cache, the vote block, its ancestry and payload status, and the
  proof. Nobody is penalized for an aggregate that fails here, since every
  chunk of it matched its signed header. One whose vote block is not imported
  yet is checked again, up to five times 500 ms apart. Completion resolves
  fork-choice voters against the target checkpoint's cached state, falling
  back to the vote block's state.

A peer sends one aggregate per slot and aggregator, the EIP's `[REJECT]` of a
second `AggregateID`: the service remembers the first one each peer sent a
message about (by peer, not by connection, for as long as the slot is
tracked), drops every message of that peer about another one, and penalizes
the peer for each (`waggle_second_aggregate_id`). A message of a peer's
previous connection that is delivered after the peer connected again is
ignored but for that: the aggregate it names is remembered too. The node
keeps to the rule itself: once it holds the header of an aggregate, it sends
nothing about that aggregate to the peers that sent it another one of the
slot and aggregator, before or after it came to hold the header, since it
may have asked them for chunks of theirs. The deliberate departure from
the EIP's penalties is to ignore fork-dependent header mismatches without
penalizing the peer: a committee index within the preset ceiling when
`X_COMMITTEE_COUNTS` does not fix the count, a committee bit length within
preset bounds, aggregator membership, or an aggregator signature before
the PQ upgrade is finalized. Violations of preset ceilings or fixed
committee-count bounds, and bad signatures after finalization, penalize
the sender per EIP-8529.

EIP-8529 frame size bounds include the unsigned varint length prefix;
non-canonical or overflowing prefixes are rejected.

An accepted aggregate goes to the pool block production packs from and to
fork choice, as an accepted gossip aggregate did.

The validator client's side keeps its shape. It still posts a
`SignedAggregateAndProof` to `aggregate_and_proofs`, but the signature in it
is over the `AggregateHeader` built from that message
(`AggregateHeader::from_aggregate_and_proof`), which is what Lighthouse's
validator client sends and its beacon node expects. The node rebuilds the
header, runs both halves of the validation and hands the header and chunks
to the topic's service. A validator client from the gossipsub branch signs
the other container, so its aggregates are refused: both processes of a
node run the same branch.

What the two Waggle branches differ in is two constants in
`waggle_aggregates.rs`, as in Lighthouse's branches:

| Branch | `PUSH_PHASE` | `REQUEST_DELAY` |
| --- | --- | --- |
| `pq-devnet-2-waggle` | 250 ms | 100 ms |
| `pq-devnet-2-wap` | 0 | 0 |

For `PUSH_PHASE` after an aggregate's first chunk arrived, a node pushes the
chunks it gets on to two peers; after it, chunks are only announced and
peers ask for them. With zero, only the aggregator's own node pushes.
`REQUEST_DELAY` is how long a node waits, after it first hears of an
aggregate, before it asks for the chunks it lacks.

A chunk a node lacks is asked of one peer that announced it, and of another
once the request times out (500 ms plus 16 µs per byte of chunk). As
Lighthouse and Grandine rank them, the peer that just timed out on the chunk
is asked last, then the one that left the fewest requests unanswered, then
the one with the fewest outstanding for the aggregate, ties broken randomly.
Unanswered requests are counted per peer across aggregates
(`unanswered_requests`): a request that times out adds one, once, a chunk the
peer sends in answer before its request times out takes one off, and the
count halves every slot. A peer that stalls on one aggregate is so asked last
for the others too, and asked as before a few slots after it stopped
stalling.

A node stops asking for an aggregate's chunks once it would ignore the
aggregate complete, still serving the chunks it holds: when a valid
aggregate it disseminates has the same vote and committee and all of its
attesters, and, as Lighthouse and Grandine ask their node first, when the
seen cache would ignore it (a seen aggregate covers its bits, or its
aggregator's aggregate for the epoch was seen) or the aggregate pool holds
one of its vote and committee with all of its attesters, as one this node's
aggregators proved ahead of their broadcast. The node is asked once the
header is held, and again before each request for the aggregate's chunks.

A node tells every peer what it holds of an aggregate whenever that changed,
in rounds of announcements 50 ms apart (`ANNOUNCE_INTERVAL`), the first at
most 50 ms after a chunk became valid, as EIP-8529 has it since `2d8a5963`.
Each round tells at most six peers (`ANNOUNCE_PEERS`) that were not told what
the node holds now, taking them in turn, in peer-ID order, from where the
last round left off; an aggregate's first round starts after a peer picked at
random, so the same peers are not told first of every aggregate. With `P`
peers, each is told within `ceil(P / 6)` rounds, and the turn does not start
over when the node comes to hold more, so a peer not told yet is not passed
over while chunks keep arriving. The rounds stop once every peer knows what
the node holds, and resume when that changes or a peer joins. A peer's own
announcement is answered in its turn too, not at once, which would announce to
every peer that announces, however many: a chunk the node serves it, or a
request the node makes of it, carries what the node holds anyway. A peer
whose send queue is full is told in a later round, and the round goes on to
the next peer instead.

No announcement goes to a peer that told the node it holds all 64 chunks
(EIP-8529, "Why an announcement may be omitted only for a peer that holds
every chunk"), and such a peer does not count toward a round's six. An
announcement tells a peer what it can ask for and what not to push, and such
a peer has nothing left to ask for or to push. A peer that holds the same
chunks as the node and no more is still told: it is still pushing, and would
otherwise push the node a chunk it has. Only the peer's own `have` counts,
not what the node sent it. `lean_beacon_aggregate_dissemination_announcements_omitted_total`
counts the announcements left out, once per peer for each `have` rather than
once for each round that passes the peer over, next to
`..._announcements_sent_total`.

`lean_beacon_aggregate_dissemination_message_bytes_sent_total` splits the
bytes the node queues for its peers by `kind` (`chunk`, `announcement`,
`request`), each message with its 48-byte object ID. Lighthouse's
`..._bytes_sent_total`, which this node also serves, leaves the ID out: there
an announcement is 16 bytes, here 64, so only this one says what announcing
costs next to sending chunks.

The service requests chunks, announces and drops aggregates past their window
once it has no message left to handle, which announces a burst of chunks at
once. A peer can send messages faster than they are handled, also ones that
are ignored without a penalty, so after 128 messages handled in a row
(`MAX_HANDLED_IN_A_ROW`) the service does that work anyway.

Telemetry is wire 0.6 (`ethlambda_telemetry::pq_events::waggle`), and
`pq.context` declares Waggle as the one transport of this node's aggregates
(`aggregate_transports.waggle`), with the two settings above as numbers under
`dissemination_policy`:

- An aggregate is named by its decoded `AggregateID`: `{topic, transport:
  "waggle", slot, aggregator_index, woof_header_root}`, under the identity
  rule `woof-aggregate-id-v1`.
- The dissemination service opens a tracker at the first message a peer sends
  about an aggregate. `reconstruction_ready` is the retention of the last of
  the checked header and all 64 chunks; `waggle_progress` (`woof_all_64_v1`)
  carries when the header was held and each chunk's first retention, as
  microseconds from the first.
- `pq.aggregate_received` is the P2P actor holding the reassembled proof,
  before the seen cache and the proof's verification. Its sizes carry the
  proof's bytes alone, since no whole gossipsub object exists.
- A tracker that ends otherwise is a `pq.aggregate_receive_incomplete`:
  `expired/timeout` when the tracking window closes on it, `expired/evicted`
  when another aggregate of its slot and aggregator takes its place,
  `failed/assembly_error` when its chunks do not reassemble, `failed/other`
  when the P2P actor could not be handed it or stopped with it queued, and
  `cancelled/cancelled` when this node publishes the aggregate itself or the
  service stops. A tracker opens before anything of its aggregate is
  validated, on a peer's word, so one that ends having validated nothing (no
  header held, no chunk retained) is recorded within a budget of 256 at once
  and 32 a second; past it the end is counted in
  `pq_measurement_summary_evictions_total` and not recorded. Without that
  bound a peer naming a made-up aggregate for every aggregator of every
  tracked slot, and again under another identity, would have a record made
  for each.
- A publication opens at the Beacon API's `handoff` and travels with the
  aggregate into the service's mailbox (`handoff_admission`). The service
  gives it its result: `accepted` once it tracks the aggregate as its origin
  (`acceptance = origin_admission`), `duplicate_suppressed` when it held all
  of it, `suppressed/stale` for a slot outside the tracking window, `failed`
  otherwise. An accepted one stays open until a peer's send queue first takes
  a chunk or an announcement (`origin_dispatch`), and closes as `expired` if
  the window closes first. One the seen cache or a full mailbox refuses has a
  local result. A copy the seen cache refuses while the aggregate's own
  publication is still with the service leaves the duty to that publication's
  answer: settled by the copy, a sealed duty would close as suppressed just
  before its aggregate is accepted.

`cargo test -p ethlambda-telemetry --test waggle_lifecycle` exports these
records (`PQ_EVENTS_DUMP=<file>` writes them for the spec's schema and
tools), and `telemetry_follows_aggregates_through_the_service` in
`waggle_aggregates.rs` holds the service to them.

## The XMSS scheme

The specification's `xmss` module is EthLib's leanXMSS: Keccak-256, two layers
of height-16 Merkle trees over WOTS+C one-time keys, a 32-byte public key (the
top root, then the public parameter) and a 2404-byte signature that starts with
its leaf index. It is **not** the XMSS lean consensus signs with
(`ethlambda_crypto::signature`), which is leanVM's own BLAKE2s scheme with
1208-byte signatures.

`ethlambda_crypto::lean_xmss` is a port of leanVM's Rust implementation of the
same note (`crates/signatures/src/lean_xmss`, leanVM `4af2cddd`, the commit
EthLib's README cites). Its tests pin:

- consensus-specs' `xmss_kat.json`: the signature verifies, the four negative
  cases of `test_xmss.py` do not, and the seed `00..1f` regenerates the
  vector's key and signature byte for byte;
- leanVM's own known answer, the vector EthLib's README pins too.

Full key generation takes about a second and a half in `release-fast` across
cores, so both full-key tests run in `make test`. `range_key` builds a key real
over a few leaves only, for tests.

### Proofs

`ethlambda_crypto::stark` proves, merges and verifies the fork's attestation
proofs through one of two backends, chosen once per process:

- **Reference**: the specification's stand-in for a recursive STARK. A proof
  is the signatures concatenated in statement order, and verification checks
  each, plus the exact length. It is capped by `MAX_STARK_PROOF_SIZE` (1 MiB),
  about 436 signatures per block. The specification's fixtures use it, and so
  does any process that never installs leanVM.
- **leanVM** (`stark::install_leanvm`, `stark::leanvm`): real leanVM proofs,
  made and checked in this process by `lean_vm` at `17cb5cc6` (bindings
  v0.19.2, `leanvm::LEANVM_REV`), the release pq-devnet-2 runs for its
  signer, prover and verifier. It proves the same guest as pq-devnet-1's
  v0.19.0 (`PROTOCOL_VERSION` 1 in both), so each verifies the other's
  proofs and signatures. A statement list maps to leanVM claims as
  Lighthouse maps it: the sorted, deduplicated `(public key, message)` pairs,
  the empty proof for no claims, and merges folded sixteen children
  (`MAX_RECURSIONS`) at a time. The node installs it itself, as soon as
  `--network` resolves to a network that schedules PQ, after
  `lean_vm::setup` starts the prover's pool (`--pq-prover-threads`, 0 for
  one thread per core, and never more than the cores) and builds its
  aggregation program. leanVM proves one proof at a time per process;
  verifying takes no lock and runs on the calling thread, so it does not
  wait for a proof.
- **The self-check.** Setup ends by proving and verifying one throwaway
  signature, and checking the proof does not verify against another claim.
  A prover that cannot run on the machine stops the node at startup rather
  than missing every aggregation duty, and the `leanVM prover ready` line
  carries what the proof and its check took.
- **Panics stay inside.** In a sidecar, an input that crashed leanVM cost
  that process a restart. In the node, the caller is the thread importing a
  block or judging gossip, and the proof bytes are a peer's. Every call into
  leanVM is wrapped (`leanvm::guarded`): a panic in the verifier reads as a
  proof that does not verify, one in the prover as a proof that was not
  made, and both are logged as `leanVM panicked`.
- **The build.** leanVM's experimental prover (the one pq-devnet-0's sidecar
  ran; the same proofs as the stable one, faster). The image builds with the
  `leanvm-cpu-tiers` feature and leanVM's `scripts/tier-rustc` as
  `RUSTC_WRAPPER` (the Dockerfile fetches it at the pinned revision): the
  prover is compiled once more per CPU tier (AVX-512, GFNI and VPCLMULQDQ
  on x86-64, SHA3 on arm64) and picks the fastest one the host has at run
  time, as the other clients' leanVM builds do. Every other crate keeps the
  portable baseline in `.cargo/config.toml`. A build without the feature,
  which is what `cargo build` gives, proves on that baseline alone, and
  leanVM says so on stderr at the first proof when the CPU has more.
- **What it costs.** `ethlambda pq-prover-check` proves and verifies an
  aggregate of `--signatures` claims (128 by default) on the machine it runs
  on and reports each round against a seat's proving window, 2.4 s of a
  12-second slot. On 14 cores of an Apple M4 Max, a `release-fast` build
  proves 128 signatures in about 0.28 s and 512 in about 0.86 s; verifying
  takes about 6 ms either way, and the proofs are 160 to 200 KB.
- **What it costs on a running node.** The node's `/metrics` times every
  committee proof, block-proof merge and proof verification, and when in the
  slot attestations and aggregates arrive: see
  [metrics.md](./metrics.md#pq-aggregation-timing).

pq-devnet-0 ran the prover as a separate `leanvm-sidecar` (bindings v0.15.0),
which the image built and its `ethlambda-pq` supervisor started and
restarted; while it restarted, gossip aggregates were IGNOREd
(`prover_unreachable`). v0.17.0 removed the sidecar and its client API, so
the image builds none, nothing can be unreachable, and `ethlambda-pq` is a
shim that execs `ethlambda` (`LEANVM_THREADS` becomes `--pq-prover-threads`)
for launchers that still call it. A proof from a leanVM revision with
another `PROTOCOL_VERSION` does not verify (v0.19.0 through v0.19.2 share
theirs), and nothing on the wire says why: the root `leanvm-revision`
file names the pin, and the image records it at
`/usr/local/share/ethlambda/leanvm-revision`.

The encodings are not interchangeable, so every node of a network must use
the same backend; the PQ devnet runs leanVM. A leanVM proof does not attest
the leaf a signature was made at, so the leanVM backend checks that each key
signed the message at *some* leaf (`docs/spec_deviations.md`). On
pq-devnet-0, Lighthouse's blocks replayed through ethlambda's state
transition with every proof verified this way, state root for state root.

### Leaves

XMSS is stateful: signing two messages at one leaf breaks the key. The fork
assigns every message a leaf:

| Leaves | Used by |
| --- | --- |
| `0 .. 2^15` (reserved) | voluntary exits, preregistrations (signed for the EL contracts) |
| `2^15 + epoch` | the attestation for target `epoch` |
| the next `2^30` | builder bids, any leaf once |
| `... + 8 * slot + offset` | per slot: proposal (0), aggregate (1), PTC vote (2), proposer preferences (3), envelope (4) |

A signature carries its leaf index, and every check requires the leaf its
message may use (`compute_xmss_leaf_index`, `is_builder_bid_leaf_index`).

## How the state holds XMSS keys

A PQ `Validator` has a 32-byte `XMSSPubkey` and a `vrf_root` where every
earlier fork's has a 48-byte BLS key. Every registry accessor on `BeaconState`
hands out the shared `Validator` record, and most of the state transition
reads only its balances, epochs and credentials. So the PQ registry element,
`pq::Validator`, holds the shared record with its key in the 48-byte form an
execution-layer request names an XMSS key by (16 zero bytes, then the key:
`XmssPubkey::to_request_key`) and the VRF root beside it. Its SSZ encoding and
merkleization are written by hand through the specification's nine-field
`ValidatorRecord`, so its bytes and roots are the PQ container's exactly.

That representation is also the one the specification compares request keys
in: after a request is checked not to be legacy (`is_legacy_pubkey`), the
specification's `XMSSPubkey(request.pubkey[16:]) in validator_pubkeys` is the
48-byte comparison electra's request processing already makes. That is why
the PQ withdrawal and consolidation requests are electra's, behind the legacy
check.

The builder registry gets the same treatment (`pq::Builders`, gloas's records
in memory, `BuilderRecord` on the wire).

## The gloas-family view

Gloas, EIP-8483 and PQ states are separate structs, since each derives its own
SSZ shape (EIP-7495 progressive containers, with the fields PQ removes left as
gaps in the merkle tree via `active_fields`). They share every field the
EIP-7732 machinery reads, at the same types. `GloasFamily` and
`GloasFamilyMut` (`containers/gloas_family.rs`) borrow those fields from any of
the three, and `helpers::gloas::gloas_state(_ref)` return them, so the gloas
state transition (withdrawals, bids, payments, the PTC window, attestation
participation) runs on all three without a copy per fork. The view carries
`fork`, for the few rules that differ.

## A newer gloas underneath

The `pq` branch is based on a consensus-specs `master` newer than this
repository's pin (`v1.7.0-beta.2`). Three gloas state-transition rules changed
in between, and the PQ text depends on them, so they apply from EIP-8483 on
while gloas keeps its pinned rules. Four fork-choice rules changed for every
fork too, and those are not applied to any fork yet, the PQ forks included. See
`docs/spec_deviations.md` for both lists.

## Committees

The PQ fork caps a slot's committees at `X_MAX_COMMITTEE_COUNT_PER_SLOT` (16
on mainnet, 4 on minimal), unless the network's `config.yaml` defines
`X_COMMITTEE_COUNTS` (`ethereum/consensus-specs#5879`, pq-devnet-2): a non-empty
list of positive committee-count caps, each at most `MAX_COMMITTEES_PER_SLOT_PQ`,
cycled across 8-epoch stages (`X_COMMITTEE_COUNTS[(epoch // 8) % len]`) so a
single devnet exercises multiple committee geometries (`[16, 8, 4, 2, 1]`).
When `X_COMMITTEE_COUNTS` is empty or omitted, the node falls back to
`X_MAX_COMMITTEE_COUNT_PER_SLOT` (`network::select_committee_cap`). For a
PQ-from-genesis network (`PQ_FORK_EPOCH == 0`), startup verifies that active
validators at genesis can sustain every configured cap
(`active_validators // SLOTS_PER_EPOCH // TARGET_COMMITTEE_SIZE >= max_cap`)
and that `genesis.ssz`'s `aggregation_committee_window` matches epoch 0..=2's
committee counts; resuming a data directory refuses any change to either
`X_MAX_COMMITTEE_COUNT_PER_SLOT` or `X_COMMITTEE_COUNTS`. Gossipsub peer scoring
updates expected aggregators per epoch from the active stage's committee count,
and `GET /eth/v1/config/spec` serializes `X_COMMITTEE_COUNTS` as decimal strings
when non-empty.

Aggregators are no longer self-selected: each beacon committee has an
aggregation committee of up to `AGGREGATORS_PER_COMMITTEE` validators sampled
by effective balance, kept in the state's `aggregation_committee_window` for the
previous, current and lookahead epochs.

## The VRF tree

XMSS signatures are not unique, so a RANDAO reveal signed with one could be
ground. A validator instead has a secret for each slot,
`compute_vrf_secret(vrf_seed, slot)`, and registers as its VRF root the root
of a Merkle tree of depth `VRF_TREE_DEPTH` (31), hashed with Keccak-256,
whose leaf for a slot is `compute_vrf_leaf(secret, slot)`: a hash of
`VRF_LEAF_DOMAIN`, the secret and the slot. The reveal is the secret followed
by the leaf's branch, and `process_randao` mixes the secret in.

Two consequences, both deliberate in the specification:

- **A reveal discloses only its own slot's secret.** The branch holds
  commitments, never secrets. (Before `b5d422b2` the leaf was the secret
  itself, so the sibling leaf in a branch was the neighbouring slot's reveal.)
- **The root costs the whole tree.** A leaf commits to its index, so no two
  leaves are equal and no subtree can be reused: the root takes three
  Keccak-256 calls for each of `2^31` leaves, about 100 seconds of all 14
  cores of an Apple M4 Max (`vrf::tests::the_whole_tree_...`, `--ignored`).

`is_valid_vrf_proof` folds the branch itself (`vrf::fold_vrf_branch`), not
through the SHA-256 `is_valid_merkle_branch`. The leaf commits to the whole
slot while the branch reads only its low 31 bits, so a proof for `slot` does
not open `slot + 2^31`.

## Inclusion delay

A PQ block includes attestations from at least
`MIN_ATTESTATION_INCLUSION_DELAY_PQ` (2) slots before it, which gives the
proposer a slot to receive aggregates and merge their proofs into the block's.
The timely-head flag needs exactly that delay, and since the attested block can
then be the grandparent, its payload vote is checked against the availability
bit at its own slot (`get_latest_block_slot`) rather than the parent's. Gloas's
`process_attestation` and `get_attestation_participation_flag_indices` serve
PQ, and take the delay from the state's fork
(`helpers::pq::min_attestation_inclusion_delay`).

## Validator duties

From `pq-devnet-2` on, PQ keys no longer derive from BLS signing keys. Instead,
each account's 32-byte PQ seed derives via **ERC-8517** (`ethlambda_crypto::pq_keys`)
from a BIP-39 seed at the all-hardened path
`m/5326/3600/<chain_id>/<role>/<account>` (`HMAC-SHA512("Ethereum PQ seed", seed)`,
hardened child steps, then `HKDF-Expand-SHA256` with info `"leanXMSS key"` and,
for validator role `0`, `"VRF key"`; builder role `1` derives no VRF seed).
Out-of-range inputs (`seed` outside `16..=64` bytes, `chain_id` outside
`[1, 2^31)`, unsupported `role`, or `account >= 2^31`) are refused rather than
wrapped.

`ethlambda validator` loads PQ validator seeds from three sources, refusing any
entry whose `chain_id` disagrees with the beacon node's `DEPOSIT_CHAIN_ID`:

1. **ERC-8519 v5 `"leanxmss"` keystores** (`version: 5`, `scheme: "leanxmss"`,
   32-byte `secret` = ERC-8517 account seed, 64-byte `pubkey` = 32-byte
   `XMSSPubkey` || 32-byte `vrf_root` or zeros) discovered in `--validators-dir`
   or imported via `POST /eth/v1/keystores` (reported with their 48-byte
   zero-padded request pubkey).
2. **`--pq-mnemonic` + `--pq-account-min`..`--pq-account-max`** (with optional
   `--pq-passphrase`, `--pq-chain-id`, and `--pq-role`).
3. **`--pq-seeds-file`**, reading `eth2-val-tools pq-seeds` JSON / JSON-lines
   entries or `0x`-prefixed 32-byte hex seeds.

The registry names a validator by its XMSS key, which the Beacon API carries as
its 32 bytes (or 48-byte request form; the client reads either). Key generation
builds two bottom trees per key, which takes under a minute for 16 validators.

A key's leanXMSS trees come from the first source that has them, and no duty
starts until every key has the bottom trees its current duties sign in:

1. The trees a previous start stored in
   `<validators-dir>/pq_xmss_trees/0x<xmss pubkey>.bin`: a format header,
   the key's public key, leanVM's `cache_to_bytes` (the top tree's cached
   level and those of the bottom trees it last used, at most four; about
   25 KB), and an HMAC-SHA256 tag under a key derived from the XMSS seed, so
   only a file this client wrote for this seed loads. leanVM then checks the
   trees against the public key and seed, and the public key must be the
   registry's when that was read. The file is written whenever the key
   builds a bottom tree: at startup, in the background lookahead, or at a
   signature. Lighthouse's and Teku's PQ branches keep the same file
   (`xmss_cache.rs`, `XmssTreeCacheFile`), authenticated the same way.
2. With `--xmss-cache-url` (a URL or a path), the key's record in
   ethereum-package's `xmss_cache_url` file, read at the validator index the
   registry gives the key's public parameter (only for keys with nothing
   stored, so a restart with every key stored does not wait for the
   registry).
3. The key, generated from its seed (about 2.4 s).

Nothing lets a key skip a bottom tree. Each duty's leaf is fixed by the fork
(see [Leaves](#leaves)), and the path from a leaf needs all `2^16` leaves of
its tree. The attestation leaves stay in bottom tree 0 for 32768 epochs, but
the per-slot leaves take eight leaves a slot whatever the validator's duties,
so every key needs a new tree after slot 4096 and every 8192 slots after,
past the two genesis-era trees the `xmss_cache_url` file holds. Without the
store, every restart on the PQ devnet past slot 4096 built that tree again for
every key before any duty ran: 13 minutes for 625 keys.

The VRF tree takes minutes per key (see [The VRF tree](#the-vrf-tree)) and
only a proposal reads it, so the keys attest at once and a background thread
prepares the trees one after another, each from the first source that has
it:

1. The tree a previous start stored in
   `<validators-dir>/pq_vrf_trees/0x<bls pubkey>.bin`, checked against the
   seed and its stored root.
2. With `--vrf-state-url` (a URL or a path), the key's record in a file of
   precomputed states, read at its validator index: ethereum-package's
   `vrf_state_url` format, 1028 bytes a validator (the root, four zero
   bytes, then leaf 0's branch), which `ethlambda pq-keys` writes. The
   record must fold the key's own leaf 0 to its root, so a record of another
   validator's, or of another VRF rule's, falls through to the next source.
   A proof then hashes only the leaves below the slot's highest bit, a few
   milliseconds on a young chain. The validator index comes from the beacon
   node, which is asked with no time limit while it is unreachable or syncing
   (a client that gave up after two minutes, as it still does for the
   leanXMSS cache, hashed every key's tree instead when it started before its
   node), and for up to two minutes once a synced node still knows none of
   the keys so keys loaded ahead of deposit inclusion still precompute their
   trees. Each fetched record is adopted as it arrives; a record that cannot
   be read is tried five times over about half a minute, and once a record
   still fails the remaining fetches stop so earlier keys keep their states
   and the rest start hashing. One warning names how many
   keys fell through and why (`no_index`, `no_record`, `unreadable`,
   `refused`, with the first refusal's error).
3. The whole tree, hashed. It keeps the `2^15` nodes 16 levels above the
   leaves (1 MiB, commitments only, so no secret), and a proof rebuilds one
   `2^16`-leaf subtree, about 30 ms. The hashing runs in a rayon pool of its
   own, one thread short of the cores: leanXMSS signing parallelizes on
   rayon's global pool, which runs a job from outside it only once a
   worker's queue is empty, so a tree hashed there held every attestation,
   aggregate and PTC vote signature until it was done.

Whatever the source, the tree is stored for the next start. A proposal that
falls before its key's tree is ready is missed (`the VRF tree is still being
hashed`).

Each duty signs at the leaf the fork assigns it (see [Leaves](#leaves)): the
attestation at its target epoch's, the others at the slot's own offset. The
client refuses to sign two different roots at one leaf, and keeps the record
in `<validators-dir>/pq_signed_leaves.bin`, each leaf written and synced
before its signature exists, so a restart cannot sign a leaf twice either.
The record is opened at startup on every network that schedules PQ, before
any key is registered and whether or not the directory holds a key yet, and
again (a no-op for the same directory) before the keymanager API registers an
imported key; with no record open no leaf is claimed and nothing is signed
(`PqSignError::NoRecord`). A write to it that fails part-way is cut back to
the last whole record, and that batch's leaves are not claimed. If the file
cannot be cut back it may end in a fragment, and records appended behind a
fragment would read back as other leaves, so the client claims no new leaf
until a restart, which drops the torn tail. Until then the keymanager API
refuses to import a PQ key, which could sign nothing new.
A duty's keys sign as one batch: its leaves are written with one sync, then
the keys sign in parallel on rayon's global pool (leanVM signs on one
thread; a signature recomputes a 256th of its bottom tree, roughly 10 ms on
a core), on tokio's blocking pool rather than the duty's task.
A start drops the leaves of slots more than two epochs back, which nothing
asks for again.

That record is one client's. A second client running the same keys from its
own directory keeps its own, and signs at the same leaves (the validators
directory itself is locked, so two clients cannot share one). With
`--enable-doppelganger-protection` a key therefore signs nothing on this fork
until the check clears it, payload votes and proposer preferences included:
see [Doppelganger protection](./cli.md#doppelganger-protection).

- **Attesting**: a `SingleAttestation` signed at the target epoch's leaf,
  published on one of PQ's 16 subnets. Each one is published as soon as its
  signature exists (`AttestationService::publish_pq_as_signed`,
  `pq::sign_each`), with whatever else was signed by then, not once the
  slot's batch is signed: a key that has to build a bottom tree first takes
  seconds, and held for it, every other key's vote would miss the
  aggregators' cutoff too. The client votes once a beacon node
  reports a non-optimistic `head` at the slot whose block the attestation
  data names, or at the attestation deadline otherwise (`head_monitor`, as at
  every fork); it used to wait for the deadline every slot, which put its
  votes behind every client that votes on the block. The node checks a
  submitted batch in parallel, off the async executor, and publishes it in
  submission order.
- **The PTC vote**: as gloas's, signed at the slot's PTC leaf, on the slot's
  `execution_payload_available` or at the PTC deadline.
- **Proposing**: the client sends its VRF proof for the slot (the RANDAO
  reveal) to `POST /eth/v1/validator/pq_blocks/{slot}`, signs the block and
  the envelope revealing its self-built payload at their leaves, and publishes
  both. The payload is built toward the gas target of the proposer's own PQ
  preferences for the slot (the network's `GAS_LIMIT_SCHEDULE`, unless
  `--gas-limit` or the keymanager says otherwise), else the parent's gas
  limit, which would hold the chain's limit where it is. The block's attestations are packed a third of a slot ahead, when
  the chain actor starts the slot's payload build for a proposer a validator
  client registered here (`ethlambda_blockchain::pq_attestation_packing`):
  it picks, from the aggregates it validated, what `process_attestation`
  accepts at the slot and credits someone new, as `compute_on_chain_aggregate`
  shapes them, and merges their proofs in `process_stark`'s order with
  leanVM. A block at `N` packs aggregates from `N - 2` and earlier, all held
  by then. Production takes that result when it is for the head it builds on
  and the pool still holds what it was packed from, and otherwise packs
  while the execution client builds the payload, as it always did. A merge
  must end three quarters of the way to the attestation deadline
  (Lighthouse's bound). One child needs no merge; when more do not finish in
  time, the block packs the most valuable single-committee attestation
  alone, whose proof is the block's as it is. A two-child merge took about
  0.6 s on pq-devnet-0's sidecar and up to about 2 s in process in
  pq-devnet-1's first hours (about four seconds on the local devnet's VM,
  for Lighthouse too), which is what packing ahead takes off every block's
  path.
  The block also packs the pool's PQ slashings (`pack_pq_slashings`), chosen
  as electra's are: each candidate is run through PQ's `process_*` on a
  scratch copy of the block's pre-state with the ones kept before it applied,
  so one the state no longer accepts is left out alone. Proposer slashings
  go first, up to the block's limit; the attester slashings are ranked by how
  many validators each would still slash after those, and a PQ block holds
  one. An attester slashing's two proofs are therefore verified twice on the
  way into a block (to choose it, and in `process_block`), so the choosing
  and the assembly run on the blocking pool, and a block already past its
  merge budget (three quarters of the attestation deadline) leaves the
  slashings pooled for a later one. A build that still fails is retried
  without its attestations, then without its slashings as well.
  A payload with blobs keeps them on the node that built it, and the
  envelope's publication builds the data columns from them and gossips them
  with it (PQ keeps gloas's sidecar).
- **Proposer preferences**: from the epoch before a proposal, signed with
  leanXMSS at the proposal slot's preferences leaf, over gloas's signing root,
  and submitted under the `pq` header; the node judges them by gloas's rules
  over its PQ builder market and gossips them. A slot's leaf takes one
  message, so the client signs a slot's preferences once: a reorg that moves
  the dependent root leaves the slot without preferences rather than with
  two, as `pq/p2p-interface.md` asks.
- **Aggregating**: a PQ aggregator is a member of its committee's
  aggregation committee, which the attester duties report as
  `is_aggregator`, with its seat in it as `aggregator_position`. The seats
  are staggered (PQ `validator.md`, "Construct aggregate"): the one at
  `position` stops collecting at `get_aggregation_cutoff_ms(position)`
  (`AGGREGATION_CUTOFF_BPS` plus `position` times `AGGREGATOR_DELAY_BPS`) and
  broadcasts at `get_aggregate_due_ms(position)` (`AGGREGATE_DUE_BPS_PQ` plus
  the same delay); on a 12-second slot that is 4.8 s and 7.2 s for the first
  seat, each later one 0.6 s after. Proving takes seconds, so the node proves
  ahead, as Lighthouse's PQ branch does: the client's committee subscriptions
  join the committee's subnet and register it with the aggregating validator,
  the node keeps the validated votes' signatures for registered committees,
  and at each seat's cutoff proves what it has for the committees one of its
  validators holds that seat in. A node holding two seats of one committee
  proves at the later one only if a vote arrived since the earlier one's
  proof (`PqSignaturePool::is_proven`): otherwise the aggregate would be the
  same, for as long again on a prover that makes one proof at a time. A
  proof not ready by its seat's broadcast time is discarded, and proving
  time grows with the signatures proved (about 2 ms each on 14 cores of an
  Apple M4 Max: 0.3 s for 128, 1.8 s for 1,024, 5 s for 2,048), so a
  committee that collected more than the time left holds is proved in part:
  the first of its attesters in committee order, as many as fit three
  quarters of the time left at the rate this host's earlier committee proofs
  ran at (3 ms a signature until one was timed; a slower proof is believed at
  once, a faster one by half; a proof of fewer than 64 signatures is not
  counted, unless the rate is what cut it that small and it ran faster than
  the rate, so that one proof that waited for the prover cannot shrink every
  later one for good). A proof of a few signatures takes longer than that
  rate says, since a proof costs something whatever it holds, so the proofs
  of fewer than 64 signatures also tell what a small proof takes (a faster
  one believed at once, a slower one by half, at most 0.5 s), and no proof
  is started with less usable time left than that: it would end late, seat
  after seat. Each proof that figure stops lowers it by an eighth, so that
  one slow proof cannot stop them for good. With `X_COMMITTEE_COUNTS` at one committee per
  slot, 2,048 validators on a 65,536-validator network, that is an aggregate
  of some 900 attesters in place of none. A later seat of the node proves a
  part of the same vote only if a larger one fits than the part it holds,
  since the pools keep the aggregate with the most attesters.
  `lean_beacon_pq_committee_signatures_left_out_total` counts what was left
  out. The
  client asks for each aggregate at its seat's broadcast time, every seat on
  its own, so a request the node holds while a proof is still being made
  does not delay the seats after it; `GET aggregate_attestation` answers the proved
  aggregate and its proof, or a 404 when an aggregate already broadcast for
  the committee, gossip's or this node's, covers every attester of it
  (`should_broadcast_aggregate`). The client signs the `AggregateAndProof` at
  the slot's aggregate leaf.

## Running a devnet

ethpandaops/ethereum-package's `pq` branch runs PQ-at-genesis devnets with
ethlambda as beacon node, validator client or both. This branch targets
pq-devnet-2: consensus-specs `pq` at `66f143ec` and leanVM bindings v0.19.2
(v0.19.0, pq-devnet-1's, makes and verifies the same proofs; see
[Proofs](#proofs)). The example below names pq-devnet-0's images for the
other clients; swap in their pq-devnet-2 images. A data directory in which a
build from before this pin left PQ states is refused at startup, since its
preregistration deadlines are slots (`pq_state_revision`, see
[data_storage.md](./data_storage.md#format-and-shape-tags)): wipe it. Build
the image from the repository root (`docker build -t ethlambda:pq-local .`:
the node proves in process, so there is no sidecar to ship), then `kurtosis run
--enclave pq <ethereum-package at pq> --args-file params.yaml` with, for
example, ethlambda next to Teku and Lodestar, and Silver's beacon node behind
ethlambda's validator client (Silver has no client of its own):

```yaml
participants:
  - el_type: geth
    el_image: ethpandaops/geth:glamsterdam-devnet-8
    cl_type: ethlambda
    cl_image: ethlambda:pq-local
    cl_extra_params:
      - --pq-prover-threads=2
    vc_type: ethlambda
    vc_image: ethlambda:pq-local
    validator_count: 16
    supernode: true
  - el_type: geth
    el_image: ethpandaops/geth:glamsterdam-devnet-8
    cl_type: teku
    cl_image: ethpandaops/teku:pq-devnet-0
    vc_image: ethpandaops/teku:pq-devnet-0
    validator_count: 16
    supernode: true
  - el_type: geth
    el_image: ethpandaops/geth:glamsterdam-devnet-8
    cl_type: lodestar
    cl_image: ethpandaops/lodestar:pq-devnet-0
    vc_image: ethpandaops/lodestar:pq-devnet-0
    validator_count: 16
  - el_type: geth
    el_image: ethpandaops/geth:glamsterdam-devnet-8
    cl_type: silver
    cl_image: ethpandaops/silver:pq-devnet-0
    vc_type: ethlambda
    vc_image: ethlambda:pq-local
    validator_count: 16
network_params:
  preset: mainnet
  gloas_fork_epoch: 0
  pq_fork_epoch: 0
  genesis_delay: 240
```

`el_image` is the execution client the pq-devnet-0 notes name; without it the
package runs `ethereum/client-go:latest`.

What the package does for ethlambda on a PQ network:

- It runs the beacon node as `ethlambda-pq beacon <flags>`, pq-devnet-0's
  sidecar supervisor, which is now a shim that execs `ethlambda` (see
  [Proofs](#proofs)); `LEANVM_THREADS`, if set, becomes
  `--pq-prover-threads`.
- It passes the validator client `--init-slashing-protection` and, for its
  default mnemonic, the leanXMSS tree caches and VRF tree states it
  publishes for that mnemonic's first 10000 validators (`--xmss-cache-url`,
  `--vrf-state-url`). The client refuses a flag given twice, so
  `vc_extra_params` must not repeat them.
- Its genesis generator gives each validator the leanXMSS key and VRF seed
  derived via ERC-8517 (`m/5326/3600/<chain_id>/0/<account>`). For another
  mnemonic, or past the published 10000, `ethlambda pq-keys --mnemonic ...
  --chain-id <DEPOSIT_CHAIN_ID> --count N --write-xmss-cache --output-dir keys`
  writes the key file the generator reads (`xmss_pubkey_url`), the VRF states
  (`vrf_state_url`), and the leanXMSS tree caches (`xmss_cache_url`); every root
  hashes a whole tree, minutes a validator, and the run is resumable.
- Both `ethlambda beacon` and `ethlambda validator` accept
  `--telemetry-events=pq` to export `eth.telemetry/0.6` structured PQ
  measurement events (`pq.context`, `pq.aggregate_received`,
  `pq.aggregate_processed`, `pq.aggregate_publication`,
  `pq.aggregate_receive_incomplete`, `pq.operation_admitted`,
  `pq.operation_completed`, `pq.duty_scheduled`, `pq.duty_completed`,
  `pq.aggregate_traffic`) over OTLP Logs (`grpc` or `http/protobuf`) configured
  via standard `OTEL_*` environment variables (`OTEL_EXPORTER_OTLP_LOGS_*`,
  `OTEL_RESOURCE_ATTRIBUTES` with `eth.node.id`, `OTEL_SERVICE_NAME`), alongside
  the `pq_measurement_*` Prometheus exporter-health counters.
  The contract is [ethDreamer/pq-measurement-spec](https://github.com/ethDreamer/pq-measurement-spec)
  at wire 0.6 (registry 0.12.0): a duty's schedule names its nominal
  publication target (`scheduled_publish_unix_ns`), a completion carries no
  `late` flag, a duty abandoned at its cutoff (`missed_deadline`) carries
  that cutoff as `deadline_unix_ns`, and aggregate processing and publication
  use the `admission`, `decision_stage`, `result` and `closed` shapes. An
  aggregate is named by its transport (`{topic, transport: "gossipsub",
  gossip_message_id}`), and `pq.context` declares that transport under
  `aggregate_transports`: its identity rule (gossipsub's own message ID,
  `GOSSIPSUB_IDENTITY_RULE`), its receipt and publication hooks, and what a
  successful publish establishes (`acceptance = peer_queue`: `publish`
  returns `Ok` only once a recipient's send queue took the message). A
  publication carries its `handoff`, read where the Beacon API gives the
  aggregate to the network actor, and `origin_dispatch`, which gossipsub
  never times: `not_exposed` on an accepted result, `not_reached` on any
  other. That is the gossipsub transport; on this branch aggregates travel
  over Waggle, whose names, trackers and publications are in
  [Aggregates over Waggle](#aggregates-over-waggle). The
  beacon node's cutoff for a committee seat is the seat's broadcast time, where
  it stops proving and discards a proof finished later; the validator client's
  for a proposal is the slot's attestation time, where a block not yet handed
  to the node is abandoned, and stays unfinished there: the beacon node, the
  one process that sees the libp2p publication, owns every duty, and the
  validator client emits no duty events. The beacon node closes what it can
  see end: a committee duty once over all the vote groups its committee
  collected (each proved aggregate is registered before the API can hand it
  out; published at the first accepted broadcast; once the seat is done and
  every aggregate settled, failed, missed_deadline or suppressed, in that
  order), and a proposal duty as failed when its proposer's production
  request fails. A lost bookkeeping step leaves a duty unfinished but for a
  later accepted publication, and an aggregate the API handed out is settled
  only by its own aggregator's answer. PQ first
  receipts are kept for 64 slots (at least gossipsub's `seen_ttl`), and after
  an early eviction no first receipt is emitted until that window ends.
- `ethlambda beacon` also accepts `cl` (`--telemetry-events=cl` or `pq,cl`):
  the spec's consensus-object family, for signed beacon blocks and payload
  envelopes under a gloas or PQ digest. `eth.cl.object_received` is a gossip
  delivery's first observation, stamped at its delivery to the application
  (gossipsub's message-ID function has decompressed it once before);
  `eth.cl.object_processed` one summary per delivery, from decode through the
  gossip checks to the verdict reported to gossipsub (validation has no queue
  in front of it, so `submitted`/`admission` are `not_applicable`), closed as
  `expired` at the first hook two slots on (shutdown included) and
  `interrupted` at shutdown; a failed decode closes as `decode_error` even
  where gossip only ignores the message; `eth.cl.object_publication` this
  node's Beacon API blocks and envelopes, from the API's handoff (before the
  p2p actor's mailbox) to gossipsub's `publish` result, or closed as
  `interrupted`/`expired` when dropped or held past two slots before
  `publish`; `eth.cl.object_stage` the
  block and envelope `import` at the commit, the envelope's
  `data_availability` decision and its raw `engine_newPayloadV5` answer
  (`execution`, only with `--execution-endpoint`). A stage names the gossip
  attempt it belongs to through a token the object carries to the chain actor
  (`BlockArrival`, `ImportTimings`, `HeldEnvelope`), never by matching a root;
  req/resp deliveries are not receipts, and their stages name no owner. No
  hook waits for the family's state: what one cannot record is counted in
  `pq_measurement_observation_losses_total`, and pending summaries share
  their 4,096 budget with the stage correlations, registered only for an
  object that goes on to the chain actor. `eth.cl.context` describes every
  hook and its boundaries.
- The exporter is ethlambda's own (`prost` + `hyper`/`hyper-rustls` for gRPC
  over HTTP/2, `reqwest` for `http/protobuf`; no OpenTelemetry SDK), scope
  `ethlambda.eth.telemetry` version `0.12.0`. It reads every structured
  `partial_success`, never retries one, retries a retryable failure twice,
  and drains within the shutdown deadline, which also cuts off an export in
  flight, counting what it cuts off. Each family announces its own context
  and its records wait for it; a family's definite failure announces its
  context again before its next records, and a transport failure every
  family's.
- To check the records against the spec's own schemas and tools, run
  `PQ_EVENTS_DUMP=<file> cargo test -p ethlambda-telemetry --test pq_lifecycle`
  (the gossipsub hooks; `--test waggle_lifecycle` for the Waggle ones)
  and `CL_EVENTS_DUMP=<file> cargo test -p ethlambda-telemetry --test
  cl_lifecycle`: each writes the records its test exports as normalized JSON,
  the form `schemas/pq.schema.json`, `tools/cl.py` and `tools/readiness.py`
  check.

Before genesis, `docker run --rm --entrypoint ethlambda ethlambda:pq-local
pq-prover-check` on a devnet host says whether its prover keeps up with a
committee of 128 (see [Proofs](#proofs)).

Limits worth knowing:

- **At least 32 validators** on the mainnet preset: gloas's `compute_ptc`
  asserts every slot has an attester, so with fewer, epoch processing fails
  at the first epoch boundary (`compute_balance_weighted_selection: total >
  0`) and the chain stops. The specification does the same.
- **Memory.** A proof's buffers are now the node's own allocations, on top
  of everything else it holds, where they were a sidecar's. The node's
  jemalloc returns them to the kernel some seconds after the proof, as it
  does any freed memory. leanVM's own builds instead keep them
  (`dirty_decay_ms:-1`), so the next proof does not fault each page in
  again, at the price of the process holding its peak; the image's
  jemalloc reads `MALLOC_CONF`, so `MALLOC_CONF=dirty_decay_ms:-1` trades
  the same way, for the whole node. Not measured here.
- **Lighthouse's envelopes over req/resp.** Its `pq-devnet-0` image (last
  checked at `sha256:f571048f`) answered
  `execution_payload_envelopes_by_{range,root}` with a gloas-shaped envelope
  under the PQ digest, which ethlambda refuses, so an ethlambda node that
  fell behind could not catch up from Lighthouse alone (it can from another
  ethlambda node). Gossip is unaffected.

What shows interop working: the beacon APIs agree on the head and finality;
ethlambda's `lean_beacon_gossip_validation_total` is all `accept` (blocks,
envelopes, aggregates with their proofs checked by leanVM,
attestations, payload attestations, proposer preferences);
`lean_beacon_aggregate_total{outcome="applied"}` rises; every envelope is
`VALID` (`Execution payload envelope verified ... status=Valid`); every block
ethlambda's validator client publishes (`Published a PQ block`) is canonical
on the other clients, and their rejected-gossip counters stay empty for
ethlambda's messages.

What shows the published files in use: the genesis generator logs
`leanXMSS keys: 0 from cache, N fetched, 0 derived`, and on a first start
each ethlambda validator client logs `Derived the validators' PQ keys ...
stored=0 cached=N built=0 refused=0 trees_built=0` and `Every validator's VRF
tree is ready ... loaded=N hashed=0`, about a second each. A restart on the
same `--validators-dir` reads both from disk instead (`stored=N`), since the
first start writes every key's trees and VRF state there. VRF states
published for pq-devnet-0's rule (leaves revealed, before `b5d422b2`) fail
their check against the seed instead, and show as `loaded=0 hashed=N` after
minutes per key: the package has to publish states for pq-devnet-1's rule.

To check ethlambda alone, give two participants `cl_type: ethlambda` and
`vc_type: ethlambda` with 16 validators each (the 32 minimum), and no other
client. The key cache is best effort, and checking that takes a client
without stored trees: stop one validator client, move its
`pq_xmss_trees/` aside, and start it again with `--xmss-cache-url` pointing
at a file that does not exist. It logs `Could not read the leanXMSS cache;
building every key`, then `cached=0 built=16` after about 2.4 s a key spread
across the cores, and keeps doing its duties: each client holds half the
stake, so the chain justifies only while both attest.

## Spec fixtures

No consensus-specs release ships fixtures for either fork. The pyspec on the
`pq` branch generates them:

```sh
git clone https://github.com/ethereum/consensus-specs && cd consensus-specs
git checkout 66f143ec87da07452e3059b0954584014043125e
make test reftests=true fork=eip8483 preset=minimal
make test reftests=true fork=pq preset=minimal
```

`reftests/` then holds `tests/minimal/{eip8483,pq}/...`, which unpack beside
the release's own forks under `consensus-spec-tests/tests/minimal/`. Up to
`4c296784` the generator ran with XMSS inactive (key generation took minutes
in EthLib's reference implementation), so the fixtures carried stub
signatures and empty proofs; the spec-test binary calls
`helpers::pq::disable_xmss_verification` for that reason, which accepts
every XMSS signature and STARK proof the way the pyspec's inactive stubs do.
`GetLeafIndex` and the self-build empty signature are still read from the
bytes, as the pyspec's are. At this pin the generator signs with real
leanXMSS keys wherever a case has signatures on (`c3e76688`, py-lean-pq
0.19.0; block proofs are still the concatenation), so a case that expects a
bad signature to be refused cannot pass while the binary keeps verification
off: the binary has to verify where the case does before these fixtures
mean what they say.

The runners route both forks' cases already (operations, epoch processing,
fork choice, rewards; the new `validator_pq_registration_request`,
`builder_pq_registration_request`, `validator_preregistration_request`,
`builder_preregistration_request`, `voluntary_exit_request` and `randao`
handlers, and the `aggregation_committee_window` and `preregistration_expiry`
epoch steps), but have never run against fixtures: expect fixes once they are
generated.

## What remains

- Generate and run the fixtures above, and add the PQ containers to the
  `ssz_static` runner.
- The event stream for PQ gossip: accepted PQ messages raise no events.
- Following EIP-8483 (`ForkName::is_followed` is false for it): its block's
  cheap gossip rules, its `execution_payload` topic's decode and rules (its
  envelope is its own container), its fetched envelopes' checks, and its
  execution request limits. The envelope, engine and storage paths already
  take its envelope.
- The ENR's `attnets` keeps the pre-PQ backbone across the PQ boundary: ethrex's
  `DiscoveryServer` cannot replace the served record at runtime (the same gap
  as its `eth2` entry, see `CLAUDE.md`).
- Interop at pq-devnet-2's spec (`66f143ec`): not run yet. The devnet's
  notes (`notes.ethereum.org/@ethpandaops/pq-devnet-2`) settle what
  pq-devnet-1's left open, the key derivation (ERC-8517, which this client
  follows) and the genesis generator, so a mixed network needs every
  client's image at this pin: one that still stores `expiry_slot` computes
  another state root from the first preregistration on. An ethlambda-only
  network runs on files `ethlambda pq-keys` writes.
- PQ block production does not weigh builder bids: it self-builds, and the
  PQ builder market it would read is filled but unused.
