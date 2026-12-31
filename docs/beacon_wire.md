# The mainnet wire

`ethlambda beacon` follows the Ethereum Beacon Chain's gossip. This page
describes what it puts on the wire; [`discovery.md`](./discovery.md) covers the
discv5 stack it shares with lean, and [`cli.md`](./cli.md) the flags and the
startup order.

It follows, from its checkpoint anchor to the tip: a chain actor imports what
gossip announces and what range sync fetches, and the two block protocols serve
other peers from the same store. Fork choice learns its votes from block bodies
and from the aggregate topic, which is how it sees votes for the *current* head
rather than only ones at least a block old; see [Aggregate
attestations](#aggregate-attestations). It publishes only what its Beacon API clients submit (attestations, aggregates,
blocks with their columns, operations) and relays validated gossip. It also custodies
and serves a slice of the fulu data column matrix, and backbones a slice of the
attestation subnets, both sized and selected by its own node id; see [Data
column sidecars](#data-column-sidecars).

## Running it

```bash
ethlambda beacon \
  --node-key ./node-key \
  --gossipsub-port 9001
```

No flag is required, but that is only true for a built-in network:
`ethlambda beacon` on its own follows mainnet, since `--network` defaults to
`mainnet`. Sepolia, Hoodi and Platåberget are built in too, and any other network is a
`--network` naming a directory of published files (`config.yaml` and
`genesis.ssz`, see [`cli.md`](./cli.md)):

```bash
ethlambda beacon --network hoodi --checkpoint-sync-url https://checkpoint-sync.hoodi.ethpandaops.io
ethlambda beacon --network ./my-network --node-key ./node-key
```

`genesis_time` and `genesis_validators_root`, and therefore the fork digest,
are derived from the resolved network: a built-in network (`mainnet`,
`sepolia`, `hoodi`, `plataberget`) carries the two values as constants beside
its published `config.yaml` and bootnode list, and no genesis state; for a
loaded network they are read off that directory's own `genesis.ssz`. Nothing
about startup touches the network to get there. discv5 is forced on and needs no flag either: published mainnet
bootnodes are largely seed-only, so a crawl is how a peer is reached.

## The fork digest

Computed from the resolved network's genesis state and fork schedule, never
hardcoded as a digest. Startup derives the first one and a running node follows
the schedule from there (see below):

```
epoch        = (now - genesis_time) / (SECONDS_PER_SLOT * SLOTS_PER_EPOCH)
fork_version = the resolved network's fork schedule at epoch
base         = compute_fork_data_root(fork_version, genesis_validators_root)
digest       = base[..4]                                    if epoch <  FULU_FORK_EPOCH
             = xor(base, sha256(le64(bp.epoch) ++
                                le64(bp.max_blobs)))[..4]   if epoch >= FULU_FORK_EPOCH
```

`bp` is the latest blob-schedule entry at or before `epoch`, falling back to
`(ELECTRA_FORK_EPOCH, MAX_BLOBS_PER_BLOCK_ELECTRA)`. The fulu branch is
EIP-7892's, which is why mainnet's digest is `8c9f62fe` rather than fulu's bare
`82fae541`.

Startup logs the next boundary's epoch, wall-clock time, fork and digest. A
running node crosses it without a restart (`beacon::transition` in
`ethlambda-p2p`, driven by `beacon::fork_schedule`). Both fork activations and
blob-parameter-only forks move the digest, so both are boundaries. Following the
spec's "Transitioning the gossip" rules, the next digest's topics are joined
`SUBSCRIBE_LEAD_EPOCHS` before its boundary and the previous digest's topics
are left `UNSUBSCRIBE_LAG_EPOCHS` after it. At the boundary the node
publishes and advertises the new digest, bumps its metadata sequence number
and moves its discv5 admission filter, then publishes again the proposer
preferences whose earlier publish reached no peer (under Gossip). While the window is open a gossip
message's fork comes from its own topic's digest, and a `Status` on either
digest is answered, but range sync starts only from a peer on the current
digest (or the next one, within clock skew of the boundary).

The ENR this node serves over discv5 moves too: at the boundary its `eth2`
entry is replaced with the new `ENRForkID` and the record is re-signed under a
higher `seq`, so peers discovering the node afterwards read the digest it is on
now. See [discovery.md](./discovery.md#the-enr).

## Gossip

Seven global topics, `/eth2/{digest}/{name}/ssz_snappy`, plus two subnet
families this node's own node id selects a narrow slice of: the data column
subnets it custodies and the attestation subnets it backbones, both described
below. A gloas digest adds four more, `execution_payload`,
`payload_attestation_message`, `execution_payload_bid` and
`proposer_preferences`, which `BeaconTopics::for_fork` subscribes under gloas
digests and not under earlier ones (so one epoch before the fork, when the
digest is joined). A heze digest carries the same four; its
`execution_payload` messages are heze's envelope container, which the
handler decodes by the topic's digest's fork (the bytes do not say which fork's
container they are). An envelope is validated like a block
(its stateful half on the blocking pool) and goes to the chain actor on `Accept`
and on `Queue`, since the actor holds an envelope whose block is not imported
yet. A payload attestation is validated on the attestation permit pool and goes
to the actor on `Accept` only: a vote for a block not imported here is dropped,
since it is valid only within its own slot. Bids and preferences are the
builder market: they never reach the chain actor, which only hears, by
proposal slot, that preferences were accepted (from gossip or the Beacon API),
since its `payload_attributes` event carries the fee recipient and gas target
they name (`new_proposer_preferences`). Their rules live in
`state_transition::beacon::gossip::{execution_payload_bid, proposer_preferences}`,
the cheap half runs in p2p's triage (`p2p/src/beacon/builder_market.rs`) and the
stateful half on a permit pool of their own (`builder_validation_permits`), so
a bid burst cannot starve blocks, columns or attestations. Whatever is accepted
goes into the node's one shared `BuilderMarket`, which the Beacon API and block
production read. Neither is ever queued: a message whose parent or dependent
block is unknown is ignored. Preferences are judged before their signature is
checked, so their rules cost no more than the last few epochs' blocks: whether a
dependent root is possible is asked of the head's state, then of the live blocks
past the dependent slot (`Store::has_live_chain_child_after`), never of the whole
index, and a dependent state is advanced at most four epochs. A bid is capped at 196,932 decompressed bytes
(see the EIP-7688 bounds below). The node publishes both: a bid on the digest of
its slot, preferences on the digest of the proposal slot, which in the epoch
before gloas is the gloas digest already joined. Envelopes the node publishes
itself are recorded in the market, since gossip never echoes them. A bid's parent
payload has to be one fork choice verified; one only seen on gossip is IGNORE.

This node joins that digest's topics an epoch ahead, as Lighthouse does since
v8.3.0 and Prysm does, and so at the same moment as every peer that does: at
the start of the epoch before the boundary, which is also when the validator
client sends the next epoch's preferences. The first publish can therefore
find no peer on the topic yet. So a preference publish waits for a peer, as
Prysm's does. The market remembers, for each preference this node publishes,
whether it is still owed a publish (`BuilderMarket::record_preferences_publish`):
after a publish no peer was handed. One still owed is published again while
its slot is ahead (`publish_owed_proposer_preferences`):

- when a peer joins its topic (gossipsub's `Subscribed` event, which comes
  once the peer is counted on the topic; `on_peer_subscribed`). A subscription
  to any other topic, or to a digest this node does not hold, sends nothing;
- at every fork-digest switch. The new digest's first slot has started by
  then, so its preference is past helping and is left out.

Only a publish that found no peer subscribed can be retried: it left no trace
in the duplicate cache, so its retry goes out. One refused because every
peer's queue was full did leave its id there, so its retry is answered as a
duplicate, which ends the retries.

A preference that reached one peer is not sent again. A message's gossipsub id
is its topic and payload alone, and gossipsub keeps the id of every message it
handed to a peer, or received from one, for `seen_ttl` (two epochs) and refuses
to publish it again until then (`Duplicate`). Peers that join the topic later
get it only if a peer already on it relays it to them, which gossip does not
do for a message older than its gossip window. Lighthouse before v8.3.0 joins
two slots before the boundary, and Grandine 2.0.6 five, so on a network with
those they may miss the first epoch's preferences.

These four topics' own publishes read gossipsub's answer back
(`SwarmHandle::publish_reporting`), and the caller logs it. A publish of a bid,
a preference, an envelope or a payload attestation that no
peer was handed is logged at `warn` with gossipsub's reason
(`NoPeersSubscribedToTopic`, say), one gossipsub refuses as a duplicate at
`debug`, and `Published ... to gossipsub` at `info` only once a peer has it.
Every other topic's publish failures are logged by the swarm adapter, at
`debug`.

| Topic | Decoded as |
| --- | --- |
| `beacon_block` | `SignedBeaconBlock`, fork chosen by the block's slot |
| `beacon_aggregate_and_proof` | `SignedAggregateAndProof`, phase0, electra or gloas |
| `attester_slashing` | `AttesterSlashing`, phase0 or electra |
| `voluntary_exit` | `SignedVoluntaryExit` |
| `proposer_slashing` | `ProposerSlashing` |
| `bls_to_execution_change` | `SignedBLSToExecutionChange` |
| `sync_committee_contribution_and_proof` | `SignedContributionAndProof` |
| `sync_committee_{subnet_id}` | `SyncCommitteeMessage` (joined on request only) |
| `beacon_attestation_{subnet_id}` | `Attestation`, phase0 or electra's `SingleAttestation` (gloas keeps the latter) |
| `execution_payload` | `SignedExecutionPayloadEnvelope` (gloas's container under a gloas digest, heze's under a heze digest), gloas digests on |
| `payload_attestation_message` | `PayloadAttestationMessage`, gloas digests on |
| `execution_payload_bid` | `SignedExecutionPayloadBid`, gloas digests on |
| `proposer_preferences` | `SignedProposerPreferences`, gloas digests on |

`beacon_attestation_{0..63}` is no longer wholly unsubscribed. This node holds
`SUBNETS_PER_NODE` (2 on mainnet) long-lived subscriptions from that family,
chosen by `compute_subscribed_subnets(node_id, epoch)`, a public function of
this node's own discv5 node id in the same way `custody_columns` is, so any
peer can compute the set without asking. `p2p-interface.md` asks every beacon
node to hold them whether or not it runs validators: phase 0 has no shard
committees, so nothing else gives these subnets a stable membership for
validators to publish into. The subscription is therefore owed to the network
rather than to this node's head: this node verifies and relays what arrives on
it (see [Gossip validation](#gossip) below) but never applies it to fork
choice. A lighthouse node with no validators behaves the same way, subscribing
to its own node-id backbone and verifying what arrives on it while
`should_process_attestation` keeps it out of fork choice unless a local
aggregator duty or `--import-all-attestations` says otherwise.

One deliberate shortfall: the set is computed once at startup and kept for the
process's lifetime rather than rotating every `EPOCHS_PER_SUBNET_SUBSCRIPTION`
epochs. Lighthouse does the same, and reads that constant nowhere.

`sync_committee_{0..3}` is not in the startup set either: those subnets are
joined on demand, see [Sync committee subnets](#sync-committee-subnets).
`blob_sidecar_{subnet_id}` stays absent permanently: it is deneb's format
for blobs, deprecated at fulu in favor of the column matrix below.

`data_column_sidecar_{0..127}` is no longer in that absent list. This node
subscribes to `sampling_size(custody_group_count)` of them (the custody count
it started with, see [Validator custody](#validator-custody), floored by
`SAMPLES_PER_SLOT`; at the default `CUSTODY_REQUIREMENT` that is 8), chosen by
`custody_columns(node_id, …)`, a public function of this node's own discv5
node id (`das-core.md`), so any peer can compute the same set without asking.
`NUMBER_OF_CUSTODY_GROUPS` and `DATA_COLUMN_SIDECAR_SUBNET_COUNT` are equal
today, so a column is its own subnet with no reduction. That makes this
node's total subscription count the seven global topics plus its sampling size
plus `SUBNETS_PER_NODE`, still far short of a full subscription to every
attestation, sync-committee and data-column subnet, and narrower still than
`NUMBER_OF_CUSTODY_GROUPS` columns of custody, which is what a supernode
would carry alone. A sidecar decodes as
the fork-agnostic `DataColumnSidecar` enum, its fork taken from the topic's
digest (the bytes carry no tag): fulu's names its block by a signed header and
inclusion proof, gloas's by a slot and block root, with the commitments it is
checked against living in that block's bid. The checks it passes before this node keeps or
forwards it are described just below. How a kept sidecar is later served back
out over req/resp is under [Data column sidecars](#data-column-sidecars).

Every beacon message is held by gossipsub until it has a verdict
(`validate_messages()` is on for this wire only). Blocks, data column
sidecars, aggregates, subnet attestations and the four operation topics are all
validated by fulu's gossip rules, or gloas's modified ones
from the fork on (`ethlambda_state_transition::beacon::gossip`, one module per
topic family): the checks that need no state run inline in the p2p actor, the
rest on a bounded `spawn_blocking` task whose verdict comes back to the actor
(`crate::beacon::verdict`). Data columns and `sync_committee_{subnet_id}`
messages, which arrive in bursts, are checked in batches instead of a task each
(see [Checks in batches](#checks-in-batches)). Separate permit pools bound how
many run at once, so a burst on one family cannot starve another:
`gossip_validation_permits` for blocks and envelopes,
`attestation_validation_permits` for aggregates, subnet attestations and the
operation topics other than attester slashings, which have a pool of their
own (see below); bids and
preferences, sync committee messages and the recheck of parked votes have
theirs too, each described with its topic. A
mainnet slot carries up to `MAX_COMMITTEES_PER_SLOT *
TARGET_AGGREGATORS_PER_COMMITTEE` aggregates alone, arriving every slot rather
than only during a range sync, which is why that traffic needs a pool of its
own rather than sharing the block one. Each pool's occupancy,
refusals and blocking-pool queue delay are metrics, with the queries that tell
whether validation competes with block import: see "Validation contention" in
[`metrics.md`](metrics.md). Accept propagates the
message; a message whose dependency is not ready yet is IGNOREd. See
[Aggregate attestations](#aggregate-attestations) for the two topics with
their own section.

### Checks in batches

A block's data columns all arrive within a few hundred milliseconds, up to 128
of them, and so do a slot's sync committee messages, up to 512. Each used to be
checked alone: a KZG batch check or a pairing each, whose fixed cost is most of
it, and a message arriving with no permit free was dropped. Both kinds are now
queued (`crate::beacon::batched`) and taken by a few workers on the blocking
pool, each checking whatever is waiting together:

| Kind | At once | Workers | Waiting or running at most |
|---|---|---|---|
| `data_column_sidecar` | 16 (`KZG_BATCH_COLUMNS`), one KZG batch, one read of each gloas block | one a core, 8 at most | 512 (`COLUMN_VALIDATION_PERMITS`) |
| `sync_committee` | 64, one pairing batch, one read of the head state | 2 | 2,048 (`SYNC_MESSAGE_VALIDATION_PERMITS`) |

Nothing waits for a batch to fill: with a worker free a message is checked at
once and alone, and batches form from what arrives while every worker is busy.
Each message gets the verdict it would get alone, since a batch that fails is
checked again one by one. A message arriving with its pool full is
`Ignore(Overloaded)`, as for every other kind.

A block reaches the chain actor only once its proposer signature has
verified: on `Accept`, or on `Queue` for one whose parent has no post-state
yet but whose signature the cached head state checked. A block gossip could
not judge that far (no cached head state, a proposer that state does not
hold, or no free validation permit) is dropped, because the chain actor keeps
a waiting block unjudged until its parent and then its custody columns
arrive, and mainnet gossip carries altered copies of real blocks that no peer
has columns for. A real block dropped here still arrives through a child's
by-root fetch or range sync, and the chain actor checks the signature of
those too before it lets one wait (see
`lean_beacon_blocks_refused_before_waiting_total` in
[metrics.md](./metrics.md)). The one exception is a block waiting for its
parent whose proposer the head state does not hold: the actor parks it
rather than refusing it, since a node catching up after downtime has a head
older than the validators registered since, and range sync parks every block
behind a parent still held for its columns. A refused copy takes nothing
parked behind its root with it: the root does not cover the signature, so a
validly signed copy can still follow. Data column sidecars are, either way,
handed to the chain actor, which parks what it cannot import yet and imports
the rest
immediately, such as a sidecar whose slot merely falls outside its parent
state's proposer lookahead. The exception is a fulu sidecar whose parent has
no post-state yet and whose header signature no cached state can check (no
head or finalized checkpoint state cached, or a proposer newer than that
state): gossip ignores it, as it does such a block, and the chain checks drop
it rather than park it when it came over gossip, since each block root parked
takes one of its slot's four parking places. An aggregate reaches the chain actor only on `Accept`, carrying the
attesting indices gossip validation resolved. A subnet attestation never
reaches it at all, on any outcome: verifying and relaying it is the whole of
what this node owes the topic (see above), so there is nothing further for the
chain actor to do with one.

The rules above are fulu's, except that blocks, data columns, aggregates and
subnet attestations also have gloas rules. A gloas aggregate has electra's bytes
but its own progressive `Attestation`, so it decodes to its own
`SignedAggregateAndProof::Gloas` (the signed root differs); a gloas subnet
attestation is electra's `SingleAttestation` unchanged. In both, `data.index` is
the payload flag (0 or 1), and a vote for the full payload (1) is IGNOREd until
the block's envelope has been seen and its payload validated
(`verify_attestation_payload_status`). Such a vote also asks a peer for the
envelope by root, as the specification says a node SHOULD, at most once a slot
per block (`PayloadVoteFetches`, `req_resp/envelope_client.rs`): every member of
a committee casts one, and an envelope that arrived may still wait on its
columns or the execution client. The vote itself is not queued (a MAY). Gloas is a followed fork, so a block at
a gloas slot that fails to decode is REJECTed like one at any other followed
fork; `unsupported_fork` is kept for a fork the node does not follow
(`ForkName::is_followed`), none today. A gloas aggregate's aggregation bits are
a progressive bitlist with the limit electra's type has
(`MAX_VALIDATORS_PER_SLOT`), so a longer one fails to decode and is REJECTed
as malformed.

EIP-7688 makes the lists of four gloas messages progressive. The specification
gives each a limit, so each message has a largest encoding:
`MAX_SIGNED_AGGREGATE_AND_PROOF_SIZE`, `MAX_ATTESTER_SLASHING_SIZE` and
`MAX_SIGNED_EXECUTION_PAYLOAD_BID_SIZE` (constants of `beacon::preset`, as
large as the bounded types they replace) and
`compute_max_data_column_sidecar_size` (the largest blob count in the schedule).
On a gloas digest's topic, a payload whose snappy header declares more bytes
than its bound is REJECTed (`oversized`) before it is decompressed
(`p2p/src/beacon/size_bounds.rs`). A gloas sidecar in a by-root or by-range
answer is held to the same column bound, on the length its chunk declares and
before its frame is read; a chunk over it ends the stream.

On every topic a payload whose header declares more than its compressed bytes
can hold is refused before its output is allocated, the message id's own
decompression included (`gossipsub/encoding.rs`). Raw snappy's densest element
gives 64 bytes for 3, so the bound is 22 times the compressed size plus 64, which
no valid block passes. The id is computed on the swarm task for each of an RPC's
up to 1000 messages, so without it a few bytes a message had 10 MiB each
allocated and zeroed there. The id does not change: a payload snappy cannot
decompress takes the invalid-snappy domain either way.

Three deliberate departures from the gloas gossip rules, each for want of state
this node does not keep. Where the specification rejects a message whose block
failed validation, this node (having no bad-block cache) cannot tell that from
a block it has not finished importing, so it queues or ignores instead; the
matching `reject_block_failed_validation` vectors are in `SKIPPED`. An
`execution_payload` whose block state is not in the cache p2p reads (a parent
imported moments ago, say) is queued and forwarded to the chain actor, which
verifies every envelope itself, without being propagated. And a
`payload_attestation_message` is applied to fork choice after p2p, or the Beacon
API for a submitted one, verified its signature, with the actor re-checking only
the store-state conditions (known block, current slot, committee seat).

A gloas `data_column_sidecar` whose block has not been seen, or has no
post-state yet, is queued like any other, but its gossip verdict is held rather
than reported as `Ignore` at once (`p2p/src/beacon/deferred_columns.rs`). The
specification says a sidecar that passes this deferred validation MUST be
re-broadcast, and one that fails MUST cost its forwarding peers. Gossipsub
relays a message on a late `Accept`; publishing again would not work, since the
duplicate cache refuses a publish of bytes already received, and an `Ignore`
reported at once drops the message from gossipsub's cache. So the sidecar goes
through the chain checks as before (parked by the chain actor and rechecked
once its block imports), and the held verdict is reported when they decide:
`Accept` when the sidecar was handed to the chain actor, subject to the seen
cache like any accept; `Reject` or `Ignore` as the checks dropped it (an already
stored column is `Ignore`d, since storing says nothing of this copy, unless this
node published the same bytes from its execution client's blobs). One verdict
is held per block and column, at most 512 at once. A late `Reject` charges no
one yet: gossipsub's invalid-message penalty counts only on topics with score
parameters, and column topics have none (see [Peer scoring](#peer-scoring)).
Gossipsub is sure to hold a message for five 700 ms heartbeats (3.5 s), so a
verdict still held then is reported with its `Queue`: a block that arrives
later than that still gets the column stored, but the node does not relay it
(see [spec_deviations.md](./spec_deviations.md)). Fulu sidecars are unchanged:
the fulu specification asks for neither.

`voluntary_exit`, `proposer_slashing`, `attester_slashing` and
`bls_to_execution_change` are validated in p2p like aggregates, by
`gossip::operations`: the specification's `validate_*_gossip` functions
(consensus-specs v1.7.5), run against the fork-choice head's post-state
as it is, with no state advance and no `process_*`. A head behind the wall
clock's epoch is not held against the sender: see
[spec_deviations.md](./spec_deviations.md). The seen records (the
first valid exit or credential change per validator, proposer slashing per
proposer, and the validators an attester slashing slashes) live in
`SeenOperations`, are recorded only on `Accept` and never pruned, so an
operation a block already included and a peer re-gossips is IGNOREd rather than
REJECTed. An attester slashing's range and slashability checks run before its
BLS checks. Those can name two full signer sets, each signer's key validated
the first time it is seen, so attester slashings take two permits of their
own (`attester_slashing_validation_permits`, metric label
`attester_slashing`) and run their key checks, as do the Beacon API's pool
submissions of them, on a dedicated two-thread rayon pool
(`ATTESTER_SLASHING_POOL`): on rayon's global pool that work would queue ahead of block import's
signature checks, so a burst of slashings starves neither attestations nor
blocks. What Accepts goes into `Store::operation_pool`, in memory like the
attestation pool beside it, which block production packs from
(`pack_operations`), fulu and gloas blocks alike, bid blocks included (see
[rpc.md](./rpc.md#validator-endpoints)). An accepted attester slashing also
goes to the chain actor, as one submitted to the Beacon API's pool does, and
fork choice runs `on_attester_slashing` on it at once: the validators on both
halves stop counting towards any block's weight before a block includes it.
The rules run against an electra, fulu,
gloas or heze head; an older head IGNOREs (`state_unavailable`). Gloas changes one
of the four rules, ignoring attester slashings once they are disabled (EIP-8560,
below), and otherwise only that operation's container: EIP-7688 makes `IndexedAttestation` progressive, which
changes its merkle root, but no field, no limit and no byte of the encoding. An
`attester_slashing` payload is decoded in the container of its topic digest's
fork, not the fork of its votes' slot (evidence about an old vote is still the
current fork's payload type), then held in electra's shape by the rules, the
pool and block production (`BeaconOperation`), and converted to gloas's
container only for a gloas or heze block's body. Every gloas slashing fits that shape, since
both containers limit the indices to `MAX_VALIDATORS_PER_SLOT`; one with more
is REJECTed at decode. A phase0-shaped slashing (a pre-electra digest) is IGNOREd
(`no_consumer`). Publishing sends the same bytes under any digest from electra
on.

EIP-8560 (temporarily disable attester slashings) changes two topics from
`ATTESTER_SLASHINGS_DISABLED_EPOCH` on, before gloas or after it, and is enforced unless the node runs with
`--disable-eip-8560` (see [spec_deviations.md](./spec_deviations.md#eip-8560-attester-slashings-disabled)):

- `attester_slashing`: from `MAXIMUM_GOSSIP_CLOCK_DISPARITY` (500 ms) before
  `ATTESTER_SLASHINGS_DISABLED_EPOCH` starts on the wall clock, the specification's
  `is_future_epoch`, every message is IGNOREd (`attester_slashings_disabled`)
  before anything else, under any digest. p2p answers it before the payload is
  decompressed or decoded, so an oversized or undecodable payload is ignored too,
  and nothing reaches the seen records, the operation pool or the chain actor.
  Nothing is relayed. The clock is read again when a slashing's checks finish,
  which can be seconds later, so one that arrived before the rule applied is
  IGNOREd too if they end after.
- `beacon_block`: a block whose slot is in an epoch at or past
  `ATTESTER_SLASHINGS_DISABLED_EPOCH` and whose body carries any attester slashing is REJECTed
  (`attester_slashings_disabled`), right after the already-seen IGNORE
  (consensus-specs #6057), so such a block is REJECTed even from a future or
  finalized slot, or with an unknown parent. A block from an earlier epoch is
  never subject, whenever it arrives.

`sync_committee_contribution_and_proof` and the `sync_committee_{subnet_id}`
messages are validated in p2p on permit pools of their own
(`gossip::sync_committee`, `p2p/src/beacon/sync_committee.rs`), and accepted
ones go into the shared `SyncCommitteePool`. An undecodable payload on any
topic is REJECTed.

Publication runs on the Beacon API's `POST /eth/v2/beacon/blocks`, the only
path that puts a block of this node's own on the wire. It gossips the block on
`beacon_block`, then, if it carries blobs, all 128 data column sidecars, each on
`data_column_sidecar_{compute_subnet_for_data_column_sidecar(index)}` whether or
not this node custodies that subnet (publishing to a subnet one has not joined
goes through fanout), all under the digest the block's slot falls in. Operations
posted to the `pool/*` routes are published on their topics the same way, under
the digest of the wall-clock slot.

Both wires run one gossipsub configuration (`gossipsub_config`): a mesh of 8
(`mesh_n`, bounds 6 to 12), a 700 ms heartbeat, a message cache of 6
heartbeats gossiping the last 3, and payloads compressed with raw (unframed)
snappy. Only `seen_ttl` differs between them. Lean gossips three kinds,
`/leanconsensus/{fork_digest}/{block|aggregation|attestation_{subnet_id}}/ssz_snappy`,
whose `fork_digest` is four bytes in hex with no `0x` prefix, today the dummy
`12345678` every lean client agrees on (see
[discovery.md](./discovery.md#one-lean-devnet-is-not-separated-from-another)).
`validate_messages()` stays off there: lean's handlers report no verdict, so
gossipsub forwards a lean message without waiting for one, and turning it on
would stop lean gossip from propagating at all.

### Which subscriptions are kept

Gossipsub records every topic a peer subscribes to until the peer disconnects,
and a topic is stored under its name. Accepting every subscription would let
one connected peer grow that record without limit, with ever more topics or
with names megabytes long, so the node runs a subscription filter
(`p2p/src/subscription_filter.rs`): an allowlist.

A subscription is kept only for a topic this node could subscribe or publish
to: the global kinds, and every data column, attestation and sync committee
subnet, under every digest still held at the first epoch of the digest the
node starts on (`ForkSchedule::held_at`), and every later digest of the chain's schedule (fork and
blob-parameter boundaries alike; gloas's four kinds under gloas and heze digests only).
Those are every digest the node can hold for the rest of the process: an
earlier digest is still held for a couple of epochs after its successor's
boundary (always the previous one, and older ones too on a devnet forking at
consecutive epochs), and the schedule only moves forward. That holds while the
clock does. A clock stepped back to before those digests has the rollover join
one that is not listed, and the same filter gates this node's own joins, so the
rollover lists the digest first (`Allowlist::list`, on a handle the `P2PServer`
keeps to the list gossipsub filters by) and logs a warning. Unlisted, gossipsub
would refuse those joins while the rollover recorded them as held and left the
topics the node was on, and the node would hear and publish nothing until a
restart. A digest listed that late starts with no peer recorded on it: the
subscriptions peers sent while it was unlisted were dropped and are not sent
again, so its meshes fill as peers connect or subscribe again. The range is
taken from the start digest's first epoch, not the epoch the node starts at, so
the previous digest stays listed however long ago the chain left it.
The list is built at startup, so the next digest's topics are listed
before peers join them, and grows only by a digest the node itself joins. Every subnet is listed, not only the ones this node
joins, because fanout and flood publishing pick their peers from this record:
publishing a column or an attestation on a subnet this node has not joined
needs to know who is on it. A subscription to anything else (light client
updates, a digest the chain left before the node started, another chain's
digest, a made-up name) is dropped and costs the peer nothing.

The allowlist is also the bound on what one peer holds: at most every listed
topic, two digests' worth on mainnet today. No count limit is set beside it,
per peer or per RPC, because neither is worth its cost:

- **Per peer**, none is safe. A subscription refused for a count is never sent
  again, and how many digests a peer holds at once depends on its own client's
  join and leave timing, with each join counted before the leaves that follow
  it in later RPCs. A limit sized from this node's own window would leave a
  peer that holds one digest more out of that digest's meshes and fanout until
  it reconnected.
- **Per RPC**, gossipsub's `MaxCountSubscriptionFilter` refuses an RPC over
  the limit whole, with an error it logs at `ERROR`, naming the peer, and no
  score penalty or disconnect, so any connected peer could write error lines
  at will. What it saves is the length of one stall, not the work. Before the
  allowlist sees an RPC's subscriptions, gossipsub copies every topic name in
  it into a map, on the swarm task: about 0.15 µs an entry (measured on a copy
  of that pass, not in a running node), so some 0.2 s for a million short
  names in a 12 MB RPC. `max_control_message_size` is 1 MiB
  (`MAX_CONTROL_MESSAGE_SIZE`), which holds about 85,000 such names, some
  13 ms at the same cost per entry. A limit would refuse that RPC after one
  length check, but the same names split over RPCs under the limit cost the
  same in total, so what a peer can make the swarm task spend is bounded by
  the bytes it sends either way. The cap is what bounds one stall, and it
  cannot go much lower: an honest hello around a boundary and a large IHAVE
  both pass gossipsub's 16 KiB default, and a go-libp2p-pubsub peer (Prysm's
  stack) sends every topic's IHAVE of a heartbeat in one RPC, split at
  512 KiB of control from v0.17.0 on, so the cap is set to twice that
  (`gossipsub_config`). Before v0.17.0 that RPC was split only at the
  router's maximum message size, and Prysm v5.3.3 configures its older
  router with the Ethereum gossip frame size, larger than the cap: a
  heartbeat of such a peer naming full IHAVEs (5,000 ids, about 110 KB each)
  on more than nine topics at once would be refused. It used
  to be the frame bound (about 12 MB); it was lowered because gossipsub
  copies each cached message an IWANT names before checking how often the
  peer asked for it, so one RPC at the frame bound could name over 556,000
  ids, and under the cap fewer than 48,000. A filter of our own
  that drops an over-limit RPC quietly is not possible, since the method it
  would override takes gossipsub's `Subscription`, which the crate does not
  export.

The same filter gates this node's own `subscribe`, which is why the allowlist
is built from what the topic code produces (`topics::every_topic`) rather than
listed beside it. A new subnet family therefore has to be added to
`every_topic`, or the node cannot join it; a new global kind needs nothing
extra, since `every_topic` takes the global kinds from
`BeaconTopics::for_fork`, the one place a fork changes which kinds exist. Lean runs the same filter over its three kinds and every
attestation subnet a validator can publish on: below the committee count and
below `VALIDATOR_REGISTRY_LIMIT`, since no validator id reaches it, plus the
subnets the node was told to join.

### Who is on a subnet

Whether this node has enough peers on a subnet is read off the topics gossipsub
reported each one joining (`crates/net/p2p/src/beacon/coverage.rs`), not off the
`attnets` in its ENR or `MetaData`, which a peer can fill in without joining
anything. A peer counts once it has also given a `Status` on the current digest.
Subscriptions are kept under the digest their topic names, so what peers joined
ahead of a boundary counts from the crossing on, and what they were on before it
stops. What records and `MetaData` claim still ranks whom to dial.

### Peer scoring

Gossipsub peer scoring is on for this wire only
(`crate::beacon::scoring`). The parameters are lighthouse's
(`gossipsub_scoring_parameters.rs`), ported formula for formula; Grandine,
Teku and Lodestar use the same constants, so thresholds mean the same thing
here as on most of mainnet.

| Threshold | Score | Effect |
| --- | --- | --- |
| gossip | -4000 | no IHAVE/IWANT to or from the peer |
| publish | -8000 | left out of this node's publishes |
| graylist | -16000 | every RPC ignored, and the peer is disconnected |

| Topic | Weight | Mesh deliveries (P3) |
| --- | --- | --- |
| `beacon_block` | 0.5 | scored |
| `beacon_aggregate_and_proof` | 0.5 | scored |
| `beacon_attestation_{0..63}` | 1/64 each | scored |
| `voluntary_exit`, `proposer_slashing`, `attester_slashing` | 0.05 each | off |
| `data_column_sidecar_{0..127}` | invalid messages (P4) only | off |

Columns are scored for invalid messages and nothing else
(`ScoreSettings::column_topic_params`): a mesh peer earns nothing on them and
owes no deliveries, since how many arrive depends on the blobs in the blocks.
One invalid column costs 107.5, what one invalid message costs on every other
scored topic. The penalty grows with the square of the count on one subnet and
adds up across subnets, and the count decays over 50 epochs. Relaying one block
whose 128 columns are all invalid costs 13,760, which mutes the peer without
disconnecting it; a second such block, or 13 invalid columns on one subnet,
puts it below the graylist. Only a `Reject` is charged, never this node's own
failure to judge a column, which is an `Ignore`. A gloas column rejected after
its block imports is charged to every peer that sent it.

Sync committee contributions and BLS changes carry no topic
parameters. Contributions and BLS changes were left
out while this node had no consumer for them and `Ignore`d every one: a
delivery is only credited once accepted, so scoring P3 there would have
penalized every mesh peer for this node's own gap. Both are validated and
pooled now (see [Gossip](#gossip)), and still carry no parameters. All
64 attestation subnets get parameters, not just the backbone ones, because
aggregator duties join others at runtime.

Four differences from lighthouse:

- **Column topics have parameters**, as above. Lighthouse leaves them out and
  charges its application-level peer score instead, which this node does not
  have.
- `mesh_n` is this node's `D` (8), not lighthouse's 5. It only enters the
  first-message-delivery cap.
- **P3 waits for this node to keep up.** Lighthouse joins these topics only
  once synced, so it has no mesh while it catches up. This node subscribes at
  startup, and while catching up it `Ignore`s every aggregate and attestation
  voting for a block it has not imported. A mesh peer credited with no
  aggregates scores below the graylist, so a restart would graylist the whole
  aggregate mesh because of this node's lag. `MeshDeliveryGate` turns P3 off
  while the head lags the wall clock by more than
  `MESH_DELIVERY_MAX_HEAD_LAG` slots, and back on only after an epoch within
  that lag, so the counters have refilled. While P3 is off its threshold and
  weight are zero but its cap is not, so the counters keep counting to their
  real ceiling. `SyncStatus` is not this gate: it reports syncing only past
  two epochs of lag, and only once peers report a head ahead, where P3 must
  be off from `MESH_DELIVERY_MAX_HEAD_LAG` slots. (It also used to read a
  lagging freshest-known block as a stalled network, and reported `synced`
  through a 10-minute catch-up up to 98 slots behind on the mainnet
  follower.)
- **The backoffs are swapped: 10 s after a prune, 60 s after leaving.**
  Gossipsub's defaults are the other way round, a 60 s prune backoff and a
  10 s unsubscribe backoff, and libp2p-gossipsub 0.50 applies the prune
  backoff to a mesh peer that unsubscribes, before it reads the PRUNE that
  follows, and never shortens a backoff once set. Both directions matter:
  - *A peer leaving.* A peer on gossipsub's defaults (Lodestar, Prysm, Teku,
    Nimbus) leaves a topic with a 10 s backoff in its PRUNE and grafts again
    once that is over. At 60 s each of those grafts was refused and charged a
    behaviour penalty, one per topic, and a peer rejoining about 40 topics at
    once went past the graylist on that alone. A 50/50 Lodestar/ethlambda
    devnet reproduced it: both ethlambda nodes disconnected their Lodestar
    peers at about -20000, with no invalid message delivered, and a
    two-swarm test in `crates/net/p2p/src/lib.rs` replays the sequence.
    `PRUNE_BACKOFF` is 10 s, the default unsubscribe backoff, so the graft
    lands after it. It is also what this node's PRUNE carries when it prunes
    a peer for any other reason, so such a peer may graft again after 10 s
    rather than 60 s.
  - *This node leaving.* A rust-libp2p peer on the default prune backoff
    (lighthouse, or an ethlambda from before this change) that sees this
    node unsubscribe backs off from it for 60 s, which this node's PRUNE
    cannot shorten. An aggregator subnet left when its duty expires and
    rejoined within that window for the next one (a duty in the last slots
    of epoch N, none in N+1, one in N+2) would re-graft into peers that
    reject the graft and charge a behaviour penalty. `UNSUBSCRIBE_BACKOFF`
    is 60 s, so the node waits out the same window. Gossipsub sizes its
    backoff bookkeeping by the prune backoff and rechecks a longer one every
    17 heartbeats, so the rejoin can come up to about 12 s later than that.

  Neither consensus-specs nor lighthouse sets these: the spec defers
  gossipsub v1.1's extra parameters, and lighthouse keeps the defaults.
- **A burst of data columns is not charged to peers.** A proposal's columns
  come at once, and two gossipsub defaults turned this node's lag, or a
  peer's, into that peer's score. Each forward that waits in a peer's send
  queue past `forward_queue_duration` (1 s by default) costs the peer a slow
  peer penalty (`slow_peer_weight`, -10 a time), and a peer below zero is
  pruned from every mesh at the next heartbeat. Each message id an IWANT
  asked for that has not arrived after `iwant_followup_time` (3 s by
  default) is a broken promise, one behaviour penalty per id
  (libp2p-gossipsub tracks every id, not one per request as
  go-libp2p-pubsub does), and the messages a subscribed topic gets by IWANT
  are from every peer outside its mesh, which under blob load means columns
  asked of peers loaded by the same burst. Past the behaviour penalty's
  threshold every late id costs quadratically more, so one slot's late
  answers can take an honest peer past the graylist.
  `FORWARD_QUEUE_DURATION` is 5 s, gossipsub's own publish queue duration,
  and `IWANT_FOLLOWUP_TIME` is 12 s, one mainnet slot and Lodestar's
  `gossipsubIWantFollowupMs`, which Lodestar raised for its own I/O lag. A
  peer that does not answer at all is still charged, only later. Publishing
  goes to the mesh, topped up to `mesh_n` with other subscribers when it is
  smaller, not to every subscriber (`flood_publish` off, as on lighthouse),
  which keeps a proposal's columns from filling every column subscriber's
  queue at once.

The block, aggregate and attestation parameters depend on the active
validator count, so the p2p actor rebuilds them every slot from the head's
pinned current-epoch shuffling (`CommitteeCache::head_current_committees`)
and hands them to the swarm. The swarm starts on lighthouse's placeholder (32
validators, P3 off) until the first refresh, which runs at startup. Every 10
s the swarm task disconnects peers below the graylist. There is no ban list:
a peer's negative score is kept for `retain_score` (100 epochs) after it
leaves, so a peer that reconnects comes back graylisted and is dropped again.

The same check also disconnects a peer gossipsub reported as slow (`SlowPeer`:
its send queue refused a message, or a message expired in it) in each of the
last `SLOW_PEER_CHECK_LIMIT` (6) checks, a minute's worth. This is for a dead gossipsub stream, not
for slowness in general. The connection handler disables itself for good after
a few substream negotiations on one connection, successful ones included, and
then never takes another message off the queue. Gossipsub keeps queueing for
the peer until the queue is full, and a queued message is only dropped when
the handler takes it off, so the queue's message copies stay in memory for as
long as other protocols keep the connection open. On the mainnet follower,
such queues held about 490 MB. Gossipsub's own penalty for these failures
(`slow_peer_weight`) left the peer in the `negative` band, never near the
graylist. Lighthouse penalizes `SlowPeer` reports through its peer manager
instead.

Two limits keep a slow node of our own from costing it its peers. Gossipsub
counts a forward that waited too long in a peer's queue as the same failure as
a full queue, so a saturated uplink or a stalled runtime on our side makes
every peer look slow at once:

- A report counts only when its priority or its non-priority failures exceed
  `SLOW_PEER_REPORT_THRESHOLD`. Lighthouse applies the same cut. A dead stream
  fails every message queued for the peer; a few failures in a heartbeat are
  more likely late forwards.
- One check disconnects at most `MAX_SLOW_PEER_DISCONNECTS_PER_CHECK` peers,
  the ones with the most failed messages first. The others keep their streak,
  so a peer still failing at the next check is disconnected then. Peers held
  back this way are logged as a warning, since many peers failing together
  points at our side.

The cap bounds the rate, not the total. A node whose own uplink stays too slow
for gossip past the streak still loses up to `MAX_SLOW_PEER_DISCONNECTS_PER_CHECK`
peers per check while discovery refills them. That case is deliberately left
alone: bandwidth that slow is not something the node can solve from its side.

A dead stream on a peer that gets little traffic, such as one gossipsub has
already pruned from the mesh, may stay under the threshold. Its queue then
stays pinned until the connection closes, as it did before this check existed.

Around a fork-digest boundary the node holds two digests' topics, and every
held digest gets the whole parameter set (exits and slashings included),
scored by its role:

| Digest | Topic weights | P3 |
| --- | --- | --- |
| upcoming, joined `SUBSCRIBE_LEAD_EPOCHS` ahead | as above | off: nothing is published under it yet |
| current | as above | gated as above |
| previous, held `UNSUBSCRIBE_LAG_EPOCHS` after | 0 | off |

- **Parameters before joins.** `transition::apply` hands the swarm every held
  digest's parameters before it subscribes, on the same command channel.
  Gossipsub tracks a mesh peer on a topic only if the topic had parameters
  when the peer was grafted; parameters installed later never reach that
  mesh.
- **The previous digest weighs nothing.** Its traffic moves to the new
  digest at the boundary, so its delivery counters drain. Still scored, the
  aggregate topic alone would graylist an honest mesh peer 53 slots after the
  boundary (at 1M validators), before the topic is left, and leaving it would
  charge every mesh peer the sticky P3b. Lighthouse zeroes the same weights
  (`remove_topic_weight_except`).
- **A switch restarts the warmup.** The new digest's counters start empty,
  but its mesh, formed before the boundary, can already be past the
  deliveries' activation (one epoch for blocks and aggregates). P3 on the new
  digest therefore waits `MESH_DELIVERY_WARMUP_SLOTS`, as after a catch-up.
  Lighthouse before v8.3.0 joins two slots ahead, so activation alone covers
  it there.

## Aggregate attestations

`beacon_aggregate_and_proof` reaches fork choice. It is how a follower learns
votes for the *current* head rather than only the votes a block body carries,
which are always at least one block old. `beacon_attestation_{subnet_id}`,
covered in the same section below, never does: this node relays its backbone
subnets without ever applying what arrives on them.

Both topics are validated the same way blocks and columns are, in
`ethlambda_state_transition::beacon::gossip::{aggregate,attestation}`: cheap
conditions (seen cache, propagation window, `data.index == 0`, exactly one
committee named) run inline in the p2p actor; the rest run on a blocking
thread, in this order:

1. The vote's block is known (`Store::has_block`); if not, IGNORE.
2. **Committees, signatures and ancestry all resolve against the vote block's
   own cached post-state**
   (`store.cached_state(CacheKey::BlockState(beacon_block_root))`), as the
   specification does since consensus-specs #6108 (v1.7.4; the head's before
   it). It is the attested chain's own state, so its shuffling is the one the
   attesters were actually assigned, where the head can name the wrong one;
   it is an `O(1)` cache read rather than a lookup or a replay; and
   its own `block_roots` answers the ancestry questions without a
   `Store::block_index` / `LiveChain` scan, as far back as they reach
   (`SLOTS_PER_HISTORICAL_ROOT` slots: 8,192 on mainnet, 64 on minimal).
   Only a state two or more epochs behind the target, whose RANDAO mix for that
   epoch is not final, is advanced for the committees (`vote_committee_state`),
   at most four epochs, IGNORE past that.
3. The signatures that need only a pubkey, before any committee derivation: an
   aggregate's selection proof and aggregator signature, an attestation's own
   signature. An unknown validator index REJECTs here rather than paying for a
   committee lookup first, since a forged message must not be able to reach a
   shuffling derivation.
4. The committees, through the `Store`-held cache both actors share; then
   `is_aggregator` (rewritten to take a committee length rather than a
   pre-fetched cache), committee membership, and, for a subnet attestation, the
   subnet match (`compute_subnet_for_attestation`).
5. An aggregate's own signature, over the indexed attestation built from that
   committee. The indices it verifies travel to the chain actor; it never
   rebuilds them.
6. Ancestry: the target is the vote block's ancestor at the target epoch
   (REJECT), and the finalized checkpoint is an ancestor of the vote block
   (IGNORE). The target is always read off the vote state's `block_roots`,
   since its epoch is the vote's own. The finalized checkpoint is too while
   finality is within that window of the vote block. Past it, which a
   finality stall longer than about 27 hours (mainnet) or 8 epochs (minimal)
   brings about, the state's own justification record answers when its
   finalized or either justified checkpoint is the store's finalized one (or
   its finalized one is the genesis placeholder, while the store has
   finalized nothing past its genesis anchor), and otherwise fork choice's
   block tree does, through the same finalized-ancestry walk blocks
   and columns take (`gossip::vote_descends_from_finalized`). A vote whose
   walk cannot finish is IGNOREd as `ancestry_unknown`; before that fallback,
   every vote past the window was, so a long-stalled network packed none of
   them. The walk goes down the vote block's parent links by point reads
   (`Store::live_chain_ancestor`: each hop reads the block's slot off its
   Beacon API summary, then its `LiveChain` row), never a scan of the whole
   table, and its settled answers (descends, conflicts) are cached per
   finalized checkpoint and block root, 4,096 of them
   (`Store::settled_finalized_ancestry`), so every vote for a block after
   the first costs a lookup. An unknown answer is never cached, and every
   `LiveChain` delete (finality pruning, an invalidated subtree) forgets the
   cache, so no answer read through a removed row outlives it.

Steps 1 and 2 fail for a while on every block this node imports: validators
vote as soon as the block reaches them, so the first votes for it arrive
while this node is still waiting for its columns or running its state
transition. Those IGNOREs are not reported straight away. The vote is parked
under the block's root with its verdict withheld, so gossipsub keeps holding
the message, and when the chain actor's import caches the post-state it tells
p2p (`BlockChainToP2P::block_state_ready`), which runs the stateful checks
again, in blocking batches, and reports what they answer then. An accepted
vote propagates as the original message. This is lighthouse's reprocess
queue, which the specification allows ("a client MAY queue attestations for
processing once block is retrieved"). Without it, a devnet with ~130 ms
imports lost 5 to 8% of each node's subnet votes, all of them the earliest.

A vote is parked once: its second check reports whatever it answers. One
still parked 2.5 s after it arrived gets its first verdict, since gossipsub
drops a message awaiting a verdict as early as 3.5 s in (6 heartbeats of
700 ms of history). The queue holds at most 16,384 votes, lighthouse's own
cap, since nothing about a parked vote has been verified, and at most 2,048
aggregates among them, since an aggregate's bits can reach 16 KiB before its
signature is checked; past either, a vote gets its first verdict at once.
Released votes are checked again on a permit pool of their own
(`recheck_permits`), so a big
release takes no permit from the votes arriving meanwhile, and each keeps its
place under both caps until that check answers, since its batch may wait for
a permit while the next releases come in. Votes for a block this node has
not stored at all take at most half of each cap: any peer can name a
root nobody signed, and since no import releases it, its votes would sit
until their deadline and end in an IGNORE that costs the peer nothing. A
vote for a block this node has stored names one it was handed and is still
importing, nearly always after checking its proposer's signature, and those
are nearly every early vote an honest network sends, so a peer flooding
made-up roots cannot crowd them out. A vote whose block
was imported but whose state has left the cache is checked once more at once
and not parked, since no release would come for it. Unlike lighthouse, a vote for a block this
node has never seen does not start a lookup for that block: it waits for
gossip or sync to bring it. See `crates/net/p2p/src/beacon/parked_votes.rs`.

The seen caches (`SeenAggregates`, keyed both by `(target_epoch,
aggregator_index)` and by `(hash_tree_root(data), committee_index)`;
`SeenAttestations`, by `(target_epoch, attester_index)`) live in p2p now,
recorded only on `Accept` by `verdict::settle`, and are bounded by capacity
(an LRU, like the block and column seen caches) rather than pruned on
finality: a peer must not get to grow either one just by outlasting
finalization. Recording only after the signatures verify is still what keeps a
garbage aggregate from being able to censor a genuine one for the rest of the
epoch by claiming its `(epoch, aggregator)` pair first; lighthouse splits the
same way, reading its observed-sets in `verify_early_checks` and writing them
in `verify_late_checks`.

Only an aggregate that gossip `Accept`s reaches the chain actor, carrying the
attesting indices already resolved (beside the Beacon API's own
`aggregate_and_proofs` submissions, which it validates by the same rules
first; see [rpc.md](./rpc.md#validator-endpoints)); the actor never re-derives a committee or
checks a signature for this topic. What is left for it:

- **A lighter, actor-local applied-bits gate**, a running union of aggregation
  bits already applied per `(target_epoch, hash_tree_root(data),
  committee_index)`. Not a spec seen-set (p2p owns that one now); it exists so
  a committee's other aggregators, each individually accepted by gossip
  because each is a first-seen, valid message, do not all pay for
  `apply_verified_aggregate` when the first one already covered their bits.
  Pruned by the store's own clock to the current and previous epoch, not by
  finality, so a stalled chain cannot make this grow without bound either.
- **The deferral queue.** `validate_on_attestation` requires
  `get_current_slot(store) >= data.slot + 1`, and aggregates are published two
  thirds of the way through the slot they vote for, so every one arrives too
  early. Without the queue this topic would apply approximately nothing. It
  drains once per beacon tick, between the clock advancing and the head being
  recomputed, so released votes are in fork choice before that tick's head is
  chosen. The specification licenses this directly ("consider scheduling it for
  later processing in such case") and lighthouse has the same queue. Held
  entries now carry their gossip-resolved attesting indices alongside them, so
  a drain applies them without recomputing anything.

A subnet attestation is fully verified by this same pipeline and then simply
dropped: nothing forwards it to the chain actor, on any outcome, matching a
lighthouse follower with no validators, which verifies and relays its own
backbone subnets while `should_process_attestation` keeps them out of its fork
choice.

## Sync committee subnets

Sync committee gossip is joined on demand, never at startup. A validator
client's `POST /eth/v1/validator/sync_committee_subscriptions` reaches
`P2PServer` as `subscribe_sync_committee_subnets`, which subscribes each
subnet (`sync_committee_{0..3}`) immediately under every digest the node holds,
until the request's `until_epoch` (exclusive). Validating all four subnets
permanently would cost every follower up to a committee's worth of BLS
verifications per slot, so nothing is joined without a request.

| Piece | Behaviour |
| --- | --- |
| State | `BeaconWire::sync_committee_subnets`: subnet to `until_epoch`, extended with the later of two requests; ids of 4 or more are dropped |
| Advertised | MetaData v2 and v3 `syncnets` is built from that set, and the sequence number moves whenever the set does. The ENR's `syncnets` entry carries the same bits: all zero at startup, then `discovery::LocalEnrWriter::publish_syncnets` re-signs the served record whenever a subnet is joined or left, and the record is saved to the data directory at once |
| Left | the 12 s sweep leaves a subnet once the wall epoch reaches its `until_epoch`, and prunes the sync committee pool |
| Fork boundaries | `beacon::transition::apply` subscribes the set under each digest it joins and unsubscribes it under each it leaves, like the aggregator attestation subnets |
| Validation | the cheap half runs inline, the stateful half on `spawn_blocking`: a contribution under `SYNC_VALIDATION_PERMITS`, a pool of its own since the burst coincides with the attestations', a message in a batch (see [Checks in batches](#checks-in-batches)). An accepted message is pooled with the seats its signature verified; neither it nor a contribution reaches the chain actor |
| Contributions | `sync_committee_contribution_and_proof` is always subscribed, validated, relayed and pooled for block production |
| Publishing | the Beacon API pools its own submissions first, then publishes on each subnet its validator holds a seat in, under the digest the message's slot names, and marks them seen so a peer's echo is ignored |

## Request/response

| Protocol | Direction |
| --- | --- |
| `status/1`, `status/2` | both |
| `ping/1` | both |
| `metadata/1`, `metadata/2`, `metadata/3` | both |
| `goodbye/1` | both; a peer's reason code is logged, sent back and holds back the next dial to it (`RedialHolds`, [discovery](discovery.md)), the one `uint64` chunk the specification answers it with, and this node sends reason 2 to a peer on another fork digest |
| `beacon_blocks_by_range/2` | both |
| `beacon_blocks_by_root/2` | both |
| `data_column_sidecars_by_root/1` | both |
| `data_column_sidecars_by_range/1` | both |
| `execution_payload_envelopes_by_range/1` | both |
| `execution_payload_envelopes_by_root/1` | both |

Every request and response chunk carries its SSZ bytes' length as an unsigned
varint, then those bytes in snappy frames, where gossip uses raw snappy. Lean
registers three protocols of its own,
`/leanconsensus/req/{status,blocks_by_root,blocks_by_range}/1/ssz_snappy`, and
has no `ping`, `metadata` or `goodbye`: its liveness probe is a `Status` (see
below).

The two data column sidecar protocols are registered because this node
custodies the columns its node id selects and can answer for them out of
`Table::DataColumns` (see [data_storage.md](./data_storage.md)); see
[Data column sidecars](#data-column-sidecars) for what each serves and asks
for. The blob sidecar protocols stay absent: nothing here custodies a whole
blob, only the erasure-coded columns fulu derives it into, and a registered
protocol with no implementation behind it is an untested encoder peers can
reach.

Only version 2 of the two block protocols is registered. Version 1 is deprecated
by the spec, which lets a client answer it with an empty list, and its chunks
carry no `<context-bytes>`, so serving it would mean a second response encoder
for a shape no mainnet peer needs.

The `Status` this node sends is derived from its anchored store, so a peer
reading it has a reason to ask for the blocks the two block protocols serve.
There is one window where every checkpoint is still zero, before fork choice has
inserted the block `KEY_HEAD` names; lighthouse's relevance check exempts a zero
`finalized_root`, so that reads as "peer is syncing" rather than as a
conflicting chain. Either way it is answered in the version the stream asked
for: a v1 body on a v2 stream is eight bytes short and the codec refuses to
write it, which drops the connection of every peer that opens the handshake on
`status/2`.

This node asks in `status/2`, at the handshake and at every refresh, because
that is the only version that tells either side the other's
`earliest_available_slot`. A peer that refuses the stream is asked again at once
in `status/1` (`on_status_failure`), and in `status/1` for the rest of its
connection (`PeerHeads::status_version`); its next connection opens on
`status/2` again. A peer asking in `status/1` does not count as refusing: it may
speak both. One that refuses both versions is not refreshed any more.

### The MetaData sequence number

`MetaData`'s `seq_number`, which `ping/1` carries in both directions, moves up
by one at a fork digest boundary, when the sync committee subnets (`syncnets`)
change, and when validator custody raises `custody_group_count`
(`BeaconWire::bump_metadata_seq_number`). It must never go below a number a
peer has already seen: Prysm keeps each peer's last `MetaData` and counts a
`Ping` below it against the peer, sending `Goodbye` 3 and refusing it after
five. A node that started over from zero on every restart was disconnected
that way by Prysm peers on a devnet hundreds of times in a few hours.

So the number is kept in the data directory (`Metadata` row
`p2p_metadata_seq_number`, see [data_storage.md](./data_storage.md)). A start
serves `0` when nothing is recorded, as the specification starts it, and one
past the recorded number otherwise (`BeaconWire::resume_metadata_seq_number`,
which `P2P::spawn` runs before discovery or the swarm starts); every bump
writes the new number before it is served. One past rather than the recorded
number itself, because a restart may advertise other `syncnets` or another
`custody_group_count` than that number stood for. The number is not seeded
from the ENR's `seq` or the clock: the specification keeps it "entirely
independent of the ENR sequence number". The row is never lowered
(`Store::raise_p2p_metadata_seq_number` writes only a higher number).

The start fails closed. A row that cannot be read, or does not decode, and a
start whose own number cannot be written, refuse the start
(`SpawnError::MetadataSeqNumber`) and leave the row as it was. Taking an
unreadable row for nothing recorded would serve `0` below the number peers
hold, and writing that `0` would carry the loss into every later start. A
storage error may pass on a restart; a row that does not decode means the
data directory is damaged, and the node does not start on it until the
directory is restored or replaced. A bump at runtime whose write fails is
logged rather than fatal, and the number is served anyway, so a change peers
need to read is not held back.

What the record cannot cover is a directory wiped under a kept node key, and
a bump whose write failed followed by a restart before a later write
succeeded: those starts serve a number below one peers may hold, as every
start did before the number was recorded. At `u64::MAX` the number stays
there, with a warning, rather than wrap to `0`: a later change to `MetaData`
then goes out under the same number, so peers holding the last one do not
read it again.

### Two requests at a time per protocol

The specification caps what a requester may have in flight:
`MAX_CONCURRENT_REQUESTS` (2) concurrent requests to one peer on one protocol
ID, which the responder may penalise. Lighthouse does: it answers a third with
`RateLimited` and docks the peer's score, and a node that kept sending it one
data column lookup per held block root was cut from 14 peers to 7 that way.

Every outbound request goes through the swarm adapter, so the cap is enforced
there, in one place, whichever path asked (`swarm_adapter::OutboundRequests`,
`req_resp/request_gate.rs`):

- A peer has at most two requests open per protocol. Versions count together
  (`status/1` and `status/2`, the three `metadata` versions), as Lighthouse
  counts them; different protocols, and different peers, never wait for each
  other.
- A third request waits, oldest first, and goes out when one of the two ends:
  answered, failed, timed out, or lost with its connection. Its caller gets an
  id at once all the same (a `RequestId` the adapter mints, not libp2p's), and
  hears of its end under that id. It has no stream while it waits, so libp2p's
  response timeout starts only once it is sent.
- When a peer's last connection closes, what it had waiting ends as
  `ConnectionClosed`, reported after the close, as the requests it had open do,
  so every caller's failure path (another peer, another try) runs as before.
- A request about a stay (a probe, `Status`, `Goodbye`, bound to its
  connections) whose stay ended while it waited is not sent when its turn
  comes; it ends as `ConnectionClosed` too.
- A request does not wait longer than its protocol's response timeout
  (`req_resp::behaviour::request_timeout`, the one every field's libp2p
  config reads: 10 s on every protocol today). Past it, it is failed back as
  `Timeout`, the end it would have had on the wire, so its caller settles it
  as it settles a timeout: another peer for a block or envelope root, the
  lookup's next try for columns, the batch's failure for a range. It is
  checked when its turn comes and once a second besides, so it fails at most
  about a second late.
- At most `MAX_WAITING_PER_LANE` (256) requests wait per peer and protocol. One
  that finds the queue full is failed back at once as `Timeout` too, neither
  sent nor held, and its caller has its id before it hears of the failure.
- A request about a stay that ends as `Timeout` names a connection that stay
  still holds, whichever of its connections closed while it waited, so the
  failure is not taken for one of an earlier stay.
- Lean's three protocols are not capped: leanSpec sets no such limit.

The cap holds only for what goes through `SwarmHandle`: a request sent with a
`ReqResp` field's own `send_request` is not counted. The actor hears of every
end, answered or failed, as an `AdapterEvent::Outbound(OutboundEnd)`, which
`handle_outbound_end` settles, and never as a raw libp2p response or failure.

In ordinary operation what feeds the queue bounds it, well below the size cap.
`Status`, probes, `MetaData`, `Goodbye` and every range request never reach a
third request on one peer. By-root block and envelope fetches are
deduplicated per root and spread over random peers. Column lookups by root
are the one producer that can queue. They used to send one request per held
block root per custodian, re-asked once a slot, which is what Lighthouse
refused; now the once-a-slot re-ask sends each custodian one request for every
held block (see [Column requests, one per peer](#column-requests-one-per-peer)),
so a third request to one peer takes a block held on its own at the same
moment, a retry, or a held set too large for one request. The queue drains in a
few hundred milliseconds when the peer answers. A peer that answers nothing is
disconnected 90 s after its last answer, which ends its queue. The exception
is a custodian that answers pings but lets its column streams time out: the
lifecycle never closes it, and its lane drains at two requests per 10 s
timeout. With the expiry, nothing waits there longer than 10 s, so the lane
holds at most what arrives in that time, and with the size cap never more than
256 however fast it arrives. A waiting column request costs about 1.3 KiB when
it is about one block's 128 columns, and at worst about 11 KiB when it names
128 blocks for one column each (an identifier with a column list of its own per
block, plus the gate's bookkeeping), so a full lane is at most about 3 MiB. The
expiry is about lateness rather than memory: an answer asked for minutes ago is
no use to anyone.

A column lookup is replaced once it has asked nothing for 8 s
(`STALE_COLUMN_LOOKUP`), which is shorter than the 10 s a request may wait for a
place and the 10 s it may then go unanswered. The replaced lookup's requests are
not withdrawn, so until they end both lookups' requests for one root can be in a
custodian's lane, holding places or waiting. That is safe: each request carries
its lookup's id, so a late answer still delivers its columns, and a late failure
settles nothing of the new lookup's.

### Column requests, one per peer

`data_column_sidecars_by_root/1` takes a list of identifiers, each a block
root and the columns wanted of it, so one request can ask one peer about many
blocks. Lookups stay per block (`pending_column_requests`: attempts, backoff,
written-off peers and misses are each block's own), but what one step asks of
one peer is sent together (`req_resp::handlers::ColumnBatch`):

- **Planned per block, sent per peer.** Each block is planned as it always
  was (`queue_column_lookup`), its custodians taking their turn before the
  next block is planned, and recorded as asked. Then each peer gets one
  request naming every block it was given, in the order planned
  (`send_column_batch`).
- **Each block once per peer.** Asks of one step about one block are merged
  before it is planned (`fetch_missing`), and a peer's request holds one
  identifier per block (`ColumnBatch::into_requests`), so each sidecar of its
  answer belongs to exactly one ask. Should two lookups of one block meet in
  a batch, the later one's ask stands, since the earlier one ended before it.
  A column named twice is asked for once.
- **A request that never went out is undone** (the swarm adapter has stopped;
  `take_back_unsent_asks`): its columns count as unasked, the lookup's one ask
  beyond a peer's custody is available again if this was it, and a peer sent
  nothing gets its turn back. Only the lookup that planned the ask is touched,
  never one that replaced it. A lookup left with nothing on the wire ends, and
  the next ask starts a new one.
- **Bounds.** At most `MAX_REQUEST_BLOCKS_DENEB` (128) blocks, the list's own
  limit, and at most `NUMBER_OF_COLUMNS` (128) sidecars a request, well under
  `MAX_REQUEST_DATA_COLUMN_SIDECARS`: no request asks more than one block's
  request already could, so its whole answer fits one 10 s response timeout
  as before. A block's ask is never split across requests. Lighthouse meters
  this protocol by the columns a request names, summed over its identifiers
  (16,384 every 10 s per peer), so asking for the same columns in fewer
  requests spends the same.
- **The answer is judged whole, then split by block**, both before anything is
  checked (`split_column_answer`). One that carries more sidecars than the
  request asks for, a sidecar of a block it does not name or of a column it
  did not ask of that block, or one sidecar twice, is refused whole and fails
  every block the request named, the ones it answered properly included. What
  passes is split because the checks report by column index alone: one call
  over two blocks could let one block's column answer for the other's. Each
  block's share settles its own lookup, as an answer to a request of its own
  would. A block the answer carried nothing for is answered empty: a miss for
  that peer, and held against a custodian like any empty answer, so one answer
  can now add a strike for each block it left out. A refused answer adds none.
- **A failure, error response or timeout** settles every block the request
  named as failed (the peer is written off in each lookup), and a block whose
  lookup ended or was replaced meanwhile is ignored, as before. The retries
  those blocks schedule after the same backoff go out together
  (`retry_column_lookups`), so they are combined too.

What arrives together is what combines. The chain actor's once-a-slot re-ask
of every held block and every envelope held for columns is one message
(`fetch_blocks`, `redrive_held_columns`), as is a replay's re-ask of its
contested keys. A block asked about on its own (a fresh hold of a block older
than the current slot, the first hold of an envelope this node did not publish
with its columns) is a batch of one and goes out at once, so it waits for nothing. Retries scheduled at different times,
and the retries of answers settled after their checks, which finish one block
at a time, still go out on their own.

### How long a peer may stay

A connection costs the remote nothing to hold and costs this node a slot, so a
peer has to show it belongs here and go on showing it is there. Both clocks run
on either chain, whichever side dialed (`crates/net/p2p/src/peer_lifecycle.rs`):

| Clock | Started by | Stopped by | Runs out |
| --- | --- | --- | --- |
| `Status` deadline | the peer's first connection | a `Status` this node accepts, the peer's request or its answer | 25 s: disconnected (`no_status`) |
| Liveness | the first connection, and every answer to a request of this node's | the next answer | probed at 45, 60 and 75 s (`ping/1`; `Status` on lean), disconnected at 90 s (`unresponsive`) |

A second transport, `identify`, gossip and the peer's own requests move neither.
The retry on `status/1` after a refused `status/2` runs inside the same 25 s. A
probe goes out at each of 45, 60 and 75 s whatever became of the one before, and
on lean, where the probe is a `Status`, beside a refresh that may still be out, so
three probe rounds go unanswered before every close for silence. After the process
was suspended the probes start over, so nobody is closed without having been
asked. The swarm's own idle timeout is 120 s, behind the probes.

`PeerLifecycles` is bookkeeping alone: it reads no clock and sends nothing. The
P2P actor sweeps it every 250 ms, handing in the time, and acts on what is due,
so no per-peer timer can outlive the connection it was set for, and tests drive
the clocks without sleeping.

A first `Status` that arrives past its 25 s is turned away. A close stands once
it has begun: its disconnect goes to the swarm at that moment, so no answer and no
`Status` keeps the peer, nothing it says is acted on, and it is asked for no
columns. A peer closed for silence whose last answer puts it on another network is
told why, and is still one close. An error answer, an error chunk at the end of a
column or envelope answer included, is not an answer here.

Everything above belongs to one stay, from the peer's first connection to its
last one closing. One of two transports closing keeps the clocks, and the next
probe goes out over the other. An answer or a failure from an earlier stay is
told apart by its connection id. What this node sends about a stay names the
connections of that stay: a disconnect closes those and no others
(`P2PServer::close_peer`, whose `SwarmCommand::Disconnect` names them; a
lifecycle close never uses `disconnect_peer_id`, which would close the
connections of a peer that came back too), and a probe, a
`Status` request or a `Goodbye` goes out only while one of them is open
(`SwarmHandle::send_request_over`, or `send_untracked` for a probe or a
`Goodbye`, whose answer nothing pairs; `LiveConnections` in `swarm_adapter.rs`
drops one whose connections have all closed), since libp2p itself sends a request to
a peer, over whatever connection it has. None of these, still queued when a peer
leaves, reaches it once it is back. A `Status` from an earlier stay, or from a
peer whose close has begun, is not acted on beyond answering a request:
`accept_beacon_status` answers `None` and `accept_lean_status` `Ignored`, so
nothing is recorded from it. Anything else that has to outlive one transport
but not the stay, such as the credit a column answer earns its peer, carries
the stay's `Stay` token and is matched against the peer's current one, so
what an earlier stay delivered is no credit to the peer that came back. A request for blocks, columns, envelopes or
`MetaData` is not bound this way: any connection to the peer may carry it.

### A peer on another fork digest

Every `Status`, request or answer, in either version, is judged by the fork
digest the wall clock calls for, across regular and blob-parameter forks, and
not by the digest this node's own timer or head has reached
(`transition::judge_status_digest`, never `BeaconWire::fork_digest`):

| The peer's digest | What happens |
| --- | --- |
| The current one, or the next within 500 ms of its boundary | Accepted: its head counts, and so do its subnets and columns |
| The one a boundary less than 500 ms ago retired | Neither counted nor closed; asked for its `Status` again at once |
| Any other | What it claimed is withdrawn, it is sent `Goodbye` with reason 2 once (`handlers::send_away`), and every connection to it is closed when the `Goodbye`'s stream ends or after 500 ms, whichever is first; with the 250 ms sweep on top it is gone within a second |

A peer on the same digest whose ENR names another next fork (`next_fork_version`,
`next_fork_epoch` or `nfd`) is kept. The two can only part at the earlier of
their boundaries, so that is when it is asked for its `Status` again. When this
node crosses a boundary itself it asks every peer, 4 s later so that each has had
time to cross it too. A bootnode is judged by the ENR it was configured with, with
discovery on or off; one given as a multiaddr names no fork.

This node's own `Status` carries the digest the wall clock calls for as well
(`transition::wall_clock_digest`), and
peers are counted on subnets and as custodians under that digest, so a timer that
runs late never has it announce, or count by, the digest the chain has left.

Lean's `Status` names no network. A lean peer is disconnected, without a
`Goodbye`, when the finality it names cannot be this chain's: past its own head,
at its head's slot under another root, or at a slot this node has finalized with
another block there. The zero root, which a state at genesis names before a first
block fills it in, is accepted for a finalized slot 0 and refused for any other.
It is never a head, whatever the slot, and a head at slot 0 has to be this chain's
genesis block.

### The two block protocols

Both request bodies have a shape that cannot be guessed from the response they
produce:

| Protocol | Request body | On the wire |
| --- | --- | --- |
| `beacon_blocks_by_range/2` | `(start_slot, count, step)` | 24 bytes, an SSZ **container** |
| `beacon_blocks_by_root/2` | `List[Root, MAX_REQUEST_BLOCKS]` before deneb, `List[Root, MAX_REQUEST_BLOCKS_DENEB]` from deneb on | `32 * n` bytes, an SSZ **field** |

`step` is deprecated and must be 1, but it is still on the wire: altair says the
v2 request is unchanged from phase0's, and lighthouse pins this protocol's
request length to `min == max == 24 bytes`, so a two-field body is refused before
it is ever decoded. A body naming any other `step` is answered with
`INVALID_REQUEST`, not dropped: the field is carried up to the handler precisely
so the peer learns which rule it broke, where refusing at decode would close the
stream with nothing on it. Phase0 does permit answering a larger step with a
single block, but that leniency is for a transition that finished years ago, and
the spec's requirement on the requester is a MUST.

The root request is a bare list with no container around it, because the spec
says this body "MUST be encoded as an SSZ-field" where the range body is "an
SSZ-container". The difference shows up on the wire: a container holding one
variable-length field prefixes it with a four-byte offset.

**Neither of those differences reaches above the codec.** What a peer is asking
for is the same question on either chain, so `req_resp::messages` owns the
shared `BlocksByRangeRequest`, and each chain's encoder converts to and from its
own wire container: lean's has no `step` and fills it with 1 on the way in,
beacon's carries all three fields. The shared struct is deliberately not
SSZ-derived, so it cannot be written to either wire by accident. The root list
needs no conversion at all, since `beacon::primitives::Root` *is* `H256` and
both lists are `SszList<H256, 1024>`; only lean's container comes off.

Which chain a request arrived on is not on the message either: a node speaks one
wire for its whole life, so the dispatch reads `Wire::is_beacon` instead. The
same holds for the answer. `ResponsePayload::Blocks` is one variant for all four
block protocols, because `SignedBeaconBlock` already carries a `Lean` variant
and both stores hand blocks back in exactly that type. The narrowing to lean's
own `SignedBlock` happens once, where a fetched block is handed to the chain
actor, and `lean::encoding::write_blocks_response` refuses to put a block of any
other fork on a lean stream.

Two ceilings apply, and they are not the same number. `MAX_REQUEST_BLOCKS`
(1024) is what an inbound by-range request is judged against, because it is the
widest a peer may ever legitimately have been built to ask for; a `count` above
it is refused as `INVALID_REQUEST`. `MAX_REQUEST_BLOCKS_DENEB` (128) is what an
outbound request is built to and what an answer is truncated to, since the spec
allows "Clients MAY limit the number of blocks in the response" and a peer
asking for a range of more than 128 is running older logic rather than
misbehaving. A by-root request's body is the list itself, whose limit is the
fork's: 1024 roots before deneb and 128 from it, at the fork the wall clock is
in. One naming more roots than that is refused by its length, and one read
before deneb with more than 128 is answered from its first 128.

Every request body and response payload is held to the size bounds of its SSZ
type, or `MAX_PAYLOAD_SIZE` when that is lower, on the length it declares and
before any of its snappy frame is read (`p2p/src/req_resp/bounds.rs`). An error
chunk's message is at most 256 bytes. A block, column or envelope chunk is
bounded by the fork its context bytes name, and one whose context is no digest
the protocol has items at is refused before its length is read. Each of these
ends the stream.

An answer as a whole is held to its request. The codec that wrote a block,
column or envelope request reads its answer too, and refuses one chunk more than
the request asked for (`Request::items_asked`), where the protocol's ceiling alone
would let a peer asked for one block send 128. It also reads at most a budget of SSZ:
`BLOCKS_RESPONSE_BYTE_BUDGET` (128 MiB) of blocks, on both chains, and
`COLUMNS_RESPONSE_BYTE_BUDGET` (512 MiB) of sidecars, the item that crosses it
kept. An answer over its budget is cut, not refused, since a valid range can
weigh more: a beacon block may be 10 MiB. Range sync takes a block answer's
missing slots for empty ones, so it ends a cut batch at its last block and starts
the next one there (`last_slot_answered`). Columns a cut answer leaves out are
fetched by root.

A peer may have 8 streams open at once on each beacon fetch protocol of a
connection, both directions together: the 2 the specification lets each side
have, and as much again for ones that ended and are not reaped yet. One past that
is dropped unread. Lean's block protocols, whose specification has no such rule,
keep 32.

A range answer comes off the canonical branch in ascending slot order, with
empty slots skipped: `BlockRoots` holds one root per slot on the branch ending
at the current head, so a sibling block at a slot the head does not descend from
is never read. A root answer follows the order the roots were asked in, and
leaves out any root this node does not hold. A range whose `start_slot` is
below the earliest canonical block this node holds, the anchor block, gets
`RESOURCE_UNAVAILABLE`: no block below it was ever written, and an empty or
partial answer would read as skipped slots. That block can sit below
`Store::anchor_slot`, the checkpoint state's slot, when the slots between them
were empty, and a range starting at it is served. The boundary is the lowest
slot `BlockRoots` names, read back on each request, so it holds across a
restart, and it is never above `Store::anchor_slot`. A range starting at or
above it is answered as above. Every range protocol, envelopes and columns
included, reads a window whose `start_slot + count` is past `u64::MAX` as
ending at that slot, and serves what it holds up to it.

### Context bytes

Every successful block chunk carries a four-byte `ForkDigest` between the result
byte and the payload:

```text
response_chunk ::= <result> | <context-bytes> | <encoding-dependent-header> | <encoded-payload>
```

The digest is the one that block's own epoch computes to, not the one this node
is running on, so a backfill labels each chunk with its own fork. On an error
chunk the field is empty, which is why the reader only reads it after a SUCCESS
byte. Serving history therefore needs `genesis_validators_root` as well as the
current digest, which is why `BeaconWire` and the codec both carry it.

Going the other way, the fork a chunk decodes under comes from the **slot inside
the payload**, through the same decode path gossip uses, and the context bytes
are then checked against the digest that slot implies. That is a stronger test
than using them as the decoder key: it catches a peer whose
`genesis_validators_root` or fork schedule differs from ours, which is exactly
what the digest exists to say and is not otherwise visible until a signature
fails. A mismatch ends the stream, logged at `warn` with both digests: the one way to
reach it in good faith is a blob schedule of ours that has fallen behind the
network's.

### Execution payload envelopes

Both gloas envelope protocols are registered `Full`: the server answers, and
the client (`req_resp/envelope_client.rs`) asks. A chunk carries one
`SignedExecutionPayloadEnvelope` under the fork digest of its block's epoch.
The envelope has no slot of its own, so the epoch comes from
`payload.slot_number`, which `verify_execution_payload_envelope` pins to the
block's slot (a by-range answer takes it from the row's key, which is that
block's slot). A chunk whose digest names no gloas-or-later scheduled fork, or
not the digest its slot implies, ends the stream. The digest's fork also names
the container: gloas's envelope or heze's, whose execution requests carry two
more lists. A served row goes out as stored, checked by decoding it as its
block's fork's container.

| Protocol | Served from |
| --- | --- |
| `execution_payload_envelopes_by_root/1` | a point lookup per root in `Table::ExecutionPayloadEnvelopes`; unknown roots are left out, a repeated root is answered once, answers follow the order asked |
| `execution_payload_envelopes_by_range/1` | the canonical blocks of the window (`BlockRoots`), each envelope kept only when the next canonical block builds on its payload; the head's own envelope only when the head node is FULL (`Store::head_payload_status`, which pairs the status with the head root it describes, so a stale status reads as unknown and the envelope is withheld) |

Both are bounded by `MAX_REQUEST_PAYLOADS`: a by-root list over it fails to
decode, and a by-range `count` over it is truncated, which the specification's
"Clients MAY limit the number of payload envelopes in the response" allows.
A by-range request starting below `Store::anchor_slot` gets
`RESOURCE_UNAVAILABLE`, and a window before gloas is simply empty.

A by-range answer is also bounded by bytes, under the same sentence of the
specification. An execution block may be 8 MiB of RLP (EIP-7934), so 128
envelopes can be over a gigabyte, and the requester has the request-response
layer's ten seconds for the whole exchange. The answer stops once
`ENVELOPES_BY_RANGE_BYTE_BUDGET` (16 MiB of SSZ, before compression) has gone
out. It always carries the first envelope the window has, as the specification
requires, and overshoots the budget by less than one envelope, so one answer
sends under 26 MiB. What it sends is in slot order, and a prefix of the window
except where a row was deleted after the answer was planned (a payload the
execution client found invalid, `Store::remove_verified_payload`) or is too
large for one chunk: such a row is passed over and the answer goes on past it,
leaving a gap.

Nor is the answer ever in memory whole. The handler only plans it
(`Store::canonical_execution_payload_envelopes`: the canonical blocks of the
window and the `parent_block_hash` each successor builds on, from one view;
the block after the window's last is found with one seek of `BlockRoots`, not a
read per empty slot, since the gap to it is the chain's and has no bound),
and the codec reads each envelope row as it writes that chunk
(`EnvelopesByRange`, `ResponsePayload::ExecutionPayloadEnvelopesByRange`).
Planning does not touch `Table::ExecutionPayloadEnvelopes` at all, not even to
ask whether a block has a row: on RocksDB an existence check loads the value it
finds. A block without an envelope is passed over when its turn comes, for one
point read that misses. The P2P actor reads no envelope, one envelope is held
per stream, and a peer that stops reading stops the reads. The reads run on
the blocking pool, as a block answer's do, under one of 8 permits every peer
shares (`MAX_STORED_ENVELOPE_READERS`), given back before the chunk is written.
A row that fails to
read or to decode, the head's included, ends the answer where it is rather than
failing the stream, so the peer keeps what it was sent: every row is decoded
before it goes out, since a requester that cannot decode one chunk drops the
whole answer.

The plan starts at the gloas fork's first slot, whatever the request names.
Planning a block decodes the block after it for its bid, and before gloas that
block carries a whole execution payload, so a window down there would have the
P2P actor decode megabytes a slot to answer nothing, outside the byte budget.
A window that ends before gloas, and any window on a chain that does not
schedule gloas, reads nothing.

The by-root answer is read the same way (`EnvelopesByRoot`,
`Store::execution_payload_envelopes_of`): the handler resolves each root to its
block's slot and the codec reads each row as it writes it, under
`ENVELOPES_BY_ROOT_BYTE_BUDGET`, which is the range's 16 MiB. A request may
name `MAX_REQUEST_PAYLOADS` roots, so by count alone its answer is as large as
a range's. The specification's "Clients MUST respond with at least one payload
envelope, if they have it" is kept by stopping only once the budget is spent.
A root named more than once is answered once, at its first place: one stored
envelope must not be able to fill a whole answer. This node's own by-root
requests name a single root, so they are never cut short. A by-root row is
decoded before it goes out, as a by-range row is, and one that does not decode
ends the answer where it is. A named block whose own row does not say its slot
fails the plan instead, and the request is answered with a server error.

Reading an answer is bounded the same way. A peer asked for
`MAX_REQUEST_PAYLOADS` envelopes may send as many chunks of `MAX_PAYLOAD_SIZE`
to either protocol, and the reader holds every decoded envelope until the
stream ends. So it stops reading once `ENVELOPE_RESPONSE_BYTE_BUDGET` (the same
16 MiB) of envelopes has come in, keeping the one that crosses the budget, and
returns what it read: under 26 MiB of SSZ an answer. That bounds bytes, not
memory: decoded, an empty transaction is a 24-byte `Vec` where its SSZ is a
4-byte offset, so envelopes packed with them hold about six times what was
counted. An answer cut there reads as a
short one, and a by-range requester asks again for the slots after its last
envelope, as it does when the server stopped at its own budget. The count is a
limit of another kind: a chunk past what the request asked for, or past
`MAX_REQUEST_PAYLOADS`, fails the response, and nothing read before it is kept.

What was read is then judged whole against the request, before any envelope is
checked or forwarded. A by-root answer may carry one envelope per root asked,
each of a block asked for and none twice (`check_envelope_root_answer`); any
other spends the attempt, as an empty one does. A by-range answer may carry one
envelope per slot asked, each at a slot asked for, in strictly ascending slot
order, and may not name one block at two slots (`check_envelope_range_answer`);
any other is settled as an empty one, which lets range sync go on and leaves
the envelopes to the by-root path. An answer out of order is refused rather
than sorted.

The client asks in two situations. By root: the chain actor's
`FetchRequest.needs_envelope` (a block whose child waits on its payload) starts
a lookup with the block fetch's dedup, peer choice and retry ladder; a give-up
is recovered by the actor's per-slot re-ask. By range: after a
`beacon_blocks_by_range/2` answer for a span that reaches gloas has been handed
to the actor, the same peer is asked for that span's envelopes, and range sync
holds the next block request until that answer is checked and forwarded (or has
failed). The pause exists because the actor keeps an envelope whose block has
not imported only briefly and in small numbers, so a batch's envelopes must
arrive before the next batch's blocks do. An answer that stops before the end
of the span is a server limiting its response (ours does, at the byte budget
above), so once it is forwarded the same peer is asked for the slots after its
last envelope, with range sync still held; that repeats until an answer
reaches the end of the span or comes back empty. Each request starts past the
last envelope received, so a span takes at most one request per slot. The span
runs from the batch's first slot to its highest block handed to the actor, not
to the end the batch asked for: past that block there is no envelope, and a
span reaching into those slots (the batch at the peer's head, one ending in
missed slots) would have an answer that stops at that block followed up for
nothing. Within the span, a last block whose payload is not on the chain (never
revealed, or not built on) looks the same from the requester's side as an
answer stopped at a limit, and costs one request that comes back empty.

Only the tail is asked for again. An answer can also leave an envelope out
before its last one, which a server following the specification does not do
("MUST be sent in consecutive order"). Some of that shows: every canonical
payload builds on the one before it, so two neighbouring envelopes whose
`parent_hash` and `block_hash` do not link have one missing between them
(`unlinked_neighbours`, logged at `debug`). An answer that skips the window's
first envelopes looks like any other. Neither is asked of the same peer again:
it was asked for those slots and sent what lies on both sides of them, so it
does not hold the envelope or will not send it, and another request would only
keep the next batch waiting. A peer set on withholding can answer empty just as
well. What is left out comes by root from other peers, as soon as the chain
actor holds the child of a block missing its payload.

The follow-ups stop `ENVELOPE_FOLLOW_UP_WINDOW` (30 s) after the batch's
envelopes were first asked for. They hold the next batch back, and what counts
as progress is an envelope in the span before any check of it, so without the
bound a peer answering one envelope per request, each just inside the request
timeout, would hold a 128-slot batch for as long as the chain takes to produce
one. With it the worst a peer can do is about a batch a minute.

A session's last batch is followed up too. That batch exhausts the session, so
no session is running when its envelopes arrive, and they are the ones nearest
the head: the request is handed on (`release_envelope_requests_of`) and names
no session from then. A session ended for cause (`end_range_session`) is not
followed up, and neither is any span once another session is running. What is
still missing after all that is asked for by root. Everything fetched goes through the
same rules as an `execution_payload` gossip message
(`beacon/envelope_checks.rs`) before the actor sees it; a `Queue` verdict is
forwarded too.

### Data column sidecars

Both protocols are registered `Full`, since with the columns on disk this node
can serve every slot it has custodied:

| Protocol | Served from |
| --- | --- |
| `data_column_sidecars_by_root/1` | a point lookup per identifier: the slot is recovered from `BlockHeaders` off the named root, then each requested column is read straight out of `Table::DataColumns`. A block parked before import, or whose payload the execution client refused, is left out (see [spec_deviations.md](./spec_deviations.md)) |
| `data_column_sidecars_by_range/1` | a point lookup per requested column of each slot's canonical root (`BlockRoots`, read through one RocksDB snapshot so a reorg mid-plan cannot mix branches), every requested column inside the matrix, custodied today or not |

Restricting the range answer to the canonical root matters because
`Table::DataColumns` keeps every branch's columns until retention prunes them, and gossip only asks that a sidecar's
block name a known, finalized-descendant parent, not a canonical one: a live
fork can leave both siblings' columns stored at the same slot, and an
unscoped scan would leak the losing side into every future range answer
covering it.

Both per-item lookups are lenient the way the block protocols are: a column
this node never custodied, or a root it holds no header for, is left out of
the answer rather than turned into an error, since the spec's own words are
"Clients MUST respond with at least one sidecar, if they have it." A
`data_column_sidecars_by_range/1` request starting before `Store::anchor_slot`,
or before the later slot from which a custody set grown at startup is complete
(see Validator custody below), gets `RESOURCE_UNAVAILABLE` instead of a
merely-empty answer, the same
distinction the block-range handler draws and for the same reason: an empty
window this node's canonical chain skipped is normal, but a window below where
this node's chain begins cannot be served from any point onward. That floor
(`beacon::handler::column_availability_floor`, also raised by retention
pruning) is what `Status` advertises as `earliest_available_slot` while it
falls inside the column retention window; once every column of the window is
held, `Status` names the earliest block instead (see the `Status` paragraph
below). A request arriving while the retention prune's floor cannot be read
(a failed read, a corrupt row) gets `SERVER_ERROR`; `Status` leaves that
floor out, which changes nothing there, since the prune never passes the
window's first slot.
`max_request_data_column_sidecars()` (`MAX_REQUEST_BLOCKS_DENEB *
NUMBER_OF_COLUMNS`) bounds what one request may ask for; an answer over that
is truncated, not refused, matching how the block protocols treat a peer
built to an older, wider ceiling.

*Checking* what arrives over req/resp, what gossip queued (`Queue`), and the
sidecars the chain actor parked, handed back once
the block they are checked against has a post-state
(`BlockChainToP2P::check_data_column_sidecars`), is
`beacon/column_checks.rs`. The sidecars of one call are grouped by block (a
fulu sidecar's signed header root, a gloas sidecar's `beacon_block_root`),
keeping the first sidecar of each block and column index: an honest answer
never repeats one, a faulty one's repeats are dropped unjudged and counted as
`already_seen`, and that bounds what one block can send to the KZG proofs at
`NUMBER_OF_COLUMNS` sidecars. Each group is then checked in two stages, on
`column_check_permits` permits.

Work with no free permit waits for one, with no deadline, so what gossip may put
in that queue is bounded apart: `GOSSIP_COLUMN_CHECKS` (512) sidecars, past which
a gossiped one is dropped, while an answer to this node's own request or a
recheck still waits its turn. A gossiped column that found no free validation
permit (`Ignore(Overloaded)`) is dropped where it arrived, as a block is, and so
is a queued gloas one when 512 verdicts are already held. A dropped column is
asked for by root when its block needs it. The validation pool has as many
permits as a block has columns, so one block's whole matrix fits in it.

First, every rule before the KZG proofs, sidecar by sidecar on one thread, in
the order `chain_checks` has always run them (`ChainPrechecks`). The rules that
read only what the block's sidecars share run once for the group, when the
first sidecar gets that far: for fulu, everything judged against the signed
header (the parent's post-state, or the recent-state signature check before
parking, which drops a gossiped sidecar's header no cached state can check,
then `NotAfterParent`, the signature, the proposer and the finalized
ancestry), remembered under the header's root and signature, so a forged
signature is judged on its own; for gloas, the lookup and decode of the block
the sidecar names. The sidecars this settles, parked or dropped, are forwarded
at once.

A fulu sidecar's inclusion proof is checked before its parent's post-state is
read. A parent state no longer cached is rebuilt through
`Store::get_state_rationed`, for at most `MAX_COLD_STATE_READS` (2) distinct
roots at once; past that the column is dropped as `Overloaded`, to be fetched
again, and the refusal is not remembered for the rest of its group. A slot past
the parent's proposer lookahead takes its proposer from the parent advanced to
the slot's epoch start through `Store::advance_checkpoint_state` (one
`process_slots` per epoch and root, at most four at once, `Overloaded` past
that, and likewise not remembered); a parent already in the slot's epoch is
read as it is, with no advancement. Both bounds are described in
[data_storage.md](./data_storage.md).

Any validator can sign a header naming any parent and slot, so what such a
header can cost is bounded by the parent it names. One at or below finality that
is not the finalized block is refused on its block row alone, before its state
is read. One above it is held to the finalized ancestry before it is advanced,
and is advanced at most `MAX_COLUMN_ADVANCE_EPOCHS` (16) epochs, past which the
column is ignored. The head is the exception, advanced however far: after the
chain stood still its next block is that far from it, and imports only once its
columns pass here.

Second, the proofs of every sidecar still standing, in near-equal sub-batches
of at most 16 columns (`KZG_BATCH_COLUMNS`), each one
`verify_cell_kzg_proof_batch` call (`kzg_verdicts`) on a permit of its own, the
first on the group's. The proofs are the last rule on this path, so each
sidecar's verdict is the one `column::chain_checks_for` would have given it
alone. A batch that fails says
nothing about which sidecar is at fault, so each of its sidecars is verified
again by itself and only the ones that fail are rejected. A block's kept
sidecars go to the chain actor as one batch once its last sub-batch is back,
not when the whole call is. Gossip keeps one message, one verdict, and is not
batched.

The chain actor stores what it is handed without judging it again, and block
import takes a stored column as verified. So every column is checked before it
reaches the actor, off the actor's thread: by gossip for a sidecar gossip
accepted, by these checks for a fetched or parked one, and on a blocking task
with the same prechecks and `kzg_verdicts` for one built from the execution
client's blobs ([beacon_engine.md](./beacon_engine.md)) or reconstructed
(below). This node's own proposal's columns were verified by the Beacon API
before they were published. Only debug builds run
`chain_checks_for` once more in the chain actor, so a p2p path that forwards a
sidecar it never checked fails a test instead of reaching the store.

The sub-batch size trades wall-clock against CPU. Measured locally at 9 blobs
(`bench_kzg_batch_against_separate_calls`), one column's proofs take 3.2 ms, a
batch of 8 columns 7.9 ms, of 16 12.6 ms, and of 128 73 ms, each on one
thread. Computed from those, assuming free permits and cores: a node's 8
sampled columns are one batch, taking 7.9 ms of wall-clock and 7.9 ms of CPU,
where eight separate checks running side by side would take 3.2 ms of
wall-clock but 25.8 ms of CPU between them, so the batch is slower to finish
for a third of the CPU. A supernode's 128 are 8 sub-batches, about 13 ms of
wall-clock against 73 ms as one batch and 26 ms as separate checks, for 101 ms
of CPU against 73 ms and 414 ms. A permit is held for one group's prechecks
and first sub-batch, or for one further sub-batch, so a block's proofs never
hold one permit from first column to last; the prechecks' share of a hold
runs the group's sidecars in turn and is not measured on its own:
`lean_beacon_validation_run_seconds{kind="column_check"}` times the prechecks
and the KZG sub-batches together (see "Validation contention" in
[`metrics.md`](metrics.md)). The envelope checks
that share the pool wait in arrival order behind only what was queued before
them.

*Asking* happens on two paths, bulk and per block.

The bulk one rides with range sync: every `BeaconBlocksByRange` batch sends a
`data_column_sidecars_by_range/1` for the same slot span, covering this node's
whole custody set. The spec names this protocol for exactly that —
"`DataColumnSidecarsByRange` is primarily used to sync data columns that may
have been missed on gossip and to sync within the
`MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` window" — and it is what keeps a
follower backfilling from a checkpoint anchor from needing the per-block path
at all: the columns are normally already stored by the time their block reaches
the availability gate. Nothing waits on the answer, so a short, empty or
refused one costs nothing and is not retried; the per-block path is the
backstop.

The request names its columns ascending and once each, since the answer must be
in `(slot, column_index)` order and a peer may answer in the order it was asked.
The answer is judged whole before any of its sidecars reaches the checks
(`check_column_range_answer`). It is dropped if it carries more sidecars than
the requested columns of the requested slots, or than
`MAX_REQUEST_DATA_COLUMN_SIDECARS`; one at a slot or a column nobody asked for;
two out of order, a repeated one included; two of one slot that are not of the
same block, which for fulu means the same signed header, signature included; or
a gloas one naming the block of an earlier slot. No header is hashed to tell two
blocks of one slot apart, and a fulu one is hashed only in an answer that goes
on into gloas, once a block, to compare with the roots the gloas sidecars name.
A block with a requested column missing is taken all the same; see
[Range answers with something left out are taken](./spec_deviations.md#range-answers-with-something-left-out-are-taken).

Since the column request is aimed by custody, a batch whose last slot is fulu
or later is held back, blocks included, until every custody column has a known
custodian among the connected peers. Lighthouse's range sync holds its batches
the same way.
Right after startup, custody is known for almost no peer, since a peer's
custody arrives with its `metadata/3` answer after it connects. A mainnet
follower's first batch after a fresh checkpoint sync went out 5 s after
startup with two peers and at most one known custodian per column, and 121 of
the 122 holds it caused were missing every custody column. The
batch is re-checked after every metadata answer and every `Status` answer, and
it goes regardless once `RANGE_BATCH_CUSTODY_WAIT` has passed, because nothing
here searches for a custodian of a specific column; past that deadline the
uncovered columns go to a couple of peers whose custody is unknown, as before.

The per-block one starts at `hold_block_for_columns`, called when a
fulu block carrying commitments arrives short of the columns this node
custodies for it. Import holds the block — it stays out of fork choice, but
its header, body and proof are already written, the same way a block missing
its parent is held. What happens next depends on the block's age. A block
still at or ahead of the current slot asks for nothing yet: its columns are
published alongside it, so the rest are normally already in flight on gossip,
and a peer asked at that moment usually does not have them either; on mainnet
followers at the tip, gossip completed a held block within 0.3 s at p99. A
block already older than the current slot has no such gossip left to race,
since whatever delivered it did so long before this node held it, so it sends
`data_column_sidecars_by_root/1` immediately instead: a range-synced catch-up
hits this on every held block, and without it such a follower imported
roughly one block per slot, waiting out the redrive below for a request
gossip was never going to answer. Either way, `redrive_held_columns` runs on
every slot tick: for each block (`redrive_held_blocks`) and envelope
(`redrive_envelopes_awaiting_columns`) still held it asks again for exactly the
columns still missing, all of them in one message, so each custodian gets one
request for everything held (see
[Column requests, one per peer](#column-requests-one-per-peer)). One lookup
is split across peers, and each
request settles on its own once its answer has been through the chain checks:
what passed leaves the lookup, and what the peer left out is asked again at
once, without waiting for the lookup's other requests, with
`MAX_FETCH_RETRIES` attempts and backoff doubling from `INITIAL_BACKOFF_MS`.
Only a request that left something out spends an attempt. An answer its request
does not allow fails the request, with none of it checked: more sidecars than
columns asked for, one of a block or a column nobody asked for, or one sent
twice (`split_column_answer`, `check_column_root_answer`). It is judged as
received, so padding cannot hide behind a filter. A peer whose request
failed, or that sent a sidecar the checks refused, is not asked again in that
lookup. A peer that answered without a column is asked for it again only
while the block is at the tip (it may not have received the column yet), and
then after every other candidate; past the tip it is not. Before a
retry asks, the columns the store already holds (gossip often delivers them
meanwhile) are taken off. A lookup that runs out of retries, or has nobody
left to ask, stops asking until the next tick asks again; see
`lean_data_column_fetch_failures_total` in [metrics.md](./metrics.md). The
block is released the moment its last missing column arrives, and dropped
along with any pending descendants once finality passes its slot, whichever
comes first — nothing else times out a hold, so a peer that claims commitments
and never answers pins the block only until finality clears it, not
indefinitely.

Both asking paths aim per column rather than per peer. A peer's custody set is
a public function of its node id and its advertised custody group count, so
this node computes it and sends each column to someone who actually holds it —
the spec's own observation that "due to the deterministic custody functions, a
node knows exactly what a peer should be able to respond to". The count comes
from `metadata/3`, requested right behind `Status` and again whenever the
peer's ping or pong names a later sequence number than its last answer did, or
it has given none yet, at most once per `METADATA_REFRESH_INTERVAL` (30 s),
since a peer chooses the number its pings carry
(`beacon::handler::refresh_metadata_if_newer`): a peer whose custody grows says
so that way. It is
seeded from the ENR `cgc` for a peer this node dialed; a peer that has supplied
neither is not assumed to custody anything, and both paths send whatever no
known custodian covers to such a peer rather than to one that has said what it
keeps. One whose `Status` starts after the block, or after the range's first slot,
is asked only when no other such peer can be. The by-root path gives as many of
those columns as it can to one such peer at a time; only a column none of them
can be asked for goes to a peer of known custody, once per lookup, since such a
peer may hold more than it custodies. At mainnet's `CUSTODY_REQUIREMENT` a peer
holds 8 of 128 columns, so this is the difference between a request that can be
answered and one that usually cannot.

A column with nobody left to ask for it, as for the first lookups after a start,
is remembered (`P2PServer::unasked_columns`) for 30 s or until the chain actor's
next per-slot re-ask. A `metadata/3` answer that shows a peer to keep it has it
asked for at once (`ask_new_custodian`), so the wait is for a custodian and not
for the next slot. A peer sets this off once per column it announces. An ask for
some of a block's columns that reaches nobody puts them back beside the others
(`remember_unasked_columns`), and the 30 s go on from where they were, also when
it was for the last of them, and also when a peer took the ask and failed it
(`PendingColumnRequest::unasked_since`). Only the chain actor asking again starts
them anew.

A peer whose answer, by root or by range, carried a column the chain checks
refused is not asked for any column for 30 minutes (`BAD_COLUMN_COOLDOWN`), as a
custodian or otherwise (`may_ask_for_columns`): every forged column costs this
node its proof checks. Only a refusal of the column itself counts
(`ColumnVerdict::is_forged`), not a column ignored, parked or never judged, whose
reasons are this node's, nor one of a branch that conflicts with this node's
finalized checkpoint (`FinalizedNotAncestor`): it may be valid, and its sender on
the other branch. That refusal still ends the peer's part in the block's lookup,
and is still a `REJECT` on gossip, as the specification has it. A header gets it
only once its signature verifies. A parent from before finality is refused before
its state is read, so there the signature is checked against a recent cached state
(`column::off_the_finalized_chain`): a header not signed by the proposer it names
is a `BadSignature`, one naming no validator an `UnknownProposer`, and both are held
against the sender. With no recent state cached the column is ignored.
Reconnecting does not clear it, and the `metadata/3` answer such a peer then
gives sets off no `ask_new_custodian`: the lookup would go to the other peers
again. A column parked for its block and refused only
when it is checked again is held against nobody, since its sender is not kept.
The peer stays connected and is still asked for blocks.

Several custodians usually hold a column, and which of them is asked is settled
(`CustodyLedger::turn`, in `beacon/coverage.rs`) in this order: one not asked for this column yet, one the column is not cooling
down for, one this lookup has heard no miss from, the one given the fewest of
this request's columns, and then the one asked longest ago. Among peers never
asked the last is a hash keyed per process and per block, so no peer can make
itself first by choosing its id, and no custodian is asked for every block.

A custodian that answers a by-root request with nothing at all, for a block older
than the previous slot that its `Status` claims to serve, is remembered for it.
Three different blocks within 120 s put that column behind that peer's other
custodians for 60 s; with no other custodian it is still asked. Anything else,
including a short answer or a range answer, is no strike
against it, and neither is an answer that ended in an error chunk, which
decodes to `Response::Error` and is neither an empty answer nor a sign of life.
Delivering the
column, by root or by range, clears it. Disconnecting does not: empty answers and
cooldowns run out by themselves, so a peer cannot shed one by reconnecting.
`CustodyLedger::forget`, run when a peer's last connection closes, drops only
what it delivered and the slot its `Status` named, and keeps its turn as well
as its empty answers and cooldowns, so leaving and coming back neither puts it
at the front of the line nor ends a cooldown it earned. A
`Status` may say a peer's columns start after its head, and after the current
slot, as a node says whose custody grew across a restart: they start at the slot
after the highest block it stored. It is taken at its word, however far off that
slot is: an empty answer for an earlier block is not held against it, and it is
asked for one after the other custodians. A peer that starts past the next slot
serves none of the blocks to come, so the dial loop does not count it towards a
column's custodians.

What a node does with its own slice of the matrix depends on its size. A node
custodying fewer than half the columns cannot rebuild the rest (that needs half
of `NUMBER_OF_COLUMNS`), so it does not try. A supernode, which custodies every
column (`--supernode`, `--custody-group-count 128`, or validators that raised
it there), does: fulu `das-core.md`'s "Reconstruction and cross-seeding" has a
node holding half of a block's columns rebuild the rest and expose them as if
they had arrived over the network. A node custodying 64 to 127 columns could
rebuild too, but is not subscribed to every column subnet, so it does not (see
[spec_deviations.md](./spec_deviations.md)). The chain actor
(`beacon_reconstruction.rs`) schedules it the
first time a block's stored columns reach 64, and again from the per-slot
redrive of a held block or envelope, which is what picks up a block whose
columns were stored before a restart. It counts them off its per-block column
mask (`ColumnMasks`, see [data_storage.md](./data_storage.md#datacolumns)); a
block evicted from the mask is loaded from the table again before a write adds
to it, so a fresh entry never forgets the columns stored before. A block gets
one job at a time (`Reconstructions`); a job
that ends for good (rebuilt, complete by then, refused, unrecoverable) ends
its tries, and one that fails for a reason that may pass (a store read, the
blocking task, the hand-over, a read inside the chain checks of a rebuilt
column, whose columns that passed are still handed over) gives it another, up
to three in all (`MAX_RECONSTRUCTION_ATTEMPTS`). Every job reports how it ended
as it is dropped, so one that panics or is cancelled never leaves its block
marked as running. At most
64 jobs are queued or running at once (`MAX_QUEUED_RECONSTRUCTIONS`); a block turned away for a full queue
keeps its tries. Finality cancels the jobs of every block it passed, except
the finalized block's own:

- It waits until a sixth of the slot has gone by (2 s on mainnet), and at
  least a twelfth of a slot (1 s) after half the columns were in, so healthy
  gossip can deliver the rest first, including columns published late in the
  slot by design (gloas's travel with the payload envelope, due half a slot
  in); a block more than `MAX_ASK_AGE_SLOTS` behind the clock (range sync) is
  rebuilt at once. After the wait, and after taking one of two permits, a
  block finality has passed meanwhile, or whose 128 columns have all arrived,
  is skipped with no work done.
- On the blocking pool it reads the stored columns, recovers every blob's
  cells and proofs with `recover_cells_and_kzg_proofs` (one blob per rayon
  task, `state_transition::beacon::column_reconstruction`; the KZG tables it
  uses are loaded at startup, see [beacon_stf.md](./beacon_stf.md#cryptography)),
  and builds the missing sidecars in the block's own shape (fulu: its header,
  commitments and inclusion proof; gloas: its root and slot).
- The rebuilt sidecars go through the chain checks a fetched column gets
  (`beacon_blobs::check_built`), KZG
  proofs included (in parallel 16-column sub-batches), before anything else
  sees them; a column that arrived meanwhile is dropped there.
- A block above the finalized checkpoint's epoch start, the bound below
  which the column gossip rule ignores a sidecar, hands them to p2p as
  `SidecarOrigin::Reconstruction`, which records them in the seen cache,
  publishes them on their subnets and forwards them to the chain actor, as for
  the execution client's columns. That holds however far behind the clock the
  block is: gossip has no other age bound. The finalized block's own columns
  (a checkpoint anchor's, whose envelope waits on them) go straight to the
  chain actor's own mailbox: stored and the held envelope released, with
  nothing gossiped.

The blocks tried are remembered until finality passes them, 4,096 of them at most
(`MAX_TRACKED_RECONSTRUCTIONS`). Past that a new block takes the place of the
oldest one with no job queued or running, so a node goes on rebuilding however
long finality stands still.

Counted in `lean_data_column_reconstructions_total{outcome}`,
`lean_data_columns_reconstructed_total`, `lean_data_column_reconstruction_seconds`,
`lean_reconstructed_columns_refused_total{reason}` and, for what p2p did with
them, `lean_data_columns_from_reconstruction_total{result}`.

Over req/resp this node does not cross-seed a verified column to a peer that
never asked for it: every sidecar it sends over
`data_column_sidecars_by_{root,range}` leaves in direct answer to that peer's
own request. Gossip is the one path where the same column *is* an
unsolicited push by design: an Accept verdict (see [Gossip](#gossip) above)
both hands the sidecar to the chain actor and re-propagates it to every mesh
peer, whether or not any of them asked for it.

Answers to both protocols are streamed from the store: the handler plans which
stored rows answer the request (canonical root per slot for a range, the named
roots for by-root, at most `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars) without
reading one, and the codec reads the rows by key, as stored, under the context
bytes of each row's own slot. It reads them in batches of at most 16 rows (and
128 lookups, for a request that mostly misses) on the blocking pool, at most
eight batches at once across every peer, each permit given back before the
batch's chunks are written; the next batch is read once the peer has taken
this one. Every row is decoded there as its slot's fork and checked to name
the slot, block root and column it is keyed under. A row that fails to read,
fails that check, or is too large for one chunk ends the answer: the chunks
before it go out, then one `SERVER_ERROR` chunk (a terminal error after
success chunks, which the phase0 responder rules allow), and the stream
closes, so a corrupt row never goes out as `SUCCESS`. A column this node does
not hold is left out. The range floor is the anchor, raised by the custody
record and by retention pruning (see
[data_storage.md](./data_storage.md#datacolumns)).

### What is not wired yet

Serving both protocols is live, off the checkpoint-anchored store, and so is
asking on both. A request
that reaches a node whose data directory is *not* a beacon one is refused with
`RESOURCE_UNAVAILABLE`, the spec's own code for a peer "unable to reply to block
requests", where `INVALID_REQUEST` would blame the asker for a request that was
fine. That guard is for a lean directory, not for the ordinary case.

*Asking* is now driven from two places. A peer's `Status` starts a range
session, which sends through `send_beacon_blocks_by_range` and records the
session with each request (the public `request_beacon_blocks_by_range` sends
one outside any session, whose answer is only forwarded); and
`Handler<FetchBlock>` reaches `request_beacon_block_by_root` through
`fetch_block_from_peer`, which picks its protocol from the wire so a beacon
node cannot put a lean-framed `BlocksByRoot` on its beacon streams.

Both paths now import. A range-fetched block reaches the chain actor as
`BlockSource::Sync` and a by-root answer as `BlockSource::ByRoot`, keeping every
per-block range and root check on the way in, and the by-root path is what
resolves a gossiped block's missing parent. Only a `ByRoot` block may be refused
because every pending block waiting on it contradicts it (it was fetched for
them); a range-synced one is never vetoed by its waiting children.

A range answer with no block moves only its sender. An honest chain can skip
every slot of a batch, and a peer that does not serve the head it claims answers
the same way, so the peer is asked for the slots above on its own word
(`RangeSyncState::note_empty_answer`), while the session's cursor and
`range_fetched_through` stay where they are. The first block it then delivers
has to build on one from before the slots it answered empty: the last block
range sync handed to the actor (`P2PServer::range_tail`), or any this node has
imported (`builds_below`). If it does, the batch is taken and the cursor moves
past the gap. If not, none of it is forwarded, the peer is failed, and the gap
is asked of the next peer from its start. The rule goes by where the batch
starts, above the cursor, not by what is on record for its sender
(`links_below_the_gap`): a peer that left the session and joined it again before
its batch arrived has nothing on record. What comes of a batch whose peer is not
in the session any more, blocks, an empty answer or a failure, is dropped and the
batch asked at once of a peer still in it (`drop_departed_peers_batch`), and
whatever comes back for a session that has ended is dropped too.

A peer is judged for what it owes the session as it leaves, not when its answer
arrives (`peer_heads::fail_owed_answers`): alone in the session, it ends it, and
its request with it. It owes the slots it answered empty with nothing to settle
its word yet, and the batch in flight, if it was asked for it
(`RangeSyncState::batch_owed_by`). Leaving with either is one failure: on a head
past the clock, on another fork digest, by disconnecting, or on a head that takes
its claim back. Otherwise two peers could take every batch in turn, leave with it,
and claim a new head a slot later. The failure outlives the connection, so
reconnecting does not put the peer first in line again, and an honest peer whose
connection drops with a batch out sits out one cooldown for it.

The one that leaves clean is the peer whose chain this node has reached some other
way: its claimed block, or the one a later `Status` names, is imported, and is at
the batch's last slot or above and above every slot it answered empty
(`peer_heads::leaves_batch_behind`). Gossip delivering a block while a batch for it
is out is ordinary, and the late answer, though empty, is a true one.

The word fails the peer when its answer is empty at the very head it claims, and
when a `Status` lowers the claim into the gap. So does a claim lowered below the
slots the session asks for next, with a batch out. A claimed head whose block this node has is at that block's slot,
whatever slot the `Status` gives it (`peer_heads::takes_empty_answers_back`), so
naming an old block at a slot above the gap lowers the claim too, and so does a
claim whose block is imported later from inside the gap. `publish` looks for the
latter among all peers with empty answers to settle, not only at the highest
claim.

Another peer's block inside the gap fails the peers that answered it empty, but
only once it imports (`P2PServer::contradictions`,
`peer_heads::fail_contradicted_peers`). Handed over, it is as much its sender's
word as the empty answer was, and one forged block would otherwise fail every
honest peer that reported a real gap. Each is held to the batch's first block,
the one certain to lie in all of their gaps, and looked up once a slot with
`Store::has_admitted_block`. Until then those peers are asked after the others at
the same slot, and still asked: left out, they would leave the session with
nobody but the block's sender. If the watermark drops back to the head, or the
head passes everything handed over, the block is given up on and nobody is
failed.

A word nothing settles for a stall window fails its peer as well, less the time
the session was waiting on another peer's answer or holding a batch back for its
own import (`RangeSyncState::overdue_empty_answers`). Peers are asked for a gap
in turn, so a slow one would otherwise run out the window of all the honest ones
behind it. Its own answers count, so it runs out its own.

The peer that has answered for the fewest slots is asked first (`next_batch`), so
one answering empty takes one batch per turn of the others. The gap's columns are
asked for once, with the first request for its blocks. Lean does the same,
less the columns; see also the stall window in
[spec_deviations.md](./spec_deviations.md).

Range sync is paced by `P2PServer::range_fetched_through`, the highest slot
handed to the actor, not by the store's head. Delivery is a message and import
is work, so the store trails a delivered batch by the whole actor mailbox.
Driven off the head, every resync tick re-requested the part still draining,
which on the live follower meant 11,213 blocks off the wire to import 100, each
duplicate paying a `hash_tree_root` before the store could reject it. Paced off
the watermark, the ratio was 1.7:1.

The watermark alone misses gossip, though. Only a range answer advances it, so a
follower that had caught up and then imported from gossip kept it at its last
range batch, and every peer that connected later was asked again for every block
since: 748 blocks in 66 bursts on one follower. A `Status` answer is
therefore measured against the higher of the watermark and the store's head
(`range_sync_target`). The head is a safe floor, since a head block's whole
ancestry is already imported. Lean range sync reads the same watermark, for
the same reason. A watermark the head stays below, unmoved, for longer than
the stall window is dropped back to the head
(`P2PServer::expire_range_watermark`): blocks handed over that never imported
(an invalid answer, a fork the head did not follow) would otherwise never be
asked for again. The count starts at the first tick that sees blocks handed
over since the head last moved, so a batch gets a whole window to import, and
later deliveries do not restart it: a whole window of them that has not moved
the head is not importing. A drop ends the running session, cancels its
requests in flight, and makes the senders of the lowest batch the head never
reached suspects (`PeerHeads::suspects`): not synced towards and not counted
towards the network head until the head passes what they handed over, or for
4 stall windows at most. Batches above that one could not connect without
it, so their senders are not held to them. A batch is judged by the end it
was asked for, not the last block it handed over, unless the next batch's
first block sits past that end and names that last block as its parent,
which shows the slots between empty on that chain. A gap between the
once-a-slot ticks counts as two slots at most, so a process that was paused
does not find the window spent at its first tick after the resume, and a wall
clock stepped back (one that ran ahead, corrected) counts nothing rather than
stopping the count until it passes its old reading again. Each drop
at the same head doubles the wait before the next. A peer that fails a range request is not
synced towards again for a refresh interval, since its own `Status` requests
are not rate limited and the highest head gets the next batch.

A beacon session also waits for import. The chain actor holds at most
`MAX_ENVELOPES_AWAITING_IMPORT` (512, four batches) gloas envelopes for blocks
it has not imported, and one dropped past that is asked for again by root when
its block's child comes up, a round trip per block. So the next batch is held
back while `MAX_RANGE_BATCHES_AWAITING_IMPORT` (3) batches handed over are not
imported (`range_import_is_behind`), and looked at again every
`RANGE_BATCH_IMPORT_POLL` (500 ms). Each batch is judged by its last block, not
by the head's distance, which says nothing about a branch the head has not
switched to and overstates a span of missed slots. Batches that never import are
forgotten when the watermark drops back to the head.

Each peer is also re-asked for its `Status` every half epoch, so the head it
reported at the handshake does not go stale for the sync gate (see
`crates/net/p2p/src/peer_heads.rs`). An answer to that refresh starts a range
sync only when it leads the same floor by more than an epoch
(`status_sync_target`): a node keeping up with gossip sees peers a slot ahead
all the time, and a one-block range request would only race gossip. A peer's
own `Status` request is held to the same lead and can start one too, as in
Lighthouse, where requests and answers both go through `process_status`: a
request postpones this node's refresh to that peer, so a peer that always asks
first would otherwise never be synced from. A `Status` naming a head this node
has already imported, a head past the clock, or coming from a peer no longer
connected starts nothing.

`Status` is store-derived: head from `Store::beacon_head`, the finalized
checkpoint from `Store::beacon_finalized_checkpoint`, and
`earliest_available_slot` from the anchor's own slot rather than
`finalized_epoch * SLOTS_PER_EPOCH`, since this node keeps only the unfinalized
window above its anchor and the epoch's first slot is not necessarily one it
holds. A start that custodies more groups than the data directory held moves it
later, to the slot after that start's head: the new groups' columns are held
only from there (see [Validator custody](#validator-custody)), and so does
retention pruning. Both apply only while that column floor is inside the
column retention window (`max(current_epoch -
MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS, FULU_FORK_EPOCH)` on): fulu's
`Status` v2 names the earliest available block, unless the node cannot serve
every sidecar of the window, in which case it names the slot it can serve them
from. So once every column of the window is held, `Status` names the anchor
again, and pruning columns that have left the window does not move it, while
`data_column_sidecars_by_range` still refuses below the column floor. Naming
that slot tells a peer not to ask for anything older; naming zero
would claim genesis is in reach. A store whose head names no stored block has no
`beacon_head`, and every field but the fork digest falls back to zero for it. No
node runs on one, since its anchor block is written in the batch that seeds
`KEY_HEAD`; a store built by `init_beacon` alone is one. That stays honest:
lighthouse's relevance check exempts a zero
`finalized_root` from its finalized-root comparison, reading it as "this peer is
syncing" rather than as a conflicting chain.

## The ENR

| Entry | Value |
| --- | --- |
| `eth2` | the computed `ENRForkID` |
| `nfd` | once the chain schedules fulu: the digest of the next scheduled fork or blob-parameters change, the zero digest when none is scheduled, written with `eth2` at startup and at every fork boundary |
| `attnets` | 64 bits, with this node's `SUBNETS_PER_NODE` backbone subnets set |
| `syncnets` | 4 bits, the sync committee subnets joined on a validator client's request, the same bits as `MetaData.syncnets`: all zero at startup, republished whenever a subnet is joined or left |
| `cgc` | the custody group count `MetaData` v3 advertises: at startup `--custody-group-count`, or the recorded validator custody count when that is higher, and from then on whatever validator custody raises it to |
| `quic` | `--gossipsub-port` |
| `tcp` | `--gossipsub-port`, the same number: TCP and UDP are separate namespaces |
| `udp` | `--discovery.port` |

At an IPv6 address the record carries `ip6` and `quic6` in place of `ip` and
`quic`, with the same `udp` and `tcp` (see [The ENR](./discovery.md#the-enr)).

Three of these advertise less, or more, than they look like:

- `attnets` names exactly the subnets this node subscribed to, which is the
  only honest value: claiming one it does not serve earns peer-score penalties
  for silence there, and claiming none while serving two loses the peers
  looking for precisely that. It used to be all-unset, which was honest while
  this node held no subscription at all.
- `syncnets` names the sync committee subnets joined on a validator client's
  request, so it is all-unset until one asks. `MetaData` and the ENR's
  `syncnets` entry carry the same bits, and the record is re-signed and
  republished whenever a subnet is joined or left (see [Sync committee
  subnets](#sync-committee-subnets)).
- `cgc` advertises the custody count `MetaData` v3 does (`CUSTODY_REQUIREMENT`
  by default), not its `sampling_size`, the number of groups this node actually
  custodies, stores and serves when that is larger (see
  [Data column sidecars](#data-column-sidecars)). That undersells rather than
  oversells: a request for more than `cgc`'s worth of columns still succeeds,
  since this node holds every column its own node id assigned it at the
  sampling size, not merely `cgc`'s worth. `MetaData` v3's
  `custody_group_count` starts at the same count (it used to say
  `CUSTODY_REQUIREMENT` whatever the flag was), and when validator custody
  raises it at runtime, up to that sampling size, the record's `cgc` is
  republished with it (see [Validator custody](#validator-custody)).

The `tcp` entry is what makes us discoverable in return: lighthouse's discovery
predicate requires `enr.tcp4().is_some() || enr.tcp6().is_some()` and applies it
as a query filter, so a `quic`-only record is invisible to it.

## Validator custody

Fulu `validator.md` ("Validator custody") has a node with validators attached
custody `get_validators_custody_requirement` groups: their total effective
balance over `BALANCE_PER_ADDITIONAL_CUSTODY_GROUP` (32 ETH), at least
`VALIDATOR_CUSTODY_REQUIREMENT` (8) and at most `NUMBER_OF_CUSTODY_GROUPS`
(128). A node whose validators' balance falls keeps custodying its highest
count, across restarts too. What this node does about it, and what it does not
yet:

| Piece | Where | What it does |
| --- | --- | --- |
| Attached validators | `ethlambda_network_api::AttachedValidators`, filled by the Beacon API | Every index named to `beacon_committee_subscriptions` (aggregator or not) and `prepare_beacon_proposer`, with the epoch it was last named in. One not named again for `EXPIRY_EPOCHS` (2) epochs stops counting, so a detached validator client stops raising custody |
| Requirement | `das::get_validators_custody_requirement` | Off the latest finalized state's effective balances, as the specification says, once an epoch. Not the head's: the record never falls, so a raise read off a branch that is later reorged out would stay for good. The p2p actor (`beacon::validator_custody::refresh`) starts the run; the computation goes to a `spawn_blocking` task (`compute`), which takes the effective balances from the fork choice's `JustifiedBalances` snapshot for the finalized checkpoint when it is cached (it keeps the last 8 epoch boundaries) and otherwise reads the state that snapshot is built from, whose rebuild would stall the actor: `fork_choice::checkpoint_state`, the checkpoint block's post-state advanced to its epoch's first slot, not the post-state itself, which is an epoch behind when that slot was empty and may hold other effective balances, so the count recorded for a checkpoint does not depend on what was cached; a panic there reports the run unavailable. The outcome comes back as `ValidatorCustodyComputed` (`finish`). An unreadable state retries the run at the next slot. With no validator attached there is no requirement at all, not the floor of 8: a plain follower is never raised. An index the state does not hold yet (a validator whose deposit is not finalized) adds no balance but still counts as attached, so it requires the floor (consensus-specs #5918) |
| Highest count | `Store::raise_validator_custody_count`, metadata key `validator_custody_count` | Only ever raised. Absent in an older directory, which reads as nothing recorded; `DB_VERSION` did not change |
| Startup | `beacon::startup_custody` in the binary | Custodies and advertises the larger of `--custody-group-count` and the recorded count. The record is the validators' requirement alone, so the flag stays the operator's floor above it |
| Runtime | `beacon::validator_custody::apply` | Raises `MetaData` v3's `custody_group_count` (and `/eth/v1/node/identity`'s copy), under a new sequence number, and the ENR's `cgc` with it as soon as the run's outcome is applied (`publish_enr_custody`, in a record re-signed and saved in the data directory; each slot's check tries a failed edit again), up to the startup count's `sampling_size`: groups the node already subscribes to, stores, requires for availability and serves. At the default count that is 8, all one attached validator requires. A requirement past it is recorded and warned about; the next start applies it |
| History | `ethlambda_storage::CustodyRecord`, metadata keys `custodied_group_count` and `custody_since_slot` | Each start records how many groups it holds, just before its chain actor spawns, so a start that fails earlier records nothing. A start that holds more than the previous one records the slot after the highest block the directory holds (the head's or a side branch's, whose blocks carry only the old set's columns), and `Status` v2 reports the later of that and the anchor as `earliest_available_slot`, since nothing backfills the new groups' older columns. A directory with no record is taken as holding its set from the anchor |

Known gaps:

- **The custody set is fixed for the life of the process.** The gossip
  subscriptions (`BeaconWire::custody_columns`), the chain actor's
  availability check and envelope gate, the engine's `forkchoiceUpdatedV4`
  custody columns and the Beacon API's `CustodyColumns` each hold a copy made
  at startup, so a requirement past the startup sampling size takes a restart.
  Advertising and custodying therefore never disagree: the runtime raise stays
  inside the held set.
- **No backfill.** After a start that grew the set, `earliest_available_slot`
  stays at that start's slot (until the retention window has moved past it)
  rather than moving back as a backfill would let it. A later start that grows
  the set again never moves the recorded slot back either.

## Metrics

| Metric | Meaning |
| --- | --- |
| `lean_beacon_gossip_messages_total{topic,result}` | Gossip received, by topic and by `decoded` / `decode_failed` / `decompress_failed` / `unsupported_fork` |
| `gossipsub_topic_msg_sent_bytes_total{topic}`, `gossipsub_topic_msg_recv_bytes_total{topic}`, `gossipsub_topic_msg_recv_bytes_unfiltered_total{topic}` | Gossip traffic in bytes, by topic kind; see [metrics.md](./metrics.md#gossip-traffic) |
| `lean_beacon_gossip_validation_total{kind,outcome,reason}` | Gossip verdicts, now including `beacon_aggregate_and_proof` and `beacon_attestation`; see [metrics.md](./metrics.md#beacon-gossip-validation) |
| `lean_beacon_gossip_verdict_expired_total{kind}` | Verdicts that came too late to propagate anything; should stay at zero |
| `lean_beacon_gossip_parked_votes_total{kind,result}` | Votes whose verdict waited for their block's post-state: `parked`, `full`, `rechecked`, `expired` |
| `lean_beacon_gossip_parked_votes` | Votes parked right now |
| `lean_beacon_status_digest_mismatch_total` | Peers disconnected because their `Status` named another fork digest, once per stay |
| `lean_custody_cooldowns_total` | Columns asked of other custodians first after one kept answering without them |
| `lean_beacon_fork_digest{digest}` | The digest computed at startup, as a label |
| `lean_beacon_aggregate_decode_seconds` | Time spent decoding one aggregate off the wire |
| `lean_beacon_aggregate_mailbox_wait_seconds` | How long an aggregate sat in the chain actor's mailbox |
| `lean_beacon_aggregate_processing_seconds` | Time the chain actor spent applying one already-verified aggregate |
| `lean_beacon_aggregate_end_to_end_seconds` | Wire to fork choice, for aggregates applied on arrival |
| `lean_beacon_aggregate_total{outcome}` | Aggregates by `applied`, `invalid`, `known_subset` or `queue_full` |
| `lean_beacon_aggregates_deferred` | Aggregates held until their own slot has passed |
| `gossip_topic_mesh_peers{topic}` | Mesh peers on each topic kind, the smallest mesh among its subnets |
| `lean_gossipsub_peers_by_score{band}` | Gossipsub peers by score band; see [Peer scoring](#peer-scoring) |
| `lean_gossipsub_score_disconnects_total` | Peers disconnected for a score below the graylist |
| `lean_gossipsub_slow_peer_disconnects_total` | Peers disconnected for persistently failing to take gossipsub messages; see [Peer scoring](#peer-scoring) |
| `lean_gossipsub_mesh_delivery_scoring` | 1 while P3 is scored, 0 while the head lags or is warming up |
| `lean_beacon_publish_data_columns_seconds` | Time to compute and verify a published block's cells and build its sidecars; see [metrics.md](./metrics.md) |

The four aggregate histograms no longer cover what they used to: gossip
validation (committees, all three signatures, the seen caches) runs in p2p now
and is folded into `lean_beacon_gossip_validation_seconds{kind="beacon_aggregate_and_proof"}`
instead. `decode` is p2p's own decode step; the other three, all in
`ethlambda-blockchain`, now measure only `apply_verified_aggregate` and the
actor's applied-bits gate, which is why `processing` reads far lower than it
used to. `mailbox_wait` is still the one that cannot be derived any other way,
and it is still the failure mode this path introduces: roughly a thousand
aggregates a slot (verified ones only, now) queueing behind block imports arrive too
late to move the head while every other timing still looks healthy.

The `lean_` prefix is the repo-wide convention and applies here too. Data
column sidecar metrics (`lean_data_columns_stored_total`,
`lean_data_columns_rejected_total`, `lean_data_column_kzg_verify_seconds`,
`lean_data_column_fetch_failures_total`, `lean_blocks_held_for_columns`) and
the disk-growth gauge for
`Table::DataColumns` (`lean_table_bytes{table="data_columns"}`) are documented
in full in [metrics.md](./metrics.md) rather than repeated here.

`ethlambda beacon` serves these on `--metrics-port`, alongside `/health` and,
with `--enable-heap-profiling`, the `/debug/jemalloc/heap` route, from the same
HTTP call site in
`run_node` that serves `ethlambda node`. Its `--api-port` serves the Beacon API
(`start_beacon_rpc_server`) off the node's own DB-backed, anchored `Store`, and a
`/lean/v0` path there is a `404`; see [Wiring](./rpc.md#wiring).

## Checking it against the live network

No unit test can assert "peers with mainnet", so this is the procedure.

```bash
openssl rand -hex 32 > /tmp/beacon-node-key
RUST_LOG=info,ethlambda_p2p=debug \
cargo run --profile release-fast -p ethlambda --bin ethlambda -- beacon \
  --node-key /tmp/beacon-node-key \
  --gossipsub-port 9001
```

gossipsub's own warnings are logged, a graft inside its backoff and an invalid
message among them, since they say what a low-scored peer was penalized for.
Never logged is the send-queue-full line a slow peer earns once per heartbeat.
Add `libp2p_gossipsub=error` to `RUST_LOG` to hide the rest.

Within 5 seconds:

```
Derived the mainnet wire parameters  genesis_time=1606824023 genesis_validators_root=0x4b363db9… epoch=… fork=fulu fork_digest=8c9f62fe
No fork or blob-schedule boundary is scheduled
Custodying data columns  columns=[…]
Backboning attestation subnets  subnets_per_node=2 subnets=[…]
Advertising cgc=4; sync committee subnets are joined only on a validator client's request
Beacon P2P node started  socket=0.0.0.0:9001 fork_digest=8c9f62fe topics=17 columns=8 attestation_subnets=[…]
HTTP server listening  addr=127.0.0.1:5054
Starting discv5 discovery  discovery_addr=0.0.0.0:9002 seeds=17 total_bootnodes=17
Local ENR  enr=enr:-…
```

The `Advertising cgc=…` line names what is true of sync committees: this node
subscribes to no sync-committee subnet at startup, and joins one only when a
validator client asks (see [Sync committee
subnets](#sync-committee-subnets)).

It publishes only what its Beacon API clients submit (attestations, aggregates,
sync committee messages, blocks with their columns, operations), plus relayed
validated gossip.

`seeds=17` proves the built-in list parsed; a lower number means a bootnode
ENR was skipped with a warning. That holds for a run without `--bootnodes`,
whose entries are counted on top (in `seeds` only when they carry a discv5
port). `topics=17` proves the subscription set: the 7
global topics, the 8 column subnets this run's (randomly generated) node id
selected, and the 2 attestation subnets the same id selected; `columns=8` and
`attestation_subnets=[…]` confirm the two families directly.

Within 30 seconds:

```
External IP detected via PONG voting, updating local ENR  old_ip=0.0.0.0 new_ip=…
Beacon block decoded  slot=… proposer=… fork=fulu block_root=… bytes=…
Beacon aggregate attestation decoded  slot=… aggregator=… attesters=… target_epoch=… target_root=… bytes=…
```

A measured run on 2026-08-31, from a laptop behind NAT with no port forwarding,
reached its first decoded block 16 seconds after start and its first aggregate
at 24 seconds, then took a block every slot. `bytes` on mainnet is typically
100 KB to 310 KB for a block and about 500 for an aggregate, and `attesters`
sits in the low hundreds. Peer lifecycle lines (`Peer connected`, `Beacon
Status answered`) are at `trace`: at mainnet peer counts they are what
drowned the log, so raise the level to see them.

What each failure looks like:

| Symptom | Cause |
| --- | --- |
| `Peer said goodbye reason=129` right after a connection | nothing local: 129 is lighthouse's `TooManyPeers` |
| `fork_digest` is not what a live crawl reports | the blob-schedule branch, or the schedule itself |
| connections but no `Beacon Status answered` | the `Status` encoding, or answering the wrong version |
| `Peer is on another fork digest; disconnecting it` for nearly every peer | this node's digest, or its clock |
| `Beacon gossip decode failed` for `beacon_block` | the fork selection or the slot offset |
| the same for `beacon_aggregate_and_proof` alone | the electra boundary in `decode_gossip`; the block path is fine |
| connected peers above zero, no gossip at all | the topic hash: almost always the digest's hex formatting or `compute_message_id` |
| every candidate rejected as `missing or undecodable eth2 entry` | see below |

### Both transports, not just QUIC

ethlambda used to dial QUIC only, against the `quic` port a peer's ENR
advertises. Most mainnet beacon nodes are reachable over TCP and advertise a
`quic` entry that does not answer, either because the node is behind a NAT that
forwards only TCP or because QUIC is disabled behind an advertised port. The
result was a long run of `Handshake with the remote timed out` against otherwise
valid, correctly admitted peers.

The node now listens on and dials both transports, QUIC (secured by TLS 1.3)
and TCP (secured by noise, then multiplexed by yamux or mplex) on the same port
number, and admission accepts a peer
advertising either, so a dead `quic` entry falls back to TCP within the same
dial rather than ending it. The TCP transport offers mplex alongside yamux
because mainnet peers answer `na` to a yamux-only proposal; see the `muxers`
module in `crates/net/p2p/src/lib.rs` for that measurement.

A node behind NAT with no inbound UDP can only ever be the dialer, and peers
fill up: expect to wait for a peer that stays, and expect a first connection to
be refused with a `Goodbye`.

A run where discv5 finds contacts but every one is rejected for a missing `eth2`
entry means the records reaching the dial loop are not the ones the peers
published. discv5 hands back a full `NodeRecord` per NODES response, so an
`eth2` entry that was there on the wire and absent here is a record-plumbing
problem in the discovery layer rather than anything in `admit`, which is
covered by unit tests against records carrying every entry. Bootnode records are
a poor control: mainnet's advertise the phase0 digest and are *supposed* to be
rejected, just as `fork digest mismatch` rather than as `missing`.
