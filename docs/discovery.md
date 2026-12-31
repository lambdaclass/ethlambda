# Peer discovery (discv5)

ethlambda can find peers over
[discv5](https://github.com/ethereum/network-specs/blob/master/discovery/discv5/discv5.md)
instead of relying only on the static bootnode list. The implementation reuses
[ethrex](https://github.com/lambdaclass/ethrex)'s discovery stack, with discv4
disabled. It is pinned to a commit of ethrex's
`ethlambda/v34.0.0-discv5-predicates` branch: the v34.0.0 release, which
already carries lambdaclass/ethrex#7488 (the `SharedLocalNode` slot as the only
copy of the served record, and `edit_record` to change it), with
lambdaclass/ethrex#7217 (`DiscoveryHandle::record_peer_event`, which lets the
swarm's own connections pace discovery's lookups) and lambdaclass/ethrex#7574
(`DiscoveryHandle::find_nodes` and `records_matching`, the predicate queries
the [subnet hunt](#hunting-for-subnet-peers) runs on) ported onto it. The
pin returns to a release tag once #7217 and #7574 are in one; the comment on it
in the workspace `Cargo.toml` says so.

Discovery is **always on for `beacon`** and **opt-in for `node`**. `beacon`
never had a choice: published mainnet bootnode ENRs carry no `quic` entry, so
none of them is statically dialable and a crawl is the only way to reach a peer.
On lean it stays behind `--discovery.enable` (off by default), because nothing
else on that network speaks discv5 yet, so a crawl there finds only other
ethlambda nodes. Without the flag a lean node binds no discovery socket and
peers from its `--bootnodes` list alone, which is also what lets several devnet
nodes share one host without a `--discovery.port` each.

`Network::discovery_enabled` (`bin/ethlambda/src/cli.rs`) is the one place that
answers whether discovery runs. `P2P::spawn` takes an
`Option<DiscoverySpawnConfig>` and `P2PServer.discovery` is an `Option` to
match: with `None` the dial loop is never scheduled, and the bootnodes are
dialed on their own timers (`dial_bootnode`), which need no discovery.

## Configuring it

| Flag | Default | Meaning |
| --- | --- | --- |
| `--discovery.enable` | `false` | `node` only: run discv5. `beacon` has no such flag and always runs it |
| `--discovery.port` | `9000` (`DEFAULT_DISCOVERY_PORT`) | UDP port for the discv5 socket |
| `--discovery.advertise-ip` | last record's address, else bind address (`0.0.0.0`) | IP address to advertise in the ENR |
| `--discovery.target-peers` | `200` | Peers this node holds: the dial loop's cutoff, and what the connection limits are derived from |

All but `--discovery.enable` are common flags with the same default on `node`
and `beacon`; on a `node` without `--discovery.enable` they are accepted and
ignored, except for `--discovery.target-peers`, whose connection limits hold
either way. See [the CLI reference](./cli.md).

`--discovery.port` and `--gossipsub-port` (default `9001`, libp2p QUIC) are both
UDP and so cannot share a port. `--gossipsub-port` also binds a libp2p TCP
listener on the same number, which collides with neither: TCP and UDP are
separate namespaces. The defaults are one apart, so a default invocation works;
pointing either flag at the other's port is rejected at startup, before the node
touches its data directory (`Options::validate_ports`, which checks every port
clash once and skips the discovery rules when discovery is off). Co-located nodes on one host that run discovery need
an explicit `--discovery.port` each, the same way they already need an explicit
`--gossipsub-port`. Neither check applies to a `node` without
`--discovery.enable`, since it binds no discovery socket and publishes no ENR.

The discv5 socket always binds the wildcard `0.0.0.0`, since that is where we
listen, not where peers should dial us. Without `--discovery.advertise-ip`, or
with it set to an unspecified address (`0.0.0.0`, `::`), the published ENR
starts from the address of the last record this node served, when the data
directory holds one that this node key signed and that names a real address in
the socket's family (see [The ENR](#the-enr)). Otherwise, as on a first start,
it inherits the bind address, `0.0.0.0`, which is not a dialable address: set
the flag to `127.0.0.1` for a local devnet or to the host's public address so
the ENR is usable as soon as it is published. An unspecified address given to
the flag names no address, so it is never published as such: `::` on the IPv4
socket would put an `ip6` entry in the record that IP voting, which ignores a
vote from the other address family, could never replace. Either way discv5's
PONG-based IP voting stays on and replaces the advertised address once peers'
responses agree on what the node's external address looks like, so a resumed
address that has gone stale is corrected the way a `0.0.0.0` one is. Set to a
real address, the flag wins and voting cannot overwrite it: naming an address
is the operator saying they know better than the vote.

## The ENR

The layout follows the discovery domain of the beacon-chain
[phase0 p2p interface spec](https://github.com/ethereum/consensus-specs/blob/master/specs/phase0/p2p-interface.md).

| Entry | Value |
| --- | --- |
| `id` | `v4` |
| `ip` | `--discovery.advertise-ip`; if unset or unspecified, the address this node's last record carried (see below), else the bind address (`0.0.0.0`) |
| `udp` | `--discovery.port` |
| `quic` | `--gossipsub-port`, the libp2p QUIC listener; omitted when `0` |
| `tcp` | `--gossipsub-port`, the libp2p TCP listener; omitted when `0` |
| `secp256k1` | compressed public key from `--node-key` |
| `eth2` | SSZ `ENRForkID`, 16 bytes |
| `nfd` | on `beacon` only, once the chain schedules fulu: the digest of the next scheduled fork or blob-parameters change (fulu's "Next fork digest"), the zero digest when none is scheduled, written with `eth2` at startup and at every fork boundary; omitted on lean |
| `attnets` | subscribed attestation subnet bitfield |
| `syncnets` | on `beacon` only, the sync committee subnets joined on a validator client's request, the same bits as `MetaData.syncnets`: all zero at startup, republished whenever a subnet is joined or left; omitted on lean |
| `cgc` | the custody group count `MetaData` advertises, on `beacon` only: `--custody-group-count` or the recorded validator custody count at startup, republished as soon as validator custody raises it; omitted on lean, which has no data-availability domain |

Those are the entries of a node on IPv4. At an IPv6 address the record carries
`ip6` in place of `ip` and `quic6` in place of `quic`, with the same `udp` and
`tcp`, and no `udp6` or `tcp6`. EIP-778 has `udp` and `tcp` stand for an IPv6
address too when the record has no `udp6` or `tcp6`, so the record leaves
those two out rather than repeat the same numbers, while the consensus specs
give `quic` to IPv4 alone. Keeping `udp` and `tcp` is also what lets the pinned
ethrex discovery hold the record in its discv5 table: its `Node::from_enr`
reads those two, not `udp6` or `tcp6`, and drops a record with neither.

`tcp` and `quic` share the same port number: TCP and UDP are separate
namespaces, so `build_swarm` binds both without a collision. Advertising both
is what lets a peer whose `quic` port does not answer still reach this node
over TCP. It also gets us past lighthouse's discovery predicate, which requires
`enr.tcp4().is_some() || enr.tcp6().is_some()` on top of the spec's
`fork_digest` comparison; the lean fork digest is still the cross-client dummy
`0x12345678`, so a beacon-chain client rejects us on that instead.

Both ports come from configuration rather than from the bound listeners, so a
`--gossipsub-port 0` would name neither of the two real OS-assigned ports.
Startup rejects that combination when discovery is enabled, and the writer omits
a `0` either way, matching every reader's rule that `0` means absent.

The local ENR is logged once at startup.

This same record is handed to ethrex's `DiscoveryServer`, so it is what answers
discv5 queries. If IP voting later changes our external address, ethrex edits and
re-signs that record rather than rebuilding one, so the consensus entries survive
the bump; only the sequence number and `ip` move.

The record lives in one slot shared with ethrex (`SharedLocalNode`, an
`ArcSwap`), and that slot is the only copy: discovery reads it for every PING,
PONG, NODES and handshake it sends, and every edit swaps a whole new record in by
compare-and-swap. Nothing takes a lock.

| Who | Reads or edits | How |
| --- | --- | --- |
| discv5 IP voting | the `ip` (or `ip6`) entry | ethrex, internally |
| A fork-digest boundary | the `eth2` and `nfd` entries | `discovery::LocalEnrWriter::publish_fork_id`, from `beacon::transition::apply` |
| A sync committee subnet joined or left | the `syncnets` entry | `discovery::LocalEnrWriter::publish_syncnets` |
| A validator custody raise | the `cgc` entry | `discovery::LocalEnrWriter::publish_custody_group_count`, from `validator_custody::publish_enr_custody` |
| `/eth/v1/node/identity` | reads the whole record | `discovery::LocalEnr` |

`/eth/v1/node/identity` therefore reports the record discovery serves *now*, not
the one logged at startup, so what the Beacon API reports and what peers get over
discv5 are the same bytes after IP voting and after a boundary alike. The
endpoint's multiaddrs are built from that same read, the way a peer reading the
record would dial it, so they follow IP voting too.

An edit (ethrex's `edit_record`) is re-signed with `seq` bumped once, and discovery advertises the new
`seq` in its next PING or PONG, which is what sends peers back for the record. If
IP voting swaps a record in between an edit's read and its swap, the edit is
re-applied on top of that record rather than overwriting it, so both survive.
`publish_fork_id` is offered the schedule's `ENRForkID` on every call of
`apply`, boundary or not, and edits only when the served entry differs: a
needless `seq` bump would send every peer back for an identical record.

The writer holds the node key the record is signed with, so it stays inside the
p2p crate; the RPC server gets only the read side.

The record starts each boot at `seq` = the current time in milliseconds, not at
a constant. A peer identifies a record by (node id, seq) and takes a replacement
only at a strictly higher `seq`, so a restart that began again from a constant
would serve a record behind the one peers cached from the previous run (which
IP voting and every boundary bumped), and they would keep the cached copy, stale
`eth2`, address and all. The same goes for an upgrade that changes which entries
the record carries. The clock clears the previous run in every ordinary case:
that run would have had to edit its record more than once per millisecond of
uptime to pass it. The node also keeps the record it last served (the
`local_enr` row of its data directory) and signs the next one above that
record's `seq`, so a clock that reads earlier than it did then does not put the
new record behind. The P2P actor writes the row (`dial::save_served_enr`) when
it starts, whenever a dial tick, a fork boundary's `eth2` republish, a sync
committee subnet change's `syncnets` republish or a validator custody raise's
`cgc` republish finds the record's `seq` has moved,
and once more on a graceful shutdown, after stopping discovery, so an IP vote
after the last tick is kept too. The shutdown waits at most 2 s for discovery
to stop; that limit bounds the wait, not the write that follows it. Discovery
normally stops well within it, and then no vote can follow the save. If it has
not stopped by then, it is left to stop with the process and the save still
runs, with the record as it stands, so a concurrent IP vote can still race with
the save or land after it. A write that fails is logged and does not stop the
node, and the record stays unsaved: a fork boundary, a `syncnets` or `cgc`
republish, or the shutdown save tries it again at once, while dial ticks, which run up to 50 times a second, wait 30 s
(`FAILED_ENR_SAVE_RETRY_INTERVAL`) after a failed write before trying again, so a disk that refuses writes is not
retried (and warned about) on every tick.

No record starts above `u64::MAX - 1_000_000` (`enr::MAX_STARTING_SEQ`). Every edit re-signs the record
at `seq + 1`, and ethrex refuses an edit that would take `seq` past `u64::MAX`,
so a record at the top could never be edited again: IP voting would keep
failing, and peers would keep reading the old address and, after the next
boundary, the old `eth2` entry. A single process would have to edit its record
a million times to climb from the highest start to the top. A kept record at
`u64::MAX - 1_000_000` or above therefore leaves no `seq` to start at, and the
node refuses to start (`DiscoveryError::EnrSeqExhausted`), naming the remedy: a new node key, whose records start
from the clock again. Only a record this node signed counts, so in practice
only a run under a clock read far in the future gets there.

The kept record is also where a node started without `--discovery.advertise-ip`
gets its first address from. Such a node does not know its address until IP
voting finds it, and a first record at the bind address (`0.0.0.0`), being
newer, would replace the voted record peers held from the previous run with one
they cannot dial. So the new record starts from the address the last one
carried (`discovery::resumes_address` decides when). If the address has changed since, voting replaces it as it would at
runtime. A first start has no record to take one from and starts at the bind
address, and so does a start under another node key, one whose kept record
cannot be read, does not decode or does not verify, or one whose discovery
socket is bound on the other address family. An address the operator names
with `--discovery.advertise-ip` is never replaced by the kept one; an
unspecified one (`0.0.0.0`, `::`) names none, and counts as unset.

## Which peers get dialed

A discovered peer is admitted only if:

- its ENR carries a decodable `eth2` entry, **and**
- that entry's `fork_digest` equals ours, **and**
- it advertises a `quic` port, a `tcp` port, or both, at an address it names.

A record may name an IPv4 and an IPv6 address, and is dialed at each that has a
port, IPv4 first. The ports of the IPv6 one are `quic6` and `tcp6`. A missing
`tcp6` falls back to `tcp`, which EIP-778 has stand for both addresses, while
`quic` is IPv4's port alone and never stands in for `quic6`. A `tcp6` the record
does carry is its answer for IPv6 even when no port can be read from it (out
of range, not a minimal integer, not an integer at all), so it is not filled in
from `tcp`.

The digest compared against is the caller's, not a constant: lean passes its
hardcoded dummy and `beacon` passes the digest it derived at startup and moves
it at each fork-digest boundary, so one admission policy serves both chains. The
record this node serves moves with it: the same call republishes its `eth2`
entry (see [The ENR](#the-enr)), so a peer running these rules keeps admitting
the node after a boundary.

A record is also held to where its network's peers can be
(`is_dialable_address`), since anyone can sign one naming an address this node
can reach and they cannot. On a built-in network (`mainnet`, `sepolia`, `hoodi`,
`plataberget`) only publicly routable addresses are dialed: loopback, private,
link-local (where cloud metadata services sit), shared (CGNAT) and reserved
ranges are not, mapped into IPv6 or not. A network loaded from a directory and a
lean one may be a devnet, whose peers live at just those addresses, so there only
an address that names no single host (unspecified, multicast, broadcast) is left
out. A record with one good address is dialed at that one, and one with none is
rejected (`UndialableAddress`). Bootnodes bypass this as they do the rest.

A differing `next_fork_version` or `next_fork_epoch` is *not* grounds for
rejection: the spec permits connecting to a peer that is incompatible with an
upcoming fork but compatible now.

A peer advertising both transports is dialed with a QUIC-first address list, so
libp2p races them within one attempt and a `quic` entry that does not answer
falls back to TCP rather than ending the dial. Most mainnet beacon nodes are in
exactly that state, which is why a QUIC-only dialer peered so poorly with them.

These checks are handed to ethrex's discovery server as a `PeerFilter`
(`LeanFilter` in `discovery/admission.rs`, one filter for both chains), so each
record is judged the moment it arrives and a peer that fails is not offered for
dialing. No rejection is final: discovery runs the filter again as soon as the
peer publishes a higher-`seq` ENR, so a node that adds a transport entry, or
gains an address through discv5's IP voting, is reconsidered without a restart.

Judging is also the only moment ethlambda holds a peer's ENR, so the filter files
what it admits as it goes (`DialTargets`). Discovery hands back an `enode`-shaped `Node`, which
knows an address and a public key and nothing about `quic`, `tcp` or `attnets`;
the dial loop looks the node id back up in what the filter filed
(`LeanFilter::dial_target_for`) to recover the
multiaddrs and the subnets. A node discovery offers that we never read an admissible record
for is skipped, which is what happens to a bootnode still known only as a bare
endpoint. The filed record is judged again at that lookup, under the policy in
force then: discovery re-judges a record only on a higher `seq`, so after a
fork boundary it goes on offering peers it admitted on the old digest, and this
second look is what keeps a peer that never upgraded from being dialed once the
old digest has left the admitted set.

A newer record from a node already filed replaces its target, keeping its place
in line, and a newer one admission turns down removes it. An older record than
the one filed does neither: discovery runs the filter on every sighting of a
node it holds no contact for, whatever the `seq`, which is most of the nodes it
knows, so a lagging peer relaying a node's previous record would otherwise put
the node's old address back over its current one. What the filter files is capped at 10,000 nodes, the bound of ethrex's own
connection pool, and like that pool it evicts the oldest entry to make room rather
than turning new ones away: nodes that leave mainnet are never forgotten otherwise,
and a full map that refused newcomers would have the dial loop skip every node
discovery offered it from then on. A node evicted while discovery still holds it
is filed again, from discovery's own copy of its record, the next time discovery
offers it (`dial::refile_from_discovery`), since discovery does not run the
filter again on a record it has already judged.

Discovery offers its nodes in passes: each one once, then nothing, then all of
them again. Its pool also keeps nodes whose contact it has dropped, those of
other networks among them, and on a small network nearly every draw is one of
those, with no record to be found for it. So the contact poll
(`dial::spawn_contact_poll`) waits after each pass: 250 ms, doubled up to 2 s
(`CONTACT_POLL_IDLE_MAX`) for each pass in a row that had next to nobody to dial.
A pass puts the wait back to 250 ms if it offered a peer the poll had not handed
to the dial loop in about the last minute, or if it offered enough peers
(`DISCOVERY_CANDIDATE_BATCH`) that the dial loop's own rate paces it. The longest
wait is also the most the poll can delay a peer the crawl has just found. For
about a minute, too, the poll does not search discovery's contacts again for a
node it found no record for (`dial::ContactPasses`); a record that arrives
meanwhile is filed by the filter as usual.

A peer's dial list carries every address it advertises, `quic` and `tcp` both,
in one dial attempt, `quic` first. libp2p walks that list `dial_concurrency_factor`
addresses at a time, and ethlambda pins the factor to one
(`DIAL_ADDRESS_CONCURRENCY`), so the `tcp` address is
reached only after the QUIC attempt ahead of it has failed. A peer whose `quic`
port does not answer still connects over `tcp` with no separate retry, but it
waits out `libp2p_quic`'s handshake timeout first.

The list order is therefore a preference and should be read as one. It was a race
until the mainnet follower was profiled: both handshakes started at once, TCP won
most of them, and every TCP win is a connection carrying mplex, whose waker
bookkeeping cost more CPU than the entire beacon state transition. QUIC multiplexes
natively and reaches none of that code, so the cheaper transport is now asked for
first instead of merely offered. A lean peer advertises `quic` alone and is
unaffected either way.

Admitted peers are ranked to fill this node's gaps first, by three counts compared
in order:

1. **Custody.** How many undersupplied columns the peer's `cgc` puts it in
   custody of: columns this node samples that fewer than `MAX_FETCH_RETRIES`
   (10, the by-root retry ladder's rounds) connected peers custody. Always zero
   on lean, which samples nothing, and for a record with no `cgc`.
2. **Wanted subnets.** How many of the subnets the [subnet hunt](#hunting-for-subnet-peers)
   is looking for the peer advertises.
3. **Uncovered subnets.** How many attestation subnets the peer advertises that no
   currently connected peer is on.

A connected peer counts as a custodian in the first (`dial::undersupplied_custody_columns`) once it has given a `Status`
on the current fork digest, is on the column's gossip topic or has delivered that
column before, and is not cooling down for it (see
[Data column sidecars](./beacon_wire.md#data-column-sidecars)). Custody alone is
a number the peer wrote in its own record.

A peer scoring zero on all three, such as one whose record carries neither `cgc`
nor `attnets`, is ranked last but never dropped.

The queue holds a peer once, its best-placed copy, and at most
`MAX_QUEUED_CANDIDATES` entries, the rest cut off the end, which is what would
have been dialed last (`dial::keep_the_best`). The contact poll cannot overfill
it, since it is drained only into an empty queue, but the hunt's finds arrive
whatever the queue already holds. Without the bound, a dial loop that fell
behind would let the queue grow for as long as hunts ran, rank all of it again
inside the P2P actor on every arrival, and never read the contact poll again.

Dialing stops once `--discovery.target-peers` peers are connected, and resumes if
that count drops. The same number also paces discovery itself: connections the
swarm opens and closes are reported to it (`DiscoveryHandle::record_peer_event`), so it knows how close to its target
this node is and eases its lookups off the startup rate accordingly. On `beacon`
only outbound connections are reported, counted against the outbound reservation
below (`dial::paces_lookups`, `dial::lookup_target`). Discovery's crawl is what feeds the dial loop, so it keeps looking for as
long as the slots the dial loop fills are short, however many peers have dialed
in. A peer may hold two connections, and its report stands for the outbound
ones: it is made when the first of them opens (which may be the peer's second
connection, when it dialed this node while this node's dial to it was in
flight) and taken back when the last of
them closes, even if an inbound connection stays (`dial::report_connection_closed`), so a peer that keeps only its
inbound connection does not go on counting as an outbound slot filled.

On `beacon` the flag is more than the dial loop's cutoff: the swarm's connection
limits are derived from it too, so what this node refuses and what it goes
looking for are two readings of one number.

| Derived from the target | At the default 200 |
| --- | --- |
| Ceiling on established connections | 200 |
| Of those, the most inbound demand may hold (70%) | 140 |
| The rest, reserved for peers this node dials | 60 |

The reservation is what the dial loop chases as its second shortfall, alongside
the plain "are we at target" one, so inbound saturation cannot suppress dialing:
outbound peers are the only ones this node chooses, and so the only lever it has
on which custody columns its peer set covers. Deriving both from one number is
what keeps the loop from chasing slots the swarm would refuse, or stopping while
slots it reserved sit empty. `--discovery.target-peers 0` therefore holds no
peers at all, dialing none and admitting none.

Lean holds `--discovery.target-peers` connections too, up to 512, of which
inbound demand may take 90%, rounded down (180 of 200, and none of 1). The rest
is a floor for the peers it dials and not a ceiling: outbound connections are
bounded by the total alone, so a static bootnode list longer than the reserve is
still dialed whole. With nothing of its own to fill, the loop paces on the total
peer count, and measures it, as discovery does, against what the swarm has room
for (`dial::reachable_target`): a target past 512 is met at 512. These totals
hold with or without discovery, and a target of 0 admits nobody here either,
which a test that builds a lean swarm has to keep in mind.

### What one tick may dial

Outbound slots are counted on the connections open now, not on how each peer
first connected: a peer that dialed this node and was dialed back holds one, and
one whose outbound connection closed does not. The loop opens nothing once none
is free.

Connections still in progress are bounded apart from the established ones:

| | `beacon` | `node` |
| --- | --- | --- |
| Inbound handshakes | 64 | 32 |
| Dials in flight | 200 | 64 |
| of which the crawl's candidates | 160 | 48 |
| of which peers filling a subnet or column gap | 24 | 8 |
| of which bootnodes | 16 | 8 |

The shares are a partition: the crawl's candidates, most of which fail slowly,
cannot hold the slots a bootnode or a missing column's custodian needs. A
candidate that fills a gap falls back to the crawl's share when its own is full.
`DialClass` (`Ordinary`, `Targeted`, `Bootnode`) names the share a dial draws
from, and the dial holds its slot by `ConnectionId` from submission until its
own `DialFailure` or `ConnectionEstablished`.

One network prefix, an IPv4 address or an IPv6 /64, may hold 4 inbound
handshakes, 2 dials, 8 peers, 8 inbound and 4 outbound connections, 12 in all,
over TCP and QUIC together. An IPv4-mapped IPv6 address counts as the IPv4 one.
Private addresses are limited like public ones; loopback is not. On a bootnode's
address one of the 2 dials is kept for the bootnode, since anyone can publish
records naming that address; the other is anyone's, whichever is dialed first.

These limits apply on both chains, with or without discovery. They are two
swarm behaviours, `libp2p::connection_limits` for the totals and
`admission_limits::AdmissionLimits` for the pending shares and the prefixes,
and they have to stay the first two fields of `Behaviour`. The derive asks each
field for a connection handler in declaration order and stops at the first
refusal, and a refused connection never produces a `ConnectionClosed`. Every
field after them records a connection the moment it is asked about one (each
`request_response::Behaviour` does), so behind them a refusal would leave those
holding a connection the swarm never had (libp2p/rust-libp2p#4773, #4870).

A dial refused before it goes out produces no swarm event: `Swarm::dial`
reports it to its caller alone. So `SwarmHandle::dial_outcome` is the only way
this node dials, and its `DialOutcome::Denied`, this node's own limits saying
no, leaves the peer to the caller, which has to keep it or it is never dialed
again: a discovered candidate waits out its back-off in `DeniedCandidates`, a
bootnode is armed again by `dial_bootnode`. A limit can also refuse an outbound
connection once it is up, which arrives as `OutgoingConnectionError` with
`DialError::Denied`; `dial::on_dial_denied` gives it the same back-off, finding
the dial's class by its `ConnectionId`, since the peer may have been dialed
again before the refusal is handled. `build_swarm` dials nobody, bootnodes
included: the actor dials them a few at a time, so a list longer than the
pending budget is not refused from the start.

A dial refused by any of these, before it goes out or once its connection is up,
is held and tried again after 1 s, doubling, up to six times; a bootnode's is
retried for as long as it takes, at most 12 s apart. Dials start at least 20 ms
apart, bootnodes' included, and however late their timers fire.

A peer that said `Goodbye` is not dialed again at once (`RedialHolds`). Neither
the crawl nor a bootnode's timer dials it before its hold is over, or before the
peer has come back by itself and had its `Status` accepted, which ends the hold.
The holds are Prysm's:

| Reason | Hold |
| --- | --- |
| 2, 128 (other network) | 24 h |
| 250, 251, 252 (bad score, banned) | 2 h |
| 1 (shutting down) | 1 h |
| 129 (too many peers) | 5 min |
| 3 (fault) | 2 min |
| any other | none |

Without them a network smaller than `--discovery.target-peers` has discovery go
round all its nodes in seconds, and offer the ones that turned this node away
each time. Holds do not count while this node has no peer at all, so that a
restart of the whole network does not leave its nodes waiting for one another.
They are kept in memory for the latest 4096 peers, and do not turn away a peer
that dials in.

A ban by Prysm may outlast its hold: go-libp2p-pubsub freezes a disconnected
peer's score and drops it 100 epochs (10 h 40 min) after its last connection.

The loop opens one dial per tick and varies the tick instead of the batch, on
ethrex's own easeInOutCubic curve, so this node's dialing, its discv5 lookups and
ethrex's RLPx dialing all ramp the same way. A node with no peers dials at
`MAX_DIAL_RATE_PER_SECOND`; the gap eases out to ethrex's `LOOKUP_INTERVAL_MS`
as the table fills, and dialing ends outright at the target. A tick that opens no
dial waits that same ceiling regardless of the curve, which is what keeps a
network with fewer peers to offer than `--discovery.target-peers` — every lean
devnet, against a default target of 200 — from holding the loop at its floor for
the life of the process, re-drawing candidates it is already connected to.

## Hunting for subnet peers

Ranking only reorders what the crawl happened to find, and about one mainnet
record in 32 advertises a given subnet. So the subnets this node subscribes to,
the ones its own `attnets` advertises, are also searched for directly, with
ethrex's predicate queries (Lighthouse does the same with sigp/discv5's
`find_node_predicate`):

```text
 dial tick ── subscribed subnets with < 3 connected peers ──► hunt task
     ▲                                                          │ 1. records discovery already holds (at most 3)
     │                                                          │ 2. a discv5 walk for the rest, every hunt
     └───────────── admitted peers, ranked with the rest ◄──────┘
```

- **What is short.** A subscribed subnet with fewer than `TARGET_SUBNET_PEERS`
  (3, Lighthouse's number) connected peers on it. On `beacon` a peer is on a
  subnet when gossipsub reports it joined that subnet's topic under the current
  fork digest, and it has given a `Status` on that digest, so peers that only
  claim a subnet do not end the search for one and a peer that leaves one stops
  counting at once (`subnets::peers_per_subnet`; see
  [Who is on a subnet](./beacon_wire.md#who-is-on-a-subnet)). On lean it is the
  `attnets` of the record a peer was dialed from, and a peer that dialed us
  covers nothing.
- **What matches.** A record that passes admission and sets at least one short
  subnet's `attnets` bit. A match the walk finds counts only once its node has
  answered the walk, so dead records stay out of that step. The first step has
  no such check: it hands over records discovery already holds without asking
  their nodes anything, so a cached match may be a node that has gone, and the
  dial is what finds out.
- **How it runs.** One hunt at a time, on its own task, off the P2P actor: first the matches
  discovery already holds, at most 3 of them (`DiscoveryHandle::records_matching`,
  `MAX_CACHED_OFFERS`), then a walk (`DiscoveryHandle::find_nodes`)
  of up to 10 s for the rest, at most 6 peers per hunt, then a 30 s pause. The
  walk runs every hunt: held records cost nothing to hand over, but nothing
  says their nodes are there, and if they could fill a hunt, enough matches
  that cannot be connected to would keep the walk from ever running. A hunt that handed nothing over and never
  reached the network (its walk failed, or saw no node at all) is retried after
  5 s instead: that is a hunt run before any bootnode has answered, since
  discovery starts out knowing them only as bare endpoints. Nothing is hunted while the dial loop has
  no budget to dial a find. A peer a hunt handed over is left out of hunts for
  10 minutes, since discovery keeps offering a mainnet peer that connected and
  said goodbye. The hunt is told of every connection, whichever side dialed
  (`SubnetHunt::peer_connected`), and hands over no peer already connected:
  on `beacon` discovery hears only of outbound connections, so it goes on
  offering peers connected inbound.
- **Where finds go.** Into the same candidate queue as everything else, ranked
  after custody gaps and ahead of other subnets, and dialed under the same
  budget. `lean_discovery_subnet_hunt_peers_total` counts them.

The hunt covers the subnets this node subscribes to, not the ones a validator
client's duties point at (`beacon_committee_subscriptions`): those are not yet
fed to discovery.

## Bootnodes

The three entries a bootnode ENR can carry are read independently, because they
answer different questions:

| Entry | Absent means |
| --- | --- |
| `quic` | Not part of the static dial list over QUIC |
| `tcp` | Not part of the static dial list over TCP |
| `udp` | Not seeded into the discv5 routing table |

For a record with only an IPv6 address they are read from `quic6`, `tcp6` and
`udp6`, the last two falling back to `tcp` and `udp` when they are missing,
not when they are there but unreadable. One that names both
addresses is kept at the IPv4 one, unless only the IPv6 one has a port.

A bootnode is dropped only when it has none of the three: neither transport to
dial nor a `udp` port to seed discv5 from. Any other combination is kept,
including one with only `quic`, only `tcp`, only `udp`, or any pair. The ENRs
`lean-quickstart` generates today carry `ip`/`quic`/`secp256k1` and no `udp`,
so they stay reachable but contribute nothing to discovery. The built-in
mainnet bootnode list is close to the mirror image, `udp` and no `quic`, and a
`tcp` entry is what makes such a record statically dialable rather than a
discv5 seed only: four of the seventeen carry one. A record missing an `ip` or
a `secp256k1` key is dropped regardless of its transports.

Dropped means skipped with a warning for an entry in `node`'s `--bootnodes`
file or in a network's own list, built-in or loaded. An entry given to
`beacon`'s `--bootnodes` is held to a stricter rule: one that does not parse,
or would be dropped here, is a startup error naming it, since the operator
typed it to reach that peer (see
[the CLI reference](./cli.md#bootnodes-on-beacon)).

The ENR a node logs at startup is only useful to a peer if it names an
address that reaches the node, which only a real `--discovery.advertise-ip`
guarantees. Without the flag, a restart's ENR carries the address its last
record had (see [The ENR](#the-enr)), which may have changed since and stays
wrong until IP voting corrects it, and a first start's carries the bind address
`0.0.0.0`. Copying an ENR built from `0.0.0.0` into another node's bootnode
list produces a `udp`/`quic`/`tcp` target that cannot be dialed, since `0.0.0.0`
names no reachable host. Set `--discovery.advertise-ip` before pointing other
nodes at this one's ENR: `127.0.0.1` on a local devnet, or the host's public
address otherwise.

### Multiaddrs

`beacon`'s `--bootnodes` also takes multiaddrs, `/ip4/<ip>` or `/ip6/<ip>`
followed by one transport and `/p2p/<peer-id>`. A multiaddr names a single
transport, so it fills exactly one of the three entries above, the IP and the
key coming from the address and the peer id:

| Transport | Entry it fills | The peer is |
| --- | --- | --- |
| `tcp/<port>` | `tcp` | dialed over TCP |
| `udp/<port>/quic-v1` | `quic` | dialed over QUIC |
| `udp/<port>` | `udp` | seeded into discv5, not dialed directly |

A UDP multiaddr names the peer's discovery port, not a libp2p listener, which
is how Lighthouse reads one too. A peer reachable more than one way takes one
entry per transport, and the entries are merged under its peer id. An `/ip6`
UDP multiaddr is refused: discovery binds the IPv4 wildcard, and an IPv4
socket cannot reach an IPv6 address. The parser is handed that bind address
and refuses only against an IPv4 one, so an IPv6 bind would accept the entry
([#853](https://github.com/lambdaclass/ethlambda/issues/853)). `/ip6` with `tcp` or `quic-v1` is dialed by the
swarm and accepted.

The form follows Lighthouse's `--boot-nodes`, with four deliberate departures:

- **`/p2p/<peer-id>` is required**, and the peer id must embed its public key,
  which every secp256k1 peer id does, in the key's canonical encoding (a
  hand-built id with the key's fields reordered is refused). Every bootnode is keyed by its peer id
  (its dial addresses are merged under it, and it is how this node skips its
  own entry and redials the others), and discv5 is seeded with that key, so an
  anonymous entry has no place to go. Lighthouse dials a TCP multiaddr with no peer id
  anonymously.
- **DNS multiaddrs are refused** (`/dns`, `/dns4`, `/dns6`, `/dnsaddr`): a
  bootnode holds an address, and the swarm has no DNS transport to resolve a
  name with. Write the address as `/ip4` or `/ip6`.
- **QUIC multiaddrs are dialed.** Lighthouse dials only TCP multiaddr
  bootnodes; this node prefers QUIC wherever a peer offers it (see
  [Which peers get dialed](#which-peers-get-dialed)).
- **A UDP multiaddr seeds discv5 directly**, with the key taken from the peer
  id, rather than through a discv5 ENR request. The outcome is the same:
  discovery learns the peer's record on first contact.

## Known limitations

### Static bootnodes bypass admission and are redialed indefinitely

Everything under [Which peers get dialed](#which-peers-get-dialed) applies to
*discovered* peers. A static bootnode reaches the swarm by a different path:
`parse_enr` reads `ip`, `secp256k1` and the three port entries and never looks at
`eth2`, so a bootnode list is dialed as given: `node`'s `--bootnodes` file, or
on `beacon` the network's own list plus any `--bootnodes` entries, whose
multiaddrs carry no `eth2` to look at in the first place. Now that a `tcp`-only
record is dialable, a beacon-chain ENR is a valid static target, and the noise+yamux
handshake to a lighthouse node succeeds: the peer occupies a
`--discovery.target-peers` slot, contributes no attestation subnets, and is
eventually dropped by the remote for sharing no protocols, or by this node after
25 s without a `Status`. Each drop re-arms the redial timer, which runs at a flat
interval with no cap for the life of the process, unless the peer said `Goodbye`
for a reason that holds it back ([above](#which-peers-get-dialed)).

Accepted rather than fixed. Bootnodes are operator-supplied, so a list naming
another network's infrastructure is a configuration mistake, and the unbounded
redial is what keeps a devnet's own bootnode reachable across its restarts.
Splitting the flag into initial peers, dialed once, and bootnodes, seeded into
discv5, is the real fix and is left to a follow-up.

### One lean devnet is not separated from another

The spec's `fork_digest` is derived from genesis, so it separates one chain from
another. Lean's is the hardcoded cross-client dummy `0x12345678`, and lean
defines no fork schedule, so every `ENRForkID` field it publishes is a constant.
The `eth2` check therefore separates lean from non-lean but **not one lean
devnet from another**: two devnets running this code will peer with each other.
Closing that gap requires lean adopting a genesis-derived fork digest, which is
a cross-client change to gossip topic names.

This is a lean limitation only. `ethlambda beacon` derives a real digest from
mainnet's fork schedule and `genesis_validators_root`, so its `eth2` check
separates mainnet from every other beacon network; see
[`beacon_wire.md`](./beacon_wire.md).

### On lean, only peers dialed from discovery contribute to subnet ranking and the hunt

A peer that dialed us never shows us an ENR, and neither does one dialed from
the bootnode list. `beacon` counts such a peer by the topics it joins; lean
counts by records alone, so there a subnet such a peer covers is not credited
when the dial loop ranks candidates or when the subnet hunt counts what is short.
Treating an unknown peer as covering nothing makes both more eager than they need
to be, never wrong.

### `attnets` is not a fixed-width SSZ `Bitvector`

The spec's `attnets` is `Bitvector[ATTESTATION_SUBNET_COUNT]`, a constant every
conformant client shares, which is what makes an undelimited bitfield decodable.
ethlambda derives the width from `attestation_committee_count`, which is runtime
configuration, so two nodes can legitimately exchange bitfields of different
lengths. The bit-packing convention is identical to the spec's; only the width
is negotiable. Readers tolerate a foreign length by treating bits past the end
as unset, and a peer's advertised subnets are clamped to the local committee
count before they influence anything.
