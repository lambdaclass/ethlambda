//! The cap on outbound requests a peer has open with one protocol, and the
//! queue a request waits in for a free place under it.
//!
//! consensus-specs' phase0 `p2p-interface.md` sets `MAX_CONCURRENT_REQUESTS`
//! to 2, "the maximum number of concurrent requests per protocol ID that a
//! client may issue", and says "the requester MUST NOT make more than
//! `MAX_CONCURRENT_REQUESTS` concurrent requests with the same protocol ID".
//! A responder "MAY penalise" a peer that does: Lighthouse answers a third
//! request with `RateLimited` ("There are already 2 active requests with the
//! same protocol") and takes 5 off the requester's score each time, which
//! gets it disconnected and then banned.
//!
//! This is the bookkeeping only, so it is tested without a swarm. The swarm
//! adapter owns one, and every outbound request goes through it before libp2p
//! sees it: a request that waits here has no stream and no response timer
//! yet, so the wait does not count against libp2p's timeout.
//!
//! The queue is bounded in time and in size. In time: the adapter takes out,
//! through [`RequestGate::expire`] or when its turn comes, a request that has
//! waited its protocol's response timeout, and fails it back as a timeout,
//! which every caller already retries on. That ends the queue to a peer that
//! answers pings, so is never closed for silence, but lets one protocol's
//! streams time out. In size: a lane holds at most [`MAX_WAITING_PER_LANE`]
//! waiting requests, and one past that is handed straight back
//! ([`Admission::Full`]) and failed the same way. Honest traffic stays far
//! below it, since every fetch path dedupes by root and retries on a ladder.

use std::collections::{HashMap, HashSet, VecDeque};

use libp2p::PeerId;

use crate::{ReqRespProtocol, RequestId};

/// The most requests this node has open with one peer on one protocol
/// (consensus-specs' `MAX_CONCURRENT_REQUESTS`).
pub(crate) const MAX_CONCURRENT_REQUESTS: usize = 2;

/// The most requests waiting for a place with one peer on one protocol, so
/// that no producer can grow a lane without limit while its peer stalls.
///
/// Column lookups by root are the one producer that queues in practice, though
/// what one step asks of one custodian is one request, and a request waits no
/// longer than its response timeout: a lane that reaches this is one whose peer
/// is not keeping up, and the request is better asked of another.
pub(crate) const MAX_WAITING_PER_LANE: usize = 256;

/// A protocol as the cap counts it: its versions together.
///
/// The specification counts per protocol ID, which names a version, and
/// Lighthouse counts per protocol with the version left out
/// (`versioned_protocol().protocol()`). The coarser count meets both. This
/// node does not ask one peer in two versions of one protocol at once in
/// practice: a `status/2` follows a `status/1` the peer refused, and
/// `MetaData` is asked in v3 alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum CappedProtocol {
    Status,
    MetaData,
    Ping,
    Goodbye,
    BlocksByRange,
    BlocksByRoot,
    DataColumnsByRange,
    DataColumnsByRoot,
    EnvelopesByRange,
    EnvelopesByRoot,
}

impl CappedProtocol {
    /// What the cap counts `protocol` as, or `None` for a protocol it does not
    /// cover.
    ///
    /// The lean protocols are not covered: the rule is the beacon p2p
    /// specification's, leanSpec has none like it, and a lean devnet's handful
    /// of peers would put a cap of two in the way of its by-root lookups with
    /// no peer asking for it.
    pub(crate) fn of(protocol: ReqRespProtocol) -> Option<Self> {
        match protocol {
            ReqRespProtocol::LeanStatus
            | ReqRespProtocol::LeanBlocksByRoot
            | ReqRespProtocol::LeanBlocksByRange => None,
            ReqRespProtocol::BeaconStatusV1 | ReqRespProtocol::BeaconStatusV2 => Some(Self::Status),
            ReqRespProtocol::BeaconMetadataV1
            | ReqRespProtocol::BeaconMetadataV2
            | ReqRespProtocol::BeaconMetadataV3
            | ReqRespProtocol::BeaconMetadataV4 => Some(Self::MetaData),
            ReqRespProtocol::BeaconPing => Some(Self::Ping),
            ReqRespProtocol::BeaconGoodbye => Some(Self::Goodbye),
            ReqRespProtocol::BeaconBlocksByRange => Some(Self::BlocksByRange),
            ReqRespProtocol::BeaconBlocksByRoot => Some(Self::BlocksByRoot),
            ReqRespProtocol::DataColumnSidecarsByRange => Some(Self::DataColumnsByRange),
            ReqRespProtocol::DataColumnSidecarsByRoot => Some(Self::DataColumnsByRoot),
            ReqRespProtocol::ExecutionPayloadEnvelopesByRange => Some(Self::EnvelopesByRange),
            ReqRespProtocol::ExecutionPayloadEnvelopesByRoot => Some(Self::EnvelopesByRoot),
        }
    }
}

/// A request waiting for a free place.
#[derive(Debug)]
pub(crate) struct Waiting<T> {
    pub(crate) id: RequestId,
    pub(crate) item: T,
}

/// What [`RequestGate::admit`] did with a request.
#[derive(Debug)]
pub(crate) enum Admission<T> {
    /// A place was free and is now the request's: send it.
    Send(T),
    /// It waits for a place. [`RequestGate::finished`] hands it back when one
    /// frees, or [`RequestGate::peer_left`] when its peer goes first.
    Queued,
    /// No place was free and [`MAX_WAITING_PER_LANE`] requests wait already:
    /// the request is not held, and the caller fails it.
    Full(T),
}

/// One peer's requests on one protocol.
#[derive(Debug)]
struct Lane<T> {
    /// By id rather than counted, so that a request reported ended twice
    /// frees its place once: a place that never came back would stall this
    /// peer and protocol for as long as the peer stayed.
    open: HashSet<RequestId>,
    waiting: VecDeque<Waiting<T>>,
}

impl<T> Default for Lane<T> {
    fn default() -> Self {
        Self {
            open: HashSet::new(),
            waiting: VecDeque::new(),
        }
    }
}

/// The open and waiting outbound requests, per peer and [`CappedProtocol`].
#[derive(Debug)]
pub(crate) struct RequestGate<T> {
    lanes: HashMap<PeerId, HashMap<CappedProtocol, Lane<T>>>,
}

impl<T> Default for RequestGate<T> {
    fn default() -> Self {
        Self {
            lanes: HashMap::new(),
        }
    }
}

impl<T> RequestGate<T> {
    /// Take request `id` for `peer` on `protocol`: give it a place, queue it
    /// behind the requests already waiting, or hand it back when as many wait
    /// as may.
    pub(crate) fn admit(
        &mut self,
        peer: PeerId,
        protocol: CappedProtocol,
        id: RequestId,
        item: T,
    ) -> Admission<T> {
        let lane = self
            .lanes
            .entry(peer)
            .or_default()
            .entry(protocol)
            .or_default();
        // A place freed while requests wait goes to the oldest of them at
        // once (`finished`), so a free place with a queue is never seen here.
        if lane.open.len() < MAX_CONCURRENT_REQUESTS {
            lane.open.insert(id);
            return Admission::Send(item);
        }
        if lane.waiting.len() >= MAX_WAITING_PER_LANE {
            return Admission::Full(item);
        }
        lane.waiting.push_back(Waiting { id, item });
        Admission::Queued
    }

    /// Note that request `id` of `peer` on `protocol` has ended, freeing its
    /// place, and hand back the request that takes the place, which is now
    /// open: the caller sends it, or, when it cannot, reports this of it too.
    ///
    /// A request this does not hold open (ended before, or never given a
    /// place) frees nothing.
    pub(crate) fn finished(
        &mut self,
        peer: PeerId,
        protocol: CappedProtocol,
        id: RequestId,
    ) -> Option<Waiting<T>> {
        let lanes = self.lanes.get_mut(&peer)?;
        let lane = lanes.get_mut(&protocol)?;
        if !lane.open.remove(&id) {
            return None;
        }
        let next = lane.waiting.pop_front();
        if let Some(next) = &next {
            lane.open.insert(next.id);
        }
        if lane.open.is_empty() && lane.waiting.is_empty() {
            lanes.remove(&protocol);
            if lanes.is_empty() {
                self.lanes.remove(&peer);
            }
        }
        next
    }

    /// Forget `peer`, whose last connection has closed, handing back what it
    /// had waiting. Its open requests end with its connections, and their
    /// ends, reported after this, free nothing.
    pub(crate) fn peer_left(&mut self, peer: &PeerId) -> Vec<Waiting<T>> {
        let Some(lanes) = self.lanes.remove(peer) else {
            return Vec::new();
        };
        lanes.into_values().flat_map(|lane| lane.waiting).collect()
    }

    /// Take out every waiting request `expired` picks, with its peer, oldest
    /// first within each peer and protocol. They had no place, so no place
    /// frees. `expired` is asked once of each waiting request, and a lane left
    /// with nothing open or waiting is forgotten.
    pub(crate) fn expire(
        &mut self,
        mut expired: impl FnMut(&T) -> bool,
    ) -> Vec<(PeerId, Waiting<T>)> {
        let mut out = Vec::new();
        self.lanes.retain(|peer, lanes| {
            lanes.retain(|_, lane| {
                // One turn of the queue: what stays goes to the back in the
                // order it came off the front, so the order is kept.
                for _ in 0..lane.waiting.len() {
                    let Some(waiting) = lane.waiting.pop_front() else {
                        break;
                    };
                    if expired(&waiting.item) {
                        out.push((*peer, waiting));
                    } else {
                        lane.waiting.push_back(waiting);
                    }
                }
                !(lane.open.is_empty() && lane.waiting.is_empty())
            });
            !lanes.is_empty()
        });
        out
    }

    /// Requests `peer` has open on `protocol`.
    #[cfg(test)]
    pub(crate) fn open(&self, peer: &PeerId, protocol: CappedProtocol) -> usize {
        self.lanes
            .get(peer)
            .and_then(|lanes| lanes.get(&protocol))
            .map_or(0, |lane| lane.open.len())
    }

    /// Requests `peer` has waiting on `protocol`.
    #[cfg(test)]
    pub(crate) fn waiting(&self, peer: &PeerId, protocol: CappedProtocol) -> usize {
        self.lanes
            .get(peer)
            .and_then(|lanes| lanes.get(&protocol))
            .map_or(0, |lane| lane.waiting.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const COLUMNS: CappedProtocol = CappedProtocol::DataColumnsByRoot;

    fn id(n: u64) -> RequestId {
        RequestId(n)
    }

    fn sent<T: std::fmt::Debug>(admission: Admission<T>) -> T {
        match admission {
            Admission::Send(item) => item,
            other => panic!("expected the request to go out, got {other:?}"),
        }
    }

    fn queued<T: std::fmt::Debug>(admission: Admission<T>) {
        assert!(
            matches!(admission, Admission::Queued),
            "expected the request to wait, got {admission:?}"
        );
    }

    #[test]
    fn a_third_request_waits_and_goes_out_when_one_of_the_two_ends() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        sent(gate.admit(peer, COLUMNS, id(1), "a"));
        sent(gate.admit(peer, COLUMNS, id(2), "b"));
        queued(gate.admit(peer, COLUMNS, id(3), "c"));
        assert_eq!(gate.open(&peer, COLUMNS), 2);
        assert_eq!(gate.waiting(&peer, COLUMNS), 1);

        let next = gate
            .finished(peer, COLUMNS, id(1))
            .expect("the waiting request takes the place");
        assert_eq!((next.id, next.item), (id(3), "c"));
        assert_eq!(gate.open(&peer, COLUMNS), 2);
        assert_eq!(gate.waiting(&peer, COLUMNS), 0);

        // Ending one twice frees one place, not two, whether or not another
        // waits for it.
        assert!(gate.finished(peer, COLUMNS, id(1)).is_none());
        assert_eq!(gate.open(&peer, COLUMNS), 2);
        queued(gate.admit(peer, COLUMNS, id(4), "d"));
        assert!(gate.finished(peer, COLUMNS, id(1)).is_none());
        assert_eq!(gate.open(&peer, COLUMNS), 2);
        assert_eq!(gate.waiting(&peer, COLUMNS), 1);
    }

    /// A lane holds at most `MAX_WAITING_PER_LANE` waiting requests: one more
    /// is handed back and leaves the lane as it was, another protocol's lane
    /// is not affected, and there is room again once a waiting one goes out.
    #[test]
    fn a_full_queue_hands_the_next_request_back() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        let last = (MAX_CONCURRENT_REQUESTS + MAX_WAITING_PER_LANE) as u64;
        for n in 1..=last {
            let admission = gate.admit(peer, COLUMNS, id(n), n);
            assert!(!matches!(admission, Admission::Full(_)), "request {n}");
        }
        assert_eq!(gate.waiting(&peer, COLUMNS), MAX_WAITING_PER_LANE);

        for n in [last + 1, last + 2] {
            let admission = gate.admit(peer, COLUMNS, id(n), n);
            assert!(
                matches!(admission, Admission::Full(item) if item == n),
                "expected request {n} back, got {admission:?}"
            );
            assert_eq!(gate.waiting(&peer, COLUMNS), MAX_WAITING_PER_LANE);
            assert_eq!(gate.open(&peer, COLUMNS), MAX_CONCURRENT_REQUESTS);
        }
        sent(gate.admit(peer, CappedProtocol::BlocksByRoot, id(last + 3), 0));

        let next = gate.finished(peer, COLUMNS, id(1)).expect("others wait");
        assert_eq!(next.id, id(3), "still the oldest first");
        queued(gate.admit(peer, COLUMNS, id(last + 4), 0));
        assert_eq!(gate.waiting(&peer, COLUMNS), MAX_WAITING_PER_LANE);
    }

    #[test]
    fn other_protocols_and_other_peers_are_not_held_back() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        let other_peer = PeerId::random();
        sent(gate.admit(peer, COLUMNS, id(1), ()));
        sent(gate.admit(peer, COLUMNS, id(2), ()));
        queued(gate.admit(peer, COLUMNS, id(3), ()));

        sent(gate.admit(peer, CappedProtocol::BlocksByRoot, id(4), ()));
        sent(gate.admit(peer, CappedProtocol::DataColumnsByRange, id(5), ()));
        sent(gate.admit(other_peer, COLUMNS, id(6), ()));
        sent(gate.admit(other_peer, COLUMNS, id(7), ()));
    }

    #[test]
    fn waiting_requests_go_out_in_the_order_they_came() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        sent(gate.admit(peer, COLUMNS, id(1), ()));
        sent(gate.admit(peer, COLUMNS, id(2), ()));
        queued(gate.admit(peer, COLUMNS, id(3), ()));
        queued(gate.admit(peer, COLUMNS, id(4), ()));
        let next = |gate: &mut RequestGate<()>, ended| gate.finished(peer, COLUMNS, ended);
        assert_eq!(next(&mut gate, id(2)).map(|w| w.id), Some(id(3)));
        assert_eq!(next(&mut gate, id(1)).map(|w| w.id), Some(id(4)));
        assert!(next(&mut gate, id(3)).is_none());
        assert!(next(&mut gate, id(4)).is_none());
        // Every place is free again, and the lane is gone.
        assert_eq!(gate.open(&peer, COLUMNS), 0);
        assert!(gate.lanes.is_empty());
    }

    /// Expiry takes out only the waiting requests it picks, asking once of
    /// each, frees no place, and leaves the rest waiting in their order.
    #[test]
    fn expiry_takes_out_only_what_waited_too_long() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        for (n, deadline) in [(1, 0), (2, 0), (3, 5), (4, 20), (5, 7), (6, 30)] {
            gate.admit(peer, COLUMNS, id(n), deadline);
        }
        let mut asked = Vec::new();
        let gone = gate.expire(|deadline| {
            asked.push(*deadline);
            *deadline <= 10
        });
        assert_eq!(asked, [5, 20, 7, 30], "once each, oldest first");
        let gone: Vec<_> = gone.into_iter().map(|(at, w)| (at, w.id)).collect();
        assert_eq!(gone, [(peer, id(3)), (peer, id(5))]);
        assert_eq!(gate.open(&peer, COLUMNS), 2);
        assert_eq!(gate.waiting(&peer, COLUMNS), 2);
        for (ended, waiting) in [(1, 4), (2, 6)] {
            let next = gate.finished(peer, COLUMNS, id(ended));
            assert_eq!(next.map(|w| w.id), Some(id(waiting)));
        }
        assert!(gate.expire(|_| true).is_empty(), "nothing waits now");
    }

    #[test]
    fn a_peer_that_left_frees_its_places_and_hands_back_its_queue() {
        let mut gate = RequestGate::default();
        let peer = PeerId::random();
        sent(gate.admit(peer, COLUMNS, id(1), ()));
        sent(gate.admit(peer, COLUMNS, id(2), ()));
        queued(gate.admit(peer, COLUMNS, id(3), ()));
        sent(gate.admit(peer, CappedProtocol::Ping, id(4), ()));

        let handed_back = gate.peer_left(&peer);
        assert_eq!(
            handed_back.iter().map(|w| w.id).collect::<Vec<_>>(),
            [id(3)]
        );
        assert_eq!(gate.open(&peer, COLUMNS), 0);
        assert_eq!(gate.waiting(&peer, COLUMNS), 0);

        // The open requests' own failures, reported after, free nothing.
        assert!(gate.finished(peer, COLUMNS, id(1)).is_none());
        // And a peer that came back starts with every place free.
        sent(gate.admit(peer, COLUMNS, id(5), ()));
        sent(gate.admit(peer, COLUMNS, id(6), ()));
    }

    #[test]
    fn lean_protocols_are_not_capped_and_versions_count_together() {
        for protocol in [
            ReqRespProtocol::LeanStatus,
            ReqRespProtocol::LeanBlocksByRoot,
            ReqRespProtocol::LeanBlocksByRange,
        ] {
            assert_eq!(CappedProtocol::of(protocol), None);
        }
        assert_eq!(
            CappedProtocol::of(ReqRespProtocol::BeaconStatusV1),
            CappedProtocol::of(ReqRespProtocol::BeaconStatusV2),
        );
        assert_eq!(
            CappedProtocol::of(ReqRespProtocol::BeaconMetadataV1),
            CappedProtocol::of(ReqRespProtocol::BeaconMetadataV3),
        );
        assert_eq!(
            CappedProtocol::of(ReqRespProtocol::BeaconMetadataV3),
            CappedProtocol::of(ReqRespProtocol::BeaconMetadataV4),
        );
    }
}
