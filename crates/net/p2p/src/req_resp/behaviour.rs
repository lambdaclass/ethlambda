//! The request/response side of the swarm: one `request_response::Behaviour`
//! per protocol id, plus the construction that decides which of them register
//! a protocol at all.

use std::time::Duration;

use libp2p::{StreamProtocol, request_response, swarm::NetworkBehaviour};

use super::request_gate::{CappedProtocol, MAX_CONCURRENT_REQUESTS};
use crate::{
    ReqRespProtocol, WireConfig, beacon,
    lean::protocols::{
        BLOCKS_BY_RANGE_V1 as BLOCKS_BY_RANGE_PROTOCOL_V1,
        BLOCKS_BY_ROOT_V1 as BLOCKS_BY_ROOT_PROTOCOL_V1, STATUS_V1 as STATUS_PROTOCOL_V1,
    },
    req_resp::{Codec, Request, Response},
};

/// Every request/response protocol this node can speak, one
/// `request_response::Behaviour<Codec>` field per protocol id.
///
/// A field per id, rather than one field registering every id: a shared
/// behaviour hands an outbound request to a positional FIFO queue
/// (`requested_outbound` in libp2p-request-response's `src/handler.rs`) that
/// is drained in substream-negotiation order, not send order, so two requests
/// on different protocols sent back to back on one connection can be matched
/// to each other's substreams once their negotiations complete out of order.
/// A field per protocol makes that structurally unreachable:
/// `NetworkBehaviour`'s derive nests each field's `ConnectionHandler` behind
/// `ConnectionHandlerSelect`, which offers the union of every child's protocol
/// ids to multistream-select and routes a negotiated substream back to exactly
/// the one child that offered it (`swarm/src/handler/select.rs`), so each
/// field's own FIFO queue only ever sees requests sent on its own one
/// protocol. Nesting this whole struct as a single field of
/// [`crate::Behaviour`] keeps that: the outer derive selects into this one,
/// and this one selects into its fourteen.
///
/// Each field is built with either its real, one-entry protocol list or an
/// empty one, decided by the [`WireConfig`] [`ReqResp::new`] is handed: a lean
/// node's beacon-only fields, and a beacon node's lean-only fields, register
/// nothing, so the aggregate multistream-select offer a peer sees is exactly
/// the protocol set for this node's own wire, unchanged from before the split.
/// See [`crate::ReqRespProtocol`], which names these fields for anything that
/// needs to pick one at runtime (sending a request, or tagging an inbound
/// event with the field it arrived on).
///
/// The fields are `pub(crate)` because picking one by
/// [`crate::ReqRespProtocol`] is what sending a request means; see
/// `send_on_swarm` in `swarm_adapter.rs`, which every request reaches after
/// `request_gate` has given it a place under `MAX_CONCURRENT_REQUESTS`.
#[derive(NetworkBehaviour)]
pub(crate) struct ReqResp {
    pub(crate) lean_status: request_response::Behaviour<Codec>,
    pub(crate) lean_blocks_by_root: request_response::Behaviour<Codec>,
    pub(crate) lean_blocks_by_range: request_response::Behaviour<Codec>,
    pub(crate) beacon_status_v1: request_response::Behaviour<Codec>,
    pub(crate) beacon_status_v2: request_response::Behaviour<Codec>,
    pub(crate) beacon_ping: request_response::Behaviour<Codec>,
    pub(crate) beacon_metadata_v1: request_response::Behaviour<Codec>,
    pub(crate) beacon_metadata_v2: request_response::Behaviour<Codec>,
    pub(crate) beacon_metadata_v3: request_response::Behaviour<Codec>,
    pub(crate) beacon_goodbye: request_response::Behaviour<Codec>,
    pub(crate) beacon_blocks_by_range: request_response::Behaviour<Codec>,
    pub(crate) beacon_blocks_by_root: request_response::Behaviour<Codec>,
    pub(crate) beacon_blocks_by_head: request_response::Behaviour<Codec>,
    pub(crate) data_column_sidecars_by_range: request_response::Behaviour<Codec>,
    pub(crate) data_column_sidecars_by_root: request_response::Behaviour<Codec>,
    pub(crate) execution_payload_envelopes_by_range: request_response::Behaviour<Codec>,
    pub(crate) execution_payload_envelopes_by_root: request_response::Behaviour<Codec>,
}

impl ReqResp {
    /// One `with_codec` call per field, each registering at most the one
    /// protocol its field is named for.
    ///
    /// The codec is built by the caller rather than here: the two beacon block
    /// protocols frame their chunks against the fork schedule and the chain,
    /// so whatever decides that those protocols are registered has to decide
    /// that the context is there. See [`Codec`].
    pub(crate) fn new(codec: Codec, wire: &WireConfig) -> Self {
        let is_lean = matches!(wire, WireConfig::Lean(_));
        let is_beacon = !is_lean;

        Self {
            lean_status: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_lean,
                    STATUS_PROTOCOL_V1,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::LeanStatus),
            ),
            lean_blocks_by_root: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_lean,
                    BLOCKS_BY_ROOT_PROTOCOL_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::LeanBlocksByRoot),
            ),
            lean_blocks_by_range: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_lean,
                    BLOCKS_BY_RANGE_PROTOCOL_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::LeanBlocksByRange),
            ),
            beacon_status_v1: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::STATUS_V1,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconStatusV1),
            ),
            beacon_status_v2: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::STATUS_V2,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconStatusV2),
            ),
            beacon_ping: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::PING_V1,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconPing),
            ),
            beacon_metadata_v1: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::METADATA_V1,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconMetadataV1),
            ),
            beacon_metadata_v2: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::METADATA_V2,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconMetadataV2),
            ),
            beacon_metadata_v3: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::METADATA_V3,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconMetadataV3),
            ),
            beacon_goodbye: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::GOODBYE_V1,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconGoodbye),
            ),
            beacon_blocks_by_range: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::BLOCKS_BY_RANGE_V2,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::BeaconBlocksByRange),
            ),
            beacon_blocks_by_root: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::BLOCKS_BY_ROOT_V2,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::BeaconBlocksByRoot),
            ),
            beacon_blocks_by_head: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::BLOCKS_BY_HEAD_V1,
                    request_response::ProtocolSupport::Inbound,
                ),
                fetch_protocol_config(ReqRespProtocol::BeaconBlocksByHead),
            ),
            data_column_sidecars_by_range: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::DataColumnSidecarsByRange),
            ),
            data_column_sidecars_by_root: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::DataColumnSidecarsByRoot),
            ),
            execution_payload_envelopes_by_range: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::ExecutionPayloadEnvelopesByRange),
            ),
            execution_payload_envelopes_by_root: request_response::Behaviour::with_codec(
                codec,
                one_protocol(
                    is_beacon,
                    beacon::protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
                    request_response::ProtocolSupport::Full,
                ),
                fetch_protocol_config(ReqRespProtocol::ExecutionPayloadEnvelopesByRoot),
            ),
        }
    }
}

/// One field's event, as libp2p reported it.
pub(crate) type FieldEvent = request_response::Event<Request, Response>;

impl ReqRespEvent {
    /// This event with the protocol of the field that reported it.
    ///
    /// Exhaustive on purpose, like [`Self::tagged`]: a field added to
    /// [`ReqResp`] breaks the build here rather than reporting under another
    /// field's protocol.
    pub(crate) fn into_tagged(self) -> (ReqRespProtocol, FieldEvent) {
        match self {
            Self::LeanStatus(e) => (ReqRespProtocol::LeanStatus, e),
            Self::LeanBlocksByRoot(e) => (ReqRespProtocol::LeanBlocksByRoot, e),
            Self::LeanBlocksByRange(e) => (ReqRespProtocol::LeanBlocksByRange, e),
            Self::BeaconStatusV1(e) => (ReqRespProtocol::BeaconStatusV1, e),
            Self::BeaconStatusV2(e) => (ReqRespProtocol::BeaconStatusV2, e),
            Self::BeaconPing(e) => (ReqRespProtocol::BeaconPing, e),
            Self::BeaconMetadataV1(e) => (ReqRespProtocol::BeaconMetadataV1, e),
            Self::BeaconMetadataV2(e) => (ReqRespProtocol::BeaconMetadataV2, e),
            Self::BeaconMetadataV3(e) => (ReqRespProtocol::BeaconMetadataV3, e),
            Self::BeaconGoodbye(e) => (ReqRespProtocol::BeaconGoodbye, e),
            Self::BeaconBlocksByRange(e) => (ReqRespProtocol::BeaconBlocksByRange, e),
            Self::BeaconBlocksByRoot(e) => (ReqRespProtocol::BeaconBlocksByRoot, e),
            Self::BeaconBlocksByHead(e) => (ReqRespProtocol::BeaconBlocksByHead, e),
            Self::DataColumnSidecarsByRange(e) => (ReqRespProtocol::DataColumnSidecarsByRange, e),
            Self::DataColumnSidecarsByRoot(e) => (ReqRespProtocol::DataColumnSidecarsByRoot, e),
            Self::ExecutionPayloadEnvelopesByRange(e) => {
                (ReqRespProtocol::ExecutionPayloadEnvelopesByRange, e)
            }
            Self::ExecutionPayloadEnvelopesByRoot(e) => {
                (ReqRespProtocol::ExecutionPayloadEnvelopesByRoot, e)
            }
        }
    }

    /// The event `protocol`'s field reports as `event`: [`Self::into_tagged`]
    /// undone, for the swarm adapter, which takes an event apart to read it
    /// and passes on the ones it does not keep.
    pub(crate) fn tagged(protocol: ReqRespProtocol, event: FieldEvent) -> Self {
        match protocol {
            ReqRespProtocol::LeanStatus => Self::LeanStatus(event),
            ReqRespProtocol::LeanBlocksByRoot => Self::LeanBlocksByRoot(event),
            ReqRespProtocol::LeanBlocksByRange => Self::LeanBlocksByRange(event),
            ReqRespProtocol::BeaconStatusV1 => Self::BeaconStatusV1(event),
            ReqRespProtocol::BeaconStatusV2 => Self::BeaconStatusV2(event),
            ReqRespProtocol::BeaconPing => Self::BeaconPing(event),
            ReqRespProtocol::BeaconMetadataV1 => Self::BeaconMetadataV1(event),
            ReqRespProtocol::BeaconMetadataV2 => Self::BeaconMetadataV2(event),
            ReqRespProtocol::BeaconMetadataV3 => Self::BeaconMetadataV3(event),
            ReqRespProtocol::BeaconGoodbye => Self::BeaconGoodbye(event),
            ReqRespProtocol::BeaconBlocksByRange => Self::BeaconBlocksByRange(event),
            ReqRespProtocol::BeaconBlocksByRoot => Self::BeaconBlocksByRoot(event),
            ReqRespProtocol::BeaconBlocksByHead => Self::BeaconBlocksByHead(event),
            ReqRespProtocol::DataColumnSidecarsByRange => Self::DataColumnSidecarsByRange(event),
            ReqRespProtocol::DataColumnSidecarsByRoot => Self::DataColumnSidecarsByRoot(event),
            ReqRespProtocol::ExecutionPayloadEnvelopesByRange => {
                Self::ExecutionPayloadEnvelopesByRange(event)
            }
            ReqRespProtocol::ExecutionPayloadEnvelopesByRoot => {
                Self::ExecutionPayloadEnvelopesByRoot(event)
            }
        }
    }
}

/// Per-connection concurrent-stream budget for a protocol whose exchange runs
/// once per connection lifetime (`status`, `ping`, `metadata`, `goodbye`).
///
/// Left at the request-response layer's own unmodified default, every one of
/// these fields would carry that same ceiling, which is sized for a single
/// shared behaviour speaking every protocol at once, not for one behaviour
/// per protocol: split across this many handshake-only fields plus the
/// [`BEACON_FETCH_MAX_CONCURRENT_STREAMS`] ones, the *aggregate* per-connection
/// budget would inflate well past what a handshake, sent once per connection,
/// ever needs open at a time. A retried handshake after `UnsupportedProtocols`
/// (see `retry_status_on_other_version`) is the only case that can ever hold
/// two of these open on one field at once, so this stays a small multiple of
/// that rather than the layer's own default.
const HANDSHAKE_MAX_CONCURRENT_STREAMS: usize = 8;

/// Per-connection concurrent-stream budget for a beacon protocol that carries
/// real fetch traffic: the block, data column sidecar and envelope protocols.
///
/// Counts both directions of one connection together. `MAX_CONCURRENT_REQUESTS`
/// holds this node to two requests at once on each, and holds a peer that keeps
/// the specification to two, so this is twice what both need, the rest being
/// room for streams that ended and are not reaped yet. An inbound stream past
/// it is dropped before its request is read. Each one kept is an answer this
/// node may be reading from its store and holding a chunk of, on every one of
/// the seven protocols and each of a peer's two connections, so what the
/// specification does not ask for is not offered.
const BEACON_FETCH_MAX_CONCURRENT_STREAMS: usize = 8;

const _: () = assert!(BEACON_FETCH_MAX_CONCURRENT_STREAMS >= 4 * MAX_CONCURRENT_REQUESTS);

/// The same for lean's two block protocols, which have no rule on concurrent
/// requests, so neither side is held to one ([`CappedProtocol::of`]): sized for
/// a range-sync batch's request plus a peer's concurrent by-root lookups.
const LEAN_FETCH_MAX_CONCURRENT_STREAMS: usize = 32;

/// The `request_response::Config` for a [`ReqResp`] field whose protocol is a
/// once-per-connection handshake. See [`HANDSHAKE_MAX_CONCURRENT_STREAMS`].
fn handshake_protocol_config(protocol: ReqRespProtocol) -> request_response::Config {
    request_response::Config::default()
        .with_request_timeout(request_timeout(protocol))
        .with_max_concurrent_streams(HANDSHAKE_MAX_CONCURRENT_STREAMS)
}

/// The `request_response::Config` for a [`ReqResp`] field whose protocol
/// carries real fetch traffic. See [`BEACON_FETCH_MAX_CONCURRENT_STREAMS`] and
/// [`LEAN_FETCH_MAX_CONCURRENT_STREAMS`].
fn fetch_protocol_config(protocol: ReqRespProtocol) -> request_response::Config {
    let max_streams = if CappedProtocol::of(protocol).is_some() {
        BEACON_FETCH_MAX_CONCURRENT_STREAMS
    } else {
        LEAN_FETCH_MAX_CONCURRENT_STREAMS
    };
    request_response::Config::default()
        .with_request_timeout(request_timeout(protocol))
        .with_max_concurrent_streams(max_streams)
}

/// How long an outbound request on `protocol` may go unanswered once sent:
/// libp2p's own default, the same on every field.
///
/// The one place a field's timeout is set, since its config reads it here. A
/// request waiting for a place under `MAX_CONCURRENT_REQUESTS` may wait as
/// long, and is failed back as timed out past it (see
/// `swarm_adapter::OutboundRequests`), so a field given a longer timeout lets
/// its requests wait longer too.
pub(crate) fn request_timeout(_protocol: ReqRespProtocol) -> Duration {
    REQUEST_TIMEOUT
}

/// libp2p's default response timeout, which every field keeps.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The protocol list for one [`ReqResp`] field: this protocol alone when
/// `active` (this node speaks the wire it belongs to), or none at all
/// otherwise.
///
/// Every field is built through this, on both wires, so a field that belongs
/// to the wire this node is *not* speaking is constructed with an empty list
/// rather than left out: [`ReqResp`] is one monomorphic struct for both wires
/// (see its doc comment), and an empty protocol list is what keeps that field
/// from ever being offered to a peer or accepting a request, which is the
/// whole of what "not speaking that wire" has to mean here.
fn one_protocol(
    active: bool,
    protocol: &'static str,
    support: request_response::ProtocolSupport,
) -> Vec<(StreamProtocol, request_response::ProtocolSupport)> {
    if active {
        vec![(StreamProtocol::new(protocol), support)]
    } else {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::primitives::Root;
    use libp2p::Swarm;
    use libp2p::futures::StreamExt;
    use libp2p::request_response::{Event, Message};
    use libp2p::swarm::SwarmEvent;

    use super::*;
    use crate::beacon::BeaconContext;
    use crate::beacon::messages::BeaconBlocksByHeadRequest;
    use crate::req_resp::messages::{BlocksByRangeRequest, ResponsePayload};

    fn swarm_of<B: NetworkBehaviour>(behaviour: B) -> Swarm<B> {
        libp2p::SwarmBuilder::with_new_identity()
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default().nodelay(true),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )
            .expect("tcp")
            .with_behaviour(|_| behaviour)
            .expect("a behaviour")
            .with_swarm_config(|config| {
                config.with_idle_connection_timeout(Duration::from_secs(60))
            })
            .build()
    }

    /// How many of `sent` requests that `asker` opens at once on `protocol`
    /// reach a node configured as this one, which answers none of them: the
    /// streams it keeps, the rest being dropped.
    async fn requests_kept(protocol: ReqRespProtocol, id: &'static str, sent: usize) -> usize {
        let codec = if CappedProtocol::of(protocol).is_some() {
            Codec::beacon(BeaconContext {
                config: Config::mainnet(),
                genesis_validators_root: Root::ZERO,
            })
        } else {
            Codec::lean()
        };
        let behaviour = |config| {
            request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(true, id, request_response::ProtocolSupport::Full),
                config,
            )
        };
        let mut node = swarm_of(behaviour(fetch_protocol_config(protocol)));
        let mut asker = swarm_of(behaviour(
            request_response::Config::default().with_max_concurrent_streams(4 * sent),
        ));
        node.listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("an address"))
            .expect("listens");
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };
        let node_id = *node.local_peer_id();
        asker.add_peer_address(node_id, address);
        for _ in 0..sent {
            let request = Request::BlocksByRange(BlocksByRangeRequest::new(0, 1));
            asker.behaviour_mut().send_request(&node_id, request);
        }

        // A kept request is reported to the node, a dropped one ends at the
        // asker, so every one of them is seen on one side or the other. The
        // channels are kept: letting one go answers its request.
        let mut kept = Vec::new();
        let mut dropped = 0;
        let all_seen = async {
            while kept.len() + dropped < sent {
                tokio::select! {
                    event = node.select_next_some() => {
                        if let SwarmEvent::Behaviour(Event::Message {
                            message: Message::Request { channel, .. },
                            ..
                        }) = event
                        {
                            kept.push(channel);
                        }
                    }
                    event = asker.select_next_some() => {
                        if let SwarmEvent::Behaviour(
                            Event::OutboundFailure { .. }
                            | Event::Message { message: Message::Response { .. }, .. },
                        ) = event
                        {
                            dropped += 1;
                        }
                    }
                }
            }
        };
        tokio::time::timeout(REQUEST_TIMEOUT / 2, all_seen)
            .await
            .expect("every request is kept or dropped well before it times out");
        kept.len()
    }

    /// A beacon node's own behaviour takes a `beacon_blocks_by_head/1` request
    /// over a real connection, reports it under that protocol's name, and
    /// sends its answer back.
    #[tokio::test]
    async fn a_beacon_node_answers_beacon_blocks_by_head() {
        let codec = Codec::beacon(BeaconContext {
            config: Config::mainnet(),
            genesis_validators_root: Root::ZERO,
        });
        let wire = crate::tests::subscription_test_wire();
        let mut node = swarm_of(ReqResp::new(codec.clone(), &wire));
        let mut asker = swarm_of(request_response::Behaviour::with_codec(
            codec,
            one_protocol(
                true,
                beacon::protocols::BLOCKS_BY_HEAD_V1,
                request_response::ProtocolSupport::Outbound,
            ),
            request_response::Config::default(),
        ));
        node.listen_on("/ip4/127.0.0.1/tcp/0".parse().expect("an address"))
            .expect("listens");
        let address = loop {
            if let SwarmEvent::NewListenAddr { address, .. } = node.select_next_some().await {
                break address;
            }
        };
        let node_id = *node.local_peer_id();
        asker.add_peer_address(node_id, address);
        let asked = BeaconBlocksByHeadRequest {
            beacon_root: Root::repeat_byte(7),
            count: 5,
        };
        asker
            .behaviour_mut()
            .send_request(&node_id, Request::BlocksByHead(asked));

        let exchange = async {
            loop {
                tokio::select! {
                    event = node.select_next_some() => {
                        let SwarmEvent::Behaviour(event) = event else { continue };
                        let (protocol, event) = event.into_tagged();
                        let Event::Message {
                            message: Message::Request { request, channel, .. },
                            ..
                        } = event else { continue };
                        assert_eq!(protocol, ReqRespProtocol::BeaconBlocksByHead);
                        assert!(matches!(request, Request::BlocksByHead(read) if read == asked));
                        node.behaviour_mut()
                            .beacon_blocks_by_head
                            .send_response(channel, Response::success(ResponsePayload::Blocks(Vec::new())))
                            .expect("the asker waits");
                    }
                    event = asker.select_next_some() => match event {
                        SwarmEvent::Behaviour(Event::Message {
                            message: Message::Response { response, .. },
                            ..
                        }) => break response,
                        SwarmEvent::Behaviour(Event::OutboundFailure { error, .. }) => {
                            panic!("the node does not answer: {error}")
                        }
                        _ => {}
                    },
                }
            }
        };
        let answer = tokio::time::timeout(REQUEST_TIMEOUT, exchange)
            .await
            .expect("answered in time");
        assert!(matches!(
            answer,
            Response::Success { payload: ResponsePayload::Blocks(blocks) } if blocks.is_empty()
        ));
    }

    /// A peer opening streams without end on one fetch protocol gets the
    /// protocol's budget of them and no more: twice what the specification
    /// lets both sides have open on a beacon protocol, and more on lean's,
    /// which have no such rule.
    #[tokio::test]
    async fn a_peer_gets_no_more_inbound_fetch_streams_than_the_budget() {
        let beacon = requests_kept(
            ReqRespProtocol::BeaconBlocksByRange,
            beacon::protocols::BLOCKS_BY_RANGE_V2,
            40,
        );
        assert_eq!(beacon.await, 8);
        let lean = requests_kept(
            ReqRespProtocol::LeanBlocksByRange,
            BLOCKS_BY_RANGE_PROTOCOL_V1,
            40,
        );
        assert_eq!(lean.await, 32);
    }
}
