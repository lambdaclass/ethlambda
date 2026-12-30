//! The request/response side of the swarm: one `request_response::Behaviour`
//! per protocol id, plus the construction that decides which of them register
//! a protocol at all.

use std::time::Duration;

use libp2p::{StreamProtocol, request_response, swarm::NetworkBehaviour};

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
    pub(crate) beacon_metadata_v4: request_response::Behaviour<Codec>,
    pub(crate) beacon_goodbye: request_response::Behaviour<Codec>,
    pub(crate) beacon_blocks_by_range: request_response::Behaviour<Codec>,
    pub(crate) beacon_blocks_by_root: request_response::Behaviour<Codec>,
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
            beacon_metadata_v4: request_response::Behaviour::with_codec(
                codec.clone(),
                one_protocol(
                    is_beacon,
                    beacon::protocols::METADATA_V4,
                    request_response::ProtocolSupport::Full,
                ),
                handshake_protocol_config(ReqRespProtocol::BeaconMetadataV4),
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
            Self::BeaconMetadataV4(e) => (ReqRespProtocol::BeaconMetadataV4, e),
            Self::BeaconGoodbye(e) => (ReqRespProtocol::BeaconGoodbye, e),
            Self::BeaconBlocksByRange(e) => (ReqRespProtocol::BeaconBlocksByRange, e),
            Self::BeaconBlocksByRoot(e) => (ReqRespProtocol::BeaconBlocksByRoot, e),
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
            ReqRespProtocol::BeaconMetadataV4 => Self::BeaconMetadataV4(event),
            ReqRespProtocol::BeaconGoodbye => Self::BeaconGoodbye(event),
            ReqRespProtocol::BeaconBlocksByRange => Self::BeaconBlocksByRange(event),
            ReqRespProtocol::BeaconBlocksByRoot => Self::BeaconBlocksByRoot(event),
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
/// per protocol: split across this many handshake-only fields plus the two
/// [`FETCH_MAX_CONCURRENT_STREAMS`] fields, the *aggregate* per-connection
/// budget would inflate well past what a handshake, sent once per connection,
/// ever needs open at a time. A retried handshake after `UnsupportedProtocols`
/// (see `retry_status_on_other_version`) is the only case that can ever hold
/// two of these open on one field at once, so this stays a small multiple of
/// that rather than the layer's own default.
const HANDSHAKE_MAX_CONCURRENT_STREAMS: usize = 8;

/// Per-connection concurrent-stream budget for a protocol that carries real
/// fetch traffic: both block protocols and both data column sidecar
/// protocols, on either wire.
///
/// Sized for a range-sync batch's request plus a handful of concurrent by-root
/// lookups (missing parents, missing columns) on the same connection, which is
/// comfortably under the request-response layer's own unmodified default. That
/// default is sized for one behaviour carrying every protocol's traffic, not
/// for one of the several fields these fetch protocols are now split across.
const FETCH_MAX_CONCURRENT_STREAMS: usize = 32;

/// The `request_response::Config` for a [`ReqResp`] field whose protocol is a
/// once-per-connection handshake. See [`HANDSHAKE_MAX_CONCURRENT_STREAMS`].
fn handshake_protocol_config(protocol: ReqRespProtocol) -> request_response::Config {
    request_response::Config::default()
        .with_request_timeout(request_timeout(protocol))
        .with_max_concurrent_streams(HANDSHAKE_MAX_CONCURRENT_STREAMS)
}

/// The `request_response::Config` for a [`ReqResp`] field whose protocol
/// carries real fetch traffic. See [`FETCH_MAX_CONCURRENT_STREAMS`].
fn fetch_protocol_config(protocol: ReqRespProtocol) -> request_response::Config {
    request_response::Config::default()
        .with_request_timeout(request_timeout(protocol))
        .with_max_concurrent_streams(FETCH_MAX_CONCURRENT_STREAMS)
}

/// How long a beacon by-range exchange (`beacon_blocks_by_range`,
/// `data_column_sidecars_by_range`) may take in all, either way: asked of a
/// peer, or served to one.
///
/// The request-response layer's default, 10 s for the whole exchange, cut
/// off large answers that were still arriving. Orbit blocks run 400 to
/// 560 KB, so the 128 blocks a range batch asks for are 50 to 72 MB, which
/// 10 s carries only at 5 MB/s or more; syncing orb-devnet-0 from genesis,
/// 34 of 40 such requests to Lighthouse, Lodestar, Prysm and Teku timed out,
/// and each one cost the batch a wait for another peer. 120 s carries a full
/// Orbit batch at 600 KB/s. A peer that stops sending is still dropped after
/// [`RANGE_RESPONSE_IDLE_TIMEOUT`] of silence, which the codec applies to
/// these answers, so the longer bound costs only against a peer that keeps
/// trickling bytes, and range sync takes such a peer out of its session once
/// its request fails.
///
/// `execution_payload_envelopes_by_range` keeps the default: its answers stop
/// at a 16 MiB byte budget, and its follow-up window
/// (`ENVELOPE_FOLLOW_UP_WINDOW`) is sized against it.
///
/// [`RANGE_RESPONSE_IDLE_TIMEOUT`]: super::idle_deadline::RANGE_RESPONSE_IDLE_TIMEOUT
pub(crate) const RANGE_REQUEST_TIMEOUT: Duration = Duration::from_secs(120);

/// How long an outbound request on `protocol` may go unanswered once sent:
/// [`RANGE_REQUEST_TIMEOUT`] on the two by-range protocols whose answers can
/// run to tens of megabytes, libp2p's own default on every other field.
///
/// The one place a field's timeout is set, since its config reads it here. A
/// request waiting for a place under `MAX_CONCURRENT_REQUESTS` may wait as
/// long, and is failed back as timed out past it (see
/// `swarm_adapter::OutboundRequests`), so a field given a longer timeout lets
/// its requests wait longer too.
pub(crate) fn request_timeout(protocol: ReqRespProtocol) -> Duration {
    match protocol {
        ReqRespProtocol::BeaconBlocksByRange | ReqRespProtocol::DataColumnSidecarsByRange => {
            RANGE_REQUEST_TIMEOUT
        }
        _ => REQUEST_TIMEOUT,
    }
}

/// libp2p's default response timeout, which every other field keeps.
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
