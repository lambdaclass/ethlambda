//! What `P2PServer` does with a request/response message, whichever chain it
//! came from.
//!
//! One dispatch and one set of handlers: `handle_req_resp_message` matches the
//! flat `Request` and `ResponsePayload`, so the enum variant is the only place
//! the two chains are told apart. Handler names follow the same convention the
//! variants do, lean prefixed and beacon bare; a handler that serves both wires
//! carries neither chain's name, which is why `handle_blocks_by_root_response`
//! reads as it does. What is chain-specific below the dispatch is the *body* of
//! a handler, never the path to it; encoding lives further down still, in
//! `crate::lean::encoding` and `crate::beacon::encoding`.

use std::collections::{HashMap, HashSet};

use ethlambda_network_api::{BlockAnnouncement, BlockArrival, BlockSource};
use ethlambda_storage::{Chain, Store};
use ethlambda_storage::{StoredBlocks, StoredDataColumns};
use libp2p::{PeerId, request_response, swarm::ConnectionId};
use rand::seq::SliceRandom;
use spawned_concurrency::tasks::{Context, send_after};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tracing::{debug, error, info, trace, warn};

use ethlambda_state_transition::beacon::das;
use ethlambda_types::ShortRoot;
use ethlambda_types::beacon::config::Config;
use ethlambda_types::beacon::constants;
use ethlambda_types::beacon::containers::fulu::{ColumnIndices, DataColumnsByRootIdentifier};
use ethlambda_types::beacon::containers::{DataColumnSidecar, SignedBeaconBlock};
use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS;
use ethlambda_types::checkpoint::Checkpoint;
use ethlambda_types::primitives::HashTreeRoot as _;
use ethlambda_types::{block::SignedBlock, primitives::H256};

pub(crate) use super::envelope_client::release_envelope_gate;
use super::envelope_client::{
    EnvelopeSpan, handle_envelope_fetch_failure, handle_envelopes_by_range_response,
    handle_envelopes_by_root_response, release_envelope_requests_of,
    request_beacon_envelopes_by_range,
};
use super::{
    Request, Response, ResponsePayload, envelopes,
    messages::{ResponseCode, error_message},
};
use crate::beacon::BeaconWire;
use crate::beacon::column_checks::{self, ColumnVerdict};
use crate::beacon::decode::fork_at_slot;
use crate::beacon::handler::{self as beacon_handler, StatusVersion};
use crate::beacon::messages::{
    AttnetsBits, BeaconMetaData, BeaconStatus, DataColumnsByRangeRequest, Goodbye, Ping,
};
use crate::beacon::protocols::{
    MAX_REQUEST_BLOCKS as MAX_BEACON_REQUEST_BLOCKS, MAX_REQUEST_BLOCKS_DENEB,
    max_request_data_column_sidecars,
};
use crate::beacon::transition::{self, StatusDigest};
use crate::discovery::dial::record_peer_attnets;
use crate::discovery::enr::node_id_from_peer_id;
use crate::lean::messages::{BlocksByRootRequest, RequestedBlockRoots, Status};
use crate::lean::protocols::MAX_REQUEST_BLOCKS;
use crate::peer_heads::{self, Report};
use crate::peer_lifecycle::Stay;
use crate::req_resp::encoding::BLOCKS_RESPONSE_BYTE_BUDGET;
use crate::req_resp::messages::BlocksByRangeRequest;
use crate::swarm_adapter::{OutboundEnd, OutboundOutcome};
use crate::{
    BACKOFF_MULTIPLIER, BatchBlock, ColumnAsk, CustodyWait, INITIAL_BACKOFF_MS, MAX_FETCH_RETRIES,
    MAX_RANGE_BATCHES_AWAITING_IMPORT, MAX_SYNC_RANGE, P2PServer, PendingColumnRequest,
    PendingRequest, PendingRequestKind, RANGE_BATCH_CUSTODY_WAIT, RANGE_BATCH_IMPORT_POLL,
    RangeSyncState, ReqRespProtocol, ReqRespRequestId, UNKNOWN_CUSTODY_RANGE_PEERS, metrics,
    p2p_protocol,
};
use ethlambda_types::time::unix_now_ms;
use libp2p::request_response::ResponseChannel;
use libssz::SszEncode as _;

/// Handle an inbound request's event. `protocol` names which
/// [`ReqResp`](super::ReqResp) field `event` came from.
///
/// An outbound request's answer or failure is not handled here: the swarm
/// adapter, which every request goes out through, reports it as an
/// [`OutboundEnd`] under the id it gave the request, and
/// [`handle_outbound_end`] settles it.
pub async fn handle_req_resp_message(
    server: &mut P2PServer,
    protocol: ReqRespProtocol,
    event: request_response::Event<Request, Response>,
    ctx: &Context<P2PServer>,
) {
    match event {
        request_response::Event::Message {
            peer,
            connection_id,
            message,
        } => match message {
            request_response::Message::Request {
                request, channel, ..
            } => {
                let peer_count = server.connected_peers.len();
                match request {
                    Request::LeanStatus(status) => {
                        trace!(kind = "status_request", peer_count, "P2P message received");
                        let verdict = accept_lean_status(server, peer, connection_id, &status);
                        let accepted = verdict == LeanStatusVerdict::Accepted;
                        handle_lean_status_request(server, status, channel, peer, accepted).await;
                    }
                    // One variant for both wires, so which handler answers it
                    // comes from `server.wire` rather than from the message.
                    // See `Wire::is_beacon`.
                    Request::BlocksByRoot(request) => {
                        trace!(
                            kind = "blocks_by_root_request",
                            peer_count, "P2P message received"
                        );
                        if server.wire.is_beacon() {
                            handle_beacon_blocks_by_root_request(server, peer, request, channel)
                                .await;
                        } else {
                            handle_lean_blocks_by_root_request(server, request, channel, peer)
                                .await;
                        }
                    }
                    Request::BlocksByRange(request) => {
                        trace!(
                            kind = "blocks_by_range_request",
                            peer_count, "P2P message received"
                        );
                        if server.wire.is_beacon() {
                            handle_beacon_blocks_by_range_request(server, peer, request, channel)
                                .await;
                        } else {
                            handle_lean_blocks_by_range_request(server, request, channel, peer)
                                .await;
                        }
                    }
                    // The beacon protocols. One arm each rather than a grouping
                    // variant that the beacon handler would have to
                    // re-discriminate: the protocol id already decided which
                    // this is, in the codec.
                    Request::Status(peer_status) => {
                        trace!(
                            kind = "beacon_status_request",
                            peer_count, "P2P message received"
                        );
                        let digest = accept_beacon_status(
                            server,
                            peer,
                            connection_id,
                            &peer_status,
                            unix_now_ms(),
                        );
                        handle_status_request(server, peer, peer_status, digest, channel, ctx)
                            .await;
                    }
                    Request::Ping(ping) => {
                        trace!(kind = "beacon_ping", peer_count, "P2P message received");
                        handle_ping(server, peer, ping, channel).await;
                    }
                    Request::MetaData(protocol) => {
                        trace!(
                            kind = "beacon_metadata_request",
                            peer_count, "P2P message received"
                        );
                        handle_metadata_request(server, peer, protocol, channel).await;
                    }
                    Request::Goodbye(goodbye) => {
                        trace!(kind = "beacon_goodbye", peer_count, "P2P message received");
                        handle_goodbye(server, peer, goodbye, channel);
                    }
                    // Beacon-only, like the four request arms above: lean
                    // custodies no data columns, so there is no lean-side
                    // handler to branch to the way `BlocksByRoot`/`BlocksByRange`
                    // do.
                    Request::DataColumnsByRoot(identifiers) => {
                        trace!(
                            kind = "data_column_sidecars_by_root_request",
                            peer_count, "P2P message received"
                        );
                        handle_data_column_sidecars_by_root_request(
                            server,
                            peer,
                            identifiers,
                            channel,
                        )
                        .await;
                    }
                    Request::DataColumnsByRange(request) => {
                        trace!(
                            kind = "data_column_sidecars_by_range_request",
                            peer_count, "P2P message received"
                        );
                        handle_data_column_sidecars_by_range_request(
                            server, peer, request, channel,
                        )
                        .await;
                    }
                    Request::ExecutionPayloadEnvelopesByRange(request) => {
                        trace!(
                            kind = "execution_payload_envelopes_by_range_request",
                            peer_count, "P2P message received"
                        );
                        envelopes::handle_execution_payload_envelopes_by_range_request(
                            server, peer, request, channel,
                        )
                        .await;
                    }
                    Request::ExecutionPayloadEnvelopesByRoot(roots) => {
                        trace!(
                            kind = "execution_payload_envelopes_by_root_request",
                            peer_count, "P2P message received"
                        );
                        envelopes::handle_execution_payload_envelopes_by_root_request(
                            server, peer, roots, channel,
                        )
                        .await;
                    }
                }
            }
            request_response::Message::Response { request_id, .. } => {
                // Every request goes out through the swarm adapter, which
                // reports its end as an `OutboundEnd` under its own id; one it
                // did not send is not this node's to settle.
                debug!(%peer, ?protocol, %request_id, "Dropping a response to a request the swarm adapter did not send");
            }
        },
        request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            // See the `Message::Response` arm above.
            debug!(%peer, ?protocol, %request_id, %error, "Dropping a failure of a request the swarm adapter did not send");
        }
        request_response::Event::InboundFailure {
            peer,
            request_id,
            error,
            ..
        } => {
            debug!(%peer, ?request_id, %error, "Inbound request failed");
        }
        request_response::Event::ResponseSent {
            peer, request_id, ..
        } => {
            debug!(%peer, ?request_id, "Response sent successfully");
        }
    }
}

/// Settle an outbound request's end, as the swarm adapter reports it under the
/// id it gave the request: an answer, or a failure.
///
/// A request the adapter held back for a free place under
/// `MAX_CONCURRENT_REQUESTS` and never sent ends here as the failure it would
/// have had on the wire: `ConnectionClosed` when its peer left first,
/// `Timeout` when it waited longer than its protocol's response timeout.
pub(crate) async fn handle_outbound_end(
    server: &mut P2PServer,
    end: OutboundEnd,
    ctx: &Context<P2PServer>,
) {
    let OutboundEnd {
        peer,
        request_id,
        outcome,
    } = end;
    match outcome {
        OutboundOutcome::Answered {
            connection_id,
            response,
        } => {
            handle_outbound_response(server, peer, connection_id, request_id, response, ctx).await;
        }
        OutboundOutcome::Failed {
            connection_id,
            error,
        } => {
            handle_outbound_failure(server, peer, connection_id, request_id, error, ctx).await;
        }
    }
}

/// An answer to an outbound request.
async fn handle_outbound_response(
    server: &mut P2PServer,
    peer: PeerId,
    connection_id: ConnectionId,
    request_id: ReqRespRequestId,
    response: Response,
    ctx: &Context<P2PServer>,
) {
    let peer_count = server.connected_peers.len();
    note_answer(server, peer, connection_id, request_id.protocol, &response);
    match response {
        Response::Success { payload } => match payload {
            ResponsePayload::LeanStatus(status) => {
                trace!(kind = "status_response", peer_count, "P2P message received");
                match accept_lean_status(server, peer, connection_id, &status) {
                    LeanStatusVerdict::Accepted => {
                        handle_lean_status_response(server, status, peer).await;
                    }
                    LeanStatusVerdict::Refused => {
                        server.peer_heads.end_status_request(&peer);
                    }
                    // Nothing of this generation's: its own
                    // handshake waits for its own answer.
                    LeanStatusVerdict::Ignored => {}
                }
            }
            ResponsePayload::Status(status) => {
                trace!(
                    kind = "beacon_status_response",
                    peer_count, "P2P message received"
                );
                let digest =
                    accept_beacon_status(server, peer, connection_id, &status, unix_now_ms());
                handle_status_response(server, peer, status, digest, ctx).await;
            }
            // The peer read the `Goodbye` this node sent it;
            // `note_answer` has closed the connection.
            ResponsePayload::Goodbye(goodbye) => {
                trace!(%peer, reason = goodbye.reason, "Goodbye answered");
            }
            ResponsePayload::Pong(ping) => {
                trace!(kind = "beacon_pong", peer_count, "P2P message received");
                handle_pong(server, peer, ping).await;
            }
            ResponsePayload::MetaData(metadata) => {
                trace!(
                    kind = "beacon_metadata_response",
                    peer_count, "P2P message received"
                );
                let learned = handle_metadata_response(server, peer, metadata);
                // A peer that may not be asked is no new custodian: the lookup
                // would go to the others again, and start the columns' wait over.
                if may_ask_for_columns(server, &peer) {
                    crate::ask_new_custodian(server, &learned).await;
                }
                // A peer's custody usually becomes known here, so
                // a range batch held back for it may go now.
                resume_held_range_batch(server, ctx).await;
            }
            ResponsePayload::DataColumnSidecars(sidecars) => {
                trace!(
                    kind = "data_column_sidecars_response",
                    peer_count, "P2P message received"
                );
                // Two senders produce this payload: a `Columns`
                // by-root request for held blocks, and a
                // `ColumnRange` prefetch riding alongside a range
                // sync batch. Removed here, like `Blocks` removes
                // its own entry, rather than left for a later
                // event: this response is the terminal outcome for
                // the id either way.
                match server.outbound_requests.remove(&request_id) {
                    Some(PendingRequestKind::Columns(asks)) => {
                        let asked = SentColumnRequest { peer, asks };
                        handle_data_column_sidecars_response(
                            server,
                            asked,
                            connection_id,
                            sidecars,
                            ctx,
                        );
                    }
                    Some(PendingRequestKind::ColumnRange {
                        start_slot,
                        end_slot,
                        columns,
                    }) => {
                        let stay = server.lifecycles.stay_of(&peer, &connection_id);
                        let asked = RangeAsked {
                            peer,
                            stay,
                            start_slot,
                            end_slot,
                            columns: &columns,
                        };
                        handle_data_column_sidecars_range_response(server, asked, sidecars, ctx);
                    }
                    // Unreachable by construction: a request_id's
                    // protocol is fixed at send time, and only the
                    // two column kinds are ever sent on this
                    // protocol, so the codec could not have
                    // produced this payload for a `Root`/`Range`
                    // id. Not re-inserted: the exchange this id
                    // named is already over, and putting a `Root`
                    // or `Range` entry back here would strand it
                    // exactly the way #608 fixed, since no further
                    // event will ever name this id again.
                    Some(
                        kind @ (PendingRequestKind::Root(_)
                        | PendingRequestKind::Range { .. }
                        | PendingRequestKind::EnvelopeRoot(_)
                        | PendingRequestKind::EnvelopeRange { .. }),
                    ) => {
                        error!(
                            %peer,
                            ?request_id,
                            count = sidecars.len(),
                            "Data column sidecars response answered a non-column request id"
                        );
                        retire_unanswered(server, kind, request_id, peer, ctx).await;
                    }
                    None => {
                        debug!(
                            %peer,
                            ?request_id,
                            count = sidecars.len(),
                            "Received data column sidecars response for unknown request_id"
                        );
                    }
                }
            }
            ResponsePayload::ExecutionPayloadEnvelopes(envelopes) => {
                trace!(
                    kind = "execution_payload_envelopes_response",
                    peer_count, "P2P message received"
                );
                // Removed here, like the other terminal answers: this
                // response is the whole exchange for the id.
                match server.outbound_requests.remove(&request_id) {
                    Some(PendingRequestKind::EnvelopeRoot(block_root)) => {
                        handle_envelopes_by_root_response(server, peer, block_root, envelopes, ctx)
                            .await;
                    }
                    Some(PendingRequestKind::EnvelopeRange {
                        start_slot,
                        end_slot,
                        session,
                        follow_ups_until,
                    }) => {
                        let span = EnvelopeSpan {
                            start_slot,
                            end_slot,
                            follow_ups_until,
                        };
                        handle_envelopes_by_range_response(
                            server, peer, span, session, envelopes, ctx,
                        )
                        .await;
                    }
                    // Unreachable by construction, as for the
                    // column payload above: only the two envelope
                    // kinds are sent on the envelope protocols.
                    Some(
                        kind @ (PendingRequestKind::Root(_)
                        | PendingRequestKind::Range { .. }
                        | PendingRequestKind::Columns(..)
                        | PendingRequestKind::ColumnRange { .. }),
                    ) => {
                        error!(
                            %peer,
                            ?request_id,
                            count = envelopes.len(),
                            "Envelopes response answered a non-envelope request id"
                        );
                        retire_unanswered(server, kind, request_id, peer, ctx).await;
                    }
                    None => {
                        debug!(
                            %peer,
                            ?request_id,
                            count = envelopes.len(),
                            "Received envelopes response for unknown request_id"
                        );
                    }
                }
            }
            // Unreachable by construction: these are the shapes of
            // the answers this node writes, and the codec reads a
            // peer's envelopes as `ExecutionPayloadEnvelopes`. The
            // request is retired all the same, for the reason
            // `retire_unanswered` gives.
            ResponsePayload::ExecutionPayloadEnvelopesByRange(_)
            | ResponsePayload::ExecutionPayloadEnvelopesByRoot(_)
            | ResponsePayload::StoredDataColumnSidecars(_)
            | ResponsePayload::StoredBeaconBlocks(_)
            | ResponsePayload::StoredLeanBlocks(_) => {
                error!(
                    %peer,
                    ?request_id,
                    "A stored answer arrived as a response"
                );
                if let Some(kind) = server.outbound_requests.remove(&request_id) {
                    retire_unanswered(server, kind, request_id, peer, ctx).await;
                }
            }
            ResponsePayload::Blocks(blocks) => {
                trace!(kind = "blocks_response", peer_count, "P2P message received");
                // Dispatched on what was asked for first and on the
                // wire second, because only the range answer is
                // handled differently by the two chains: a by-root
                // answer is one shared handler, since the block it
                // carries either has the root that was asked for or
                // the request has failed, on either wire.
                match server.outbound_requests.remove(&request_id) {
                    Some(PendingRequestKind::Root(root)) => {
                        handle_blocks_by_root_response(server, blocks, peer, root, request_id, ctx)
                            .await;
                    }
                    Some(PendingRequestKind::Range {
                        start_slot,
                        end_slot,
                        session,
                    }) => {
                        if server.wire.is_beacon() {
                            handle_beacon_blocks_by_range_response(
                                server, peer, blocks, start_slot, end_slot, session, ctx,
                            )
                            .await;
                        } else {
                            // `new_block` takes lean's concrete
                            // block, so the shared payload is
                            // peeled here, at the one point that
                            // needs the narrower type.
                            let blocks = lean_blocks(blocks);
                            handle_lean_blocks_by_range_response(
                                blocks, peer, start_slot, end_slot, session, ctx,
                            );
                        }
                    }
                    // Unreachable: a column request negotiates the
                    // data column protocol, which answers with
                    // `DataColumnSidecars`, never with `Blocks`.
                    Some(
                        kind @ (PendingRequestKind::Columns(..)
                        | PendingRequestKind::ColumnRange { .. }
                        | PendingRequestKind::EnvelopeRoot(_)
                        | PendingRequestKind::EnvelopeRange { .. }),
                    ) => {
                        error!(
                            %peer,
                            "Blocks response answered a non-block request id"
                        );
                        retire_unanswered(server, kind, request_id, peer, ctx).await;
                    }
                    None => {
                        debug!(%peer, ?request_id, "Received blocks response for unknown request_id");
                    }
                }
            }
        },
        Response::Error { code, message } => {
            let error_str = String::from_utf8_lossy(&message);
            debug!(%peer, ?code, %error_str, "Received error response");

            match server.outbound_requests.remove(&request_id) {
                Some(PendingRequestKind::Range {
                    end_slot, session, ..
                }) => {
                    end_failed_range_request(server, &peer, end_slot, session, ctx).await;
                }
                Some(PendingRequestKind::Root(root)) => {
                    // An error response completes the exchange, so
                    // no `OutboundFailure` follows to retire the
                    // root. Fail it here or it stays pending
                    // forever and deduplicates every later fetch.
                    handle_fetch_failure(server, root, request_id, peer, ctx).await;
                }
                Some(PendingRequestKind::Columns(asks)) => {
                    // Same reasoning as the `Root` arm above: an
                    // error response is the whole exchange, so
                    // this is the only place that can settle it.
                    handle_column_fetch_failure(server, SentColumnRequest { peer, asks }, ctx);
                }
                // Nothing to retire: a range prefetch has no
                // pending entry and nothing waits on it. A peer
                // refusing the range (ResourceUnavailable, say)
                // just means these columns come from gossip or
                // from the by-root path instead.
                Some(PendingRequestKind::ColumnRange { .. }) => {}
                Some(PendingRequestKind::EnvelopeRoot(block_root)) => {
                    // Same reasoning as the `Root` arm above.
                    handle_envelope_fetch_failure(server, block_root, peer, ctx).await;
                }
                // Nothing retries it, and the chain actor re-asks
                // by root; but range pacing waits on the answer,
                // so it must be released here.
                Some(PendingRequestKind::EnvelopeRange { session, .. }) => {
                    release_envelope_gate(server, ctx, session).await;
                }
                // An untracked request. A `Status` answered with
                // an error (`RateLimited`, say) ends a handshake
                // as surely as a failure does, or the peer would
                // never be refreshed. Carrying no head, it does
                // not count as the handshake's answer (see
                // `PeerHeads::answered`). One from before the peer
                // reconnected ends nothing of the peer that came
                // back.
                None => {
                    if is_status_protocol(request_id.protocol)
                        && server.lifecycles.is_current(&peer, &connection_id)
                    {
                        server.peer_heads.end_status_request(&peer);
                    }
                }
            }
        }
    }
}

/// An outbound request that ended without an answer. `connection_id` is
/// `None` for one that never went out and was about no stay.
async fn handle_outbound_failure(
    server: &mut P2PServer,
    peer: PeerId,
    connection_id: Option<ConnectionId>,
    request_id: ReqRespRequestId,
    error: request_response::OutboundFailure,
    ctx: &Context<P2PServer>,
) {
    if let Some(connection) = connection_id {
        note_request_failure(server, peer, connection, request_id.protocol);
    }
    debug!(%peer, ?request_id, %error, "Outbound request failed");

    // Check if this was a block fetch request
    match server.outbound_requests.remove(&request_id) {
        Some(PendingRequestKind::Root(root)) => {
            handle_fetch_failure(server, root, request_id, peer, ctx).await;
        }
        Some(PendingRequestKind::Range {
            start_slot,
            end_slot,
            session,
        }) => {
            debug!(%peer, start_slot, end_slot, "BlocksByRange request failed");
            end_failed_range_request(server, &peer, end_slot, session, ctx).await;
        }
        Some(PendingRequestKind::Columns(asks)) => {
            handle_column_fetch_failure(server, SentColumnRequest { peer, asks }, ctx);
        }
        // Nothing waits on a range prefetch, so a failure is only
        // worth a line: the blocks it rode alongside have their own
        // failure path, and any column this would have delivered is
        // still reachable by root once a block is held for it.
        Some(PendingRequestKind::ColumnRange {
            start_slot,
            end_slot,
            ..
        }) => {
            debug!(
                %peer,
                start_slot,
                end_slot,
                "DataColumnsByRange request failed; columns fall back to the by-root path"
            );
        }
        Some(PendingRequestKind::EnvelopeRoot(block_root)) => {
            handle_envelope_fetch_failure(server, block_root, peer, ctx).await;
        }
        Some(PendingRequestKind::EnvelopeRange {
            start_slot,
            end_slot,
            session,
            ..
        }) => {
            debug!(
                %peer,
                start_slot,
                end_slot,
                "ExecutionPayloadEnvelopesByRange request failed; envelopes fall back to the by-root path"
            );
            release_envelope_gate(server, ctx, session).await;
        }
        // The handshake is the only *tracked* request kind absent
        // here: every other outcome for a `Root`, `Range` or `Columns`
        // id is handled above, so reaching `None` means either the
        // untracked handshake or an id this process never recorded.
        // Only the former is worth acting on: a peer without `status/2`
        // refuses the stream outright, and without a handshake it never
        // enters the sync peer set at all. Only a refused `status/2` is
        // retried at once, on `status/1`. A refused `status/1` is not,
        // or the two would bounce off a peer that speaks neither.
        //
        // Over a connection the peer holds now, that is. A request lost
        // with a connection that closed was settled when it closed: by
        // the swarm event's handler if another stayed, and otherwise
        // with everything else of that stay, so that its failure does
        // not end the handshake of a peer that came back. A handshake is
        // always sent over its stay's connections, so one naming none is
        // not a handshake.
        None if !connection_id.is_some_and(|c| server.lifecycles.is_current(&peer, &c)) => {}
        None => {
            let unsupported = matches!(
                error,
                request_response::OutboundFailure::UnsupportedProtocols
            );
            if on_status_failure(server, peer, request_id.protocol, unsupported) {
                // The handshake goes on, on `status/1`.
                crate::beacon::handler::retry_status_on_v1(server, peer).await;
            }
        }
    }
}

/// The lean blocks in a shared block payload.
///
/// `ResponsePayload::Blocks` spans both chains, but a lean import path needs
/// lean's own `SignedBlock`, so the narrowing happens once here. A block of any
/// other fork on this path means a peer answered a lean protocol with a beacon
/// block; it is dropped with a log rather than silently, since nothing else
/// would notice.
fn lean_blocks(blocks: Vec<SignedBeaconBlock>) -> Vec<SignedBlock> {
    blocks
        .into_iter()
        .filter_map(|block| match block {
            SignedBeaconBlock::Lean(block) => Some(block),
            beacon_block @ (SignedBeaconBlock::Phase0(_)
            | SignedBeaconBlock::Altair(_)
            | SignedBeaconBlock::Bellatrix(_)
            | SignedBeaconBlock::Capella(_)
            | SignedBeaconBlock::Deneb(_)
            | SignedBeaconBlock::Electra(_)
            | SignedBeaconBlock::Fulu(_)
            | SignedBeaconBlock::Gloas(_)
            | SignedBeaconBlock::Heze(_)) => {
                debug!(
                    slot = beacon_block.slot(),
                    fork = %beacon_block.fork_name(),
                    "Dropping a non-lean block from a lean block response"
                );
                None
            }
        })
        .collect()
}

/// Answer a request with a success payload.
///
/// Every request handler on either chain ends here, which is most of what the
/// two have in common above encoding.
pub(super) fn respond(
    server: &mut P2PServer,
    channel: ResponseChannel<Response>,
    payload: ResponsePayload,
) {
    server
        .swarm_handle
        .send_response(channel, Response::success(payload));
}

/// Judge a beacon peer's `Status`, its request or its answer, by the fork
/// digest the wall clock calls for at `now_ms`, and act on what that says
/// about the peer itself. What it says about the chain is for the caller, and
/// only from a [`StatusDigest::Current`] one.
///
/// One on another digest is on another network, or did not upgrade: nothing it
/// has is of use here and nothing here is of use to it, so it is told and
/// disconnected ([`send_away`]). One on the digest just retired is neither
/// counted nor closed, and asked again at the next sweep, by when one of the
/// two clocks has moved on.
///
/// `None` when the `Status` is not this generation's to act on, and the
/// caller does nothing with it beyond answering a request: it came over a
/// connection of a generation that has ended, from a peer whose close has
/// begun, for whatever reason, or it was owed and came past its deadline.
/// Acted on, it would end the handshake of a peer that came back since, or
/// record a head and a subnet for a peer on its way out.
fn accept_beacon_status(
    server: &mut P2PServer,
    peer: PeerId,
    connection: ConnectionId,
    status: &BeaconStatus,
    now_ms: u64,
) -> Option<StatusDigest> {
    let wire = server.wire.beacon()?;
    let peer_digest = status.fork_digest();
    let judged = transition::judge_status_digest(wire, peer_digest, now_ms);
    let expected_digest = transition::wall_clock_digest(wire, now_ms);
    if !server.lifecycles.is_current(&peer, &connection) || server.lifecycles.is_sent_away(&peer) {
        return None;
    }
    match judged {
        StatusDigest::Current => {
            let now = Instant::now();
            if !server.lifecycles.status_accepted(&peer, &connection, now) {
                return None;
            }
            server.redial_holds.clear(&peer);
            server.coverage.status_accepted(peer, peer_digest);
            if let BeaconStatus::V2(v2) = status {
                server
                    .custody_ledger
                    .note_available_from(peer, v2.earliest_available_slot);
            }
        }
        StatusDigest::JustRetired => server.lifecycles.recheck_soon(&peer, Instant::now()),
        StatusDigest::Foreign => {
            if send_away(server, peer, Instant::now()) {
                warn!(
                    %peer,
                    peer_digest = %hex::encode(peer_digest),
                    our_digest = %hex::encode(expected_digest),
                    "Peer is on another fork digest; disconnecting it"
                );
                metrics::inc_beacon_status_digest_mismatch();
            }
        }
    }
    Some(judged)
}

/// Have done with `peer`, which its `Status` puts on another network: withdraw
/// all it claimed, and close every connection to it once it has read why, or
/// shortly after if it does not. Returns whether it is only now being sent
/// away; the rest of what it says on its way out changes nothing.
///
/// The `Goodbye` is beacon's alone. Lean has no such request, so its peers are
/// closed without one.
fn send_away(server: &mut P2PServer, peer: PeerId, now: Instant) -> bool {
    peer_heads::drop_claim(server, &peer);
    server.coverage.forget(&peer);
    if !server.lifecycles.begin_close(&peer, now) {
        return false;
    }
    server.count_close(&peer);
    if server.wire.is_beacon() {
        // Over the connections it is being sent away on, and no later one: a
        // peer that came back is not the one this is said to.
        let connections = server.lifecycles.connections_of(&peer);
        server.swarm_handle.send_untracked(
            peer,
            connections,
            Request::Goodbye(Goodbye::IRRELEVANT_NETWORK),
            ReqRespProtocol::BeaconGoodbye,
        );
    }
    true
}

/// What a lean peer's `Status` comes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LeanStatusVerdict {
    /// Its finality can be this chain's: the peer is recorded and synced
    /// towards.
    Accepted,
    /// Its finality cannot be this chain's: the peer is being sent away.
    Refused,
    /// Not this generation's to act on, for the reasons
    /// [`accept_beacon_status`] gives.
    Ignored,
}

/// Judge a lean peer's `Status`, its request or its answer, by the finality it
/// names, and accept the peer or have done with it.
///
/// Lean's `Status` names no network, so only finality can tell two apart, and
/// only where both sides know it: see [`lean_finality_conflicts`].
fn accept_lean_status(
    server: &mut P2PServer,
    peer: PeerId,
    connection: ConnectionId,
    status: &Status,
) -> LeanStatusVerdict {
    if !server.lifecycles.is_current(&peer, &connection) || server.lifecycles.is_sent_away(&peer) {
        return LeanStatusVerdict::Ignored;
    }
    if !lean_finality_conflicts(&server.store, status) {
        let now = Instant::now();
        return if server.lifecycles.status_accepted(&peer, &connection, now) {
            LeanStatusVerdict::Accepted
        } else {
            LeanStatusVerdict::Ignored
        };
    }
    if send_away(server, peer, Instant::now()) {
        warn!(
            %peer,
            finalized_slot = status.finalized.slot,
            finalized_root = %ShortRoot(&status.finalized.root.0),
            head_slot = status.head.slot,
            "Peer's finality cannot be this chain's; disconnecting it"
        );
    }
    LeanStatusVerdict::Refused
}

/// Whether a lean `Status` cannot come from a peer on this node's chain.
///
/// - It finalized past its own head, which no chain does. Equal is ordinary: a
///   chain that has not moved past its anchor has both there.
/// - Both at one slot, but not one block.
/// - It finalized the zero root anywhere but at slot 0, which is how a state
///   at genesis names its block before a first block has filled it in.
/// - Its head is the zero root, at any slot: a head is a block, and every block
///   has a root.
/// - Its head is at slot 0, the genesis block, and not this chain's.
/// - It finalized a slot this node has finalized through, with another block
///   there than the one this node holds. Two chains that finalized different
///   blocks never come together again.
///
/// A peer ahead of this node's finality, or naming a slot this node has no
/// block for, is left to range sync to find out about.
fn lean_finality_conflicts(store: &Store, status: &Status) -> bool {
    let (finalized, head) = (&status.finalized, &status.head);
    if finalized.slot > head.slot {
        return true;
    }
    if head.root == H256::ZERO {
        return true;
    }
    let unfilled_genesis = finalized.slot == 0 && finalized.root == H256::ZERO;
    if finalized.root == H256::ZERO && !unfilled_genesis {
        return true;
    }
    if !unfilled_genesis && finalized.slot == head.slot && finalized.root != head.root {
        return true;
    }
    let Ok(ours) = store.latest_finalized() else {
        return false;
    };
    // This node's block at `slot`, for a slot it has finalized through.
    let known_at = |slot: u64| {
        if slot > ours.slot {
            None
        } else if slot == ours.slot {
            Some(ours.root)
        } else {
            store.canonical_root_at_slot(slot).ok().flatten()
        }
    };
    let differs = |slot: u64, root: H256| {
        known_at(slot).is_some_and(|known| known != H256::ZERO && known != root)
    };
    if head.slot == 0 && differs(0, head.root) {
        return true;
    }
    !unfilled_genesis && differs(finalized.slot, finalized.root)
}

/// Note what an answer shows about the peer that gave it: that it is there. An
/// error answer does not count, since a peer may refuse everything and stay,
/// and neither does one to a `Goodbye`, which ends the wait to close it.
fn note_answer(
    server: &mut P2PServer,
    peer: PeerId,
    connection: ConnectionId,
    protocol: ReqRespProtocol,
    response: &Response,
) {
    if protocol != ReqRespProtocol::BeaconGoodbye && matches!(response, Response::Success { .. }) {
        let now = Instant::now();
        server.lifecycles.answered(&peer, &connection, now);
    } else {
        note_request_failure(server, peer, connection, protocol);
    }
}

/// Note the end of a request to `peer` that shows nothing about it: it got no
/// answer, or one that is none. A probe that failed needs no noting: the next
/// one is due whatever became of it.
fn note_request_failure(
    server: &mut P2PServer,
    peer: PeerId,
    connection: ConnectionId,
    protocol: ReqRespProtocol,
) {
    // Most clients answer a `Goodbye` by closing the stream, which ends up
    // here.
    if protocol == ReqRespProtocol::BeaconGoodbye {
        finish_goodbye(server, peer, connection);
    }
}

/// Close `peer` now that the exchange it was told over has ended, rather than
/// waiting out its grace.
fn finish_goodbye(server: &mut P2PServer, peer: PeerId, connection: ConnectionId) {
    if server.lifecycles.is_closing_on(&peer, &connection) {
        server.close_peer(peer);
    }
}

/// Whether `protocol` is one of the `Status` protocols, whose requests
/// `outbound_requests` does not track.
fn is_status_protocol(protocol: ReqRespProtocol) -> bool {
    matches!(
        protocol,
        ReqRespProtocol::LeanStatus
            | ReqRespProtocol::BeaconStatusV1
            | ReqRespProtocol::BeaconStatusV2
    )
}

/// Answer a request with an error code and a reason.
pub(super) fn refuse(
    server: &mut P2PServer,
    channel: ResponseChannel<Response>,
    code: ResponseCode,
    reason: &str,
) {
    server
        .swarm_handle
        .send_response(channel, Response::error(code, error_message(reason)));
}

async fn handle_lean_status_request(
    server: &mut P2PServer,
    request: Status,
    channel: request_response::ResponseChannel<Response>,
    peer: PeerId,
    accepted: bool,
) {
    trace!(finalized_slot=%request.finalized.slot, head_slot=%request.head.slot, "Received status request from peer {peer}");
    let our_status = build_status(&server.store);
    respond(server, channel, ResponsePayload::LeanStatus(our_status));

    // A peer's `Status` request tells us its head as surely as its answer to
    // ours does, and it postpones our own refresh to that peer (see
    // `PeerHeads::due_for_refresh`). Between two nodes whose refresh timers
    // fire at different points in the slot, one of them only ever receives
    // requests, so a request that shows a lead has to be able to start the
    // sync too. Lighthouse does the same: both go through `process_status`.
    // At most one a slot per peer is acted on: requests are not rate limited
    // on the wire, and each now reads the store and may start a batch.
    // Connected first, so a request handled after the disconnect does not
    // use up the next connection's slot.
    let wall_slot = crate::wall_clock_slot(&server.store);
    if accepted
        && server.connected_peers.contains_key(&peer)
        && server.peer_heads.inbound_due(peer, wall_slot)
    {
        on_lean_status_request(server, peer, &request).await;
    }
}

/// A lean peer's own `Status` request, once answered: recorded, and synced
/// towards like an answer to a refresh, whose lead it is held to since it
/// arrives as often as one.
async fn on_lean_status_request(server: &mut P2PServer, peer: PeerId, status: &Status) {
    let refresh_lead = Some(peer_heads::thresholds(&server.store).peer_lead);
    on_lean_status(server, peer, status, refresh_lead).await;
}

/// Record a lean peer's `Status`, whether its request or its answer to ours,
/// and start or extend a range sync when it leaves this node behind (see
/// [`status_sync_target`] for `refresh_lead`).
async fn on_lean_status(
    server: &mut P2PServer,
    peer: PeerId,
    status: &Status,
    refresh_lead: Option<u64>,
) {
    // A head this node already imported leaves nothing to fetch from this
    // peer, and one past the clock or from a peer already gone is not synced
    // towards at all.
    if peer_heads::observe(server, peer, status.head.slot, status.head.root) != Report::Counted {
        return;
    }
    let our_head_slot = server.store.head_slot();
    if sync_towards_peer(server, peer, status.head.slot, our_head_slot, refresh_lead) {
        request_next_range_batch(server).await;
        trace!(%peer, "Long-range sync: using BlocksByRange");
    }
}

/// Start a range sync towards `peer`'s advertised head, or extend the running
/// one, when [`status_sync_target`] says its `Status` leaves this node behind.
/// Returns whether it did, for the caller to send the next batch over its own
/// chain's protocol. A batch already in flight stays the only one: the next
/// goes out when it completes.
fn sync_towards_peer(
    server: &mut P2PServer,
    peer: PeerId,
    peer_head_slot: u64,
    head_slot: u64,
    refresh_lead: Option<u64>,
) -> bool {
    // A peer that just failed a range request is not synced towards again
    // for a refresh interval (see `PeerHeads::range_cooling_down`), nor one
    // whose blocks left the head where it was (see `PeerHeads::suspects`).
    let wall_slot = crate::wall_clock_slot(&server.store);
    let cooldown = peer_heads::thresholds(&server.store).status_refresh_slots;
    if server
        .peer_heads
        .range_cooling_down(&peer, wall_slot, cooldown)
        || server.peer_heads.is_suspect(&peer)
    {
        return false;
    }
    let fetched_through = server.range_fetched_through;
    let Some(target_range) =
        status_sync_target(fetched_through, head_slot, peer_head_slot, refresh_lead)
    else {
        return false;
    };
    debug!(
        %peer,
        peer_head_slot,
        head_slot,
        fetched_through,
        start_slot = target_range.start,
        end_exclusive = target_range.end,
        "Peer status head is ahead of what has been fetched"
    );
    let end_exclusive = target_range.end;
    match &mut server.range_sync_state {
        Some(state) => state.merge_peer(peer, peer_head_slot, end_exclusive),
        None => {
            server.range_sync_state = Some(RangeSyncState::new(target_range, peer, peer_head_slot));
        }
    }
    true
}

/// Record the peer's answer to our `Status`, and start or extend range sync
/// when [`status_sync_target`] says it leaves this node behind.
///
/// Measured from the higher of the store's head and
/// [`P2PServer::range_fetched_through`], as beacon's is: a range session that
/// handed its blocks to the chain actor and completed leaves them queued
/// behind the actor's mailbox, and an answer measured from the head alone
/// would fetch them all again.
async fn handle_lean_status_response(server: &mut P2PServer, status: Status, peer: PeerId) {
    trace!(finalized_slot=%status.finalized.slot, head_slot=%status.head.slot, "Received status response from peer {peer}");
    // Checked first, so an answer delivered after the disconnect does not
    // count against the next connection's handshake.
    let connected = server.connected_peers.contains_key(&peer);
    if connected {
        server.peer_heads.end_status_request(&peer);
    }
    let refresh = connected && server.peer_heads.answer_is_refresh(peer);
    let refresh_lead = refresh.then(|| peer_heads::thresholds(&server.store).peer_lead);
    on_lean_status(server, peer, &status, refresh_lead).await;
}

async fn handle_lean_blocks_by_root_request(
    server: &mut P2PServer,
    request: BlocksByRootRequest,
    channel: request_response::ResponseChannel<Response>,
    peer: PeerId,
) {
    let num_roots = request.roots.len();
    trace!(%peer, num_roots, "Received BlocksByRoot request");

    let answer = lean_blocks_by_root(&server.store, &request.roots);

    trace!(
        %peer,
        num_roots,
        planned = answer.remaining(),
        "Responding to BlocksByRoot request"
    );

    respond(server, channel, ResponsePayload::StoredLeanBlocks(answer));
}

/// The plan of a lean `BlocksByRoot` answer: the roots asked for, in the
/// order asked, each once, looking at no more than `MAX_REQUEST_BLOCKS`.
///
/// No block is read here: the codec reads each as it writes it
/// ([`ethlambda_storage::StoredBlocks`]), so the answer is never in memory
/// whole and nothing is read on the p2p actor. A root this node does not hold
/// is skipped then, per spec. A root named twice is answered once: the wire
/// list allows repeats, and without this one request could ask for the same
/// block a thousand times. The request list's own bound equals
/// `MAX_REQUEST_BLOCKS` today; the cap keeps the answer bounded by the
/// protocol's constant rather than by the decoder's.
fn lean_blocks_by_root(store: &Store, roots: &[H256]) -> StoredBlocks {
    let mut seen = HashSet::new();
    let roots = roots
        .iter()
        .take(MAX_REQUEST_BLOCKS as usize)
        .filter(|root| seen.insert(**root))
        .copied();
    store.blocks_of(roots)
}

async fn handle_lean_blocks_by_range_request(
    server: &mut P2PServer,
    request: BlocksByRangeRequest,
    channel: request_response::ResponseChannel<Response>,
    peer: PeerId,
) {
    trace!(
        %peer,
        start_slot = request.start_slot,
        count = request.count,
        "Received BlocksByRange request"
    );

    if request.count == 0 || request.count > MAX_REQUEST_BLOCKS {
        refuse(
            server,
            channel,
            ResponseCode::INVALID_REQUEST,
            "invalid BlocksByRange request",
        );
        return;
    }

    let Some(answer) = lean_blocks_by_range(&server.store, request.start_slot, request.count)
    else {
        refuse(
            server,
            channel,
            ResponseCode::SERVER_ERROR,
            "failed to read the canonical chain",
        );
        return;
    };

    trace!(
        %peer,
        start_slot = request.start_slot,
        count = request.count,
        planned = answer.remaining(),
        "Responding to BlocksByRange request"
    );

    respond(server, channel, ResponsePayload::StoredLeanBlocks(answer));
}

/// The plan of a lean `BlocksByRange` answer: the canonical blocks in
/// `[start_slot, start_slot + count)`, in ascending slot order.
///
/// Planned from one snapshot of the canonical `BlockRoots` index
/// ([`Store::canonical_blocks`]), so a head change while it is written cannot
/// splice two branches into it, and read one block at a time as the codec
/// writes it, never in memory whole. A skipped slot has no index row and is
/// left out, as "no block is returned" for an empty slot asks.
///
/// `start_slot` and `count` are attacker-supplied. A window running past
/// `u64::MAX` ends there, as beacon's does ([`beacon_blocks_by_range`]), and
/// a `count` of zero is planned empty, since there is no last offset to add.
/// `None` when the index could not be read.
fn lean_blocks_by_range(store: &Store, start_slot: u64, count: u64) -> Option<StoredBlocks> {
    let Some(last_offset) = count.checked_sub(1) else {
        return Some(store.blocks_of([]));
    };
    let end_slot = start_slot.saturating_add(last_offset);

    store
        .canonical_blocks(start_slot, end_slot)
        .inspect_err(|err| {
            warn!(
                start_slot,
                end_slot,
                %err,
                "Failed to plan a BlocksByRange answer"
            )
        })
        .ok()
}

/// Take delivery of a by-root answer, on either chain.
///
/// One handler for both wires, because a by-root answer is the same exchange
/// on each: a request carries exactly one root, so the peer either sent the
/// block under that root or it answered nothing, and the two outcomes are the
/// same either way. An answer that carries no matching block — an empty one
/// included, which is only the same case with nothing to search — is a failed
/// attempt and must go through [`handle_fetch_failure`], or the root stays in
/// `pending_root_requests` and deduplicates every later fetch of it.
///
/// One of more than one block is a failed attempt too, whatever it carries: the
/// request allows one, and each of the others is a decode and a merkleization
/// the peer gets out of this node for nothing.
///
/// Telling whether the block is the one asked for means computing its root,
/// which merkleizes its whole body, so that runs off the actor
/// ([`check_beacon_by_root_answer`]) and the answer comes back as
/// `BeaconByRootChecked` ([`finish_beacon_blocks_by_root_response`]). Both are
/// named for the wire whose blocks carry an execution payload, and serve lean's
/// as they are.
///
/// Either chain's block then goes to its chain actor as
/// `BlockSource::ByRoot` ([`take_by_root_answer`]). `blockchain` is `None`
/// only until the actor is wired in at startup, and an answer arriving before
/// that is dropped with a log.
async fn handle_blocks_by_root_response(
    server: &mut P2PServer,
    blocks: Vec<SignedBeaconBlock>,
    peer: PeerId,
    requested_root: H256,
    request_id: ReqRespRequestId,
    ctx: &Context<P2PServer>,
) {
    let received = blocks.len();
    trace!(%peer, count = received, "Received BlocksByRoot response");

    if let Err(reason) = check_answer_length(received, 1) {
        debug!(
            %peer,
            %reason,
            expected_root = %ethlambda_types::ShortRoot(&requested_root.0),
            "Refusing a BlocksByRoot answer to a request for one block"
        );
        handle_fetch_failure(server, requested_root, request_id, peer, ctx).await;
        return;
    }

    let back = ctx.clone();
    let permits = &server.by_root_check_permits;
    let taken = check_beacon_by_root_answer(permits, blocks, requested_root, move |block| {
        let message = p2p_protocol::BeaconByRootChecked {
            peer,
            request_id,
            requested_root,
            block: block.map(Box::new),
            received,
        };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to report a by-root answer's check"));
    });
    // Turned away because every check permit is taken: this node's load,
    // not anything the peer sent, so the peer is never charged. The fetch
    // is asked again shortly, of any peer, while this answer's request is
    // still the one it waits on: for free up to `MAX_BUSY_BY_ROOT_RETRIES`
    // times in a row, then spending one of the fetch's attempts each time,
    // so its own retry ladder bounds how long the load can keep it going.
    if !taken
        && by_root_answer_is_current(server, requested_root, request_id)
        && let Some(pending) = server.pending_root_requests.get_mut(&requested_root)
    {
        pending.busy_retries += 1;
        let busy_retries = pending.busy_retries;
        let delay = if busy_retries <= MAX_BUSY_BY_ROOT_RETRIES {
            Some(BUSY_BY_ROOT_RETRY_DELAY)
        } else {
            spend_root_attempt(pending)
        };
        let Some(delay) = delay else {
            error!(
                root = %requested_root,
                "Block fetch turned away for want of check permits after max retries, giving up"
            );
            server.pending_root_requests.remove(&requested_root);
            return;
        };
        debug!(
            %peer,
            busy_retries,
            expected_root = %ethlambda_types::ShortRoot(&requested_root.0),
            "Every by-root answer check permit is taken; asking for the block again"
        );
        send_after(
            delay,
            ctx.clone(),
            p2p_protocol::RetryBlockFetch {
                root: requested_root,
                after: request_id,
            },
        );
    }
}

/// How long a fetch whose answer was turned away for want of a check permit
/// waits before it asks again. Long enough for the answers holding the
/// permits to be hashed, so a node under that load does not ask again and
/// again in a tight loop; short next to the fetch's own retry ladder.
const BUSY_BY_ROOT_RETRY_DELAY: Duration = Duration::from_millis(250);

/// How many answers in a row a fetch may have turned away for want of a
/// check permit, each asked for again for free, before the next one spends
/// one of its attempts (its peer still not charged): about two seconds of
/// retries at [`BUSY_BY_ROOT_RETRY_DELAY`], so a node whose permits stay taken
/// does not ask again for ever, and a fetch's free retries stay bounded by its
/// attempts.
const MAX_BUSY_BY_ROOT_RETRIES: u32 = 8;

/// Find the block under `requested_root` among a beacon by-root answer's
/// `blocks` on the blocking pool, and hand it to `report` there: `None` when
/// none hashes to it, or when hashing panicked.
///
/// Nothing is hashed on the calling thread, which is the p2p actor's. Only
/// the first block under the root is kept; anything else the peer sent is
/// unsolicited, as it is on the lean wire.
///
/// At most [`crate::BY_ROOT_CHECK_PERMITS`] answers are hashed at once, one
/// `permits` permit each, held while the answer is hashed and released before
/// `report` runs, so whatever `report` wakes finds the permit free again. An
/// answer arriving with none free is not hashed or queued, so completed
/// answers cannot pile up in the blocking pool's queue: `report` is not
/// called, and `false` says so, for the caller to ask for the block again
/// without charging the peer, whose answer was never judged.
pub(crate) fn check_beacon_by_root_answer(
    permits: &std::sync::Arc<tokio::sync::Semaphore>,
    blocks: Vec<SignedBeaconBlock>,
    requested_root: H256,
    report: impl FnOnce(Option<SignedBeaconBlock>) + Send + 'static,
) -> bool {
    let Ok(permit) = std::sync::Arc::clone(permits).try_acquire_owned() else {
        return false;
    };
    tokio::task::spawn_blocking(move || {
        let found = {
            let _permit = permit;
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                blocks
                    .into_iter()
                    .find(|block| block.message_hash_tree_root() == requested_root)
            }))
            .unwrap_or_else(|_| {
                error!(
                    expected_root = %ethlambda_types::ShortRoot(&requested_root.0),
                    "Hashing a by-root answer panicked; treating it as carrying no block"
                );
                None
            })
        };
        report(found);
    });
    true
}

/// The rest of [`handle_blocks_by_root_response`] on the beacon wire, once
/// [`check_beacon_by_root_answer`] has hashed the answer off the actor.
///
/// The check ran on its own task, so the fetch it answers may have moved on
/// meanwhile. It is taken only while the fetch of `requested_root` still
/// waits on `request_id`: a fetch that was resolved, abandoned or asked again
/// since must not be completed or charged a failed attempt by an answer to a
/// request it no longer has on the wire.
pub(crate) async fn finish_beacon_blocks_by_root_response(
    server: &mut P2PServer,
    peer: PeerId,
    request_id: ReqRespRequestId,
    requested_root: H256,
    block: Option<SignedBeaconBlock>,
    received: usize,
    ctx: &Context<P2PServer>,
) {
    if !by_root_answer_is_current(server, requested_root, request_id) {
        debug!(
            %peer,
            ?request_id,
            expected_root = %ethlambda_types::ShortRoot(&requested_root.0),
            "Dropping a by-root answer checked after its fetch moved on"
        );
        return;
    }
    take_by_root_answer(
        server,
        block,
        peer,
        requested_root,
        request_id,
        received,
        ctx,
    )
    .await;
}

/// Whether the fetch of `requested_root` still waits on `request_id`.
fn by_root_answer_is_current(
    server: &P2PServer,
    requested_root: H256,
    request_id: ReqRespRequestId,
) -> bool {
    server
        .pending_root_requests
        .get(&requested_root)
        .is_some_and(|pending| pending.in_flight == Some(request_id))
}

/// Take a by-root answer's verdict: the block under the requested root, or
/// `None`, a failed attempt.
async fn take_by_root_answer(
    server: &mut P2PServer,
    answer: Option<SignedBeaconBlock>,
    peer: PeerId,
    requested_root: H256,
    request_id: ReqRespRequestId,
    received: usize,
    ctx: &Context<P2PServer>,
) {
    let Some(block) = answer else {
        debug!(
            %peer,
            received,
            expected_root = %ethlambda_types::ShortRoot(&requested_root.0),
            "BlocksByRoot response carried no matching block"
        );
        handle_fetch_failure(server, requested_root, request_id, peer, ctx).await;
        return;
    };

    // Clean up tracking for this root
    server.pending_root_requests.remove(&requested_root);

    let Some(ref blockchain) = server.blockchain else {
        debug!(
            %peer,
            slot = block.slot(),
            block_root = %ethlambda_types::ShortRoot(&requested_root.0),
            "Block fetched by root has no importer; dropping"
        );
        return;
    };

    // A non-lean block on a lean node means a peer answered a lean protocol
    // with a beacon block; it is dropped with a log rather than silently, for
    // the reason `lean_blocks` gives. A beacon node asked on its own protocol
    // and forwards whatever fork came back.
    if !server.wire.is_beacon() && !matches!(block, SignedBeaconBlock::Lean(_)) {
        debug!(
            slot = block.slot(),
            fork = %block.fork_name(),
            "Dropping a non-lean block from a lean block response"
        );
        return;
    }

    // `ByRoot`, not `Sync`: the chain actor may refuse a block fetched for
    // blocks waiting on it when all of them contradict it, and only one
    // fetched by root was fetched for them.
    let _ = blockchain
        .new_block(
            block,
            BlockSource::ByRoot,
            BlockArrival::now(),
            BlockAnnouncement::Silent,
        )
        .inspect_err(|err| error!(%err, "Failed to forward fetched block to blockchain"));
}

/// The last slot a block range answer speaks for: `end_slot`, the last one
/// asked for, unless the reader cut the answer at its byte budget. The slots
/// past the last block read are then unread rather than empty, so the batch
/// ends at that block and the next one asks from the slot after it. Taking a
/// cut answer for the whole range would have range sync move past blocks the
/// peer did send.
///
/// `blocks` are the slot and SSZ size of each block in the range. The reader
/// stops as soon as it has read `BLOCKS_RESPONSE_BYTE_BUDGET`, so an answer
/// that weighs less was read to its end. One that ended exactly there is taken
/// for cut too, which costs one more request.
fn last_slot_answered(end_slot: u64, blocks: impl Iterator<Item = (u64, usize)>) -> u64 {
    let (last, read) = blocks.fold((None, 0_usize), |(last, read), (slot, size)| {
        (last.max(Some(slot)), read.saturating_add(size))
    });
    match last {
        Some(last) if read >= BLOCKS_RESPONSE_BYTE_BUDGET => last,
        _ => end_slot,
    }
}

/// Take delivery of a lean range answer: check it off the actor
/// ([`check_lean_range_answer`] computes every block's root), and have it back
/// as `LeanRangeChecked` ([`finish_lean_blocks_by_range_response`]).
///
/// `session` is the one the request recorded when it was sent, as on beacon.
fn handle_lean_blocks_by_range_response(
    blocks: Vec<SignedBlock>,
    peer: PeerId,
    start_slot: u64,
    end_slot: u64,
    session: Option<u64>,
    ctx: &Context<P2PServer>,
) {
    trace!(%peer, count = blocks.len(), "Received BlocksByRange response");

    let back = ctx.clone();
    tokio::task::spawn_blocking(move || {
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_lean_range_answer(&blocks, start_slot, end_slot)
        }))
        .unwrap_or_else(|_| Err("the check panicked".to_string()));
        let message = p2p_protocol::LeanRangeChecked {
            peer,
            session,
            blocks,
            start_slot,
            end_slot,
            checked,
        };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to report a range answer's check"));
    });
}

/// Hold a lean range answer to its request ([`check_block_range_answer`]) and
/// to being one chain ([`check_range_chain`]), and return the root of its last
/// block, for the next batch to be linked by (see `HeadWatch::note_delivery`).
fn check_lean_range_answer(
    blocks: &[SignedBlock],
    start_slot: u64,
    end_slot: u64,
) -> Result<H256, String> {
    let slot = |block: &SignedBlock| block.message.slot;
    let root = |block: &SignedBlock| block.message.hash_tree_root();
    let last = check_block_range_answer(blocks, slot, start_slot, end_slot)?;
    check_range_chain(blocks, slot, |block| block.message.parent_root, root)?;
    Ok(root(last))
}

/// The rest of [`handle_lean_blocks_by_range_response`], once
/// [`check_lean_range_answer`] has run off the actor: refuse the batch if it
/// failed, else forward it to the chain actor and move range sync on. `checked`
/// carries the root of the batch's last block.
///
/// Dropped if the session that asked for it has ended meanwhile, for the
/// reasons [`finish_beacon_blocks_by_range_response`] gives.
pub(crate) async fn finish_lean_blocks_by_range_response(
    server: &mut P2PServer,
    peer: PeerId,
    session: Option<u64>,
    blocks: Vec<SignedBlock>,
    start_slot: u64,
    end_slot: u64,
    checked: Result<H256, String>,
) {
    if server.range_sync_state.as_ref().map(|state| state.id) != session {
        debug!(
            %peer,
            start_slot,
            end_slot,
            "Dropping a BlocksByRange answer from a range session that has ended"
        );
        return;
    }
    if drop_departed_peers_batch(server, &peer, end_slot) {
        request_next_range_batch(server).await;
        return;
    }
    if blocks.is_empty() {
        take_empty_range_answer(server, &peer, start_slot, end_slot);
        request_next_range_batch(server).await;
        return;
    }
    let last_root = match checked {
        Ok(last_root) => last_root,
        Err(reason) => {
            debug!(%peer, start_slot, end_slot, %reason, "Refusing a BlocksByRange answer");
            fail_range_request(server, &peer, end_slot);
            return;
        }
    };
    let end_slot = last_slot_answered(
        end_slot,
        blocks
            .iter()
            .map(|block| (block.message.slot, block.encoded_len())),
    );

    // The first block's parent links this batch to the one below it, and the
    // last one's root to the one above; see `HeadWatch::note_delivery`. The
    // check passed them in slot order.
    let first = blocks.first().map(|block| BatchBlock {
        slot: block.message.slot,
        root: block.message.parent_root,
    });
    let last = blocks.last().map(|block| BatchBlock {
        slot: block.message.slot,
        root: last_root,
    });
    // The first block's own root: the check linked the second to it.
    let first_root = blocks
        .get(1)
        .map_or(last_root, |second| second.message.parent_root);
    if let Some(first) = first
        && !links_below_the_gap(server, &peer, start_slot, first)
    {
        fail_range_request(server, &peer, end_slot);
        request_next_range_batch(server).await;
        return;
    }
    let Some(ref blockchain) = server.blockchain else {
        server.end_range_session();
        debug!(%peer, "No blockchain handler available");
        return;
    };
    let mut handed_over_through: Option<u64> = None;
    for block in blocks {
        let slot = block.message.slot;
        let handed_over = blockchain.new_block(
            SignedBeaconBlock::Lean(block),
            BlockSource::Sync,
            BlockArrival::now(),
            BlockAnnouncement::Silent,
        );
        match handed_over {
            // Highest slot handed to the actor, not the highest imported; see
            // `range_sync_target`.
            Ok(_) => {
                server.range_fetched_through = server.range_fetched_through.max(slot);
                handed_over_through = Some(slot);
            }
            Err(err) => error!(
                %err, %slot, %peer, "Failed to forward range-fetched block to blockchain"
            ),
        }
    }

    // Whether what was handed over imports is judged by the head: reaching it
    // ends the peer's run of failures, and a whole window without reaching it
    // makes the peer a suspect (see `expire_range_watermark`).
    let (Some(first), Some(handed_over_through)) = (first, handed_over_through) else {
        // Nothing reached the chain actor, whose mailbox is gone: the session
        // makes no progress, and the peer is not to blame.
        server.end_range_session();
        return;
    };
    // Judged by the end it was asked for, unless the next batch shows the
    // slots after its last block empty (see `HeadWatch::note_delivery`). A last
    // block that never reached the actor links nothing.
    let last = last.filter(|last| last.slot == handed_over_through);
    server.head_watch.note_delivery(peer, end_slot, first, last);
    server.range_tail = last;
    settle_empty_answers(server, first.slot, first_root);
    if let Some(state) = &mut server.range_sync_state {
        state.complete_batch(end_slot);
        if range_session_exhausted(state) {
            server.range_sync_state = None;
            return;
        }
    }

    request_next_range_batch(server).await;
}

/// Take delivery of a session's range answer with no block in it, on either
/// chain. The caller then asks for the next batch, if the session goes on.
///
/// An honest chain can have skipped every slot asked for, and a peer that does
/// not serve the head it claims answers alike. So the answer is neither
/// believed nor held against the peer yet: the peer is asked for the slots
/// above on its own word, until it delivers a block that proves the word
/// ([`links_below_the_gap`]), another peer's block contradicts it
/// ([`settle_empty_answers`]) and imports, or it has answered empty at the very
/// head it claims, which is a failure at once. So is leaving the session before
/// any of these, and a word nothing settles for a stall window
/// ([`peer_heads::fail_overdue_empty_answers`]).
fn take_empty_range_answer(server: &mut P2PServer, peer: &PeerId, start_slot: u64, end_slot: u64) {
    let wall_slot = crate::wall_clock_slot(&server.store);
    let below_head = server
        .range_sync_state
        .as_mut()
        .is_some_and(|state| state.note_empty_answer(peer, end_slot, wall_slot));
    debug!(%peer, start_slot, end_slot, below_head, "Received no block in the requested range");
    if !below_head {
        fail_range_request(server, peer, end_slot);
    }
}

/// Drop what came of a batch asked of a peer that left the session while its
/// request was out, on either chain, and let the session ask for the batch
/// again. Returns whether it was one. Asked before anything is made of an
/// answer, empty or not, and of a request that failed.
///
/// The peer left because its claim fell (a head past the clock or on another
/// fork digest, empty answers it did not bear out, a disconnect) or because this
/// node imported the block it claimed. Its blocks are not the session's to
/// build on any more, and one that left with its empty answers forgotten has
/// nothing left on record for the blocks to be held to. No failure either way:
/// what it left behind was judged when it left
/// ([`peer_heads::drop_claim`], [`peer_heads::observe`], [`peer_heads::publish`]),
/// and an empty answer from a peer whose block has since imported is a true one.
fn drop_departed_peers_batch(server: &mut P2PServer, peer: &PeerId, end_slot: u64) -> bool {
    let departed = server
        .range_sync_state
        .as_mut()
        .filter(|state| !state.peer_set.contains_key(peer));
    let Some(state) = departed else {
        return false;
    };
    debug!(%peer, end_slot, "Dropping a range batch from a peer that left the session");
    state.end_batch();
    true
}

/// Whether a batch asked for from `start_slot`, whose first block is `first`,
/// may be handed over: one from above the session's cursor has to build on a
/// block from below it, so its chain has none in between.
///
/// Such a batch was asked for on its sender's word that the slots below it are
/// empty. Told by where the batch starts, not by the answers on record for
/// `peer`: they go when it leaves the session, and are not back when it joins
/// again before its batch arrives. Taken without the link, the batch would move
/// the cursor past slots nobody has shown empty.
///
/// Judged on `peer`'s own answers alone. Where one peer's batch was linked
/// across slots another answered empty, either could be lying about the other;
/// here the empty answers and the blocks are the same peer's.
fn links_below_the_gap(
    server: &P2PServer,
    peer: &PeerId,
    start_slot: u64,
    first: BatchBlock,
) -> bool {
    let Some(state) = &server.range_sync_state else {
        return true;
    };
    let gap_start = state.current_range.start;
    if start_slot <= gap_start {
        return true;
    }
    let linked = builds_below(server, first.root, gap_start);
    debug!(
        %peer,
        gap_start,
        start_slot,
        first_slot = first.slot,
        linked,
        "Received the first blocks above slots answered empty"
    );
    linked
}

/// Whether `parent` is a block from before `slot` that this node has: the last
/// one range sync handed to the chain actor, which may not have imported it
/// yet, or one it has imported. Any imported one, not just the head: the head
/// may be on a branch the network left just before the gap.
fn builds_below(server: &P2PServer, parent: H256, slot: u64) -> bool {
    server
        .range_tail
        .is_some_and(|tail| tail.root == parent && tail.slot < slot)
        || (peer_heads::holds_block(&server.store, &parent)
            && server
                .store
                .block_slot_and_state_root(&parent)
                .is_some_and(|(parent_slot, _)| parent_slot < slot))
}

/// Settle the session's empty answers by a batch just handed over, whose first
/// block is `first_root` at `first_slot`. The peers that answered that slot
/// empty are failed only once the block imports
/// ([`peer_heads::fail_contradicted_peers`]): until then it is as likely that
/// the batch's sender made it up.
fn settle_empty_answers(server: &mut P2PServer, first_slot: u64, first_root: H256) {
    let contradicted = server
        .range_sync_state
        .as_mut()
        .map(|state| state.settle_empty_answers(first_slot))
        .unwrap_or_default();
    for (peer, through) in &contradicted {
        debug!(
            %peer,
            through,
            first_slot,
            block_root = %ShortRoot(&first_root.0),
            "A peer answered empty for a slot another delivered a block for; waiting for its import"
        );
    }
    server.note_contradictions(contradicted, first_root);
}

/// Whether a range sync session has nothing left to do: either the requested
/// range is now empty, or every peer that had something left to offer has
/// dropped out of `peer_set`. Shared by both chains' range-response handlers,
/// since a session left in place once it is exhausted disables the resync
/// path permanently, on either wire.
fn range_session_exhausted(state: &RangeSyncState) -> bool {
    state.current_range.is_empty() || state.peer_set.is_empty()
}

/// Build a Status message from the current Store state.
pub fn build_status(store: &Store) -> Status {
    let finalized = store.latest_finalized().expect("finalized block exists");
    let head_root = store.head().expect("head block exists");
    let head_slot = store
        .get_block_header(&head_root)
        .expect("head block exists")
        .unwrap()
        .slot;
    Status {
        finalized,
        head: Checkpoint {
            root: head_root,
            slot: head_slot,
        },
    }
}

/// Fetch a missing block from a random connected peer.
/// Handles tracking in both pending_requests and request_id_map.
///
/// Peer selection is chain-agnostic (which peers already failed to answer for
/// this root has nothing to do with which wire is speaking), but the actual
/// send is not: `Handler<FetchBlock>` in `lib.rs` calls this unconditionally,
/// so a beacon node must not put a lean-framed `BlocksByRoot` request on its
/// beacon streams, which is what asking via `Request::BlocksByRoot` +
/// [`ReqRespProtocol::LeanBlocksByRoot`] unconditionally would do.
pub async fn fetch_block_from_peer(server: &mut P2PServer, root: H256) -> bool {
    if server.connected_peers.is_empty() {
        debug!(%root, "Cannot fetch block: no connected peers");
        return false;
    }

    let Some((peer, excluded)) = choose_fetch_peer(
        &server.connected_peers,
        server
            .pending_root_requests
            .get_mut(&root)
            .map(|pending| &mut pending.failed_peers),
        &root,
    ) else {
        debug!(%root, "Failed to select random peer");
        return false;
    };

    let sent = if server.wire.is_beacon() {
        trace!(%peer, %root, excluded, "Sending BeaconBlocksByRoot request for missing block");
        request_beacon_block_by_root(server, peer, root).await
    } else {
        // Create BlocksByRoot request with single root
        let mut roots = RequestedBlockRoots::new();
        if let Err(err) = roots.push(root) {
            error!(%root, ?err, "Failed to create BlocksByRoot request");
            return false;
        }
        let request = BlocksByRootRequest { roots };

        trace!(%peer, %root, excluded, "Sending BlocksByRoot request for missing block");
        let Some(request_id) = server
            .swarm_handle
            .send_request(
                peer,
                Request::BlocksByRoot(request),
                ReqRespProtocol::LeanBlocksByRoot,
            )
            .await
        else {
            debug!(%root, "Failed to send BlocksByRoot request (swarm adapter closed)");
            return false;
        };
        // Map request_id to root for failure handling, and register it as
        // the request the root's fetch waits on. `request_beacon_block_by_root`
        // does both itself in the beacon arm above.
        server
            .outbound_requests
            .insert(request_id, PendingRequestKind::Root(root));
        register_root_request(server, root, request_id);
        Some(request_id)
    };

    if sent.is_none() {
        debug!(%root, "Failed to send by-root request (swarm adapter closed)");
        return false;
    }
    true
}

/// Record `request_id` as the request `root`'s fetch waits on, tracking the
/// fetch if it was not tracked yet (a new one).
///
/// This is what dedupes a repeated fetch and what the retry path reads, and
/// an answer is taken only from the request recorded here
/// ([`by_root_answer_is_current`]): a by-root request sent without it would
/// have its answer dropped as stale, however valid.
fn register_root_request(server: &mut P2PServer, root: H256, request_id: ReqRespRequestId) {
    server
        .pending_root_requests
        .entry(root)
        .or_insert(PendingRequest {
            attempts: 1,
            failed_peers: HashSet::new(),
            in_flight: None,
            busy_retries: 0,
        })
        .in_flight = Some(request_id);
}

/// Pick a random connected peer that has not already failed this lookup.
///
/// Returns the peer and how many were excluded. When every peer has failed it
/// falls back to the full set (new peers may have connected, or failing ones
/// may have caught up) and clears `failed`, so the next retries start a fresh
/// round of elimination. Shared by the block and envelope by-root fetches,
/// whose peer choice has nothing to do with what is being fetched.
pub(super) fn choose_fetch_peer<V>(
    connected: &HashMap<PeerId, V>,
    failed: Option<&mut HashSet<PeerId>>,
    root: &H256,
) -> Option<(PeerId, usize)> {
    let pool: Vec<PeerId> = match failed.as_deref() {
        Some(failed) if !failed.is_empty() => connected
            .keys()
            .copied()
            .filter(|peer| !failed.contains(peer))
            .collect(),
        _ => connected.keys().copied().collect(),
    };
    let pool = if pool.is_empty() {
        debug!(%root, "All peers failed for this lookup, retrying with full peer set");
        if let Some(failed) = failed {
            failed.clear();
        }
        connected.keys().copied().collect()
    } else {
        pool
    };
    let peer = *pool.choose(&mut rand::thread_rng())?;
    Some((peer, connected.len() - pool.len()))
}

/// Record what columns `peer` custodies, given the custody group count it
/// advertised.
///
/// Both inputs are public: the count comes from the peer's `metadata/3` answer
/// or its ENR `cgc`, and the node id is recovered from the `PeerId` itself.
/// `custody_columns` is the same function the peer ran to decide what to keep,
/// so this reproduces its answer rather than approximating it.
///
/// An out-of-range count or an unreadable node id leaves no entry at all,
/// which reads as "unknown" and not as "custodies nothing" — see
/// [`columns_custodied_by`].
pub(crate) fn record_peer_custody(server: &mut P2PServer, peer: PeerId, custody_group_count: u64) {
    if !(constants::CUSTODY_REQUIREMENT..=constants::NUMBER_OF_CUSTODY_GROUPS)
        .contains(&custody_group_count)
    {
        debug!(%peer, custody_group_count, "Ignoring an out-of-range custody group count");
        return;
    }
    let Some(node_id) = node_id_from_peer_id(&peer) else {
        debug!(%peer, "Cannot recover a node id for this peer; its custody stays unknown");
        return;
    };
    match das::custody_columns(node_id, custody_group_count) {
        Ok(columns) => {
            trace!(%peer, custody_group_count, count = columns.len(), "Recorded peer custody");
            server.peer_custody.insert(peer, columns);
            // Republished here rather than only on connection events: this is
            // where a peer's custody actually becomes known, and for the
            // `metadata/3` path that is after it connected.
            server.refresh_custody_column_metrics();
        }
        Err(err) => debug!(%peer, custody_group_count, ?err, "Cannot compute this peer's custody"),
    }
}

/// [`record_peer_custody`] from the `cgc` of a peer's record, as the dial loop
/// reads it. Nothing once the peer has answered with its `MetaData`, which is
/// newer than any record this node has of it.
pub(crate) fn seed_peer_custody(server: &mut P2PServer, peer: PeerId, custody_group_count: u64) {
    let has_answered = server
        .peer_metadata
        .get(&peer)
        .is_some_and(|age| age.seq_number.is_some());
    if !has_answered {
        record_peer_custody(server, peer, custody_group_count);
    }
}

/// How long a peer that served an invalid column is not asked for any.
///
/// Every forged column costs this node its proof checks, so what a peer can
/// make it spend is one answer per interval. Bounded, so that a fault on this
/// node's side does not cost it a custodian for good.
const BAD_COLUMN_COOLDOWN: Duration = Duration::from_secs(30 * 60);

/// Whether `peer` may be asked for columns: it is not on its way out, and has
/// not served an invalid one within [`BAD_COLUMN_COOLDOWN`].
fn may_ask_for_columns(server: &P2PServer, peer: &PeerId) -> bool {
    let cooling_down = server
        .bad_column_peers
        .get(peer)
        .is_some_and(|until| Instant::now() < *until);
    !cooling_down && !server.lifecycles.is_closing(peer)
}

/// Stop asking `peer` for columns for [`BAD_COLUMN_COOLDOWN`] if the checks
/// refused any it answered a request with, by root or by range.
///
/// Only a refusal of the column itself counts ([`ColumnVerdict::is_forged`]),
/// not an ignored or unjudged column, nor one of a branch this node finalized
/// away from: the reasons for those are this node's. Held against the peer
/// whatever became of its connection meanwhile, unlike the credit for a
/// delivery: an identity that served a forged column served it.
fn hold_bad_columns_against(
    server: &mut P2PServer,
    peer: PeerId,
    verdicts: &[(u64, ColumnVerdict)],
) {
    let refused = verdicts
        .iter()
        .filter(|(_, verdict)| verdict.is_forged())
        .count();
    if refused == 0 {
        return;
    }
    debug!(%peer, refused, "Peer answered with invalid columns; not asking it for columns for a while");
    let now = Instant::now();
    server.bad_column_peers.retain(|_, until| now < *until);
    server
        .bad_column_peers
        .insert(peer, now + BAD_COLUMN_COOLDOWN);
    server.refresh_custody_column_metrics();
}

/// The peers known to custody `column`, among those currently connected that
/// may be asked for it ([`may_ask_for_columns`]).
///
/// A peer with no entry is omitted rather than assumed: its custody is unknown,
/// and [`queue_column_lookup`] asks such a peer for a column no known
/// custodian covers, so an unknown peer is still reachable — just not preferred
/// over one we know holds the column. One being closed is omitted too: a
/// request to it is answered, if at all, by a connection about to go.
pub(crate) fn columns_custodied_by(server: &P2PServer, column: u64) -> Vec<PeerId> {
    server
        .connected_peers
        .keys()
        .filter(|peer| {
            may_ask_for_columns(server, peer)
                && server
                    .peer_custody
                    .get(*peer)
                    .is_some_and(|columns| columns.contains(&column))
        })
        .copied()
        .collect()
}

/// What is already known about asking for one block's columns, for
/// [`group_columns_by_custody_peer`] to choose by.
struct AskHistory<'a> {
    /// The block, or zero for a range request, which is about no one block.
    root: H256,
    /// The block's slot, or the first of the range. `None` when the block is
    /// not stored, so that nothing says how old it is.
    slot: Option<u64>,
    /// Peers not to ask at all.
    exclude: &'a HashSet<PeerId>,
    /// `(peer, column)` pairs asked before without the column arriving.
    missed: &'a HashSet<(PeerId, u64)>,
    /// Whether a peer that missed a column may be asked for it again.
    retry_missed: bool,
}

/// Split `columns` across the peers that custody them, so each request goes
/// somewhere it can actually be answered.
///
/// Returns one entry per chosen peer with the columns that peer holds, plus the
/// columns no connected peer left to ask is known to custody. Mirrors
/// lighthouse's `select_columns_by_range_peers_to_request`: pick per column,
/// and report the gap rather than papering over it.
///
/// Among a column's custodians, the first that applies decides:
///
/// 1. One not asked for this column yet before one that missed it. A custodian
///    that missed a column is not asked for it again at all unless
///    `retry_missed` (the block is at the tip, where it may simply not have had
///    the column yet), so then it is asked when it is the only one.
/// 2. One that claims to serve the slot, and that the column is not cooling
///    down for ([`CustodyLedger::is_cooling`]), before one whose `Status` starts
///    later or that keeps answering without it. A last resort, not excluded: the
///    sole custodian is still worth a request.
/// 3. One this lookup has not heard a miss from before one it has, whatever
///    the column was.
/// 4. The one carrying the fewest of this call's columns, so one peer is not
///    asked for everything.
/// 5. The one whose turn it is ([`CustodyLedger::turn`]).
///
/// [`CustodyLedger::is_cooling`]: crate::beacon::coverage::CustodyLedger::is_cooling
/// [`CustodyLedger::turn`]: crate::beacon::coverage::CustodyLedger::turn
fn group_columns_by_custody_peer(
    server: &P2PServer,
    columns: &[u64],
    history: AskHistory<'_>,
) -> (HashMap<PeerId, Vec<u64>>, Vec<u64>) {
    let AskHistory {
        root,
        slot,
        exclude,
        missed,
        retry_missed,
    } = history;
    let now = Instant::now();
    let ledger = &server.custody_ledger;
    let has_missed: HashSet<PeerId> = missed.iter().map(|(peer, _)| *peer).collect();
    let mut by_peer: HashMap<PeerId, Vec<u64>> = HashMap::new();
    let mut uncovered = Vec::new();

    for &column in columns {
        let chosen = columns_custodied_by(server, column)
            .into_iter()
            .filter(|peer| !exclude.contains(peer))
            .filter(|peer| retry_missed || !missed.contains(&(*peer, column)))
            .min_by_key(|peer| {
                (
                    missed.contains(&(*peer, column)),
                    ledger.is_cooling(peer, column, now)
                        || slot.is_some_and(|slot| !ledger.claims_to_serve(peer, slot)),
                    has_missed.contains(peer),
                    by_peer.get(peer).map_or(0, Vec::len),
                    ledger.turn(peer, &root),
                )
            });
        match chosen {
            Some(peer) => by_peer.entry(peer).or_default().push(column),
            None => uncovered.push(column),
        }
    }

    (by_peer, uncovered)
}

/// How many slots after a block's own an empty answer for its columns may
/// still mean they have not arrived. One: a request sent while the block was
/// at the tip can be answered in the slot after.
const COLUMN_ARRIVAL_SLOTS: u64 = 1;

/// Hold an answer with nothing in it against the custodian that gave it, if
/// nothing else explains it. Enough of them cool the column down for that peer
/// ([`CustodyLedger::note_empty_answer`]).
///
/// The peer has to have had the columns: it custodies them, the block is past
/// the tip, and its `Status` claims to serve that slot. And the answer has to
/// be about this lookup. Anything else is left alone, the answers with
/// something in them above all. The specification lets a peer send what it
/// has, and what came of those sidecars is judged on its own
/// ([`ColumnReport`]).
///
/// By-root answers only. A range request asks for slots, most of which may
/// hold no block at all, so an empty answer to one says nothing.
///
/// [`CustodyLedger::note_empty_answer`]: crate::beacon::coverage::CustodyLedger::note_empty_answer
fn note_empty_column_answer(server: &mut P2PServer, request: &ColumnRequest, now: Instant) {
    let ColumnRequest {
        block_root,
        lookup,
        peer,
        ref columns,
    } = *request;
    let asks_still = server
        .pending_column_requests
        .get(&block_root)
        .is_some_and(|pending| pending.lookup == lookup);
    let Some(wire) = server.wire.beacon().filter(|_| asks_still) else {
        return;
    };
    let Some(slot) = server.store.stored_block_slot(&block_root).ok().flatten() else {
        return;
    };
    if slot.saturating_add(COLUMN_ARRIVAL_SLOTS) >= wire.wall_slot()
        || !server.custody_ledger.claims_to_serve(&peer, slot)
    {
        return;
    }
    let Some(custody) = server.peer_custody.get(&peer) else {
        return;
    };
    for &column in columns.iter().filter(|column| custody.contains(column)) {
        let ledger = &mut server.custody_ledger;
        if ledger.note_empty_answer(peer, column, block_root, now) {
            debug!(%peer, column, "Custodian keeps answering without this column; asking others first");
            metrics::inc_custody_cooldowns();
        }
    }
}

/// A fresh id for a column lookup, which its requests carry (see
/// [`PendingColumnRequest::lookup`]).
fn next_column_lookup() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Ask connected peers for `columns` of `block_root`, starting a lookup in
/// `pending_column_requests` or adding to the one already there. Returns
/// whether any request was planned.
///
/// [`queue_column_lookup`] then [`send_column_batch`], for one block alone.
#[cfg(test)]
pub(crate) async fn fetch_data_columns_from_peer(
    server: &mut P2PServer,
    block_root: H256,
    columns: Vec<u64>,
) -> bool {
    let mut batch = ColumnBatch::default();
    let queued = queue_column_lookup(server, block_root, columns, &mut batch);
    send_column_batch(server, batch).await;
    queued
}

/// Plan requests for `columns` of `block_root` into `batch`, starting a lookup
/// in `pending_column_requests` or adding to the one already there, and
/// record them as asked. Returns whether any request was planned.
///
/// Each column goes to a peer known to custody it; see
/// [`plan_column_requests`] for where the rest go. Peers this lookup has
/// written off (`failed_peers`) are not asked. A column with nobody left to
/// go to is not asked at all: the lookup ends once nothing else is open (see
/// [`retire_column_lookup`]), and the chain actor's per-slot re-ask starts a
/// new one against whatever peers it has then.
///
/// The lookup takes its requests as sent the moment they are planned: the
/// next block planned into the same batch sees this one's custodians take
/// their turn ([`CustodyLedger::assigned`]), as it did when every block was
/// sent on its own, and [`send_column_batch`] takes back what it could not
/// send, the turns included.
///
/// A column named more than once is asked for once: a peer's share is one
/// identifier's column list, which holds [`NUMBER_OF_COLUMNS`] at most, and
/// repeats could take a share past it that never needed to be.
///
/// Beacon-only, unconditionally: unlike [`fetch_block_from_peer`], which has
/// to dispatch on `server.wire` because both chains serve a block-shaped
/// request, `DataColumnsByRoot` has no lean counterpart, so there is no wire
/// to branch on. `queue_missing_columns` in `lib.rs` calls this directly for
/// the same reason.
///
/// [`CustodyLedger::assigned`]: crate::beacon::coverage::CustodyLedger::assigned
pub(crate) fn queue_column_lookup(
    server: &mut P2PServer,
    block_root: H256,
    mut columns: Vec<u64>,
    batch: &mut ColumnBatch,
) -> bool {
    if server.connected_peers.is_empty() {
        debug!(%block_root, "Cannot fetch data columns: no connected peers");
        metrics::inc_data_column_fetch_failure("no_peers");
        return false;
    }

    let mut named = HashSet::with_capacity(columns.len());
    columns.retain(|&column| named.insert(column));

    let plan = plan_column_requests(server, block_root, &columns);
    let excluded = plan.excluded;
    let lookup = plan.lookup;

    if plan.by_peer.is_empty() {
        return false;
    }
    let queued: Vec<(PeerId, Vec<u64>)> = plan.by_peer.into_iter().collect();
    for (peer, peer_columns) in &queued {
        let count = peer_columns.len();
        trace!(%peer, %block_root, excluded, count, "Planning a DataColumnsByRoot request for missing columns");
        let ask = ColumnAsk {
            block_root,
            columns: peer_columns.clone(),
            lookup,
        };
        batch.asks.push((*peer, ask));
    }

    // `or_insert_with` rather than an unconditional insert: a retry re-enters
    // here with the same root already tracked, and must not reset `attempts`
    // back to a fresh lookup's value. A new lookup tracks every column it was
    // asked for, sent or not, so one nobody could be asked for still counts
    // as missing.
    let pending = server
        .pending_column_requests
        .entry(block_root)
        .or_insert_with(|| PendingColumnRequest::new(columns, lookup));
    for (peer, peer_columns) in queued {
        let turn_before = server.custody_ledger.assigned(peer);
        batch.turns_before.entry(peer).or_insert(turn_before);
        if plan.beyond_custody == Some(peer) {
            pending.asked_beyond_custody = true;
            batch.beyond_custody.insert((peer, lookup));
        }
        for column in peer_columns {
            pending.asked.insert(column, peer);
        }
    }
    // Each send's own timestamp, not the lookup's first: a ladder still
    // working through the peer set is alive, however long it has been running.
    pending.last_asked = Instant::now();

    true
}

/// The most sidecars one `DataColumnsByRoot` request of this node's asks
/// for: one block's every column.
///
/// The specification allows `MAX_REQUEST_BLOCKS_DENEB` identifiers and up to
/// `MAX_REQUEST_DATA_COLUMN_SIDECARS` sidecars, but a request this node sends
/// for several blocks is held to what a request for one block could already
/// ask, because its whole answer has to arrive within one response timeout
/// ([`super::behaviour::request_timeout`]). Blocks asked for one at a time
/// each had a timeout of their own; past this many sidecars a peer's share is
/// split into another request, which takes the next of its two places.
const MAX_COLUMNS_PER_REQUEST: usize = NUMBER_OF_COLUMNS;

/// The most blocks one `DataColumnsByRoot` request names: the specification's
/// bound on its list of identifiers.
const MAX_BLOCKS_PER_COLUMN_REQUEST: usize = MAX_REQUEST_BLOCKS_DENEB as usize;

const _: () = assert!(
    MAX_COLUMNS_PER_REQUEST as u64 <= MAX_REQUEST_BLOCKS_DENEB * NUMBER_OF_COLUMNS as u64,
    "a request this node sends stays within MAX_REQUEST_DATA_COLUMN_SIDECARS"
);

/// The column requests planned in one step, for [`send_column_batch`] to send
/// together: what is asked of one peer, for however many blocks, goes out as
/// one `DataColumnsByRoot` request rather than one per block.
///
/// A peer takes at most `MAX_CONCURRENT_REQUESTS` (2) requests on one protocol
/// at once (the swarm adapter holds a third back), and the chain actor re-asks
/// for every held block once a slot: one request per held block per custodian
/// is what went past that. Each block keeps its own lookup, planned and
/// settled exactly as if it had been asked for alone; only the wire request
/// is shared.
#[derive(Default)]
pub(crate) struct ColumnBatch {
    /// Each planned ask with the peer it is for, in the order planned.
    asks: Vec<(PeerId, ColumnAsk)>,
    /// The asks above, by peer and lookup, that spent their lookup's one ask
    /// beyond a peer's custody ([`PendingColumnRequest::asked_beyond_custody`]):
    /// one that is not sent has not spent it.
    beyond_custody: HashSet<(PeerId, u64)>,
    /// Each peer asked above, with where it stood in line before this batch
    /// first gave it a turn: one sent nothing gets its place back.
    turns_before: HashMap<PeerId, Option<u64>>,
}

impl ColumnBatch {
    /// The requests to send: one per peer, carrying its asks in the order
    /// they were planned, and split into more only where one would name more
    /// than [`MAX_BLOCKS_PER_COLUMN_REQUEST`] blocks or ask for more than
    /// [`MAX_COLUMNS_PER_REQUEST`] sidecars. An ask is never split: it is
    /// one block's columns, at most [`NUMBER_OF_COLUMNS`] of them.
    ///
    /// A peer is asked about a block once at most, since an answer is split
    /// by block and could not be told apart between two asks about one
    /// ([`split_column_answer`]). Two asks of one lookup are merged. Of two
    /// lookups the later one's ask stands: a block has one lookup at a time,
    /// so the earlier one ended before the later was planned, and nothing
    /// waits on what it asked for.
    fn into_requests(self) -> Vec<(PeerId, Vec<ColumnAsk>)> {
        let mut by_peer: Vec<(PeerId, Vec<ColumnAsk>)> = Vec::new();
        for (peer, ask) in self.asks {
            let index = match by_peer.iter().position(|(asked, _)| *asked == peer) {
                Some(index) => index,
                None => {
                    by_peer.push((peer, Vec::new()));
                    by_peer.len() - 1
                }
            };
            let asks = &mut by_peer[index].1;
            match asks
                .iter_mut()
                .find(|same| same.block_root == ask.block_root)
            {
                Some(same) if same.lookup == ask.lookup => {
                    for column in ask.columns {
                        if !same.columns.contains(&column) {
                            same.columns.push(column);
                        }
                    }
                }
                Some(ended) => *ended = ask,
                None => asks.push(ask),
            }
        }

        let mut requests = Vec::new();
        for (peer, asks) in by_peer {
            let mut request: Vec<ColumnAsk> = Vec::new();
            let mut sidecars: usize = 0;
            for ask in asks {
                let full = request.len() >= MAX_BLOCKS_PER_COLUMN_REQUEST
                    || MAX_COLUMNS_PER_REQUEST.saturating_sub(sidecars) < ask.columns.len();
                if full && !request.is_empty() {
                    requests.push((peer, std::mem::take(&mut request)));
                    sidecars = 0;
                }
                sidecars = sidecars.saturating_add(ask.columns.len());
                request.push(ask);
            }
            if !request.is_empty() {
                requests.push((peer, request));
            }
        }
        requests
    }
}

/// The identifiers a request carries for `asks`, one per block.
fn column_identifiers(asks: &[ColumnAsk]) -> Option<Vec<DataColumnsByRootIdentifier>> {
    asks.iter()
        .map(|ask| {
            let columns = ColumnIndices::try_from(ask.columns.clone()).ok()?;
            let block_root = ask.block_root;
            Some(DataColumnsByRootIdentifier {
                block_root,
                columns,
            })
        })
        .collect()
}

/// Send what `batch` planned: one `DataColumnsByRoot` request per peer for
/// every block it is asked about (see [`ColumnBatch::into_requests`]), each
/// recorded with its asks so its answer, or its failure, settles each block's
/// lookup on its own.
///
/// What planning recorded for a request that could not be sent is undone
/// ([`take_back_unsent_asks`]), and a peer sent none of its requests stands in
/// line where it did before.
pub(crate) async fn send_column_batch(server: &mut P2PServer, mut batch: ColumnBatch) {
    let beyond_custody = std::mem::take(&mut batch.beyond_custody);
    let mut turns_before = std::mem::take(&mut batch.turns_before);
    for (peer, asks) in batch.into_requests() {
        match send_column_request(server, peer, &asks).await {
            Some(request_id) => {
                turns_before.remove(&peer);
                server
                    .outbound_requests
                    .insert(request_id, PendingRequestKind::Columns(asks));
            }
            None => take_back_unsent_asks(server, peer, &asks, &beyond_custody),
        }
    }
    for (peer, turn_before) in turns_before {
        server.custody_ledger.give_back_turn(peer, turn_before);
    }
}

/// Send `peer` one `DataColumnsByRoot` request for `asks`. `None` when it did
/// not go out: the swarm adapter has stopped, or an ask names more columns
/// than an identifier holds.
async fn send_column_request(
    server: &P2PServer,
    peer: PeerId,
    asks: &[ColumnAsk],
) -> Option<ReqRespRequestId> {
    let blocks = asks.len();
    let Some(identifiers) = column_identifiers(asks) else {
        // An ask's columns are distinct, so this takes indices past
        // NUMBER_OF_COLUMNS, which nothing in this node asks for.
        error!(%peer, blocks, "Too many columns requested in one DataColumnsByRoot identifier");
        return None;
    };
    let count: usize = asks.iter().map(|ask| ask.columns.len()).sum();
    trace!(%peer, blocks, count, "Sending DataColumnsByRoot request for missing columns");
    let request_id = server
        .swarm_handle
        .send_request(
            peer,
            Request::DataColumnsByRoot(identifiers),
            ReqRespProtocol::DataColumnSidecarsByRoot,
        )
        .await;
    if request_id.is_none() {
        debug!(%peer, blocks, "Failed to send DataColumnsByRoot request (swarm adapter closed)");
    }
    request_id
}

/// Undo what planning `asks` recorded in their lookups, as they never reached
/// `peer`: their columns count as unasked again, and so does the lookup's one
/// ask beyond custody if it was among them (`beyond_custody`, see
/// [`ColumnBatch`]).
///
/// A lookup left with nothing on the wire ends here. Nothing would report back
/// to it, and no retry is due, since a lookup only plans while none is: it
/// would hold its root until it went stale. The next ask for the block starts
/// a new one.
fn take_back_unsent_asks(
    server: &mut P2PServer,
    peer: PeerId,
    asks: &[ColumnAsk],
    beyond_custody: &HashSet<(PeerId, u64)>,
) {
    for ask in asks {
        let Some(pending) = server
            .pending_column_requests
            .get_mut(&ask.block_root)
            .filter(|pending| pending.lookup == ask.lookup)
        else {
            continue;
        };
        for column in &ask.columns {
            if pending.asked.get(column) == Some(&peer) {
                pending.asked.remove(column);
            }
        }
        if beyond_custody.contains(&(peer, ask.lookup)) {
            pending.asked_beyond_custody = false;
        }
        if pending.asked.is_empty() {
            retire_column_lookup(server, ask.block_root, Retirement::NotSent);
        }
    }
}

/// Which peer [`queue_column_lookup`] asks for which column.
struct ColumnPlan {
    /// The lookup's id: the existing one's, or a fresh one's.
    lookup: u64,
    by_peer: HashMap<PeerId, Vec<u64>>,
    /// How many connected peers the lookup's history rules out.
    excluded: usize,
    /// The peer asked for columns outside its known custody, if one is.
    beyond_custody: Option<PeerId>,
}

/// Plan the requests for `columns` of `block_root`'s lookup (a new one when
/// there is none yet).
///
/// Each column goes to a peer known to custody it. Whatever no known
/// custodian covers goes to a peer whose custody is unknown, the same bet the
/// range path makes (see [`peers_of_unknown_custody`]), one peer taking as many
/// of those columns as it may be asked for, so they cost as few requests as
/// possible. One whose `Status` starts after the block comes behind the others:
/// it has said it has none of them.
///
/// A peer that already answered this lookup without a column is asked for it
/// again only while the block is at the tip (its slot is the wall clock's or
/// later), and then after every peer that has not: at the tip it may have
/// received the column since, as `hold_block_for_columns` explains. Past the
/// tip there is no gossip left to bring it, so asking again would only spend
/// the ladder; that peer is still asked for the columns it has not missed. A
/// lookup that has not read the block's slot yet counts as past the tip.
///
/// Only when no peer of unknown custody can take an uncovered column does it
/// go to a peer that has said what it keeps, and only once per lookup. Such a
/// peer may hold more than it custodies, and asking one at random each slot is
/// all this node did before custody was known; but walking every one of them,
/// a round each, is what a lookup for a column nobody holds used to cost.
fn plan_column_requests(server: &P2PServer, block_root: H256, columns: &[u64]) -> ColumnPlan {
    let no_peers = HashSet::new();
    let no_misses = HashSet::new();
    let pending = server.pending_column_requests.get(&block_root);
    let lookup = pending.map_or_else(next_column_lookup, |pending| pending.lookup);
    let failed = pending.map_or(&no_peers, |pending| &pending.failed_peers);
    let missed = pending.map_or(&no_misses, |pending| &pending.missed);
    let beyond_custody_spent = pending.is_some_and(|pending| pending.asked_beyond_custody);
    let wall_slot = server.wire.beacon().map(BeaconWire::wall_slot);
    let at_tip = pending
        .and_then(|pending| pending.slot)
        .zip(wall_slot)
        .is_some_and(|(slot, now)| slot >= now);

    let slot = pending
        .and_then(|pending| pending.slot)
        .or_else(|| server.store.stored_block_slot(&block_root).ok().flatten());
    let history = AskHistory {
        root: block_root,
        slot,
        exclude: failed,
        missed,
        retry_missed: at_tip,
    };
    let (mut by_peer, uncovered) = group_columns_by_custody_peer(server, columns, history);
    let excluded = failed
        .iter()
        .filter(|peer| server.connected_peers.contains_key(*peer))
        .count();
    let mut plan = ColumnPlan {
        lookup,
        by_peer: HashMap::new(),
        excluded,
        beyond_custody: None,
    };

    let may_ask = |peer: &PeerId, column: u64| at_tip || !missed.contains(&(*peer, column));
    let misses = |peer: &PeerId, columns: &[u64]| {
        columns
            .iter()
            .filter(|&&column| missed.contains(&(*peer, column)))
            .count()
    };
    let starts_later =
        |peer: &PeerId| slot.is_some_and(|slot| !server.custody_ledger.claims_to_serve(peer, slot));
    let unknown: Vec<PeerId> = peers_of_unknown_custody(server)
        .into_iter()
        .filter(|peer| !failed.contains(peer))
        .collect();
    let mut remaining = uncovered;
    let mut picked: HashSet<PeerId> = HashSet::new();
    while !remaining.is_empty() {
        let candidates: Vec<PeerId> = unknown
            .iter()
            .filter(|peer| !picked.contains(*peer))
            .filter(|peer| remaining.iter().any(|&column| may_ask(peer, column)))
            .copied()
            .collect();
        let rank = |peer: &PeerId| (starts_later(peer), misses(peer, &remaining));
        let Some(best) = candidates.iter().map(rank).min() else {
            break;
        };
        let best_placed: Vec<PeerId> = candidates
            .into_iter()
            .filter(|peer| rank(peer) == best)
            .collect();
        let Some(&peer) = best_placed.choose(&mut rand::thread_rng()) else {
            break;
        };
        let (asked, left): (Vec<u64>, Vec<u64>) = remaining
            .iter()
            .partition(|&&column| may_ask(&peer, column));
        debug!(
            %block_root,
            %peer,
            count = asked.len(),
            "No connected peer is known to custody these columns; asking one whose custody is unknown"
        );
        picked.insert(peer);
        by_peer.entry(peer).or_default().extend(asked);
        remaining = left;
    }

    if !remaining.is_empty() && !beyond_custody_spent {
        let known: Vec<PeerId> = server
            .connected_peers
            .keys()
            .filter(|peer| server.peer_custody.contains_key(*peer) && !failed.contains(*peer))
            .filter(|peer| may_ask_for_columns(server, peer))
            .filter(|peer| {
                remaining
                    .iter()
                    .any(|&column| !missed.contains(&(**peer, column)))
            })
            .copied()
            .collect();
        if let Some(&peer) = known.choose(&mut rand::thread_rng()) {
            let (asked, left): (Vec<u64>, Vec<u64>) = remaining
                .iter()
                .partition(|&&column| !missed.contains(&(peer, column)));
            debug!(
                %block_root,
                %peer,
                count = asked.len(),
                "No peer of unknown custody can take these columns; asking one beyond its custody, once"
            );
            plan.beyond_custody = Some(peer);
            by_peer.entry(peer).or_default().extend(asked);
            remaining = left;
        }
    }

    if !remaining.is_empty() {
        debug!(
            %block_root,
            count = remaining.len(),
            "No connected peer is known to custody these columns, and none is left to ask"
        );
    }
    plan.by_peer = by_peer;
    plan
}

async fn request_next_range_batch(server: &mut P2PServer) -> bool {
    let Some((peer, batch)) = server
        .range_sync_state
        .as_ref()
        .and_then(|state| state.next_batch(&server.contradictions))
    else {
        return true;
    };

    let request = BlocksByRangeRequest::new(batch.start, batch.end - batch.start);
    let count = request.count;

    trace!(
        %peer,
        start_slot = batch.start,
        count,
        total_end_slot = server
            .range_sync_state
            .as_ref()
            .map_or(batch.end, |state| state.current_range.end)
            .saturating_sub(1),
        "Sending BlocksByRange request (single batch)"
    );

    let Some(request_id) = server
        .swarm_handle
        .send_request(
            peer,
            Request::BlocksByRange(request),
            ReqRespProtocol::LeanBlocksByRange,
        )
        .await
    else {
        debug!(
            %peer,
            start_slot = batch.start,
            count,
            "Failed to send BlocksByRange request"
        );
        fail_range_request(server, &peer, batch.end.saturating_sub(1));
        return false;
    };

    if let Some(state) = &mut server.range_sync_state {
        state.batch_sent(peer, batch.end.saturating_sub(1), Instant::now());
    }

    let session = server.range_sync_state.as_ref().map(|state| state.id);
    server.outbound_requests.insert(
        request_id,
        PendingRequestKind::Range {
            start_slot: batch.start,
            end_slot: batch.end - 1,
            session,
        },
    );

    true
}

/// The beacon counterpart of [`request_next_range_batch`].
///
/// Same [`RangeSyncState::next_batch`] planning, but sent through
/// [`send_beacon_blocks_by_range`] rather than a raw `swarm_handle.send_request`:
/// that is what makes the beacon protocol id apply instead of lean's, and what
/// makes [`MAX_REQUEST_BLOCKS_DENEB`] the real per-request ceiling rather than
/// the larger `MAX_REQUEST_BLOCKS` that `next_batch` plans a batch against.
/// `send_beacon_blocks_by_range` already records the `outbound_requests`
/// entry with whatever it actually sent (clamped or not) and the session it
/// was sent for, so [`RangeSyncState::complete_batch`] still advances by the
/// true request span on the next response even when this batch was clamped
/// smaller than `next_batch` planned.
///
/// A batch that needs columns is held back, blocks included, until every one
/// of this node's custody columns has a known custodian among the connected
/// peers, or until [`RANGE_BATCH_CUSTODY_WAIT`] runs out. Lighthouse's range
/// sync holds its batches back the same way, and for the same reason: blocks
/// and columns go out together, and a column request sent before custody is
/// known asks peers that do not keep the columns. Holding returns `true`, since
/// nothing failed. A batch is also held while the chain actor is behind on the
/// ones before it (see [`range_import_is_behind`]).
///
/// A held batch is re-checked when a peer's metadata arrives (see
/// [`resume_held_range_batch`]), on every call that would have sent
/// it anyway, and at the deadline or the next import poll.
pub(super) async fn request_next_beacon_range_batch(
    server: &mut P2PServer,
    ctx: &Context<P2PServer>,
) -> bool {
    let Some((peer, batch)) = server
        .range_sync_state
        .as_ref()
        .and_then(|state| state.next_batch(&server.contradictions))
    else {
        return true;
    };

    // Before custody, whose deadline is for a batch that could go otherwise.
    let held_for_import = range_import_is_behind(server);
    if let Some(state) = &mut server.range_sync_state {
        if held_for_import {
            if state.wait_for_import(Instant::now()) {
                trace!(
                    start_slot = batch.start,
                    "Holding a range batch until earlier ones import"
                );
                send_after(
                    RANGE_BATCH_IMPORT_POLL,
                    ctx.clone(),
                    p2p_protocol::RetryBeaconRangeBatch,
                );
            }
            return true;
        }
        state.end_import_wait(Instant::now());
    }

    let uncovered = if range_batch_needs_columns(server, &batch) {
        custody_columns_without_known_custodian(server)
    } else {
        Vec::new()
    };
    let Some(state) = &mut server.range_sync_state else {
        return true;
    };
    let now = Instant::now();
    if !uncovered.is_empty() {
        match state.wait_for_custody(now) {
            CustodyWait::Started => {
                debug!(
                    start_slot = batch.start,
                    uncovered = uncovered.len(),
                    "Holding a range batch until its custody columns have known custodians"
                );
                send_after(
                    RANGE_BATCH_CUSTODY_WAIT,
                    ctx.clone(),
                    p2p_protocol::RetryBeaconRangeBatch,
                );
                return true;
            }
            CustodyWait::Waiting => return true,
            CustodyWait::Expired => {}
        }
    }
    if let Some(waited) = state.end_custody_wait(now) {
        // `info!` rather than `debug!`: this is the whole of a follower's
        // catch-up start being delayed, it happens about once per restart, and
        // production runs at `INFO`.
        info!(
            start_slot = batch.start,
            waited_ms = waited.as_millis() as u64,
            uncovered = uncovered.len(),
            "Sending a range batch held back for custody"
        );
    }

    let planned = batch.end - batch.start;
    // `planned`, not `count`: `next_batch` plans against `MAX_REQUEST_BLOCKS`
    // and the send clamps to `MAX_REQUEST_BLOCKS_DENEB`, so the number that
    // goes on the wire is the one `send_beacon_blocks_by_range` traces.
    trace!(
        %peer,
        start_slot = batch.start,
        planned,
        "Planning a BeaconBlocksByRange request (single batch)"
    );

    let session = Some(state.id);
    let sent = planned.min(MAX_REQUEST_BLOCKS_DENEB);
    let through = batch.start.saturating_add(sent.saturating_sub(1));
    let asked_before = state.answered_empty_through(through);
    if send_beacon_blocks_by_range(server, peer, batch.start, planned, session)
        .await
        .is_none()
    {
        debug!(
            %peer,
            start_slot = batch.start,
            planned,
            "Failed to send BeaconBlocksByRange request"
        );
        fail_range_request(server, &peer, batch.end.saturating_sub(1));
        return false;
    }

    // Pull the columns for the same span alongside the blocks, so they are
    // already stored when each block reaches the availability gate rather than
    // chased one root at a time after it has been held. Not gated on success:
    // a batch whose custody wait expired still syncs its blocks, and the
    // by-root path remains behind every one that turns out to be missing.
    //
    // Once for a span: one that came back empty is asked of the other peers in
    // turn, and its columns do not depend on who is asked for the blocks.
    if !asked_before {
        request_beacon_data_columns_by_range(server, batch.start, planned).await;
    }

    if let Some(state) = &mut server.range_sync_state {
        state.batch_sent(peer, through, Instant::now());
    }

    true
}

/// Whether the chain actor still has [`MAX_RANGE_BATCHES_AWAITING_IMPORT`]
/// batches to import, so that the next one has to wait.
///
/// Asked of each batch's last block, not of how far the head trails: the head
/// says nothing about blocks on a branch it has not switched to, and slots
/// overstate a span of missed ones. A batch that never imports does not hold
/// range sync for good: `P2PServer::expire_range_watermark` forgets it once the
/// head has not moved for a stall window, and a head past everything handed over
/// leaves nothing to wait for.
fn range_import_is_behind(server: &mut P2PServer) -> bool {
    if server.head_slot() >= server.range_fetched_through {
        server.batches_awaiting_import.clear();
    }
    // Newest first: each builds on the one before, so the newest imported one
    // answers for all below it, whose states may be pruned already.
    if let Some(imported) = server
        .batches_awaiting_import
        .iter()
        .rposition(|root| peer_heads::holds_block(&server.store, root))
    {
        server.batches_awaiting_import.drain(..=imported);
    }
    server.batches_awaiting_import.len() >= MAX_RANGE_BATCHES_AWAITING_IMPORT
}

/// Re-check a range batch held back for custody or import, and send it if it
/// may go now.
/// Nothing happens unless a batch is held.
///
/// Called at the batch's deadline or import poll, and after every peer metadata answer, which
/// is where a peer's custody usually becomes known. The other place it is
/// learned, a peer's ENR `cgc`, is read on connection, and the `Status`
/// exchange that follows a connection re-checks the batch through
/// [`handle_status_response`] already.
///
/// Only a *held* batch: a range session also sits idle after a failed batch,
/// until the next `Status` answer restarts it, and restarting it from here
/// would change that behavior on every metadata answer.
pub(crate) async fn resume_held_range_batch(server: &mut P2PServer, ctx: &Context<P2PServer>) {
    let held = server
        .range_sync_state
        .as_ref()
        .is_some_and(RangeSyncState::is_held_back);
    if held {
        request_next_beacon_range_batch(server, ctx).await;
    }
}

/// Whether a range batch over `batch` asks for data columns at all.
fn range_batch_needs_columns(server: &P2PServer, batch: &std::ops::Range<u64>) -> bool {
    server
        .wire
        .beacon()
        .is_some_and(|wire| range_needs_columns(&wire.config, &wire.custody_columns, batch))
}

/// Whether blocks over `batch` can carry columns this node custodies: its last
/// slot is at or after fulu, and the custody set is not empty. Lighthouse's
/// range sync skips its custody-peer check before PeerDAS for the same reason:
/// a batch with no columns to fetch has no custodian to wait for.
///
/// Gloas answers yes as fulu does, though its columns have a different shape
/// and decode as gloas sidecars by the chunk's context bytes. A batch ending in
/// gloas can begin in fulu, whose blocks need their columns; a batch lying
/// entirely in gloas still needs them too, since a later change makes the chain
/// actor gate a block's payload envelope on its columns.
fn range_needs_columns(
    config: &Config,
    custody_columns: &[u64],
    batch: &std::ops::Range<u64>,
) -> bool {
    let last_slot = batch.end.saturating_sub(1);
    let has_columns = match fork_at_slot(config, last_slot) {
        ForkName::Phase0
        | ForkName::Altair
        | ForkName::Bellatrix
        | ForkName::Capella
        | ForkName::Deneb
        | ForkName::Electra => false,
        ForkName::Fulu | ForkName::Gloas | ForkName::Heze => true,
        ForkName::Lean => {
            unreachable!("fork_at_slot never returns Lean: it is absent from ForkName::ALL")
        }
    };
    !custody_columns.is_empty() && has_columns
}

/// This node's custody columns that no connected peer is known to custody.
fn custody_columns_without_known_custodian(server: &P2PServer) -> Vec<u64> {
    let Some(wire) = server.wire.beacon() else {
        return Vec::new();
    };
    columns_without_known_custodian(server, &wire.custody_columns)
}

/// The columns among `columns` that no connected peer is known to custody.
///
/// Counted through [`columns_custodied_by`], the same answer
/// [`request_beacon_data_columns_by_range`] aims its requests with, so a batch
/// is released exactly when that request would find a custodian for every
/// column.
fn columns_without_known_custodian(server: &P2PServer, columns: &[u64]) -> Vec<u64> {
    columns
        .iter()
        .copied()
        .filter(|&column| columns_custodied_by(server, column).is_empty())
        .collect()
}

/// Act on a failed untracked request to `peer` over `protocol`, where
/// `unsupported` says the peer refused the protocol outright. Only a `Status`
/// request is acted on. Returns whether to retry it on `status/1`, which
/// leaves it out; any other failure of a `Status` request ends it.
fn on_status_failure(
    server: &mut P2PServer,
    peer: PeerId,
    protocol: ReqRespProtocol,
    unsupported: bool,
) -> bool {
    let refused = unsupported && server.connected_peers.contains_key(&peer);
    if protocol == ReqRespProtocol::BeaconStatusV2 && refused {
        server.peer_heads.note_without_status_v2(peer);
        return true;
    }
    if protocol == ReqRespProtocol::BeaconStatusV1 && refused {
        // `status/1` is only asked of a peer that refused `status/2`: it
        // speaks neither, and refreshing it is pointless.
        server.peer_heads.mute(peer);
    }
    if is_status_protocol(protocol) {
        // A handshake that failed is over: the refresh takes its place. A
        // failed refresh changes nothing here.
        server.peer_heads.end_status_request(&peer);
    }
    false
}

/// Count a failed range request, whose last slot is `end_slot`, against
/// `peer` (a cooldown, and suspicion once they add up; see
/// [`peer_heads::note_range_failure`]), and take it out of the range session,
/// which ends with no peer left.
fn fail_range_request(server: &mut P2PServer, peer: &PeerId, end_slot: u64) {
    peer_heads::note_range_failure(server, peer, end_slot);
    let should_clear = if let Some(state) = &mut server.range_sync_state {
        state.fail_peer(peer);
        state.peer_set.is_empty()
    } else {
        false
    };

    // With no peer left the session ends the one way every other path ends
    // it, its requests with it. None should be out, one batch being in
    // flight at a time, but one left would complete a later session's batch.
    if should_clear {
        server.end_range_session();
    }
}

/// Whether `session`, recorded by a range request when it was sent, is not the
/// one running now. Ending a session drops its requests, so what still comes
/// back for one must not count for the session that followed it.
fn session_has_ended(server: &P2PServer, session: Option<u64>) -> bool {
    session.is_some() && server.range_sync_state.as_ref().map(|state| state.id) != session
}

/// [`fail_range_request`] for a request that recorded the session it was sent
/// for. One sent outside any session ([`request_beacon_blocks_by_range`]) was
/// no session's batch, so its failure takes no peer out of whatever session
/// runs now, and counts against the peer nowhere: range sync never chose it
/// for that request. Nor does the failure of a request whose session has ended
/// ([`session_has_ended`]): it would end the running session's own batch. One
/// whose peer has left the session ends the batch alone, as its answer would
/// ([`drop_departed_peers_batch`]). Returns whether it was that one, for the
/// caller to have the batch asked for again.
fn fail_recorded_range_request(
    server: &mut P2PServer,
    peer: &PeerId,
    end_slot: u64,
    session: Option<u64>,
) -> bool {
    if session.is_none() {
        debug!(%peer, end_slot, "A BeaconBlocksByRange request sent outside a range session failed");
        return false;
    }
    if session_has_ended(server, session) {
        debug!(%peer, end_slot, "A range request from a session that has ended failed");
        return false;
    }
    if drop_departed_peers_batch(server, peer, end_slot) {
        return true;
    }
    fail_range_request(server, peer, end_slot);
    false
}

/// [`fail_recorded_range_request`] for a request that ended with no answer to
/// take, on either chain. The batch of a peer that had left the session is
/// asked of another at once, as when that peer answers late: it is nobody's
/// failure, and nothing else would go on with the session before the next
/// `Status`.
async fn end_failed_range_request(
    server: &mut P2PServer,
    peer: &PeerId,
    end_slot: u64,
    session: Option<u64>,
    ctx: &Context<P2PServer>,
) {
    if !fail_recorded_range_request(server, peer, end_slot, session) {
        return;
    }
    if server.wire.is_beacon() {
        request_next_beacon_range_batch(server, ctx).await;
    } else {
        request_next_range_batch(server).await;
    }
}

/// Retire one failed attempt at fetching `root`: `request_id`, sent to
/// `peer`, ended without the block.
///
/// Every path that ends an attempt must come through here: a root left in
/// `pending_root_requests` is deduplicated out of every later fetch, so a
/// silent exit loses that block for the life of the process.
async fn handle_fetch_failure(
    server: &mut P2PServer,
    root: H256,
    request_id: ReqRespRequestId,
    peer: PeerId,
    ctx: &Context<P2PServer>,
) {
    let Some(backoff) = retire_failed_root_request(server, root, request_id, peer) else {
        return;
    };
    let retry = p2p_protocol::RetryBlockFetch {
        root,
        after: request_id,
    };
    send_after(backoff, ctx.clone(), retry);
}

/// The bookkeeping of [`handle_fetch_failure`]: charge `peer` with the
/// attempt and say how long to wait before the next one, or `None` when no
/// retry is due, because the fetch is over or gave up just now.
///
/// Only a failure of the request the fetch waits on counts
/// ([`by_root_answer_is_current`]). A root nobody waits on means a late or
/// duplicate failure, which must not resurrect a root that already
/// succeeded. A fetch asked again by a later request (another call of the
/// exported [`request_beacon_block_by_root`]) waits on that one, so the
/// earlier request's late failure must not spend the fetch's attempts,
/// schedule a retry that puts another request on the wire over the later
/// one, or give the fetch up while the later request may still bring the
/// block.
fn retire_failed_root_request(
    server: &mut P2PServer,
    root: H256,
    request_id: ReqRespRequestId,
    peer: PeerId,
) -> Option<Duration> {
    if !by_root_answer_is_current(server, root, request_id) {
        debug!(%root, %peer, ?request_id, "A by-root request its fetch no longer waits on failed; ignoring it");
        return None;
    }
    let pending = server.pending_root_requests.get_mut(&root)?;

    let attempts = pending.attempts;
    let Some(backoff) = retire_root_attempt(pending, peer) else {
        error!(%root, %peer, attempts,
               "Block fetch failed after max retries, giving up");
        server.pending_root_requests.remove(&root);
        return None;
    };

    debug!(%root, %peer, attempts, ?backoff, "Block fetch failed, scheduling retry");
    Some(backoff)
}

/// Ask for `root` again once the wait scheduled after `after` (the request
/// whose failure, or turned-away answer, scheduled this retry) is over.
///
/// Only while the fetch still waits on `after`: a fetch that completed during
/// the wait has no entry, and one asked again by a later request meanwhile
/// waits on that request, which this retry must neither put another request
/// on the wire over (its answer would then be dropped as stale) nor give up
/// on. The later request's own failure schedules the next retry.
pub(crate) async fn retry_block_fetch(server: &mut P2PServer, root: H256, after: ReqRespRequestId) {
    if !by_root_answer_is_current(server, root, after) {
        trace!(%root, "Block fetch completed or asked again during backoff, skipping retry");
        return;
    }

    trace!(%root, "Retrying block fetch after backoff");

    if !fetch_block_from_peer(server, root).await {
        error!(%root, "Failed to retry block fetch, giving up");
        server.pending_root_requests.remove(&root);
    }
}

/// Charge `peer` with a failed attempt and say how long to wait before the
/// next one: `None` once the ladder is exhausted. The step shared by the block
/// and envelope by-root lookups, whose bookkeeping is the same
/// [`PendingRequest`].
pub(super) fn retire_root_attempt(pending: &mut PendingRequest, peer: PeerId) -> Option<Duration> {
    pending.failed_peers.insert(peer);
    spend_root_attempt(pending)
}

/// Spend one of a fetch's attempts without charging any peer with it, and say
/// how long to wait before the next one: `None` once the ladder is exhausted.
/// A charged attempt ends a run of answers turned away for want of a check
/// permit, so that count starts over.
fn spend_root_attempt(pending: &mut PendingRequest) -> Option<Duration> {
    pending.busy_retries = 0;
    if pending.attempts >= MAX_FETCH_RETRIES {
        return None;
    }

    let backoff_ms = INITIAL_BACKOFF_MS * BACKOFF_MULTIPLIER.pow(pending.attempts - 1);
    pending.attempts += 1;
    Some(Duration::from_millis(backoff_ms))
}

/// One request of a column lookup: which lookup sent it, to whom, and for
/// which columns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ColumnRequest {
    pub(crate) block_root: H256,
    /// The lookup that sent it (see [`PendingColumnRequest::lookup`]).
    pub(crate) lookup: u64,
    pub(crate) peer: PeerId,
    /// The columns it asked for.
    pub(crate) columns: Vec<u64>,
}

/// How one request of a column lookup ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ColumnReport {
    pub(crate) request: ColumnRequest,
    pub(crate) reply: ColumnReply,
    /// The stay the answer came in, `None` when none came or it came over a
    /// connection the peer no longer held. Its sidecars may be checked long
    /// after: by then one of the peer's transports may have closed, which
    /// leaves the credit its, or the peer may have left and come back, and
    /// what this answer delivered is no credit to the peer that came back.
    pub(crate) stay: Option<Stay>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum ColumnReply {
    /// No answer: the request failed on the wire, timed out, or was refused
    /// with an error response. An answer the request does not allow counts as
    /// none.
    Failed,
    /// An answer, with each sidecar it carried for the request and what the
    /// chain checks made of it. Empty when it carried none.
    Answered(Vec<(u64, ColumnVerdict)>),
}

impl ColumnReport {
    /// The requested columns whose sidecars passed the checks, or were already
    /// stored.
    fn delivered(&self) -> Vec<u64> {
        let ColumnReply::Answered(verdicts) = &self.reply else {
            return Vec::new();
        };
        verdicts
            .iter()
            .filter(|(column, verdict)| verdict.is_here() && self.request.columns.contains(column))
            .map(|(column, _)| *column)
            .collect()
    }

    /// Whether the peer is not asked again in this lookup: its request failed,
    /// or it sent a sidecar the checks refused.
    ///
    /// An answer without a column is not held against the peer, whether it
    /// was asked as a known custodian or on the chance that it held the
    /// column. The specification lets a peer answer with what it has, and at
    /// the tip a peer often has not received the column yet, which is why the
    /// chain actor waits a slot before asking for a block still at the tip
    /// (see `hold_block_for_columns`). Such a peer is recorded in `missed`
    /// instead (see `plan_column_requests` for when it is asked again).
    fn peer_at_fault(&self) -> bool {
        matches!(self.reply, ColumnReply::Failed) || self.sent_invalid()
    }

    /// Whether the answer carried a sidecar the checks refused.
    fn sent_invalid(&self) -> bool {
        let ColumnReply::Answered(verdicts) = &self.reply else {
            return false;
        };
        verdicts.iter().any(|(_, verdict)| verdict.is_rejected())
    }
}

/// What one request reporting back means for its lookup.
#[derive(Debug, PartialEq, Eq)]
enum ColumnAttemptOutcome {
    /// Every column the lookup wanted has arrived. The lookup is retired.
    Complete,
    /// Nothing to ask for now: every column still missing is on the wire with
    /// another request (`asked` columns are), or a retry already due will ask
    /// for it.
    Waiting { asked: usize },
    /// Ask for whatever no open request covers after `backoff`: zero, and no
    /// attempt spent, when the request delivered everything it asked for.
    Retry { attempts: u32, backoff: Duration },
    /// The ladder is exhausted. The lookup is retired.
    GiveUp { attempts: u32 },
}

/// Settle one request of `pending` and say what follows.
///
/// Split out from [`report_column_request`] so the arithmetic can be tested
/// without a server: everything the decision depends on is in `pending` and
/// the report.
///
/// A lookup is split across the peers that custody its columns, so each
/// request settles its own columns only: what it delivered leaves the lookup,
/// and what it left out is asked again at once (after the backoff), without
/// waiting for the lookup's other requests, which may be waiting out a request
/// timeout. A lookup used to be retired on its first non-empty answer, which
/// left every column asked of another peer to wait for the chain actor's next
/// per-slot re-ask: on a devnet, about one gloas envelope in twenty waited
/// ~11.7 s for its columns.
///
/// Only a request that left out a column it was asked for spends an attempt
/// and doubles the backoff. A request that delivered its whole share spent
/// nothing: what is left is another request's, or a column merged into the
/// lookup after it was sent, which is asked for at once. However many of a
/// lookup's requests come back short, one retry is due at a time, and it asks
/// for all of their leftovers.
///
/// A short request whose leftover rides on a retry already due spends nothing
/// either, even when that retry is the zero-backoff one a whole share
/// scheduled: one leftover can then be asked again without backing off. That
/// is bounded: it takes a whole share to schedule such a retry, a whole share
/// takes columns off the lookup, and the next request to come back short
/// after the retry has fired spends an attempt as usual.
fn settle_column_report(
    pending: &mut PendingColumnRequest,
    report: &ColumnReport,
) -> ColumnAttemptOutcome {
    let request = &report.request;
    let delivered = report.delivered();
    pending.columns.retain(|column| !delivered.contains(column));

    // A request of a lookup this one replaced: its columns are here all the
    // same, but it is not one of this lookup's requests, so it closes none of
    // them and spends nothing. A peer that sent an invalid sidecar for this
    // root is still not one to ask for it again; a failure, though, may be
    // what got the old lookup replaced, and says little about the peer now.
    if request.lookup != pending.lookup {
        if report.sent_invalid() {
            pending.failed_peers.insert(request.peer);
        }
        return if pending.columns.is_empty() {
            ColumnAttemptOutcome::Complete
        } else {
            ColumnAttemptOutcome::Waiting {
                asked: pending.asked.len(),
            }
        };
    }

    for column in &request.columns {
        if pending.asked.get(column) == Some(&request.peer) {
            pending.asked.remove(column);
        }
    }
    if pending.columns.is_empty() {
        return ColumnAttemptOutcome::Complete;
    }

    let left_out: Vec<u64> = request
        .columns
        .iter()
        .copied()
        .filter(|column| !delivered.contains(column))
        .collect();
    for &column in &left_out {
        pending.missed.insert((request.peer, column));
    }
    if report.peer_at_fault() {
        pending.failed_peers.insert(request.peer);
    }

    if pending.retry_due || pending.unasked().is_empty() {
        return ColumnAttemptOutcome::Waiting {
            asked: pending.asked.len(),
        };
    }

    let missed = left_out
        .iter()
        .any(|column| pending.columns.contains(column));
    if !missed {
        pending.retry_due = true;
        return ColumnAttemptOutcome::Retry {
            attempts: pending.attempts,
            backoff: Duration::ZERO,
        };
    }
    if pending.attempts >= MAX_FETCH_RETRIES {
        return ColumnAttemptOutcome::GiveUp {
            attempts: pending.attempts,
        };
    }

    let backoff_ms = INITIAL_BACKOFF_MS * BACKOFF_MULTIPLIER.pow(pending.attempts - 1);
    let attempts = pending.attempts;
    pending.attempts += 1;
    pending.retry_due = true;
    ColumnAttemptOutcome::Retry {
        attempts,
        backoff: Duration::from_millis(backoff_ms),
    }
}

/// Credit a peer with the columns it delivered. Only the ones that passed the
/// checks and were new here: a column already stored shows nothing about who
/// else has it.
fn note_fresh_columns(server: &mut P2PServer, report: &ColumnReport) {
    let request = &report.request;
    let ColumnReply::Answered(verdicts) = &report.reply else {
        return;
    };
    let stays = report
        .stay
        .is_some_and(|stay| server.lifecycles.is_in_stay(&request.peer, stay));
    if !stays {
        return;
    }
    for (column, verdict) in verdicts {
        if *verdict == ColumnVerdict::Delivered && request.columns.contains(column) {
            server.custody_ledger.note_delivery(request.peer, *column);
        }
    }
}

/// Settle `report` against its lookup, retiring the lookup when it is complete
/// or its ladder has run out. `None` when no lookup is waiting on this root:
/// it completed, gave up, or ran out of peers to ask before this request
/// reported back.
///
/// Every request of a lookup must report through here exactly once, or its
/// columns stay on the wire for good and are never asked again until the
/// lookup goes stale (see `STALE_COLUMN_LOOKUP`).
fn report_column_request(
    server: &mut P2PServer,
    report: &ColumnReport,
) -> Option<ColumnAttemptOutcome> {
    let block_root = report.request.block_root;
    note_fresh_columns(server, report);
    if let ColumnReply::Answered(verdicts) = &report.reply {
        hold_bad_columns_against(server, report.request.peer, verdicts);
    }
    let pending = server.pending_column_requests.get_mut(&block_root)?;
    let outcome = settle_column_report(pending, report);
    match outcome {
        ColumnAttemptOutcome::Complete => {
            retire_column_lookup(server, block_root, Retirement::Complete);
        }
        ColumnAttemptOutcome::GiveUp { attempts } => {
            // A ladder spent only on columns no connected peer is known to
            // keep has found nobody holding them, which is not a fault of
            // this node's or of any peer's.
            let uncovered_only =
                server
                    .pending_column_requests
                    .get(&block_root)
                    .is_some_and(|pending| {
                        pending
                            .columns
                            .iter()
                            .all(|&column| columns_custodied_by(server, column).is_empty())
                    });
            let why = if uncovered_only {
                Retirement::NobodyToAsk
            } else {
                let peer = report.request.peer;
                Retirement::GaveUp { attempts, peer }
            };
            retire_column_lookup(server, block_root, why);
        }
        ColumnAttemptOutcome::Waiting { .. } | ColumnAttemptOutcome::Retry { .. } => {}
    }
    Some(outcome)
}

/// Settle one request of a column lookup and schedule what follows, once its
/// answer's sidecars have been through the checks.
pub(crate) fn settle_column_request(
    server: &mut P2PServer,
    report: ColumnReport,
    ctx: &Context<P2PServer>,
) {
    if let Some(outcome) = report_column_request(server, &report) {
        follow_column_attempts(vec![(report.request, outcome)], ctx);
    }
}

/// A `DataColumnsByRoot` request as sent: the peer, and what it was asked for
/// each block the request named.
pub(crate) struct SentColumnRequest {
    pub(crate) peer: PeerId,
    pub(crate) asks: Vec<ColumnAsk>,
}

impl SentColumnRequest {
    /// Each block's share of the request, as a request of its own.
    fn into_requests(self) -> impl Iterator<Item = ColumnRequest> {
        let peer = self.peer;
        self.asks.into_iter().map(move |ask| ColumnRequest {
            block_root: ask.block_root,
            lookup: ask.lookup,
            peer,
            columns: ask.columns,
        })
    }
}

/// A column request that got no answer: failed on the wire, timed out, or was
/// refused with an error response.
fn handle_column_fetch_failure(
    server: &mut P2PServer,
    asked: SentColumnRequest,
    ctx: &Context<P2PServer>,
) {
    let settled = fail_column_request(server, asked);
    follow_column_attempts(settled, ctx);
}

/// Settle every block `asked` named as a failed request of its own would have
/// been: the peer is written off for each of their lookups. Returns what
/// follows for each block whose lookup was still waiting.
fn fail_column_request(
    server: &mut P2PServer,
    asked: SentColumnRequest,
) -> Vec<(ColumnRequest, ColumnAttemptOutcome)> {
    let mut settled = Vec::new();
    for request in asked.into_requests() {
        let report = ColumnReport {
            request,
            reply: ColumnReply::Failed,
            stay: None,
        };
        if let Some(outcome) = report_column_request(server, &report) {
            settled.push((report.request, outcome));
        }
    }
    settled
}

/// Schedule what [`report_column_request`] decided for requests settled
/// together.
fn follow_column_attempts(
    settled: Vec<(ColumnRequest, ColumnAttemptOutcome)>,
    ctx: &Context<P2PServer>,
) {
    for (backoff, lookups) in column_retries_due(settled) {
        let retry = p2p_protocol::RetryDataColumnFetch { lookups };
        send_after(backoff, ctx.clone(), retry);
    }
}

/// The retries requests settled together ask for: each backoff once, with
/// every `(block_root, lookup)` due after it. A retired lookup has none:
/// [`retire_column_lookup`] already said why.
///
/// Retries due after the same backoff are sent as one message, so the
/// lookups that one request carried, and that failed with it, are asked for
/// again together ([`retry_column_lookups`]) rather than one request each.
fn column_retries_due(
    settled: Vec<(ColumnRequest, ColumnAttemptOutcome)>,
) -> Vec<(Duration, Vec<(H256, u64)>)> {
    let mut retries: Vec<(Duration, Vec<(H256, u64)>)> = Vec::new();
    for (request, outcome) in settled {
        let block_root = request.block_root;
        let peer = request.peer;
        match outcome {
            ColumnAttemptOutcome::Waiting { asked } => {
                trace!(
                    %block_root,
                    %peer,
                    asked,
                    "A data column request reported back; the rest of the lookup is still on the wire"
                );
            }
            ColumnAttemptOutcome::Retry { attempts, backoff } => {
                debug!(%block_root, %peer, attempts, ?backoff, "Data column lookup still missing columns, scheduling retry");
                let lookup = (block_root, request.lookup);
                match retries.iter_mut().find(|(due, _)| *due == backoff) {
                    Some((_, lookups)) => lookups.push(lookup),
                    None => retries.push((backoff, vec![lookup])),
                }
            }
            ColumnAttemptOutcome::Complete | ColumnAttemptOutcome::GiveUp { .. } => {}
        }
    }
    retries
}

/// Why a column lookup ended.
#[derive(Debug, PartialEq, Eq)]
enum Retirement {
    /// Every column it wanted has arrived.
    Complete,
    /// The ladder ran out, ending on a request to `peer`.
    GaveUp { attempts: u32, peer: PeerId },
    /// Nobody connected was found holding what is still missing: nothing is
    /// on the wire and no peer is left to ask (none is known to custody it,
    /// or every one asked past the tip answered without it), or the ladder
    /// ran out on columns no connected peer is known to custody.
    NobodyToAsk,
    /// Nothing is on the wire, and every connected peer has been written off
    /// in this lookup (a failed request or a refused sidecar), so whether one
    /// of them holds what is missing was never learned.
    PeersExhausted,
    /// Nothing is on the wire, and nothing is connected at all.
    NoPeers,
    /// Nothing is on the wire, because none of its requests could be sent.
    NotSent,
}

/// Retire `block_root`'s lookup, saying why. The one place a lookup ends;
/// `queue_missing_columns` also drops a stale one to start its replacement.
///
/// A lookup that ends short of its columns is not lost for good: the chain
/// actor asks again on every slot tick for every block or envelope still
/// held, and that ask starts a new lookup against whatever peers this node
/// has by then. Columns nobody could be asked for do not wait for it if a peer
/// that keeps them turns up first ([`crate::ask_new_custodian`]).
fn retire_column_lookup(server: &mut P2PServer, block_root: H256, why: Retirement) {
    let Some(pending) = server.pending_column_requests.remove(&block_root) else {
        return;
    };
    let since = pending.unasked_since.unwrap_or_else(Instant::now);
    match why {
        Retirement::Complete => {
            trace!(%block_root, "Every column of this data column lookup has arrived");
        }
        Retirement::GaveUp { attempts, peer } => {
            error!(%block_root, %peer, attempts,
                   "Data column fetch failed after max retries, giving up");
            metrics::inc_data_column_fetch_failure("max_retries");
        }
        // Not an error, unlike running out of retries: the columns are not
        // anywhere this node can reach yet, and the next re-ask may find a
        // peer that connected since.
        Retirement::NobodyToAsk => {
            let missing = pending.columns;
            debug!(
                %block_root,
                ?missing,
                "No connected peer is left to ask for these columns; leaving them to the next re-ask"
            );
            metrics::inc_data_column_fetch_failure("no_custodian");
            crate::remember_unasked_columns(server, block_root, missing, since);
        }
        // The old lookup cleared its written-off peers and asked them all
        // again; the next re-ask's fresh lookup does that now, a slot later.
        Retirement::PeersExhausted => {
            let missing = pending.columns;
            debug!(
                %block_root,
                ?missing,
                "Every connected peer failed this lookup; leaving its columns to the next re-ask"
            );
            metrics::inc_data_column_fetch_failure("peers_exhausted");
            crate::remember_unasked_columns(server, block_root, missing, since);
        }
        // Counted as `no_peers` where the send found nobody connected.
        Retirement::NoPeers => {
            debug!(%block_root, "No connected peers to ask for this lookup's columns");
            crate::remember_unasked_columns(server, block_root, pending.columns, since);
        }
        // Not counted: no peer failed it, and the send said what did.
        Retirement::NotSent => {
            debug!(%block_root, "No request of this data column lookup could be sent; leaving its columns to the next re-ask");
        }
    }
}

/// The retry a column lookup scheduled for what its requests left out.
#[cfg(test)]
pub(crate) async fn retry_column_lookup(server: &mut P2PServer, block_root: H256, lookup: u64) {
    retry_column_lookups(server, vec![(block_root, lookup)]).await;
}

/// The retries column lookups scheduled for the same moment, each
/// `(block_root, lookup)`, asked for together in one [`ColumnBatch`]: the
/// lookups one failed request carried back off together, so their retries
/// go to each peer in one request too.
pub(crate) async fn retry_column_lookups(server: &mut P2PServer, lookups: Vec<(H256, u64)>) {
    let mut batch = ColumnBatch::default();
    for (block_root, lookup) in lookups {
        let Some(pending) = server
            .pending_column_requests
            .get_mut(&block_root)
            .filter(|pending| pending.lookup == lookup)
        else {
            trace!(%block_root, "Data column lookup ended during backoff, skipping retry");
            continue;
        };
        pending.retry_due = false;
        queue_unasked_columns(server, block_root, &mut batch);
    }
    send_column_batch(server, batch).await;
}

/// Ask for the columns of `block_root`'s lookup that no open request covers.
///
/// [`queue_unasked_columns`] then [`send_column_batch`], for one block alone.
#[cfg(test)]
pub(crate) async fn ask_unasked_columns(server: &mut P2PServer, block_root: H256) {
    let mut batch = ColumnBatch::default();
    queue_unasked_columns(server, block_root, &mut batch);
    send_column_batch(server, batch).await;
}

/// Plan into `batch` the columns of `block_root`'s lookup that no open
/// request covers.
///
/// The store is read first: gossip often delivers a column while a lookup
/// started at the tip is still asking for it, and asking again would download
/// a sidecar the checks then drop as already stored. When that leaves nothing
/// missing, the lookup is complete. When something is missing but none of it
/// can be asked for and nothing is on the wire, the lookup ends: nothing would
/// ever ask for it again within it.
pub(crate) fn queue_unasked_columns(
    server: &mut P2PServer,
    block_root: H256,
    batch: &mut ColumnBatch,
) {
    drop_stored_columns(server, block_root);
    let Some(pending) = server.pending_column_requests.get(&block_root) else {
        return;
    };
    if pending.columns.is_empty() {
        retire_column_lookup(server, block_root, Retirement::Complete);
        return;
    }
    let unasked = pending.unasked();
    if unasked.is_empty() {
        return;
    }
    let queued = queue_column_lookup(server, block_root, unasked, batch);
    let open = server
        .pending_column_requests
        .get(&block_root)
        .is_some_and(|pending| !pending.asked.is_empty());
    if !queued && !open {
        let all_failed = server
            .pending_column_requests
            .get(&block_root)
            .is_some_and(|pending| {
                server
                    .connected_peers
                    .keys()
                    .all(|peer| pending.failed_peers.contains(peer))
            });
        let why = if server.connected_peers.is_empty() {
            Retirement::NoPeers
        } else if all_failed {
            Retirement::PeersExhausted
        } else {
            Retirement::NobodyToAsk
        };
        retire_column_lookup(server, block_root, why);
    }
}

/// Take off `block_root`'s lookup the columns the store already holds.
///
/// The block's slot is read once per lookup, and only here: on beacon,
/// [`Store::block_entry`] decodes the whole block. A block the store does not
/// have leaves the lookup as it is.
fn drop_stored_columns(server: &mut P2PServer, block_root: H256) {
    let store = &server.store;
    let Some(pending) = server.pending_column_requests.get_mut(&block_root) else {
        return;
    };
    let slot = match pending.slot {
        Some(slot) => slot,
        None => {
            let Some((slot, _)) = store.block_entry(&block_root) else {
                return;
            };
            pending.slot = Some(slot);
            slot
        }
    };
    pending
        .columns
        .retain(|&column| !store.has_data_column(slot, &block_root, column));
}

/// The beacon wire, or a refusal sent on `channel`.
///
/// A beacon request reaching a lean node means a peer negotiated a protocol
/// this process does not serve, which is the peer's error to hear about rather
/// than a stream to drop silently. Every request handler below opens with this,
/// which is what the beacon module's single request entry point did once at
/// the top of its match, before the dispatch grew an arm per protocol.
fn beacon_wire_or_refuse(
    server: &mut P2PServer,
    peer: PeerId,
    channel: ResponseChannel<Response>,
) -> Option<(&BeaconWire, ResponseChannel<Response>)> {
    if server.wire.beacon().is_none() {
        warn!(%peer, "Beacon request arrived on a lean node; refusing");
        refuse(
            server,
            channel,
            ResponseCode::INVALID_REQUEST,
            "this node does not speak the beacon protocols",
        );
        return None;
    }
    // Re-taken as a shared borrow now that the `send_response` above, which
    // needs `&mut server`, is behind us.
    server.wire.beacon().map(|wire| (wire, channel))
}

/// Answer `status/N` with our own, and record what the peer told us.
///
/// `digest` is what [`accept_beacon_status`] made of the peer's fork digest,
/// `None` for a `Status` that is not this generation's, which is answered and
/// nothing more. One from another network is answered all the same: the answer
/// is how the peer learns which network this is, ahead of the `Goodbye` that
/// only says it is not its own.
///
/// Does not use [`beacon_wire_or_refuse`]: that helper takes `&mut P2PServer`
/// and returns a `&BeaconWire` tied to its whole lifetime, which is fine for
/// [`handle_ping`] and [`handle_metadata_request`] below, which need nothing
/// else of `server` while it lives. This handler needs `server` again (the
/// cached `Status`, the peer's records).
async fn handle_status_request(
    server: &mut P2PServer,
    peer: PeerId,
    peer_status: BeaconStatus,
    digest: Option<StatusDigest>,
    channel: ResponseChannel<Response>,
    ctx: &Context<P2PServer>,
) {
    if server.wire.beacon().is_none() {
        warn!(%peer, "Beacon request arrived on a lean node; refusing");
        refuse(
            server,
            channel,
            ResponseCode::INVALID_REQUEST,
            "this node does not speak the beacon protocols",
        );
        return;
    }
    // Answered first, so recording the peer's head (store lookups, possibly a
    // range batch) never holds up the answer. Cached (see
    // `P2PServer::beacon_status_v2`), however many requests arrive.
    let Some(our_status_v2) = server.beacon_status_v2() else {
        return;
    };
    let our_status =
        beacon_handler::status_in_version(&our_status_v2, StatusVersion::of(&peer_status));
    respond(server, channel, ResponsePayload::Status(our_status));

    let Some(digest) = digest else {
        return;
    };
    let current = digest == StatusDigest::Current;
    // Recorded only for a peer still connected: `forget` has already run for
    // one that is not.
    // At most one request a slot per peer is acted on, as on lean.
    let wall_slot = crate::wall_clock_slot(&server.store);
    let connected = server.connected_peers.contains_key(&peer);
    // A peer on a digest this node does not sync from has no claim on the
    // chain being followed, however soon after its last request it says so.
    // Dropping one is cheap; it is the rest that is paced.
    if connected && !current {
        peer_heads::drop_claim(server, &peer);
    }
    if !connected || !server.peer_heads.inbound_due(peer, wall_slot) {
        return;
    }
    trace!(
        %peer,
        ?digest,
        peer_head_slot = peer_status.head_slot(),
        peer_finalized_epoch = peer_status.finalized_epoch(),
        "Beacon status received"
    );
    let counted = current
        && peer_heads::observe(
            server,
            peer,
            peer_status.head_slot(),
            peer_status.head_root(),
        ) == Report::Counted;

    // As on lean (see `handle_lean_status_request`), a request that shows a
    // lead starts the sync the way a refresh answer does.
    if !counted {
        return;
    }
    let head_slot = server.head_slot();
    let refresh_lead = Some(peer_heads::thresholds(&server.store).peer_lead);
    if sync_towards_peer(
        server,
        peer,
        peer_status.head_slot(),
        head_slot,
        refresh_lead,
    ) {
        request_next_beacon_range_batch(server, ctx).await;
        trace!(%peer, "Beacon long-range sync: using BeaconBlocksByRange");
    }
}

/// Answer `ping/1` with our metadata sequence number, and ask the peer for its
/// `MetaData` again when the number it sent names a later one than it last
/// gave.
async fn handle_ping(
    server: &mut P2PServer,
    peer: PeerId,
    ping: Ping,
    channel: ResponseChannel<Response>,
) {
    let Some((wire, channel)) = beacon_wire_or_refuse(server, peer, channel) else {
        return;
    };
    debug!(%peer, peer_seq_number = ping.seq_number, "Ping received");
    let pong = Ping {
        seq_number: wire.metadata_seq_number,
    };
    respond(server, channel, ResponsePayload::Pong(pong));
    crate::beacon::handler::refresh_metadata_if_newer(server, peer, ping.seq_number).await;
}

/// Answer `metadata/N` in the version the peer negotiated.
async fn handle_metadata_request(
    server: &mut P2PServer,
    peer: PeerId,
    protocol: &'static str,
    channel: ResponseChannel<Response>,
) {
    let Some((wire, channel)) = beacon_wire_or_refuse(server, peer, channel) else {
        return;
    };
    let Some(metadata) = beacon_handler::build_metadata(wire, protocol) else {
        warn!(%peer, protocol, "No metadata shape for this protocol");
        return;
    };
    respond(server, channel, ResponsePayload::MetaData(metadata));
}

/// Record a `goodbye/1`, and answer it.
///
/// The specification gives `Goodbye` a response of its own, a single `uint64`
/// chunk, so the reason is sent back rather than the stream closed with
/// nothing on it: a peer reading for that chunk would otherwise read a request
/// that failed.
///
/// `debug!` rather than `trace!`: this is a peer stating why it is dropping us,
/// which is the one disconnect signal that is not inferred, and the follower
/// runs at `INFO` in production where a `trace!` reaches nobody. The counter is
/// what makes it readable without raising the level at all.
fn handle_goodbye(
    server: &mut P2PServer,
    peer: PeerId,
    goodbye: Goodbye,
    channel: ResponseChannel<Response>,
) {
    let label = goodbye.reason_label();
    metrics::inc_peer_goodbye(label);
    debug!(%peer, reason = goodbye.reason, label, "Peer said goodbye");
    server
        .redial_holds
        .note_goodbye(peer, goodbye, Instant::now());
    respond(server, channel, ResponsePayload::Goodbye(goodbye));
}

/// The `[start_slot, end_exclusive)` a beacon range sync should now cover,
/// given how far this node has the chain and a peer's advertised head. `None`
/// when the peer is not ahead of it.
///
/// How far this node has the chain is the higher of two floors, because each
/// one misses blocks the other sees:
///
/// - `fetched_through` is `server.range_fetched_through`, the highest slot a
///   range answer has handed to the chain actor. Delivery is a message and
///   import is work, so the store's head lags a delivered batch by the whole
///   actor mailbox. Driven off the store's head alone, the live follower kept
///   re-requesting the part of the range still draining and pulled 11,213
///   blocks off the wire to import 100.
/// - `head_slot` is the store's head, which gossip imports move and nothing on
///   the range path sees. Driven off `fetched_through` alone, a follower that
///   had caught up kept it at its last range batch, so every peer that
///   connected later was asked again for every block gossip had delivered
///   since: 748 blocks in 66 bursts on one follower, a single burst of
///   which held a gossip block 4.2 s in the chain actor's queue. The head is
///   a safe floor, since a head block's whole ancestry is already imported.
///
/// Bounded by [`MAX_SYNC_RANGE`], the same ceiling both chains' range syncs
/// are bounded by.
fn range_sync_target(
    fetched_through: u64,
    head_slot: u64,
    peer_head_slot: u64,
) -> Option<std::ops::Range<u64>> {
    let synced_through = fetched_through.max(head_slot);
    if peer_head_slot <= synced_through {
        return None;
    }
    let gap = peer_head_slot - synced_through;
    let start_slot = synced_through.saturating_add(1);
    let end_exclusive = start_slot.saturating_add(gap.min(MAX_SYNC_RANGE));
    Some(start_slot..end_exclusive)
}

/// The range a peer's `Status` should start or extend a range sync over, on
/// either chain: [`range_sync_target`], unless the `Status` is an answer to a
/// *refresh* or the peer's own request (`refresh_lead` is then
/// `SyncThresholds::peer_lead`) and leads what this node has fetched by no
/// more than that.
///
/// A handshake answer starts a range sync at any lead, as it always has.
/// Refreshes and requests land every few slots on a node that is keeping up
/// with gossip, where a peer a slot ahead is ordinary and a one-block range
/// request would only race gossip; past the lead the sync gate reads as
/// behind, and one of the two is what notices, since nothing else would
/// start the sync.
fn status_sync_target(
    fetched_through: u64,
    head_slot: u64,
    peer_head_slot: u64,
    refresh_lead: Option<u64>,
) -> Option<std::ops::Range<u64>> {
    let target = range_sync_target(fetched_through, head_slot, peer_head_slot)?;
    match refresh_lead {
        Some(lead) if target.end - target.start <= lead => None,
        _ => Some(target),
    }
}

/// Record the peer's answer to our `Status`, and start or extend the
/// anchor-to-head range sync when [`status_sync_target`] says it leaves this
/// node behind.
///
/// The beacon counterpart of `handle_lean_status_response`: same merge-or-
/// create on `range_sync_state` and the same kick of the first batch,
/// differing only in which function sends the batch
/// ([`request_next_beacon_range_batch`], so the beacon protocol id and
/// `MAX_REQUEST_BLOCKS_DENEB` apply).
async fn handle_status_response(
    server: &mut P2PServer,
    peer: PeerId,
    status: BeaconStatus,
    digest: Option<StatusDigest>,
    ctx: &Context<P2PServer>,
) {
    // An answer delivered after the disconnect: `forget` has already run, and
    // nothing recorded now would ever be cleared. Nor is anything done with
    // one that is not this generation's (see `accept_beacon_status`): the
    // handshake of a peer that came back since waits for its own answer.
    let Some(digest) = digest.filter(|_| server.connected_peers.contains_key(&peer)) else {
        return;
    };
    // Any answer ends the handshake, from whatever digest: the peer may be
    // refreshed from now on.
    server.peer_heads.end_status_request(&peer);
    // Only synced from on the current digest (or the next, within clock skew).
    // A peer on any other is being disconnected, or is about to settle which
    // side of a boundary it is on.
    if digest != StatusDigest::Current {
        debug!(
            %peer,
            peer_digest = %hex::encode(status.fork_digest()),
            ?digest,
            "Not syncing from a peer on another fork digest"
        );
        peer_heads::drop_claim(server, &peer);
        return;
    }
    // The handshake is the first answer this node can sync from, whatever it
    // shows: one from another digest around a fork boundary must not use up
    // its any-lead start, but one with a head this node holds (or past the
    // clock) does, since the handshake found nothing to fetch and later
    // leads are the refresh's to judge.
    let refresh = server.peer_heads.answer_is_refresh(peer);
    let peer_head_slot = status.head_slot();
    trace!(
        %peer,
        peer_head_slot,
        peer_finalized_epoch = status.finalized_epoch(),
        refresh,
        "Beacon Status answered"
    );
    // A head this node already imported leaves nothing to fetch from this
    // peer (on a node keeping up, that is nearly every refresh answer), and
    // one past the clock or from a peer already gone is not synced towards.
    if peer_heads::observe(server, peer, peer_head_slot, status.head_root()) != Report::Counted {
        return;
    }

    let head_slot = server.head_slot();
    let refresh_lead = refresh.then(|| peer_heads::thresholds(&server.store).peer_lead);
    if sync_towards_peer(server, peer, peer_head_slot, head_slot, refresh_lead) {
        request_next_beacon_range_batch(server, ctx).await;
        trace!(%peer, "Beacon long-range sync: using BeaconBlocksByRange");
    }
}

/// Take delivery of a pong, which carries the peer's metadata sequence number
/// as a ping does and is read the same way. The pings it answers are the
/// liveness probes (see [`crate::peer_lifecycle`]).
async fn handle_pong(server: &mut P2PServer, peer: PeerId, ping: Ping) {
    debug!(%peer, peer_seq_number = ping.seq_number, "Pong received");
    crate::beacon::handler::refresh_metadata_if_newer(server, peer, ping.seq_number).await;
}

/// Take delivery of a peer's `MetaData`, and learn from it the attestation
/// subnets it is on and its custody.
///
/// Every version carries `attnets`, the peer's own claim of its subnets. What
/// counts it towards one is the topics it joins; see
/// [`crate::beacon::coverage`].
///
/// Only v3 carries `custody_group_count`; v1 and v2 predate data availability
/// sampling and say nothing about it, so a peer answering in those versions
/// keeps whatever its ENR seeded and is otherwise treated as unknown. That is
/// the same graceful handling lighthouse gives a metadata/v2 peer.
///
/// Returns the columns the peer was not known to keep while connected: all of
/// its custody on its first answer, whatever its ENR seeded, and only what it
/// added on a later one.
fn handle_metadata_response(
    server: &mut P2PServer,
    peer: PeerId,
    metadata: BeaconMetaData,
) -> Vec<u64> {
    debug!(%peer, "Peer metadata received");
    let (seq_number, attnets) = match &metadata {
        BeaconMetaData::V1(v1) => (v1.seq_number, &v1.attnets),
        BeaconMetaData::V2(v2) => (v2.seq_number, &v2.attnets),
        BeaconMetaData::V3(v3) => (v3.seq_number, &v3.attnets),
    };
    // An answer can be handled after its peer's last connection closed, when
    // everything recorded for the peer has already been dropped. Nothing would
    // drop it again, so nothing is recorded: the two calls below test this
    // themselves, and `record_peer_custody` cannot, since the dial loop also
    // seeds a candidate's custody from its ENR before it is connected.
    if !server.connected_peers.contains_key(&peer) {
        return Vec::new();
    }
    let answered_before = server
        .peer_metadata
        .get(&peer)
        .is_some_and(|age| age.seq_number.is_some());
    let known = match server.peer_custody.get(&peer) {
        Some(columns) if answered_before => columns.clone(),
        _ => Vec::new(),
    };
    crate::beacon::handler::record_metadata_seq(server, peer, seq_number);
    record_peer_attnets(server, peer, subnets_in(attnets));
    let BeaconMetaData::V3(v3) = metadata else {
        return Vec::new();
    };
    record_peer_custody(server, peer, v3.custody_group_count);
    let mut learned = server.peer_custody.get(&peer).cloned().unwrap_or_default();
    learned.retain(|column| !known.contains(column));
    learned
}

/// The subnets `attnets` sets, ascending.
fn subnets_in(attnets: &AttnetsBits) -> Vec<u64> {
    (0..crate::beacon::constants::ATTESTATION_SUBNET_COUNT)
        .filter(|subnet| attnets.get(*subnet as usize).unwrap_or(false))
        .collect()
}

/// The beacon store this node can serve blocks and data column sidecars out
/// of, or a refusal.
///
/// Two things have to hold before a block or data column sidecar request can
/// be answered: this process speaks the beacon wire at all, and the data
/// directory behind it actually holds a beacon chain. The anchor makes the
/// second true for an ordinary `ethlambda beacon` run, so this is a guard
/// against a lean directory rather than the common path. It is a refusal
/// rather than an empty answer because the difference matters to the peer:
/// `RESOURCE_UNAVAILABLE` is the spec's own code for a peer "unable to reply
/// to block requests" (data column sidecar requests name the same code for
/// the same reason), where an empty stream claims we looked and had nothing,
/// and `INVALID_REQUEST` would blame the asker for a request that was fine.
pub(super) fn beacon_block_store_or_refuse(
    server: &mut P2PServer,
    peer: PeerId,
    channel: ResponseChannel<Response>,
) -> Option<ResponseChannel<Response>> {
    let (_, channel) = beacon_wire_or_refuse(server, peer, channel)?;
    if server.store.chain() != Chain::Beacon {
        debug!(%peer, "Beacon block request arrived with no beacon chain behind it; refusing");
        refuse(
            server,
            channel,
            ResponseCode::RESOURCE_UNAVAILABLE,
            "this node holds no beacon chain",
        );
        return None;
    }
    Some(channel)
}

/// Answer `beacon_blocks_by_range/2` off the canonical chain.
///
/// The counterpart of [`handle_lean_blocks_by_range_request`], and the same
/// shape: reject an empty or oversized window, then read the canonical branch
/// for the slots asked for. What differs is the ceiling. A `count` above
/// `MAX_REQUEST_BLOCKS` is a protocol violation and is refused; a `count` merely
/// above `MAX_REQUEST_BLOCKS_DENEB` is a peer on older logic, and the spec
/// allows "Clients MAY limit the number of blocks in the response", so it is
/// truncated rather than refused.
///
/// `step` is deprecated and legal only as 1. It is judged here rather than at
/// decode so the peer learns which rule it broke: a codec refusal drops the
/// stream with no response on it, where this answers `INVALID_REQUEST`. Phase0
/// does permit answering a larger step with a single block, but that leniency
/// is for a transition that finished years ago, and the spec's own requirement
/// on the requester is a MUST.
///
/// A `start_slot` below the earliest canonical block this node holds (see
/// [`beacon_handler::earliest_servable_block_slot`]) is
/// `RESOURCE_UNAVAILABLE`: no block below it was ever written, and
/// `phase0/p2p-interface.md` names that code for a peer unable to reply to
/// block requests. An empty or partial answer would read as skipped slots
/// instead. A window that starts below that block and ends above it is
/// refused as a whole, for the same reason: its first slots cannot be
/// served. `Status` v2 advertises the same slot once its columns cover the
/// retention window ([`beacon_handler::earliest_available_slot`]).
async fn handle_beacon_blocks_by_range_request(
    server: &mut P2PServer,
    peer: PeerId,
    request: BlocksByRangeRequest,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let answer = match beacon_blocks_by_range(&server.store, &request) {
        Ok(answer) => answer,
        Err(refusal) => {
            debug!(
                %peer,
                start_slot = request.start_slot,
                count = request.count,
                step = request.step,
                reason = refusal.reason(),
                "Refusing a BeaconBlocksByRange request"
            );
            refuse(server, channel, refusal.code(), refusal.reason());
            return;
        }
    };
    let count = request.count.min(MAX_REQUEST_BLOCKS_DENEB);

    trace!(
        %peer,
        start_slot = request.start_slot,
        count = request.count,
        served = count,
        planned = answer.remaining(),
        "Responding to BeaconBlocksByRange request"
    );

    respond(server, channel, ResponsePayload::StoredBeaconBlocks(answer));
}

/// Why a `BeaconBlocksByRange` request gets an error rather than an answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BlocksRangeRefusal {
    /// A `count` of zero, or one above `MAX_REQUEST_BLOCKS`.
    InvalidCount,
    /// A `step` other than 1.
    DeprecatedStep,
    /// The `start_slot` is below the anchor block, the earliest canonical
    /// block this chain reaches back to.
    BeforeAnchor,
    /// The canonical index could not be read to plan the answer.
    StoreFailed,
}

impl BlocksRangeRefusal {
    fn code(self) -> ResponseCode {
        match self {
            Self::InvalidCount | Self::DeprecatedStep => ResponseCode::INVALID_REQUEST,
            Self::BeforeAnchor => ResponseCode::RESOURCE_UNAVAILABLE,
            Self::StoreFailed => ResponseCode::SERVER_ERROR,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::InvalidCount => "invalid BeaconBlocksByRange request",
            Self::DeprecatedStep => "BeaconBlocksByRange step must be 1",
            Self::BeforeAnchor => {
                "requested range starts before this node's earliest available slot"
            }
            Self::StoreFailed => "failed to read the canonical chain",
        }
    }
}

/// The answer to `BeaconBlocksByRange`: the canonical blocks in
/// `[start_slot, start_slot + count)`, with `count` truncated to
/// `MAX_REQUEST_BLOCKS_DENEB`. The window is judged before any block is read:
/// its `count` and `step` first, then its start against the earliest block
/// held.
///
/// What comes back is a plan, made from one snapshot of the canonical index
/// ([`Store::canonical_beacon_blocks`]): the blocks are read one at a time as
/// the codec writes them, so the answer is never in memory whole, and a head
/// change while it is written cannot splice two branches into it. A window
/// running past `u64::MAX` ends there: the slots it names up to that one are
/// still served.
fn beacon_blocks_by_range(
    store: &Store,
    request: &BlocksByRangeRequest,
) -> Result<StoredBlocks, BlocksRangeRefusal> {
    if request.count == 0 || request.count > MAX_BEACON_REQUEST_BLOCKS {
        return Err(BlocksRangeRefusal::InvalidCount);
    }
    if request.step != 1 {
        return Err(BlocksRangeRefusal::DeprecatedStep);
    }
    if request.start_slot < beacon_handler::earliest_servable_block_slot(store) {
        return Err(BlocksRangeRefusal::BeforeAnchor);
    }
    let count = request.count.min(MAX_REQUEST_BLOCKS_DENEB);
    let end_slot = request.start_slot.saturating_add(count - 1);
    store
        .canonical_beacon_blocks(request.start_slot, end_slot)
        .map_err(|err| {
            warn!(
                start_slot = request.start_slot,
                end_slot,
                %err,
                "Failed to plan a BeaconBlocksByRange answer"
            );
            BlocksRangeRefusal::StoreFailed
        })
}

/// Answer `beacon_blocks_by_root/2` with whichever of the roots is held.
///
/// The counterpart of [`handle_lean_blocks_by_root_request`]: a root this node
/// does not hold is skipped rather than answered with an error chunk, since the
/// response is "a list of `SignedBeaconBlock` whose length is less than or equal
/// to the number of requested blocks". The order the peer asked in is the order
/// it gets back, which is why the response cannot be described as a slot range.
///
/// No block is read here: the answer handed to the codec is a plan of the
/// roots ([`Store::beacon_blocks_of`]), and the codec reads each block as it
/// writes it, so the answer is never in memory whole.
async fn handle_beacon_blocks_by_root_request(
    server: &mut P2PServer,
    peer: PeerId,
    request: BlocksByRootRequest,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let requested = request.roots.len();
    let answer = beacon_blocks_by_root(&server.store, &request.roots);

    trace!(
        %peer,
        requested,
        planned = answer.remaining(),
        "Responding to BeaconBlocksByRoot request"
    );

    respond(server, channel, ResponsePayload::StoredBeaconBlocks(answer));
}

/// The plan of a `BeaconBlocksByRoot` answer: the roots asked for, in the
/// order asked, each once, looking at no more than `MAX_REQUEST_BLOCKS_DENEB`.
/// A root named twice is answered once: the wire list allows repeats, and
/// without this one request could ask for the same block a hundred times.
fn beacon_blocks_by_root(store: &Store, roots: &[H256]) -> StoredBlocks {
    let mut seen = HashSet::new();
    let roots = roots
        .iter()
        .take(MAX_REQUEST_BLOCKS_DENEB as usize)
        .filter(|root| seen.insert(**root))
        .copied();
    store.beacon_blocks_of(roots)
}

/// Each `(block_root, column)` a by-root request names, once, in the order
/// first named.
///
/// The wire list allows the same root and the same column to be named over
/// and over, so without this one request could be answered with the same
/// sidecar thousands of times.
fn distinct_column_ids(identifiers: &[DataColumnsByRootIdentifier]) -> Vec<(H256, u64)> {
    let mut seen = HashSet::new();
    identifiers
        .iter()
        .flat_map(|identifier| {
            identifier
                .columns
                .iter()
                .map(move |&column| (identifier.block_root, column))
        })
        .filter(|id| seen.insert(*id))
        .collect()
}

/// Answer `data_column_sidecars_by_root/1` with whichever of the named
/// sidecars this node custodies, each once ([`distinct_column_ids`]).
///
/// The counterpart of [`handle_beacon_blocks_by_root_request`], and the same
/// per-item leniency: a column this node never custodied is left out rather
/// than answered with an error, since a peer asking for it has no way to know
/// which of a custody set actually arrived here. The spec's own words for
/// this are "Clients MUST respond with at least one sidecar, if they have
/// it." An identifier naming a root this node holds no block for is skipped
/// whole, for the same reason a missing root is skipped on the block path.
/// At most `max_request_data_column_sidecars()` sidecars go out.
///
/// No sidecar is read here: the answer handed to the codec is a plan, and the
/// codec reads each stored row as it writes it, as stored
/// ([`ethlambda_storage::StoredDataColumns`]). A supernode's full answer is
/// hundreds of megabytes, which used to be read, decoded and held whole on
/// this actor before the first byte went out.
async fn handle_data_column_sidecars_by_root_request(
    server: &mut P2PServer,
    peer: PeerId,
    identifiers: Vec<DataColumnsByRootIdentifier>,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let requested: usize = identifiers
        .iter()
        .map(|identifier| identifier.columns.len())
        .sum();
    let wanted = distinct_column_ids(&identifiers);
    let distinct = wanted.len();
    let mut named: Vec<(H256, Vec<u64>)> = Vec::new();
    for (root, column) in wanted {
        match named.last_mut() {
            Some((last, columns)) if *last == root => columns.push(column),
            _ => named.push((root, vec![column])),
        }
    }
    let limit = usize::try_from(max_request_data_column_sidecars()).unwrap_or(usize::MAX);
    let answer = match server.store.data_column_sidecars_of(named, limit) {
        Ok(answer) => answer,
        Err(err) => {
            error!(%peer, %err, "Failed to plan a DataColumnSidecarsByRoot answer");
            refuse(
                server,
                channel,
                ResponseCode::SERVER_ERROR,
                "failed to read data column sidecars",
            );
            return;
        }
    };

    trace!(
        %peer,
        requested,
        distinct,
        planned = answer.remaining(),
        "Responding to DataColumnSidecarsByRoot request"
    );

    respond(
        server,
        channel,
        ResponsePayload::StoredDataColumnSidecars(answer),
    );
}

/// Answer `data_column_sidecars_by_range/1` from the slot window this node
/// has custodied.
///
/// The counterpart of [`handle_beacon_blocks_by_range_request`]: the same
/// `count` clamp to [`MAX_REQUEST_BLOCKS_DENEB`], which keeps the answer
/// within `max_request_data_column_sidecars()` sidecars regardless of
/// how many columns were asked for. What differs is the floor. A window this
/// node's canonical chain simply skipped is an empty answer, business as
/// usual; a `start_slot` before the floor cannot be served from any point in
/// the response onward. `RESOURCE_UNAVAILABLE` is the code the specification
/// names for exactly that peer, and the honest answer for a node that started
/// custodying at a checkpoint rather than at genesis, or that has pruned the
/// slots asked for.
///
/// The floor is [`beacon_handler::column_availability_floor`]: where this
/// directory's chain begins, raised to the slot from which a custody set grown
/// at startup is complete, and to the slot below which the retention window
/// has pruned every sidecar, rather than the lowest slot a sidecar was
/// actually written at. The two differ only in the window between the anchor
/// and the first column this node custodied, where a request is answered with
/// an empty list rather than refused; a node that range-synced has already
/// backfilled columns alongside blocks across that window, so it is narrow in
/// practice and never claims data the node does not hold. `Status` v2's
/// `earliest_available_slot` is this floor only while it is inside the column
/// retention window ([`beacon_handler::earliest_available_slot`]).
///
/// As for a by-root answer, no sidecar is read here: the codec reads each row
/// as it writes it ([`ethlambda_storage::StoredDataColumns`]).
async fn handle_data_column_sidecars_by_range_request(
    server: &mut P2PServer,
    peer: PeerId,
    request: DataColumnsByRangeRequest,
    channel: ResponseChannel<Response>,
) {
    let Some(channel) = beacon_block_store_or_refuse(server, peer, channel) else {
        return;
    };

    let floor = match server.wire.beacon() {
        Some(wire) => beacon_handler::column_availability_floor(&server.store, wire),
        None => server
            .store
            .data_columns_pruned_below()
            .map(|pruned_below| server.store.anchor_slot().max(pruned_below)),
    };
    let floor = match floor {
        Ok(floor) => floor,
        Err(err) => {
            error!(
                %peer,
                start_slot = request.start_slot,
                count = request.count,
                %err,
                "Failed to read the data column floor for a DataColumnSidecarsByRange request"
            );
            refuse(
                server,
                channel,
                ResponseCode::SERVER_ERROR,
                "failed to read the data column floor",
            );
            return;
        }
    };
    let answer = match data_columns_by_range(&server.store, floor, &request) {
        Ok(answer) => answer,
        Err(refusal) => {
            debug!(
                %peer,
                start_slot = request.start_slot,
                count = request.count,
                floor,
                reason = refusal.reason(),
                "Refusing a DataColumnSidecarsByRange request"
            );
            refuse(server, channel, refusal.code(), refusal.reason());
            return;
        }
    };

    trace!(
        %peer,
        start_slot = request.start_slot,
        count = request.count,
        planned = answer.remaining(),
        "Responding to DataColumnSidecarsByRange request"
    );

    respond(
        server,
        channel,
        ResponsePayload::StoredDataColumnSidecars(answer),
    );
}

/// Why a `DataColumnSidecarsByRange` request gets an error rather than an
/// answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnRangeRefusal {
    /// A `count` of zero asks for nothing.
    EmptyWindow,
    /// The `start_slot` is below the column availability floor
    /// ([`beacon_handler::column_availability_floor`]): the chain does not
    /// reach back there, the custody set was not complete yet, or retention
    /// pruning has dropped it.
    BeforeEarliest,
    /// The store failed to plan the answer.
    Storage,
}

impl ColumnRangeRefusal {
    fn code(self) -> ResponseCode {
        match self {
            Self::EmptyWindow => ResponseCode::INVALID_REQUEST,
            Self::BeforeEarliest => ResponseCode::RESOURCE_UNAVAILABLE,
            Self::Storage => ResponseCode::SERVER_ERROR,
        }
    }

    fn reason(self) -> &'static str {
        match self {
            Self::EmptyWindow => "invalid DataColumnSidecarsByRange request",
            Self::BeforeEarliest => {
                "requested range starts before this node's earliest custodied slot"
            }
            Self::Storage => "failed to read data column sidecars",
        }
    }
}

/// The answer to `DataColumnSidecarsByRange`, planned but not read: the
/// canonical chain's sidecars in `[start_slot, start_slot + count)`, `count`
/// clamped to [`MAX_REQUEST_BLOCKS_DENEB`], at most
/// `max_request_data_column_sidecars()` of them, or why the request is
/// refused. `floor` is [`beacon_handler::column_availability_floor`]. A window
/// running past `u64::MAX` ends there, that slot included.
///
/// Every requested column inside the matrix is looked up, custodied today or
/// not, as by root: a node restarted with fewer custody groups still holds
/// the columns of the groups it dropped until retention prunes them, and
/// serves what it holds (fulu `p2p-interface.md`,
/// `DataColumnSidecarsByRange`). The lookups that miss are the codec's to
/// absorb, a bounded batch at a time on the blocking pool. An index past the
/// matrix names no column and is dropped; the planner takes the rest
/// ascending and once each.
fn data_columns_by_range(
    store: &Store,
    floor: u64,
    request: &DataColumnsByRangeRequest,
) -> Result<StoredDataColumns, ColumnRangeRefusal> {
    let Some(last_offset) = request.count.min(MAX_REQUEST_BLOCKS_DENEB).checked_sub(1) else {
        return Err(ColumnRangeRefusal::EmptyWindow);
    };
    if request.start_slot < floor {
        return Err(ColumnRangeRefusal::BeforeEarliest);
    }
    let end_slot = request.start_slot.saturating_add(last_offset);
    let columns: Vec<u64> = request
        .columns
        .iter()
        .copied()
        .filter(|&column| column < NUMBER_OF_COLUMNS as u64)
        .collect();
    let limit = usize::try_from(max_request_data_column_sidecars()).unwrap_or(usize::MAX);
    store
        .canonical_data_column_sidecars(request.start_slot, end_slot, &columns, limit)
        .map_err(|err| {
            warn!(
                start_slot = request.start_slot,
                end_slot,
                %err,
                "Failed to plan data column sidecars by slot range"
            );
            ColumnRangeRefusal::Storage
        })
}

/// Ask `peer` for the beacon blocks in `[start_slot, start_slot + count)`.
///
/// Returns the request id, so a caller can pair the answer with what it asked
/// for. `count` is clamped to `MAX_REQUEST_BLOCKS_DENEB`, the ceiling that has
/// applied since deneb and so the only one that matters on a live network:
/// asking for more is a protocol violation the peer is entitled to refuse.
///
/// Sent outside any range session, even while one runs: the answer's blocks
/// go to the chain actor once they pass `check_range_chain`, and nothing
/// else happens on it. No session's batch completes or fails on it, the
/// range watermark and the head watch do not move, and no envelopes are asked
/// for the span. Range sync sends its own batches through
/// `send_beacon_blocks_by_range`.
pub async fn request_beacon_blocks_by_range(
    server: &mut P2PServer,
    peer: PeerId,
    start_slot: u64,
    count: u64,
) -> Option<ReqRespRequestId> {
    send_beacon_blocks_by_range(server, peer, start_slot, count, None).await
}

/// [`request_beacon_blocks_by_range`] for the range session `session` names,
/// or for none. The session is recorded with the request, so its answer is
/// judged as that session's batch, or as nobody's, whatever session runs by
/// the time it arrives.
async fn send_beacon_blocks_by_range(
    server: &mut P2PServer,
    peer: PeerId,
    start_slot: u64,
    count: u64,
    session: Option<u64>,
) -> Option<ReqRespRequestId> {
    let count = count.min(MAX_REQUEST_BLOCKS_DENEB);
    if count == 0 {
        return None;
    }
    let request = BlocksByRangeRequest::new(start_slot, count);
    trace!(%peer, start_slot, count, "Sending BeaconBlocksByRange request");
    let request_id = server
        .swarm_handle
        .send_request(
            peer,
            Request::BlocksByRange(request),
            ReqRespProtocol::BeaconBlocksByRange,
        )
        .await?;
    server.outbound_requests.insert(
        request_id,
        PendingRequestKind::Range {
            start_slot,
            end_slot: start_slot.saturating_add(count - 1),
            session,
        },
    );
    Some(request_id)
}

/// Ask the peers that custody them for this node's columns over a slot range.
///
/// The companion of [`request_beacon_blocks_by_range`], sent for the same span
/// at the same time. The specification names this protocol for exactly this:
/// "`DataColumnSidecarsByRange` is primarily used to sync data columns that may
/// have been missed on gossip and to sync within the
/// `MIN_EPOCHS_FOR_DATA_COLUMN_SIDECARS_REQUESTS` window", which is what a
/// follower backfilling from a checkpoint anchor is doing.
///
/// Without it the only source of a historical column was the by-root lookup a
/// block triggers *after* it has already arrived and been held, one block at a
/// time, against a peer chosen without regard to custody. Prefetching here
/// means the columns are usually already stored by the time their block is
/// checked, so the gate passes on the first try and the by-root path is left
/// for the genuine gaps.
///
/// Best effort by construction: it sends what it can, and the return value says
/// only whether anything went out. A range sync batch does not depend on this
/// succeeding, because a missing column still has the by-root path behind it.
/// The connected peers this node has recorded no custody for.
///
/// A peer lands here until its `metadata/3` answer or its ENR `cgc` has been
/// read, and some peers never leave: one answering `metadata/3` on a version
/// this node's codec rejects supplies nothing either way. "No opinion" is not
/// "custodies nothing", so these are the peers worth a speculative ask when no
/// known custodian covers a column — and the only ones, since a peer that has
/// said what it keeps has already answered the question.
fn peers_of_unknown_custody(server: &P2PServer) -> Vec<PeerId> {
    server
        .connected_peers
        .keys()
        .filter(|peer| !server.peer_custody.contains_key(peer) && may_ask_for_columns(server, peer))
        .copied()
        .collect()
}

/// The peers of unknown custody to ask for columns from `start_slot` on: at most
/// [`UNKNOWN_CUSTODY_RANGE_PEERS`] of them. Ones whose `Status` starts after
/// that slot only when there is no other, since they have said they have no
/// column there and may refuse the whole span for it.
fn unknown_custody_range_peers(server: &P2PServer, start_slot: u64) -> Vec<PeerId> {
    let (covering, later): (Vec<PeerId>, Vec<PeerId>) = peers_of_unknown_custody(server)
        .into_iter()
        .partition(|peer| server.custody_ledger.claims_to_serve(peer, start_slot));
    let mut asked = if covering.is_empty() { later } else { covering };
    asked.truncate(UNKNOWN_CUSTODY_RANGE_PEERS);
    asked
}

/// Ask for this node's custody columns across a span of slots.
///
/// Sent by [`request_next_beacon_range_batch`] alongside every
/// `BeaconBlocksByRange` it plans, over the same span, so a synced block's
/// columns are already stored when it reaches the availability gate rather
/// than chased one root at a time after it has been held. Not driven from
/// outside this crate: a caller there has a block root, not a span, and the
/// span worth asking for is the one this crate is already syncing.
pub(crate) async fn request_beacon_data_columns_by_range(
    server: &mut P2PServer,
    start_slot: u64,
    count: u64,
) -> bool {
    let Some(wire) = server.wire.beacon() else {
        return false;
    };
    let columns = wire.custody_columns.clone();
    // The same ceiling `request_beacon_blocks_by_range` applies to its own
    // count, so the two requests cover exactly one span and this one cannot
    // ask for columns of slots whose blocks were never requested.
    let count = count.min(MAX_REQUEST_BLOCKS_DENEB);
    if columns.is_empty() || count == 0 {
        return false;
    }

    // No exclusions: unlike a by-root retry, this has no failed-peer history to
    // avoid, and a peer that cannot answer simply returns nothing.
    let history = AskHistory {
        root: H256::ZERO,
        slot: Some(start_slot),
        exclude: &HashSet::new(),
        missed: &HashSet::new(),
        retry_missed: true,
    };
    let (mut by_peer, uncovered) = group_columns_by_custody_peer(server, &columns, history);
    if !uncovered.is_empty() {
        // "Uncovered" means no peer is *known* to custody these, and custody is
        // only known once a peer's `metadata/3` answer or its ENR `cgc` has
        // been recorded. A peer that has told us neither is not a peer that
        // lacks the column; it is a peer this node cannot aim at yet, and on
        // mainnet there is always a handful of those — freshly connected, or
        // answering `metadata/3` on a version this node rejects.
        //
        // So the uncovered columns go to a couple of them, which is the same
        // bet `queue_column_lookup` makes for the same reason. Not to
        // a peer already known to custody something else: that one has told us
        // what it keeps, and asking it for what it does not keep really is
        // waste. Bounded rather than broadcast, since a range request is
        // megabytes of answer when it does land.
        let unknown = unknown_custody_range_peers(server, start_slot);
        debug!(
            start_slot,
            count,
            uncovered = uncovered.len(),
            asked = unknown.len(),
            "No connected peer is known to custody some of this node's columns for the range"
        );
        for peer in unknown {
            by_peer
                .entry(peer)
                .or_default()
                .extend(uncovered.iter().copied());
        }
    }

    let end_slot = start_slot.saturating_add(count - 1);
    let mut sent = false;
    for (peer, mut columns) in by_peer {
        // Ascending and once each, the order the answer is held to
        // (`check_column_range_answer`): a server that answers in the order it
        // was asked is then never refused for it.
        columns.sort_unstable();
        columns.dedup();
        let Ok(column_indices) = ColumnIndices::try_from(columns.clone()) else {
            // This node's own custody set is bounded by NUMBER_OF_COLUMNS, so
            // a subset of it cannot overflow the request's list.
            error!("This node's custody set does not fit one DataColumnsByRange request");
            continue;
        };
        let request = DataColumnsByRangeRequest {
            start_slot,
            count,
            columns: column_indices,
        };
        trace!(%peer, start_slot, count, "Sending DataColumnsByRange request");
        let Some(request_id) = server
            .swarm_handle
            .send_request(
                peer,
                Request::DataColumnsByRange(request),
                ReqRespProtocol::DataColumnSidecarsByRange,
            )
            .await
        else {
            debug!(%peer, "Failed to send DataColumnsByRange request (swarm adapter closed)");
            continue;
        };
        server.outbound_requests.insert(
            request_id,
            PendingRequestKind::ColumnRange {
                start_slot,
                end_slot,
                columns,
            },
        );
        server.custody_ledger.assigned(peer);
        sent = true;
    }

    sent
}

/// Ask `peer` for one beacon block by root.
///
/// One root per request rather than a batch, matching
/// [`fetch_block_from_peer`]'s shape on the lean side: the tracking that pairs
/// an answer with a request is keyed on a single root, and a block fetched by
/// root is always fetched because one specific parent is missing.
///
/// The request is registered as the one the root's fetch waits on, here and
/// not only in [`fetch_block_from_peer`], so a caller of this exported entry
/// point has its answer taken: the answer is checked off the actor and taken
/// only while its request is still the one recorded.
pub async fn request_beacon_block_by_root(
    server: &mut P2PServer,
    peer: PeerId,
    root: H256,
) -> Option<ReqRespRequestId> {
    let mut roots = RequestedBlockRoots::new();
    if let Err(err) = roots.push(root) {
        error!(%root, ?err, "Failed to create BeaconBlocksByRoot request");
        return None;
    }
    trace!(%peer, %root, "Sending BeaconBlocksByRoot request");
    let request_id = server
        .swarm_handle
        .send_request(
            peer,
            Request::BlocksByRoot(BlocksByRootRequest { roots }),
            ReqRespProtocol::BeaconBlocksByRoot,
        )
        .await?;
    server
        .outbound_requests
        .insert(request_id, PendingRequestKind::Root(root));
    register_root_request(server, root, request_id);
    Some(request_id)
}

/// What a `DataColumnsByRange` request asked, and of whom.
struct RangeAsked<'a> {
    peer: PeerId,
    /// The stay the answer came in; see [`ColumnReport::stay`].
    stay: Option<Stay>,
    start_slot: u64,
    end_slot: u64,
    columns: &'a [u64],
}

/// Take delivery of a `DataColumnsByRange` prefetch and forward what it carries.
///
/// No failure handling, unlike the by-root path: nothing is waiting on this
/// answer. An empty or short response means those columns simply arrive later
/// (or by root, when a block turns out to need one), not that an attempt was
/// spent. Retrying here would re-request a whole range over a single gap.
///
/// An answer its request does not allow ([`check_column_range_answer`]), a
/// sidecar nobody asked for included, is dropped whole. Nothing downstream
/// asks again whether a sidecar was wanted, and an unrequested one would
/// otherwise be parked or stored on the peer's say-so. Every other check is
/// the chain checks' (`beacon::column_checks`), the same ones a
/// fetched-by-root sidecar passes through.
fn handle_data_column_sidecars_range_response(
    server: &mut P2PServer,
    asked: RangeAsked<'_>,
    sidecars: Vec<DataColumnSidecar>,
    ctx: &Context<P2PServer>,
) {
    let (peer, stay) = (asked.peer, asked.stay);
    let back = ctx.clone();
    take_column_range_answer(server, asked, sidecars, move |verdicts| {
        let message = p2p_protocol::RangeColumnsChecked {
            peer,
            stay,
            verdicts,
        };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to credit a checked DataColumnsByRange answer"));
    });
}

/// [`handle_data_column_sidecars_range_response`] without the actor: judge the
/// answer and hand it to the checks, which call `on_checked` with what they
/// made of each column once they are done.
fn take_column_range_answer(
    server: &P2PServer,
    asked: RangeAsked<'_>,
    sidecars: Vec<DataColumnSidecar>,
    on_checked: impl FnOnce(Vec<(u64, ColumnVerdict)>) + Send + 'static,
) {
    let RangeAsked {
        peer,
        stay: _,
        start_slot,
        end_slot,
        columns,
    } = asked;
    let received_at = Instant::now();
    let received = sidecars.len();
    trace!(%peer, start_slot, end_slot, received, "Received DataColumnsByRange response");

    // Judged whole, before any of it is used: none of the sidecars of an
    // answer the request does not allow reaches the checks.
    if let Err(reason) = check_column_range_answer(&sidecars, start_slot, end_slot, columns) {
        debug!(
            %peer,
            start_slot,
            end_slot,
            received,
            %reason,
            "Refusing a DataColumnsByRange answer"
        );
        return;
    }

    if server.blockchain.is_none() {
        debug!(%peer, "No blockchain handler available");
        return;
    }

    if sidecars.is_empty() {
        return;
    }

    // The whole answer through the checks in one call, which forward per
    // block: the sidecars that pass as one message and the ones waiting on a
    // block as another, so at most two per block, not one per sidecar. A range
    // answer is the largest batch this node ever takes delivery of, and it
    // arrives precisely when the chain actor is busiest draining a backlog, so
    // a message per sidecar would put that many mailbox hops between the
    // answer and the imports waiting on it; a message per block lets the
    // actor count a block's columns toward availability as soon as that block
    // is checked, rather than after the slowest block of the span.
    //
    // What passed is to the peer's credit as a custodian, as a by-root answer
    // is, once the checks are done.
    column_checks::check_and_forward_then(
        server,
        sidecars,
        column_checks::ColumnArrival::received("by_range", received_at),
        Some(Box::new(on_checked)),
    );
}

/// Credit `peer` with the columns of a `DataColumnsByRange` answer that passed
/// the checks and were new here, if it is still in `stay`, the stay the answer
/// came in: one of its transports closing while the checks ran leaves the
/// credit its, and checks that finish after the peer left and came back are no
/// credit to the peer that came back. Invalid ones are held against it either
/// way ([`hold_bad_columns_against`]).
pub(crate) fn settle_range_columns(
    server: &mut P2PServer,
    peer: PeerId,
    stay: Option<Stay>,
    verdicts: &[(u64, ColumnVerdict)],
) {
    hold_bad_columns_against(server, peer, verdicts);
    if !stay.is_some_and(|stay| server.lifecycles.is_in_stay(&peer, stay)) {
        return;
    }
    for (column, verdict) in verdicts {
        if *verdict == ColumnVerdict::Delivered {
            server.custody_ledger.note_delivery(peer, *column);
        }
    }
}

/// Check that an answer carries at most `most` items.
pub(super) fn check_answer_length(received: usize, most: u64) -> Result<(), String> {
    if u64::try_from(received).is_ok_and(|received| received <= most) {
        return Ok(());
    }
    Err(format!(
        "{received} items, more than the {most} the request allows"
    ))
}

/// Each item of an answer with the one after it, in the order received.
pub(super) fn neighbours<T>(items: &[T]) -> impl Iterator<Item = (&T, &T)> {
    items.iter().zip(items.iter().skip(1))
}

/// Check that a `DataColumnSidecarsByRange` answer is one its request allows
/// (fulu `p2p-interface.md`): no more sidecars than the slots
/// `start_slot..=end_slot` hold of the requested `columns`, nor than any one
/// request may be answered with; each at a slot and a column asked for; and
/// in `(slot, column_index)` order, strictly ascending, so none comes twice.
/// The answer is read from one chain, so the sidecars of one slot must be of
/// one block too, and those of one block at one slot.
///
/// `end_slot` is the last slot asked for, not the one after it, so a request
/// running past `u64::MAX` is held to the slots up to that one, itself
/// included.
///
/// A block some of whose requested columns are missing is no fault here,
/// though the specification asks for all of them: each sidecar is checked on
/// its own, and what is missing is asked for by root.
///
/// Cheap enough for the actor: no header is hashed to tell two blocks of one
/// slot apart ([`same_block`]). A fulu header is hashed only in an answer that
/// goes on into gloas, once a block, for a gloas sidecar to be held to it.
fn check_column_range_answer(
    sidecars: &[DataColumnSidecar],
    start_slot: u64,
    end_slot: u64,
    columns: &[u64],
) -> Result<(), String> {
    let slots = end_slot.saturating_sub(start_slot).saturating_add(1);
    let requested = u64::try_from(columns.len()).unwrap_or(u64::MAX);
    let most = slots
        .saturating_mul(requested)
        .min(max_request_data_column_sidecars());
    check_answer_length(sidecars.len(), most)?;
    for sidecar in sidecars {
        let (slot, index) = (sidecar.slot(), sidecar.index());
        if !(start_slot..=end_slot).contains(&slot) {
            return Err(format!("slot {slot} was not asked for"));
        }
        if !columns.contains(&index) {
            return Err(format!("column {index} was not asked for"));
        }
    }
    // A fulu header fixes its block's slot along with its root. A gloas
    // sidecar names the two side by side, so only the answer's earlier slots
    // can show that it names a block of one of them. With no gloas sidecar in
    // the answer there is nothing to compare, and no fulu header is hashed.
    let has_gloas = sidecars
        .iter()
        .any(|sidecar| matches!(sidecar, DataColumnSidecar::Gloas(_)));
    let mut earlier_blocks = HashSet::new();
    for (previous, next) in neighbours(sidecars) {
        let (previous_slot, next_slot) = (previous.slot(), next.slot());
        if next_slot < previous_slot {
            return Err(format!("slot {next_slot} follows slot {previous_slot}"));
        }
        if next_slot > previous_slot {
            if has_gloas {
                earlier_blocks.insert(previous.block_root());
            }
            if let DataColumnSidecar::Gloas(next) = next
                && earlier_blocks.contains(&next.beacon_block_root)
            {
                return Err(format!(
                    "block {} at slot {next_slot} and at an earlier one",
                    next.beacon_block_root
                ));
            }
            continue;
        }
        if !same_block(previous, next) {
            return Err(format!("two blocks' sidecars at slot {next_slot}"));
        }
        let (previous_index, next_index) = (previous.index(), next.index());
        if next_index <= previous_index {
            return Err(format!(
                "column {next_index} follows column {previous_index} at slot {next_slot}"
            ));
        }
    }
    Ok(())
}

/// Whether two sidecars belong to one signed block, read without hashing
/// anything: a fulu sidecar carries its block's signed header, whose fields
/// fix the block's root, while a gloas sidecar names that root outright.
///
/// The header's signature counts too: a block is signed once, so two
/// signatures over one header are not both its proposer's.
fn same_block(first: &DataColumnSidecar, second: &DataColumnSidecar) -> bool {
    match (first, second) {
        (DataColumnSidecar::Fulu(first), DataColumnSidecar::Fulu(second)) => {
            first.signed_block_header == second.signed_block_header
        }
        (DataColumnSidecar::Gloas(first), DataColumnSidecar::Gloas(second)) => {
            first.beacon_block_root == second.beacon_block_root
        }
        _ => false,
    }
}

/// Check that a `DataColumnSidecarsByRoot` answer about one block is one its
/// request allows (fulu `p2p-interface.md`): no more sidecars than `requested`
/// names columns, nor than any one request may be answered with, each of them
/// block `block_root`'s, at a requested column, and none sent twice. An answer
/// about several blocks is held to it block by block ([`split_column_answer`]).
///
/// Judged on the answer as received, with nothing filtered out first: an
/// unrequested sidecar would otherwise be parked or stored on the peer's
/// say-so, and dropping it before the count would let padding through as long
/// as the requested sidecars were sent once.
///
/// The block's root is a header hash for a fulu sidecar, so it is compared
/// last: at most one hash per column asked for.
fn check_column_root_answer(
    sidecars: &[DataColumnSidecar],
    block_root: H256,
    requested: &[u64],
) -> Result<(), String> {
    let most = u64::try_from(requested.len())
        .unwrap_or(u64::MAX)
        .min(max_request_data_column_sidecars());
    check_answer_length(sidecars.len(), most)?;
    let mut seen = HashSet::with_capacity(sidecars.len());
    for sidecar in sidecars {
        let index = sidecar.index();
        if !requested.contains(&index) {
            return Err(format!("column {index} was not asked for"));
        }
        if !seen.insert(index) {
            return Err(format!("column {index} sent twice"));
        }
        if sidecar.block_root() != block_root {
            return Err(format!("column {index} is another block's"));
        }
    }
    Ok(())
}

/// Hold a `DataColumnsByRoot` answer to its request, and split it into one
/// share per ask of `asks`, which name each block once.
///
/// The answer is judged whole, before any of it is checked or forwarded, and
/// one the request does not allow is refused whole, whichever block the fault
/// is about: more sidecars than the request asks for, a sidecar of a block it
/// does not name, or a share its block's ask does not allow
/// ([`check_column_root_answer`]). The count comes first, so at most one
/// sidecar per column asked for is hashed to find its block.
///
/// Split at all because the checks report a call's verdicts by column index
/// alone: one call over two blocks' sidecars could let one block's column
/// answer for the other's.
fn split_column_answer(
    sidecars: Vec<DataColumnSidecar>,
    asks: &[ColumnAsk],
) -> Result<Vec<Vec<DataColumnSidecar>>, String> {
    let asked = asks
        .iter()
        .fold(0, |sum: usize, ask| sum.saturating_add(ask.columns.len()));
    let most = u64::try_from(asked)
        .unwrap_or(u64::MAX)
        .min(max_request_data_column_sidecars());
    check_answer_length(sidecars.len(), most)?;
    let mut shares: Vec<Vec<DataColumnSidecar>> = asks.iter().map(|_| Vec::new()).collect();
    for sidecar in sidecars {
        let block_root = sidecar.block_root();
        let Some(share) = asks.iter().position(|ask| ask.block_root == block_root) else {
            let index = sidecar.index();
            return Err(format!(
                "column {index} is of block {block_root}, which was not asked about"
            ));
        };
        shares[share].push(sidecar);
    }
    for (ask, share) in asks.iter().zip(&shares) {
        check_column_root_answer(share, ask.block_root, &ask.columns)
            .map_err(|reason| format!("block {}: {reason}", ask.block_root))?;
    }
    Ok(shares)
}

/// Take delivery of a `DataColumnsByRoot` response and run every sidecar it
/// carried through the chain checks (`beacon::column_checks`), which send the
/// chain actor the ones that pass. The specification requires a sidecar
/// obtained by any other means to be treated as if it had arrived on gossip;
/// the chain checks are gossip's rules less the two that only mean something
/// on a topic (the subnet and the seen cache), and the chain actor keeps what
/// reaches it without checking it again, so they are the only checks a
/// fetched sidecar gets.
///
/// A request may name several blocks, each asked for by its own lookup
/// ([`ColumnBatch`]). Its answer is judged whole, and what it brought is split
/// by block ([`split_column_answer`]): each block's share is checked on its
/// own and settles only its own lookup, as the answer to a request of its own
/// would. An answer the request does not allow fails every block it named.
///
/// Each lookup is settled once the checks are done, on what passed them
/// ([`settle_column_request`], through the actor's own mailbox), not on what
/// the peer sent: a sidecar with the right root and index can still fail
/// them, and a gloas one carries no signature. Until then its columns count
/// as still on the wire, so they are not asked of anyone else meanwhile.
///
/// Unlike a block-by-root answer, which names exactly one document that
/// either matches the requested root or doesn't, the specification permits a
/// peer to return fewer sidecars than were asked for ("Clients MUST respond
/// with at least one sidecar, if they have it" — not with every one). So a
/// short answer settles what it brought, and the rest is asked again (see
/// [`settle_column_report`]). A block with no sidecar at all is settled at
/// once, since there is nothing to check, and held against the custodian as
/// an empty answer ([`note_empty_column_answer`]). The blocks settled at once
/// schedule their retries together ([`follow_column_attempts`]).
///
/// The sidecars are checked and forwarded whether or not a lookup is still
/// waiting on them: one that already completed, gave up or was replaced has
/// no use for them, but the chain actor may.
fn handle_data_column_sidecars_response(
    server: &mut P2PServer,
    asked: SentColumnRequest,
    over: ConnectionId,
    sidecars: Vec<DataColumnSidecar>,
    ctx: &Context<P2PServer>,
) {
    let received_at = Instant::now();
    let back = ctx.clone();
    let on_checked = move |report: ColumnReport| {
        let message = p2p_protocol::ColumnAnswerChecked { report };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to settle a checked DataColumnsByRoot answer"));
    };
    let answer = ColumnAnswer {
        over,
        sidecars,
        received_at,
    };
    let settled = take_combined_column_answer(server, asked, answer, on_checked);
    follow_column_attempts(settled, ctx);
}

/// A `DataColumnsByRoot` answer as it arrived.
struct ColumnAnswer {
    /// The connection it came over.
    over: ConnectionId,
    sidecars: Vec<DataColumnSidecar>,
    /// When it was delivered, for the telemetry rows.
    received_at: Instant,
}

/// [`handle_data_column_sidecars_response`] without the actor: settle at once
/// every block of an answer `asked` does not allow, and every block the
/// answer carried nothing for, and hand each other block's sidecars to checks
/// of their own, which call `on_checked` with that block's report to settle
/// once they are done. Returns the outcome of each block settled here.
fn take_combined_column_answer(
    server: &mut P2PServer,
    asked: SentColumnRequest,
    answer: ColumnAnswer,
    on_checked: impl FnOnce(ColumnReport) + Clone + Send + 'static,
) -> Vec<(ColumnRequest, ColumnAttemptOutcome)> {
    let ColumnAnswer {
        over,
        sidecars,
        received_at,
    } = answer;
    let peer = asked.peer;
    let stay = server.lifecycles.stay_of(&peer, &over);
    let blocks = asked.asks.len();
    let received = sidecars.len();
    trace!(%peer, blocks, received, "Received DataColumnsByRoot response");

    // Refused whole, and settled as a failed request, so each lookup asks its
    // columns of another peer and not of this one again.
    let shares = match split_column_answer(sidecars, &asked.asks) {
        Ok(shares) => shares,
        Err(reason) => {
            debug!(%peer, blocks, received, %reason, "Refusing a DataColumnsByRoot answer");
            return fail_column_request(server, asked);
        }
    };

    if server.blockchain.is_none() {
        debug!(%peer, blocks, "No blockchain handler available");
    }
    let mut settled = Vec::new();
    for (request, sidecars) in asked.into_requests().zip(shares) {
        let block_root = request.block_root;
        if sidecars.is_empty() {
            debug!(%peer, %block_root, "DataColumnsByRoot response carried no sidecars for this block");
            // Before the answer settles the lookup, which says what the block
            // is. One over a connection the peer no longer holds is no
            // answer of the peer that came back.
            if stay.is_some() {
                note_empty_column_answer(server, &request, received_at);
            }
            let report = ColumnReport {
                request,
                reply: ColumnReply::Answered(Vec::new()),
                stay,
            };
            if let Some(outcome) = report_column_request(server, &report) {
                settled.push((report.request, outcome));
            }
            continue;
        }
        let on_checked = on_checked.clone();
        let done: column_checks::Done = Box::new(move |verdicts| {
            on_checked(ColumnReport {
                request,
                reply: ColumnReply::Answered(verdicts),
                stay,
            });
        });
        let arrival = column_checks::ColumnArrival::received("by_root", received_at);
        column_checks::check_and_forward_then(server, sidecars, arrival, Some(done));
    }
    settled
}

/// [`take_combined_column_answer`] for a request about one block.
#[cfg(test)]
fn take_column_answer(
    server: &mut P2PServer,
    request: ColumnRequest,
    answer: ColumnAnswer,
    on_checked: impl FnOnce(ColumnReport) + Clone + Send + 'static,
) -> Option<ColumnAttemptOutcome> {
    let ColumnRequest {
        block_root,
        lookup,
        peer,
        columns,
    } = request;
    let asks = vec![ColumnAsk {
        block_root,
        columns,
        lookup,
    }];
    let asked = SentColumnRequest { peer, asks };
    let settled = take_combined_column_answer(server, asked, answer, on_checked);
    settled.into_iter().next().map(|(_, outcome)| outcome)
}

/// Check that a block range answer, on either chain, is one its request allows:
/// at least one block and no more than the slots `start_slot..=end_slot` hold,
/// every one of them at one of those slots. Returns its last block.
///
/// Judged on the answer as received, as [`check_column_range_answer`] is: a
/// block outside the range used to be dropped and the rest taken, which let a
/// peer pad an answer with as many as the wire allows, each decoded here, as
/// long as one was asked for. Reads slots alone, so it is cheap enough for the
/// actor.
fn check_block_range_answer<B>(
    blocks: &[B],
    slot: impl Fn(&B) -> u64,
    start_slot: u64,
    end_slot: u64,
) -> Result<&B, String> {
    let slots = end_slot.saturating_sub(start_slot).saturating_add(1);
    check_answer_length(blocks.len(), slots)?;
    for slot in blocks.iter().map(slot) {
        if !(start_slot..=end_slot).contains(&slot) {
            return Err(format!("slot {slot} was not asked for"));
        }
    }
    blocks.last().ok_or_else(|| "no block".to_string())
}

/// Check that a range answer is what `BeaconBlocksByRange` promises: blocks
/// "in consecutive order", strictly ascending by slot, each one's
/// `parent_root` the root of the block before it.
///
/// Ascending slots within the range requested also make the blocks unique and
/// at most `count` of them. The parent link is what keeps a peer from handing
/// over blocks that each build on some older block this node holds, every one
/// of which would cost a transition from that block's state.
///
/// The slot order is checked first, as it costs nothing. Every block's root
/// but the last is then computed once, in parallel on rayon's pool: each is a
/// whole-block merkleization, and range sync asks for its next batch only
/// once this answer is through.
fn check_range_chain<B: Sync>(
    blocks: &[B],
    slot: impl Fn(&B) -> u64,
    parent_root: impl Fn(&B) -> H256,
    root: impl Fn(&B) -> H256 + Sync,
) -> Result<(), String> {
    use rayon::prelude::*;

    for (previous, next) in neighbours(blocks) {
        let (previous_slot, next_slot) = (slot(previous), slot(next));
        if next_slot <= previous_slot {
            return Err(format!("slot {next_slot} follows slot {previous_slot}"));
        }
    }
    let Some((_, linked)) = blocks.split_last() else {
        return Ok(());
    };
    let roots: Vec<H256> = linked.par_iter().map(&root).collect();
    for ((previous, next), previous_root) in neighbours(blocks).zip(roots) {
        if parent_root(next) != previous_root {
            return Err(format!(
                "the block at slot {} does not build on the one at slot {}",
                slot(next),
                slot(previous)
            ));
        }
    }
    Ok(())
}

/// [`check_range_chain`] for a beacon answer, with the root of its last block,
/// for the next batch to be linked by, as lean's `check_lean_range_answer`
/// returns.
fn check_beacon_range_chain(blocks: &[SignedBeaconBlock]) -> Result<H256, String> {
    let root = SignedBeaconBlock::message_hash_tree_root;
    let parent_root = SignedBeaconBlock::parent_root;
    check_range_chain(blocks, SignedBeaconBlock::slot, parent_root, root)?;
    blocks
        .last()
        .map(root)
        .ok_or_else(|| "no block".to_string())
}

/// Take delivery of a range answer, checking it against what was asked for,
/// and forward whatever passes to the chain actor.
///
/// The counterpart of [`handle_lean_blocks_by_range_response`]. The by-root
/// answer has no counterpart here, because it needs none:
/// [`handle_blocks_by_root_response`] answers for both wires. An empty
/// answer to a session's request is its sender's word that the chain skipped
/// those slots ([`take_empty_range_answer`]). An answer the request does not
/// allow is refused whole ([`check_block_range_answer`]): one of more blocks
/// than slots asked for, or one with a block outside them. So is one whose blocks are not a single chain in slot order
/// ([`check_range_chain`]). The chunk-level checks that fail the whole answer,
/// on the fork digest and the SSZ shape, already ran in the codec.
///
/// `session` is the one the request recorded when it was sent, not the one
/// running now: an answer to a request sent outside any session
/// ([`request_beacon_blocks_by_range`]) is no session's batch, whichever
/// session has started since.
async fn handle_beacon_blocks_by_range_response(
    server: &mut P2PServer,
    peer: PeerId,
    blocks: Vec<SignedBeaconBlock>,
    start_slot: u64,
    end_slot: u64,
    session: Option<u64>,
    ctx: &Context<P2PServer>,
) {
    trace!(%peer, count = blocks.len(), "Received beacon blocks response");

    let received = blocks.len();
    // As on lean, and before anything is made of the answer: an empty one
    // would be taken for the running session's own.
    if session_has_ended(server, session) {
        debug!(
            %peer,
            start_slot,
            end_slot,
            received,
            "Dropping a BeaconBlocksByRange answer from a range session that has ended"
        );
        return;
    }
    if session.is_some() && drop_departed_peers_batch(server, &peer, end_slot) {
        request_next_beacon_range_batch(server, ctx).await;
        return;
    }
    if blocks.is_empty() && session.is_some() {
        take_empty_range_answer(server, &peer, start_slot, end_slot);
        request_next_beacon_range_batch(server, ctx).await;
        return;
    }
    if let Err(reason) =
        check_block_range_answer(&blocks, SignedBeaconBlock::slot, start_slot, end_slot)
    {
        debug!(
            %peer,
            start_slot,
            end_slot,
            received,
            %reason,
            "Refusing a BeaconBlocksByRange answer"
        );
        fail_recorded_range_request(server, &peer, end_slot, session);
        return;
    }

    // Refused whole, before any block reaches the chain actor: each block
    // forwarded costs a state transition there, advanced across every slot
    // skipped since its parent before its signature can be checked, so a
    // block repeated, or one more that does not build on the block before
    // it, is a transition the peer gets this node to pay for nothing.
    //
    // The check merkleizes every block, execution payload
    // included (in parallel, see `check_range_chain`), so it runs on a
    // blocking task rather than on this actor,
    // and the batch comes back as `BeaconRangeChainChecked`
    // ([`finish_beacon_blocks_by_range_response`]).
    let back = ctx.clone();
    tokio::task::spawn_blocking(move || {
        let checked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            check_beacon_range_chain(&blocks)
        }))
        .unwrap_or_else(|_| Err("the chain check panicked".to_string()));
        let message = p2p_protocol::BeaconRangeChainChecked {
            peer,
            session,
            blocks,
            start_slot,
            end_slot,
            received,
            checked,
        };
        let _ = back
            .send(message)
            .inspect_err(|err| warn!(%err, "Failed to report a range answer's chain check"));
    });
}

/// The rest of [`handle_beacon_blocks_by_range_response`], once
/// [`check_range_chain`] has run off the actor: refuse the batch if it failed,
/// else forward it to the chain actor and move range sync on.
///
/// The check ran on its own task, so the session that asked for the batch
/// may have ended meanwhile, and a later one started. A batch whose session
/// is not the one running is dropped, as an answer arriving after
/// [`P2PServer::end_range_session`] would be: every caller ends a session
/// so that its batches stop counting (the stall detector lowers
/// `range_fetched_through` and suspects the peer, for one), and a later
/// session's bookkeeping must not be completed or failed by a batch it never
/// asked for. The blocks are fetched again by whichever session needs them.
///
/// A batch no session asked for ([`request_beacon_blocks_by_range`]) is only
/// forwarded ([`forward_sessionless_range_answer`]), whatever session runs
/// now.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn finish_beacon_blocks_by_range_response(
    server: &mut P2PServer,
    peer: PeerId,
    session: Option<u64>,
    blocks: Vec<SignedBeaconBlock>,
    start_slot: u64,
    end_slot: u64,
    received: usize,
    checked: Result<H256, String>,
    ctx: &Context<P2PServer>,
) {
    let next_batch = take_checked_beacon_range_answer(
        server, peer, session, blocks, start_slot, end_slot, received, checked,
    )
    .await;
    if next_batch {
        request_next_beacon_range_batch(server, ctx).await;
    }
}

/// [`finish_beacon_blocks_by_range_response`] up to asking for the next
/// batch: all of it that needs no actor context. Returns whether the session
/// that asked for this batch wants its next one now.
#[allow(clippy::too_many_arguments)]
async fn take_checked_beacon_range_answer(
    server: &mut P2PServer,
    peer: PeerId,
    session: Option<u64>,
    blocks: Vec<SignedBeaconBlock>,
    start_slot: u64,
    end_slot: u64,
    received: usize,
    checked: Result<H256, String>,
) -> bool {
    let Some(session) = session else {
        forward_sessionless_range_answer(
            server, peer, blocks, start_slot, end_slot, received, checked,
        );
        return false;
    };
    if server.range_sync_state.as_ref().map(|state| state.id) != Some(session) {
        debug!(
            %peer,
            start_slot,
            end_slot,
            "Dropping a BeaconBlocksByRange answer from a range session that has ended"
        );
        return false;
    }
    // Again, for a peer that left while its blocks were being checked.
    if drop_departed_peers_batch(server, &peer, end_slot) {
        return true;
    }
    let last_root = match checked {
        Ok(last_root) => last_root,
        Err(reason) => {
            debug!(
                %peer,
                start_slot,
                end_slot,
                received,
                %reason,
                "Refusing a BeaconBlocksByRange answer that is not one chain in slot order"
            );
            fail_range_request(server, &peer, end_slot);
            return false;
        }
    };
    let end_slot = last_slot_answered(
        end_slot,
        blocks
            .iter()
            .map(|block| (block.slot(), block.encoded_len())),
    );

    // As on lean: the first block's parent links this batch to the one below
    // it, and the last one's root to the one above. The check passed them in
    // slot order.
    let first = blocks.first().map(|block| BatchBlock {
        slot: block.slot(),
        root: block.parent_root(),
    });
    let last = blocks.last().map(|block| BatchBlock {
        slot: block.slot(),
        root: last_root,
    });
    let first_root = blocks
        .get(1)
        .map_or(last_root, SignedBeaconBlock::parent_root);
    if let Some(first) = first
        && !links_below_the_gap(server, &peer, start_slot, first)
    {
        fail_range_request(server, &peer, end_slot);
        return server.range_sync_state.is_some();
    }

    let Some(ref blockchain) = server.blockchain else {
        // No actor to forward into. A range session makes no progress either
        // way, so it is dropped rather than spun uselessly on further
        // batches, matching handle_lean_blocks_by_range_response.
        server.end_range_session();
        debug!(%peer, "No blockchain handler available");
        return false;
    };

    let in_range = blocks.len();
    let mut highest_forwarded_slot: Option<u64> = None;
    for block in blocks {
        let slot = block.slot();

        // No block root in the failure log: reaching it means the actor
        // mailbox send failed, which `%peer` and `%slot` already identify,
        // and `message_hash_tree_root` is a whole-block merkleization
        // (execution payload included).
        let handed_over = blockchain
            .new_block(
                block,
                BlockSource::Sync,
                BlockArrival::now(),
                BlockAnnouncement::Silent,
            )
            .inspect_err(
                |err| error!(%err, %slot, %peer, "Failed to forward beacon block to blockchain"),
            );
        if handed_over.is_ok() {
            highest_forwarded_slot = highest_forwarded_slot.max(Some(slot));
        }
    }

    debug!(%peer, received, in_range, "Beacon blocks received");
    let (Some(first), Some(highest)) = (first, highest_forwarded_slot) else {
        // As on lean: nothing reached the chain actor, whose mailbox is gone.
        server.end_range_session();
        return false;
    };

    // The batch's blocks are all in the actor's mailbox now; ask for the
    // envelopes of the same span only after that. On a gloas span the next
    // batch is then held back until the answer has been delivered (see
    // `RangeSyncState::envelopes_pending`).
    //
    // The span ends at the highest block handed over, not at the end asked
    // for: past it there is no block, so no envelope, and a span reaching
    // into those slots would have every answer that stops at that block
    // followed up with a request that can only come back empty (the batch at
    // the peer's head, a batch ending in missed slots). The server still
    // judges that block's payload by its successor past the span.
    let envelope_slots = highest.saturating_sub(start_slot).saturating_add(1);
    let waiting_on_envelopes =
        request_beacon_envelopes_by_range(server, peer, start_slot, envelope_slots).await;

    // Highest slot *handed to* the actor, not the highest imported: see
    // [`range_sync_target`] for why range sync reads this beside the store's
    // head rather than the head alone.
    // As on lean: what was handed over is judged by the head.
    server.range_fetched_through = server.range_fetched_through.max(highest);
    // As on lean: judged by the end it was asked for, unless the next batch
    // shows the slots after its last block empty. A last block that never
    // reached the actor links nothing.
    let last = last.filter(|last| last.slot == highest);
    server.head_watch.note_delivery(peer, end_slot, first, last);
    server.range_tail = last;
    if let Some(last) = last {
        server.batches_awaiting_import.push_back(last.root);
    }
    settle_empty_answers(server, first.slot, first_root);
    if let Some(state) = &mut server.range_sync_state {
        state.complete_batch(end_slot);
        if range_session_exhausted(state) {
            // The session is over, but its last batch's envelopes are still
            // being asked for, and nothing waits on them any more.
            let ended = state.id;
            server.range_sync_state = None;
            release_envelope_requests_of(server, ended);
            return false;
        }
    }
    !waiting_on_envelopes
}

/// Forward the blocks of an answer to a request sent outside any range
/// session ([`request_beacon_blocks_by_range`]), once they passed
/// [`check_range_chain`]; one that failed it is dropped.
///
/// Nothing of a session's moves: no session asked for these blocks, so none
/// completes or fails a batch on them, takes their peer out, or asks for
/// their envelopes, and neither the range watermark nor the head watch
/// counts them. A block that then waits for its parent's payload has the
/// envelope asked for by root, as a gossiped one does.
fn forward_sessionless_range_answer(
    server: &P2PServer,
    peer: PeerId,
    blocks: Vec<SignedBeaconBlock>,
    start_slot: u64,
    end_slot: u64,
    received: usize,
    checked: Result<H256, String>,
) {
    if let Err(reason) = checked {
        debug!(
            %peer,
            start_slot,
            end_slot,
            received,
            %reason,
            "Dropping a sessionless BeaconBlocksByRange answer that is not one chain in slot order"
        );
        return;
    }
    let Some(ref blockchain) = server.blockchain else {
        debug!(%peer, "No blockchain handler available");
        return;
    };
    let in_range = blocks.len();
    for block in blocks {
        let slot = block.slot();
        let _ = blockchain
            .new_block(
                block,
                BlockSource::Sync,
                BlockArrival::now(),
                BlockAnnouncement::Silent,
            )
            .inspect_err(
                |err| error!(%err, %slot, %peer, "Failed to forward beacon block to blockchain"),
            );
    }
    debug!(%peer, received, in_range, "Sessionless beacon blocks received");
}

/// Retire a request whose id was answered on a protocol that never carries its
/// kind. The codec cannot produce such an answer, but if one ever arrived the
/// exchange is over all the same: leaving the entry would keep its root in the
/// matching pending map, deduplicating every later ask for it, or leave range
/// sync waiting on a request that already ended.
async fn retire_unanswered(
    server: &mut P2PServer,
    kind: PendingRequestKind,
    request_id: ReqRespRequestId,
    peer: PeerId,
    ctx: &Context<P2PServer>,
) {
    match kind {
        PendingRequestKind::Root(root) => {
            handle_fetch_failure(server, root, request_id, peer, ctx).await
        }
        PendingRequestKind::Range {
            end_slot, session, ..
        } => end_failed_range_request(server, &peer, end_slot, session, ctx).await,
        PendingRequestKind::Columns(asks) => {
            handle_column_fetch_failure(server, SentColumnRequest { peer, asks }, ctx);
        }
        PendingRequestKind::ColumnRange { .. } => {}
        PendingRequestKind::EnvelopeRoot(block_root) => {
            handle_envelope_fetch_failure(server, block_root, peer, ctx).await;
        }
        PendingRequestKind::EnvelopeRange { session, .. } => {
            release_envelope_gate(server, ctx, session).await;
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::ConnectionDirection;
    use ethlambda_network_api::sync::SyncThresholds;
    use ethlambda_state_transition::beacon::gossip::{
        IgnoreReason as GossipIgnoreReason, Outcome as GossipOutcome,
        RejectReason as GossipRejectReason,
    };
    use ethlambda_storage::{ForkCheckpoints, backend::InMemoryBackend};
    use ethlambda_types::beacon::containers::gloas;
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use ethlambda_types::enr::EnrForkId;
    use ethlambda_types::{
        block::{Block, BlockBody, MultiMessageAggregate},
        state::State,
    };
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr};
    use std::sync::Arc;

    /// A real, unconnected `P2PServer`: a loopback swarm bound to an
    /// OS-assigned port, discv5 the same way, and no bootnodes or peers. Ports
    /// `0` throughout, so this cannot collide with a running node or a
    /// sibling test.
    ///
    /// This is the smallest server `fetch_data_columns_from_peer` can run
    /// against: unlike `handle_fetch_failure` and its beacon counterpart,
    /// which also take a live actor `Context` (and which the crate has never
    /// had a harness for; see 64a6bce9), the fetch path only touches
    /// `&mut P2PServer`, so building one real server is the whole cost of
    /// testing it.
    pub(crate) async fn unconnected_server() -> P2PServer {
        let built = crate::build_swarm(crate::SwarmConfig {
            node_key: vec![3u8; 32],
            bootnodes: Vec::new(),
            listening_socket: "127.0.0.1:0".parse().expect("valid socket"),
            target_peers: crate::discovery::DEFAULT_DISCOVERY_TARGET_PEERS,
            agent_version: "ethlambda/test",
            wire: crate::WireConfig::Lean(crate::LeanWireConfig {
                validator_ids: Vec::new(),
                attestation_committee_count: 1,
                subscription_subnets: HashSet::new(),
                milliseconds_per_slot: DEFAULT_MILLISECONDS_PER_SLOT,
            }),
        })
        .expect("swarm builds");

        let (swarm_stream, swarm_handle) =
            crate::swarm_adapter::start_swarm_adapter(built.swarm, HashMap::new());
        crate::test_support::drain_swarm_events(swarm_stream);

        let discovery = crate::discovery::spawn_discovery(
            crate::discovery::DiscoverySpawnConfig {
                node_key: secp256k1::SecretKey::new(&mut rand::rngs::OsRng)
                    .secret_bytes()
                    .to_vec(),
                bind_ip: IpAddr::from(Ipv4Addr::LOCALHOST),
                discovery_port: 0,
                p2p_port: 0,
                subscription_subnets: HashSet::new(),
                attestation_committee_count: 1,
                bootnodes: Vec::new(),
                advertise_ip: None,
                target_peers: 0,
                fork_id: EnrForkId::local(),
                next_fork_digest: None,
                custody_group_count: None,
                public_addresses_only: false,
            },
            0,
            None,
        )
        .await
        .expect("discovery spawns");

        let backend = Arc::new(InMemoryBackend::new());
        let store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        // Read before `built.wire` moves into the server below; this is a
        // lean wire, so `seen_attestations_capacity` floors it to one subnet.
        let backbone_attestation_subnets = built
            .wire
            .beacon()
            .map_or(0, |beacon| beacon.attestation_subnets.len());

        P2PServer {
            swarm_handle,
            store,
            blockchain: None,
            wire: built.wire,
            subscription_allowlist: built.subscription_allowlist,
            connected_peers: HashMap::new(),
            lifecycles: Default::default(),
            coverage: Default::default(),
            custody_ledger: Default::default(),
            bad_column_peers: HashMap::new(),
            peer_table: ethlambda_network_api::PeerTableController::default(),
            peer_custody: HashMap::new(),
            peer_metadata: HashMap::new(),
            pending_root_requests: HashMap::new(),
            pending_envelope_requests: HashMap::new(),
            payload_vote_fetches: Default::default(),
            pending_column_requests: HashMap::new(),
            unasked_columns: HashMap::new(),
            outbound_requests: HashMap::new(),
            range_sync_state: None,
            range_fetched_through: 0,
            batches_awaiting_import: Default::default(),
            contradictions: Default::default(),
            range_tail: None,
            beacon_status: None,
            head_watch: crate::HeadWatch::default(),
            peer_heads: Default::default(),
            target_peers: built.target_peers,
            bootnode_addrs: HashMap::new(),
            bootnode_forks: HashMap::new(),
            bootnode_dials: Default::default(),
            redial_holds: Default::default(),
            dial_pacer: Default::default(),
            node_names: HashMap::new(),
            discovery: Some(crate::discovery::dial::DiscoveryState::new(
                discovery,
                built.local_peer_id,
            )),
            seen_blocks: ethlambda_state_transition::beacon::gossip::SeenBlocks::new(
                crate::SEEN_BLOCKS_CAPACITY,
            ),
            seen_columns: ethlambda_state_transition::beacon::gossip::SeenColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            engine_published_columns: crate::beacon::engine_columns::PublishedColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            seen_block_columns: ethlambda_state_transition::beacon::gossip::SeenBlockColumns::new(
                crate::SEEN_COLUMNS_CAPACITY,
            ),
            deferred_columns: Default::default(),
            seen_envelopes: ethlambda_state_transition::beacon::gossip::SeenEnvelopes::new(
                crate::SEEN_ENVELOPES_CAPACITY,
            ),
            seen_payload_attestations:
                ethlambda_state_transition::beacon::gossip::SeenPayloadAttestations::new(
                    crate::SEEN_PAYLOAD_ATTESTATIONS_CAPACITY,
                ),
            seen_aggregates:
                ethlambda_state_transition::beacon::gossip::aggregate::SeenAggregates::new(
                    crate::seen_aggregates_capacity(),
                    crate::seen_aggregates_capacity(),
                ),
            seen_attestations:
                ethlambda_state_transition::beacon::gossip::attestation::SeenAttestations::new(
                    crate::seen_attestations_capacity(backbone_attestation_subnets),
                ),
            seen_operations: Default::default(),
            column_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::COLUMN_VALIDATION_PERMITS,
            )),
            sync_message_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::SYNC_MESSAGE_VALIDATION_PERMITS,
            )),
            batched_checks: Default::default(),
            gossip_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::GOSSIP_VALIDATION_PERMITS,
            )),
            column_check_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::COLUMN_CHECK_PERMITS,
            )),
            gossip_column_checks: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::GOSSIP_COLUMN_CHECKS,
            )),
            by_root_check_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::BY_ROOT_CHECK_PERMITS,
            )),
            attestation_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::ATTESTATION_VALIDATION_PERMITS,
            )),
            recheck_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::RECHECK_PERMITS,
            )),
            seen_sync_messages:
                ethlambda_state_transition::beacon::gossip::sync_committee::SeenSyncCommitteeMessages::new(
                    crate::SEEN_SYNC_MESSAGES_CAPACITY,
                ),
            seen_sync_contributions:
                ethlambda_state_transition::beacon::gossip::sync_committee::SeenSyncContributions::new(
                    crate::SEEN_SYNC_AGGREGATORS_CAPACITY,
                    crate::SEEN_SYNC_DATA_CAPACITY,
                ),
            sync_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::SYNC_VALIDATION_PERMITS,
            )),
            payload_attestation_pool: Default::default(),
            builder_market: Default::default(),
            builder_validation_permits: std::sync::Arc::new(tokio::sync::Semaphore::new(
                crate::BUILDER_VALIDATION_PERMITS,
            )),
            attester_slashing_validation_permits: std::sync::Arc::new(
                tokio::sync::Semaphore::new(crate::ATTESTER_SLASHING_VALIDATION_PERMITS),
            ),
            sync_committee_pool: Default::default(),
            gossip_events: None,
            aggregator_subnets: HashMap::new(),
            parked_votes: Default::default(),
            peer_scoring: None,
        }
    }

    #[tokio::test]
    async fn fetch_data_columns_with_no_peers_is_dropped_and_counted() {
        let mut server = unconnected_server().await;
        let block_root = H256::repeat_byte(0xAB);

        let before = metrics::data_column_fetch_failures_total("no_peers");

        // Must not panic despite there being nobody to ask, and must not
        // leave a `pending_column_requests` entry behind: nothing will ever
        // answer a request that was never sent, so an entry here would be
        // stuck forever, deduplicating away every future retry.
        let sent = fetch_data_columns_from_peer(&mut server, block_root, vec![1, 2, 3]).await;

        assert!(!sent, "no connected peers means nothing can be sent");
        assert!(
            server.pending_column_requests.is_empty(),
            "a send that never happened must not be tracked as pending"
        );
        assert_eq!(
            metrics::data_column_fetch_failures_total("no_peers"),
            before + 1,
            "the no-peers path must count itself as a failed attempt"
        );
    }

    /// [`group_columns_by_custody_peer`] for a block nothing depends on.
    fn group(
        server: &P2PServer,
        columns: &[u64],
        exclude: &[PeerId],
        missed: &[(PeerId, u64)],
        retry_missed: bool,
    ) -> (HashMap<PeerId, Vec<u64>>, Vec<u64>) {
        let history = AskHistory {
            root: H256::ZERO,
            slot: Some(100),
            exclude: &exclude.iter().copied().collect(),
            missed: &missed.iter().copied().collect(),
            retry_missed,
        };
        group_columns_by_custody_peer(server, columns, history)
    }

    #[tokio::test]
    async fn columns_are_grouped_onto_the_peers_that_custody_them() {
        let mut server = unconnected_server().await;
        let holder_of_1 = PeerId::random();
        let holder_of_2 = PeerId::random();
        let holder_of_both = PeerId::random();
        for peer in [holder_of_1, holder_of_2, holder_of_both] {
            server
                .connected_peers
                .insert(peer, ConnectionDirection::Inbound);
        }
        server.peer_custody.insert(holder_of_1, vec![1]);
        server.peer_custody.insert(holder_of_2, vec![2]);
        server.peer_custody.insert(holder_of_both, vec![1, 2]);

        let (by_peer, uncovered) = group(&server, &[1, 2], &[], &[], true);

        // Column 3 is nobody's, so it is reported rather than pinned on a peer
        // that would answer empty.
        let (_, uncovered_3) = group(&server, &[3], &[], &[], true);
        assert_eq!(uncovered_3, vec![3]);

        assert!(uncovered.is_empty());
        // Every column went somewhere that holds it.
        for (peer, columns) in &by_peer {
            let custody = &server.peer_custody[peer];
            assert!(columns.iter().all(|column| custody.contains(column)));
        }
        let total: usize = by_peer.values().map(Vec::len).sum();
        assert_eq!(total, 2);
    }

    #[tokio::test]
    async fn a_peer_whose_custody_is_unknown_is_never_assumed_to_hold_a_column() {
        let mut server = unconnected_server().await;
        let unknown = PeerId::random();
        server
            .connected_peers
            .insert(unknown, ConnectionDirection::Inbound);

        // Absent must read as "no opinion", not "custodies nothing" and not
        // "custodies everything": the caller has its own random fallback for
        // this, and silently treating unknown as a holder would put us back to
        // asking arbitrary peers for specific columns.
        let (by_peer, uncovered) = group(&server, &[7], &[], &[], true);

        assert!(by_peer.is_empty());
        assert_eq!(uncovered, vec![7]);
    }

    #[tokio::test]
    async fn a_range_prefetch_falls_back_only_to_peers_that_have_said_nothing() {
        // The follower stalled on mainnet with a block whose columns no known
        // custodian held: the by-root path asks someone anyway, the range path
        // asked no one, and the columns only arrived when the peer set churned.
        // A peer that has told us what it keeps has answered the question; one
        // that has told us nothing has not, and is the only worthwhile guess.
        let mut server = unconnected_server().await;
        let silent = PeerId::random();
        let known = PeerId::random();
        server
            .connected_peers
            .insert(silent, ConnectionDirection::Inbound);
        server
            .connected_peers
            .insert(known, ConnectionDirection::Inbound);
        server.peer_custody.insert(known, vec![4]);

        assert_eq!(peers_of_unknown_custody(&server), vec![silent]);
    }

    #[tokio::test]
    async fn the_unknown_custody_fallback_asks_no_more_peers_than_it_is_allowed() {
        let mut server = unconnected_server().await;
        for _ in 0..5 {
            server
                .connected_peers
                .insert(PeerId::random(), ConnectionDirection::Inbound);
        }

        // A range answer is megabytes when it lands, so the speculative ask is
        // a couple of peers, not every peer that has said nothing.
        assert_eq!(unknown_custody_range_peers(&server, 0).len(), 2);
    }

    #[tokio::test]
    async fn a_column_is_covered_only_by_a_connected_peer_known_to_keep_it() {
        // A fresh follower's first range batch went out with two peers and
        // almost no custody known, and came back with no columns. The batch is
        // now held until this says every custody column has somewhere to go,
        // so it must not count a peer that has said nothing, nor one that has
        // left.
        let mut server = unconnected_server().await;
        let keeps_4 = PeerId::random();
        let silent = PeerId::random();
        let departed = PeerId::random();
        server
            .connected_peers
            .insert(keeps_4, ConnectionDirection::Inbound);
        server
            .connected_peers
            .insert(silent, ConnectionDirection::Inbound);
        server.peer_custody.insert(keeps_4, vec![4]);
        server.peer_custody.insert(departed, vec![5]);

        assert_eq!(
            columns_without_known_custodian(&server, &[4, 5, 6]),
            vec![5, 6]
        );
    }

    #[test]
    fn only_a_range_reaching_fulu_waits_for_column_custodians() {
        let config = Config::mainnet();
        let first_fulu_slot =
            config.fulu_fork_epoch * ethlambda_types::beacon::preset::slots_per_epoch();
        let custody = [4, 5];

        // Every slot before fulu: no columns exist, so nothing to wait for.
        assert!(!range_needs_columns(
            &config,
            &custody,
            &(first_fulu_slot - 64..first_fulu_slot)
        ));
        // A batch whose last slot is fulu's first does fetch columns.
        assert!(range_needs_columns(
            &config,
            &custody,
            &(first_fulu_slot - 63..first_fulu_slot + 1)
        ));
        // A node custodying nothing never asks for columns.
        assert!(!range_needs_columns(
            &config,
            &[],
            &(first_fulu_slot..first_fulu_slot + 64)
        ));
    }

    #[tokio::test]
    async fn an_excluded_peer_is_not_chosen_even_when_it_custodies_the_column() {
        let mut server = unconnected_server().await;
        let failed = PeerId::random();
        server
            .connected_peers
            .insert(failed, ConnectionDirection::Inbound);
        server.peer_custody.insert(failed, vec![4]);

        // The exclusion set is how a retry avoids the peer that just failed;
        // custody must not override it, or a retry would loop on one peer.
        let (by_peer, uncovered) = group(&server, &[4], &[failed], &[], true);

        assert!(by_peer.is_empty());
        assert_eq!(uncovered, vec![4]);
    }

    #[tokio::test]
    async fn a_custodian_that_missed_a_column_is_asked_after_the_others() {
        let mut server = unconnected_server().await;
        let first = PeerId::random();
        let second = PeerId::random();
        for peer in [first, second] {
            server
                .connected_peers
                .insert(peer, ConnectionDirection::Inbound);
            server.peer_custody.insert(peer, vec![4]);
        }
        let (asked_first, _) = group(&server, &[4], &[], &[], true);
        let tried = *asked_first.keys().next().expect("a custodian is chosen");
        let other = if tried == first { second } else { first };

        // A retry tries the custodian that has not missed this column yet.
        let (by_peer, _) = group(&server, &[4], &[], &[(tried, 4)], true);
        assert_eq!(by_peer, HashMap::from([(other, vec![4])]));

        // And comes back to one that has, rather than to nobody: at the tip a
        // custodian may simply not have had the column yet.
        let missed = [(first, 4), (second, 4)];
        let (by_peer, uncovered) = group(&server, &[4], &[], &missed, true);
        assert_eq!(by_peer.values().flatten().count(), 1);
        assert!(uncovered.is_empty());

        // Past the tip nothing is still arriving, so it does not.
        let (by_peer, uncovered) = group(&server, &[4], &[], &missed, false);
        assert!(by_peer.is_empty());
        assert_eq!(uncovered, vec![4]);
    }

    const CONNECTION: usize = 1;

    fn connection(id: usize) -> ConnectionId {
        ConnectionId::new_unchecked(id)
    }

    /// A peer connected at `now` over [`CONNECTION`], as the swarm's event
    /// leaves it.
    fn connect(server: &mut P2PServer, now: Instant) -> PeerId {
        let peer = PeerId::random();
        let inbound = ConnectionDirection::Inbound;
        server.connected_peers.insert(peer, inbound);
        server
            .lifecycles
            .connected(peer, connection(CONNECTION), inbound, now);
        peer
    }

    type Commands = tokio::sync::mpsc::UnboundedReceiver<crate::swarm_adapter::SwarmCommand>;

    /// Have what `server` sends from here on land in the returned receiver.
    fn capture(server: &mut P2PServer) -> Commands {
        let (handle, commands) = crate::swarm_adapter::SwarmHandle::capturing();
        server.swarm_handle = handle;
        commands
    }

    /// What was sent since the last call: the reason of each `Goodbye`, and a
    /// `None` for each disconnect.
    fn farewells(commands: &mut Commands) -> Vec<(PeerId, Option<u64>)> {
        use crate::swarm_adapter::SwarmCommand;
        let mut said = Vec::new();
        while let Ok(command) = commands.try_recv() {
            match command {
                SwarmCommand::SendRequest {
                    peer,
                    request: Request::Goodbye(goodbye),
                    protocol: ReqRespProtocol::BeaconGoodbye,
                    ..
                } => said.push((peer, Some(goodbye.reason))),
                SwarmCommand::Disconnect { peer, .. } => said.push((peer, None)),
                _ => {}
            }
        }
        said
    }

    /// A context for the handlers that take one. What they schedule goes to an
    /// actor of its own, so nothing of it reaches the server under test.
    pub(crate) async fn elsewhere() -> spawned_concurrency::tasks::ActorRef<P2PServer> {
        use spawned_concurrency::tasks::ActorStart as _;
        unconnected_server().await.start()
    }

    /// Deliver `response` as the swarm would, as `peer`'s answer to a request
    /// on `protocol` whose id is `request_id`.
    async fn deliver(
        server: &mut P2PServer,
        ctx: &Context<P2PServer>,
        (peer, over): (PeerId, ConnectionId),
        request_id: ReqRespRequestId,
        response: Response,
    ) {
        let end = OutboundEnd {
            peer,
            request_id,
            outcome: OutboundOutcome::Answered {
                connection_id: over,
                response,
            },
        };
        handle_outbound_end(server, end, ctx).await;
    }

    /// The id of a request the swarm took, for an answer to name.
    async fn request_id(server: &P2PServer, protocol: ReqRespProtocol) -> ReqRespRequestId {
        let ping = Request::Ping(Ping { seq_number: 0 });
        server
            .swarm_handle
            .send_request(PeerId::random(), ping, protocol)
            .await
            .expect("the swarm is running")
    }

    fn status_on(fork_digest: [u8; 4], version: StatusVersion, head_slot: u64) -> BeaconStatus {
        let status = crate::beacon::messages::StatusV2 {
            fork_digest,
            finalized_root: H256::ZERO,
            finalized_epoch: 0,
            head_root: H256::repeat_byte(9),
            head_slot,
            earliest_available_slot: 77,
        };
        beacon_handler::status_in_version(&status, version)
    }

    /// Have `peer`, connected at `start` over [`CONNECTION`], leave three
    /// probes unanswered and be closed for it, at 90 s.
    fn close_for_silence(server: &mut P2PServer, peer: PeerId, start: Instant) {
        use crate::peer_lifecycle::{CloseReason, Due};
        let at = |seconds| start + Duration::from_secs(seconds);
        let over = connection(CONNECTION);
        assert!(server.lifecycles.status_accepted(&peer, &over, start));
        for seconds in [45, 60, 75] {
            assert_eq!(
                server.lifecycles.sweep(at(seconds), None),
                [Due::Probe(peer)]
            );
        }
        let due = [Due::Disconnect(peer, CloseReason::Unresponsive)];
        assert_eq!(server.lifecycles.sweep(at(90), None), due);
    }

    /// A `Status` request from a peer whose close for silence has begun gives
    /// back nothing the close is about to drop: no coverage on beacon, and on
    /// lean nothing to sync towards.
    #[tokio::test]
    async fn a_status_request_from_a_peer_closed_for_silence_is_not_taken() {
        let start = Instant::now();
        let over = connection(CONNECTION);

        let mut server = crate::test_support::scheduled_beacon_server().await;
        let peer = connect(&mut server, start);
        close_for_silence(&mut server, peer, start);
        let wire = server.wire.beacon().expect("a beacon wire");
        let (ours, wall_slot) = (wire.fork_digest, wire.wall_slot());
        let status = status_on(ours, StatusVersion::V2, wall_slot);
        let judged = accept_beacon_status(&mut server, peer, over, &status, unix_now_ms());
        assert_eq!(judged, None);
        assert!(!server.coverage.has_status_on(&peer, ours));

        let mut server = unconnected_server().await;
        let peer = connect(&mut server, start);
        close_for_silence(&mut server, peer, start);
        let finalized = server.store.latest_finalized().expect("a checkpoint");
        let head = Checkpoint {
            slot: 40,
            root: H256::repeat_byte(0xBB),
        };
        let status = Status { finalized, head };
        let verdict = accept_lean_status(&mut server, peer, over, &status);
        assert_eq!(verdict, LeanStatusVerdict::Ignored);
    }

    /// The peer this node closed for silence answers the `Status` it was asked
    /// for, and is on another network: it is told why, once, and sent away in
    /// the close already counted, whose disconnect is asked for again on its
    /// own schedule rather than begun anew.
    #[tokio::test]
    async fn a_foreign_status_answer_after_a_close_for_silence_is_the_same_close() {
        use crate::peer_lifecycle::{CloseReason, Due};

        let mut server = crate::test_support::scheduled_beacon_server().await;
        let context = elsewhere().await;
        let protocol = ReqRespProtocol::BeaconStatusV2;
        let id = request_id(&server, protocol).await;
        let mut commands = capture(&mut server);
        let start = Instant::now();
        let peer = connect(&mut server, start);
        close_for_silence(&mut server, peer, start);
        server.count_close(&peer);

        let foreign = status_on([0xde, 0xad, 0xbe, 0xef], StatusVersion::V2, 0);
        for _ in 0..2 {
            let payload = ResponsePayload::Status(foreign.clone());
            let from = (peer, connection(CONNECTION));
            deliver(
                &mut server,
                &context.context(),
                from,
                id,
                Response::success(payload),
            )
            .await;
        }
        assert_eq!(farewells(&mut commands), [(peer, Some(2))]);
        assert!(server.lifecycles.is_sent_away(&peer));
        assert_eq!(server.lifecycles.close_to_count(&peer), None);
        let at = |ms| start + Duration::from_millis(ms);
        assert_eq!(server.lifecycles.sweep(at(90_600), None), []);
        let due = [Due::Disconnect(peer, CloseReason::OtherNetwork)];
        assert_eq!(server.lifecycles.sweep(at(91_000), None), due);
    }

    /// What this node asks or tells a peer about its stay is bound to the
    /// connections of that stay: a probe, a `Status` request, a `Goodbye`. A
    /// request queued behind a reconnect is dropped by the swarm adapter then
    /// (`LiveConnections::admits`), not taken to the peer that came back.
    #[tokio::test]
    async fn what_is_said_about_a_stay_is_bound_to_its_connections() {
        use crate::swarm_adapter::SwarmCommand;

        let start = Instant::now();
        let (first, second) = (connection(CONNECTION), connection(2));
        let beacon = crate::test_support::scheduled_beacon_server().await;
        let lean = unconnected_server().await;
        for (mut server, expected) in [
            (
                beacon,
                vec![
                    ReqRespProtocol::BeaconPing,
                    ReqRespProtocol::BeaconStatusV2,
                    ReqRespProtocol::BeaconGoodbye,
                ],
            ),
            (lean, vec![ReqRespProtocol::LeanStatus]),
        ] {
            let mut commands = capture(&mut server);
            let peer = connect(&mut server, start);
            server
                .lifecycles
                .connected(peer, second, ConnectionDirection::Outbound, start);
            server.probe_peer(peer);
            server.ask_for_status(peer);
            if server.wire.is_beacon() {
                let foreign = status_on([0xde, 0xad, 0xbe, 0xef], StatusVersion::V1, 0);
                accept_beacon_status(&mut server, peer, first, &foreign, unix_now_ms());
            }
            let mut sent = Vec::new();
            while let Ok(command) = commands.try_recv() {
                if let SwarmCommand::SendRequest {
                    protocol,
                    only_over,
                    ..
                } = command
                {
                    let bound: HashSet<ConnectionId> =
                        only_over.unwrap_or_default().into_iter().collect();
                    assert_eq!(bound, HashSet::from([first, second]), "{protocol:?}");
                    sent.push(protocol);
                }
            }
            assert_eq!(sent, expected);
        }
    }

    /// Either version, however often it says so: what it claimed is withdrawn,
    /// it is told why once, and it is gone within a second though it never
    /// reads the reason.
    #[tokio::test]
    async fn a_status_from_another_network_is_told_why_once_and_closed() {
        for version in [StatusVersion::V1, StatusVersion::V2] {
            let mut server = crate::test_support::scheduled_beacon_server().await;
            let mut commands = capture(&mut server);
            let now = Instant::now();
            let peer = connect(&mut server, now);
            let over = connection(CONNECTION);
            let now_ms = unix_now_ms();
            let wire = server.wire.beacon().expect("a beacon wire");
            let (ours, wall_slot) = (wire.fork_digest, wire.wall_slot());

            // On this network first: accepted, its head counted, its subnet
            // covered.
            let status = status_on(ours, version, wall_slot);
            let judged = accept_beacon_status(&mut server, peer, over, &status, now_ms);
            assert_eq!(judged, Some(StatusDigest::Current));
            let topic = crate::beacon::topics::attestation_topic_name(ours, 7);
            let schedule = server.wire.beacon().expect("beacon").schedule.clone();
            server.coverage.subscribed(&schedule, peer, &topic);
            let head = H256::repeat_byte(9);
            peer_heads::observe(&mut server, peer, wall_slot, head);
            assert_eq!(server.peer_heads.claimed_head(&peer), Some(wall_slot));
            assert_eq!(
                server.custody_ledger.claims_to_serve(&peer, 76),
                version == StatusVersion::V1,
                "a version 2 Status says where what it can serve starts"
            );
            assert_eq!(farewells(&mut commands), []);

            let elsewhere = status_on([0xde, 0xad, 0xbe, 0xef], version, wall_slot);
            let judged = accept_beacon_status(&mut server, peer, over, &elsewhere, now_ms);
            assert_eq!(judged, Some(StatusDigest::Foreign));
            for _ in 0..2 {
                let judged = accept_beacon_status(&mut server, peer, over, &elsewhere, now_ms);
                assert_eq!(judged, None, "already on its way out");
            }
            assert_eq!(farewells(&mut commands), [(peer, Some(2))]);
            assert_eq!(server.peer_heads.claimed_head(&peer), None);
            assert!(
                server
                    .coverage
                    .peers_per_attestation_subnet(ours)
                    .is_empty()
            );

            let due = server.lifecycles.sweep(now + Duration::from_secs(2), None);
            let reason = crate::peer_lifecycle::CloseReason::OtherNetwork;
            assert_eq!(due, [crate::peer_lifecycle::Due::Disconnect(peer, reason)]);
        }
    }

    /// Right after a boundary a peer still on the digest it retired may only
    /// have a slow clock. It is not counted and not closed, and it is asked
    /// again at once; a moment later the same answer closes it.
    #[tokio::test]
    async fn a_status_on_the_digest_just_retired_is_asked_for_again() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let mut commands = capture(&mut server);
        let now = Instant::now();
        let peer = connect(&mut server, now);
        let over = connection(CONNECTION);
        let wire = server.wire.beacon().expect("a beacon wire");
        let boundary = wire.schedule.entries().last().expect("never empty");
        let retired = wire.schedule.digest_at(boundary.activation_epoch - 1);
        let epoch_ms =
            wire.config.slot_duration_ms * ethlambda_types::beacon::preset::slots_per_epoch();
        let crossed_ms = wire.genesis_time * 1000 + boundary.activation_epoch * epoch_ms;

        let status = status_on(retired, StatusVersion::V2, 5);
        let judged = accept_beacon_status(&mut server, peer, over, &status, crossed_ms + 100);
        assert_eq!(judged, Some(StatusDigest::JustRetired));
        assert!(!server.coverage.has_status_on(&peer, retired));
        assert_eq!(farewells(&mut commands), []);
        let again = [crate::peer_lifecycle::Due::Recheck(peer)];
        assert_eq!(server.lifecycles.sweep(Instant::now(), None), again);

        let judged = accept_beacon_status(&mut server, peer, over, &status, crossed_ms + 600);
        assert_eq!(judged, Some(StatusDigest::Foreign));
        assert_eq!(farewells(&mut commands), [(peer, Some(2))]);
    }

    /// The exchange ending, however it ends, is the peer having read it: there
    /// is nothing left to wait for. One that ends for a peer not being sent
    /// away closes nobody.
    #[tokio::test]
    async fn the_end_of_a_goodbye_closes_the_peer_at_once() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let mut commands = capture(&mut server);
        let now = Instant::now();
        let goodbye = ReqRespProtocol::BeaconGoodbye;
        let staying = connect(&mut server, now);
        note_request_failure(&mut server, staying, connection(CONNECTION), goodbye);
        assert_eq!(farewells(&mut commands), []);

        for answers in [true, false] {
            let peer = connect(&mut server, now);
            assert!(send_away(&mut server, peer, now));
            assert_eq!(farewells(&mut commands), [(peer, Some(2))]);
            // Over a connection it no longer holds, it ends nothing.
            note_request_failure(&mut server, peer, connection(99), goodbye);
            assert_eq!(farewells(&mut commands), []);
            let over = connection(CONNECTION);
            if answers {
                let payload = ResponsePayload::Goodbye(Goodbye { reason: 1 });
                let response = Response::success(payload);
                note_answer(&mut server, peer, over, goodbye, &response);
            } else {
                note_request_failure(&mut server, peer, over, goodbye);
            }
            assert_eq!(farewells(&mut commands), [(peer, None)]);
        }
    }

    /// The answer to this node's own `Status`, delivered as the swarm delivers
    /// it, is judged like a request is.
    #[tokio::test]
    async fn a_status_answer_from_another_network_is_acted_on() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let context = elsewhere().await;
        let protocol = ReqRespProtocol::BeaconStatusV2;
        let id = request_id(&server, protocol).await;
        let mut commands = capture(&mut server);
        let peer = connect(&mut server, Instant::now());
        let status = status_on([0xde, 0xad, 0xbe, 0xef], StatusVersion::V2, 5);
        let from = (peer, connection(CONNECTION));
        let response = Response::success(ResponsePayload::Status(status));
        deliver(&mut server, &context.context(), from, id, response).await;
        assert_eq!(farewells(&mut commands), [(peer, Some(2))]);
        assert_eq!(server.peer_heads.claimed_head(&peer), None);
    }

    /// A `Status` answer left over from before its peer reconnected is nobody's:
    /// the handshake of the peer that came back still waits for its own answer,
    /// and its claims stand whatever network the old one names.
    #[tokio::test]
    async fn a_status_from_before_a_reconnect_changes_nothing() {
        let context = elsewhere().await;
        let beacon = crate::test_support::scheduled_beacon_server().await;
        let lean = unconnected_server().await;
        for mut server in [beacon, lean] {
            let ours = server.wire.beacon().map(|wire| wire.fork_digest);
            let protocol = match ours {
                Some(_) => ReqRespProtocol::BeaconStatusV2,
                None => ReqRespProtocol::LeanStatus,
            };
            let id = request_id(&server, protocol).await;
            let mut commands = capture(&mut server);
            let peer = connect(&mut server, Instant::now());
            let wall_slot = crate::wall_clock_slot(&server.store);
            let claimed = H256::repeat_byte(7);
            peer_heads::observe(&mut server, peer, wall_slot, claimed);
            assert_eq!(server.peer_heads.claimed_head(&peer), Some(wall_slot));
            server.peer_heads.begin_status_request(peer, wall_slot);

            // One this node would accept, then one it would send a peer away for.
            let past_its_head = Status {
                finalized: Checkpoint {
                    root: claimed,
                    slot: 9,
                },
                head: Checkpoint {
                    root: claimed,
                    slot: 8,
                },
            };
            let stale = match ours {
                Some(ours) => [ours, [0xde, 0xad, 0xbe, 0xef]]
                    .map(|digest| ResponsePayload::Status(status_on(digest, StatusVersion::V2, 1))),
                None => {
                    [build_status(&server.store), past_its_head].map(ResponsePayload::LeanStatus)
                }
            };
            for payload in stale {
                let from = (peer, connection(99));
                let response = Response::success(payload);
                // Acted on, it could start a range sync, whose request would
                // wait for a swarm that is not there.
                let ctx = context.context();
                let delivered = deliver(&mut server, &ctx, from, id, response);
                tokio::time::timeout(Duration::from_secs(5), delivered)
                    .await
                    .expect("nothing is asked of anyone");
                assert!(server.peer_heads.is_awaiting_answer(&peer));
                assert_eq!(server.peer_heads.claimed_head(&peer), Some(wall_slot));
                assert!(!server.lifecycles.is_closing(&peer));
            }
            // Nor does one that was refused, or failed with its connection.
            let refusal = Response::error(ResponseCode::SERVER_ERROR, error_message("busy"));
            let from = (peer, connection(99));
            deliver(&mut server, &context.context(), from, id, refusal).await;
            let failure = OutboundEnd {
                peer,
                request_id: id,
                outcome: OutboundOutcome::Failed {
                    connection_id: Some(connection(99)),
                    error: request_response::OutboundFailure::ConnectionClosed,
                },
            };
            handle_outbound_end(&mut server, failure, &context.context()).await;
            assert!(server.peer_heads.is_awaiting_answer(&peer));
            assert_eq!(farewells(&mut commands), []);
        }
    }

    /// Sent away for good, a peer is not let back in by a `Status` that says
    /// the right thing, is asked for no column, and is counted on for none.
    #[tokio::test]
    async fn a_peer_being_sent_away_is_not_taken_back_or_asked_for_columns() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let mut commands = capture(&mut server);
        let now = Instant::now();
        let peer = connect(&mut server, now);
        let over = connection(CONNECTION);
        server.peer_custody.insert(peer, vec![5]);
        assert_eq!(columns_custodied_by(&server, 5), [peer]);

        let wire = server.wire.beacon().expect("a beacon wire");
        let (ours, wall_slot) = (wire.fork_digest, wire.wall_slot());
        let foreign = status_on([0xde, 0xad, 0xbe, 0xef], StatusVersion::V2, wall_slot);
        let now_ms = unix_now_ms();
        let judged = accept_beacon_status(&mut server, peer, over, &foreign, now_ms);
        assert_eq!(judged, Some(StatusDigest::Foreign));
        assert_eq!(farewells(&mut commands), [(peer, Some(2))]);

        let right = status_on(ours, StatusVersion::V2, wall_slot);
        let judged = accept_beacon_status(&mut server, peer, over, &right, now_ms);
        assert_eq!(judged, None);
        assert!(!server.coverage.has_status_on(&peer, ours));
        assert_eq!(columns_custodied_by(&server, 5), []);
        let (by_peer, uncovered) = group(&server, &[5], &[], &[], true);
        assert!(by_peer.is_empty());
        assert_eq!(uncovered, [5]);
        server.peer_custody.remove(&peer);
        assert_eq!(peers_of_unknown_custody(&server), []);
    }

    /// Liveness is an answer to something this node asked, over a connection
    /// the peer still holds. A refusal is not one, and neither is anything from
    /// before the peer reconnected.
    #[tokio::test]
    async fn only_an_answer_over_a_held_connection_counts_as_life() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let context = elsewhere().await;
        let protocol = ReqRespProtocol::BeaconPing;
        let id = request_id(&server, protocol).await;
        let pong = || Response::success(ResponsePayload::Pong(Ping { seq_number: 0 }));
        let refusal = || Response::error(ResponseCode::SERVER_ERROR, error_message("busy"));
        let cases = [
            (pong(), CONNECTION, true),
            (pong(), 99, false),
            (refusal(), CONNECTION, false),
        ];
        for (response, over, is_alive) in cases {
            let start = Instant::now();
            let peer = connect(&mut server, start);
            let current = connection(CONNECTION);
            server.lifecycles.status_accepted(&peer, &current, start);
            let from = (peer, connection(over));
            deliver(&mut server, &context.context(), from, id, response).await;
            // When its first probe is due, unless the answer, which came after
            // it connected, put that off.
            let first_probe = start + crate::peer_lifecycle::FIRST_PROBE_AFTER;
            let due = server.lifecycles.sweep(first_probe, None);
            let probe = crate::peer_lifecycle::Due::Probe(peer);
            assert_eq!(due.contains(&probe), !is_alive, "answer over {over}");
            server.lifecycles.disconnected(&peer, &current);
        }
    }

    /// A peer that speaks neither version is asked once in each and no more,
    /// and the second question buys it no time: its one deadline runs from when
    /// it connected.
    #[tokio::test]
    async fn the_status_1_fallback_shares_the_first_deadline() {
        let mut server = crate::test_support::scheduled_beacon_server().await;
        let start = Instant::now();
        let peer = connect(&mut server, start);
        let (v1, v2) = (
            ReqRespProtocol::BeaconStatusV1,
            ReqRespProtocol::BeaconStatusV2,
        );
        let wall_slot = crate::wall_clock_slot(&server.store);
        server.peer_heads.begin_status_request(peer, wall_slot);
        assert!(on_status_failure(&mut server, peer, v2, true));
        assert!(!on_status_failure(&mut server, peer, v1, true));
        assert!(!server.peer_heads.is_awaiting_answer(&peer));

        let at = |seconds| start + Duration::from_secs(seconds);
        assert_eq!(server.lifecycles.sweep(at(24), None), []);
        let reason = crate::peer_lifecycle::CloseReason::NoStatus;
        let due = [crate::peer_lifecycle::Due::Disconnect(peer, reason)];
        assert_eq!(server.lifecycles.sweep(at(25), None), due);
        assert_eq!(server.lifecycles.sweep(at(25), None), []);
    }

    /// Lean's `Status` names no network. Two chains are told apart only by
    /// finality that both sides know, so a peer ahead, behind or at its anchor
    /// is left alone.
    #[tokio::test]
    async fn a_lean_status_is_judged_by_the_finality_both_sides_know() {
        let mut server = unconnected_server().await;
        let genesis = server.store.head().expect("a head");
        let finalized = server.store.latest_finalized().expect("a checkpoint");
        assert_eq!(finalized.slot, 0);
        let other = H256::repeat_byte(0xBB);
        let at = |slot, root| Checkpoint { root, slot };
        let status = |finalized, head| Status { finalized, head };
        let conflicts = |status: Status| lean_finality_conflicts(&server.store, &status);

        let ours = at(0, finalized.root);
        assert!(!conflicts(status(ours, at(0, genesis))));
        assert!(!conflicts(status(ours, at(40, other))));
        // A genesis state that has not filled its own root in.
        assert!(!conflicts(status(at(0, H256::ZERO), at(0, genesis))));
        // Ahead of this node's finality: nothing to compare with.
        assert!(!conflicts(status(at(30, other), at(40, other))));
        assert!(!conflicts(status(at(40, other), at(40, other))));

        assert!(conflicts(status(at(0, other), at(40, other))));
        assert!(conflicts(status(at(41, other), at(40, other))));
        assert!(conflicts(status(at(40, genesis), at(40, other))));

        // The zero root stands for a block not filled in at genesis alone.
        assert!(conflicts(status(at(5, H256::ZERO), at(40, other))));
        assert!(conflicts(status(at(40, H256::ZERO), at(40, other))));
        // At genesis both sides know the block, so it has to be this one.
        assert!(conflicts(status(at(0, H256::ZERO), at(0, other))));
        assert!(conflicts(status(at(0, other), at(0, other))));
        assert!(!conflicts(status(at(0, genesis), at(0, genesis))));
        // What stands for a finalized slot nothing has filled in is never a
        // head, at genesis or past it, however well the finality matches.
        for slot in [0, 1, 40] {
            let nameless = at(slot, H256::ZERO);
            assert!(conflicts(status(ours, nameless)), "slot {slot}");
            assert!(conflicts(status(at(0, H256::ZERO), nameless)));
        }

        // And the peer is closed for it, with no request lean does not have.
        let mut commands = capture(&mut server);
        let now = Instant::now();
        let (good, bad) = (connect(&mut server, now), connect(&mut server, now));
        let over = connection(CONNECTION);
        let same = status(ours, at(40, other));
        let verdict = accept_lean_status(&mut server, good, over, &same);
        assert_eq!(verdict, LeanStatusVerdict::Accepted);
        let different = status(at(0, other), at(40, other));
        let verdict = accept_lean_status(&mut server, bad, over, &different);
        assert_eq!(verdict, LeanStatusVerdict::Refused);
        assert_eq!(farewells(&mut commands), []);
        let due = server.lifecycles.sweep(now + Duration::from_secs(26), None);
        let reason = crate::peer_lifecycle::CloseReason::OtherNetwork;
        assert_eq!(due, [crate::peer_lifecycle::Due::Disconnect(bad, reason)]);
    }

    /// Custodians alike in every other way are each asked for their share of
    /// the blocks.
    #[tokio::test]
    async fn equally_loaded_custodians_take_turns_across_blocks() {
        let peers: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let custody: Vec<(PeerId, Option<Vec<u64>>)> =
            peers.iter().map(|peer| (*peer, Some(vec![5]))).collect();
        let mut server = beacon_server_with(&custody).await;
        let mut asked: HashMap<PeerId, usize> = HashMap::new();
        for byte in 1..=12 {
            let root = H256::repeat_byte(byte);
            assert!(fetch_data_columns_from_peer(&mut server, root, vec![5]).await);
            let pending = &server.pending_column_requests[&root];
            *asked.entry(pending.asked[&5]).or_default() += 1;
        }
        for peer in &peers {
            assert_eq!(asked.get(peer), Some(&3));
        }

        // And the columns of one block are still spread over them.
        let custody: Vec<u64> = (0..8).collect();
        for peer in &peers {
            server.peer_custody.insert(*peer, custody.clone());
        }
        let (by_peer, _) = group(&server, &custody, &[], &[], true);
        for peer in &peers {
            assert_eq!(by_peer[peer].len(), 2);
        }
    }

    /// A custodian this lookup has heard a miss from comes after one it has
    /// not asked, whatever the column was and whoever's turn it is.
    #[tokio::test]
    async fn a_retry_goes_to_custodians_not_asked_yet() {
        let (tried, fresh) = (PeerId::random(), PeerId::random());
        let custody = Some(vec![4, 5, 6]);
        let mut server = beacon_server_with(&[(tried, custody.clone()), (fresh, custody)]).await;
        // Its turn would come last.
        for _ in 0..3 {
            server.custody_ledger.assigned(fresh);
        }
        let (by_peer, _) = group(&server, &[5, 6], &[], &[(tried, 4)], false);
        assert_eq!(by_peer, HashMap::from([(fresh, vec![5, 6])]));
        let (by_peer, _) = group(&server, &[5], &[fresh], &[(tried, 4)], false);
        assert_eq!(by_peer, HashMap::from([(tried, vec![5])]));
    }

    /// A column cooling down for a custodian is asked of the others first,
    /// another column of the same peer is not, and with no other custodian it
    /// is asked all the same.
    #[tokio::test]
    async fn a_cooling_custodian_is_asked_last_and_still_asked_when_alone() {
        let (cooling, other) = (PeerId::random(), PeerId::random());
        let custody = Some(vec![4, 5]);
        let mut server = beacon_server_with(&[(cooling, custody.clone()), (other, custody)]).await;
        for byte in 1..=3 {
            let root = H256::repeat_byte(byte);
            let now = Instant::now();
            server
                .custody_ledger
                .note_empty_answer(cooling, 4, root, now);
        }
        // Its turn comes first each time.
        for _ in 0..4 {
            server.custody_ledger.assigned(other);
            let (by_peer, _) = group(&server, &[4], &[], &[], false);
            assert_eq!(by_peer, HashMap::from([(other, vec![4])]));
            let (by_peer, _) = group(&server, &[5], &[], &[], false);
            assert_eq!(by_peer, HashMap::from([(cooling, vec![5])]));
        }
        let (by_peer, uncovered) = group(&server, &[4], &[other], &[], false);
        assert_eq!(by_peer, HashMap::from([(cooling, vec![4])]));
        assert!(uncovered.is_empty());
    }

    /// The same for a custodian whose `Status` starts after the block (at slot
    /// 100 here): its own word that it does not have it.
    #[tokio::test]
    async fn a_custodian_that_starts_later_is_asked_after_one_that_has_the_slot() {
        let (later, other) = (PeerId::random(), PeerId::random());
        let custody = Some(vec![4]);
        let mut server = beacon_server_with(&[(later, custody.clone()), (other, custody)]).await;
        server.custody_ledger.note_available_from(later, 101);
        for _ in 0..4 {
            server.custody_ledger.assigned(other);
            let (by_peer, _) = group(&server, &[4], &[], &[], false);
            assert_eq!(by_peer, HashMap::from([(other, vec![4])]));
        }
        let (by_peer, _) = group(&server, &[4], &[other], &[], false);
        assert_eq!(by_peer, HashMap::from([(later, vec![4])]));
        server.custody_ledger.note_available_from(later, 100);
        let (by_peer, _) = group(&server, &[4], &[], &[], false);
        assert_eq!(by_peer, HashMap::from([(later, vec![4])]));
    }

    /// Of the peers that have not said what they custody, one whose `Status`
    /// starts after the slot is asked, for one block or for a range, only when
    /// no other can be: it has said it has no column there.
    #[tokio::test]
    async fn a_peer_of_unknown_custody_that_starts_later_is_asked_only_for_want_of_another() {
        let (mut server, roots) = held_to_empty_answers().await;
        let crate::Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![5];
        let slot = WALL_SLOT - 5;
        let root = roots[&slot];
        // Enough of them that a choice blind to the floor is all but sure to
        // land on one.
        let later: HashSet<PeerId> = (0..8)
            .map(|_| connect(&mut server, Instant::now()))
            .collect();
        for peer in &later {
            server.custody_ledger.note_available_from(*peer, slot + 1);
        }
        let by_root = |server: &P2PServer| -> Vec<PeerId> {
            let plan = plan_column_requests(server, root, &[5]);
            assert_eq!(plan.beyond_custody, None);
            plan.by_peer.into_keys().collect()
        };

        let asked = by_root(&server);
        assert_eq!(asked.len(), 1, "with nobody else it is still asked");
        assert!(later.contains(&asked[0]));
        let asked = asked_for_columns_from(&mut server, slot).await;
        assert_eq!(asked.len(), UNKNOWN_CUSTODY_RANGE_PEERS);
        assert!(asked.iter().all(|peer| later.contains(peer)));

        // One that starts at the slot, and one that has not said where.
        for floor in [Some(slot), None] {
            let covering = connect(&mut server, Instant::now());
            if let Some(floor) = floor {
                server.custody_ledger.note_available_from(covering, floor);
            }
            for _ in 0..8 {
                assert_eq!(by_root(&server), [covering]);
            }
            assert_eq!(asked_for_columns_from(&mut server, slot).await, [covering]);

            // Asked for the block and found without it, it is out of the
            // running, and the others are what is left.
            let mut lookup = column_lookup(vec![5], &[]);
            lookup.missed.insert((covering, 5));
            server.pending_column_requests.insert(root, lookup);
            let asked = by_root(&server);
            assert_eq!(asked.len(), 1);
            assert!(later.contains(&asked[0]));
            server.pending_column_requests.remove(&root);
            server.connected_peers.remove(&covering);
        }
    }

    /// A range request names its columns ascending and once each, the order
    /// its answer is held to, however the custody set was listed.
    #[tokio::test]
    async fn a_range_request_names_its_columns_ascending_and_once() {
        use crate::swarm_adapter::SwarmCommand;
        let (mut server, _) = held_to_empty_answers().await;
        let crate::Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.custody_columns = vec![9, 3, 9, 1];
        connect(&mut server, Instant::now());
        let mut commands = capture(&mut server);
        let recorded = tokio::spawn(async move {
            let mut asked = Vec::new();
            while let Some(command) = commands.recv().await {
                if let SwarmCommand::SendRequest {
                    request: Request::DataColumnsByRange(request),
                    ..
                } = command
                {
                    asked.push(request.columns.iter().copied().collect::<Vec<u64>>());
                }
            }
            asked
        });
        request_beacon_data_columns_by_range(&mut server, WALL_SLOT - 5, 1).await;
        drop(capture(&mut server));
        let asked = recorded.await.expect("recorded");
        assert!(!asked.is_empty(), "a request went out");
        for columns in asked {
            assert_eq!(columns, [1, 3, 9]);
        }
    }

    /// Who a range request for this node's columns from `start_slot` on goes
    /// to. None of them is sent it: each send is recorded and turned down.
    async fn asked_for_columns_from(server: &mut P2PServer, start_slot: u64) -> Vec<PeerId> {
        use crate::swarm_adapter::SwarmCommand;
        let mut commands = capture(server);
        let recorded = tokio::spawn(async move {
            let mut asked = Vec::new();
            while let Some(command) = commands.recv().await {
                if let SwarmCommand::SendRequest {
                    peer,
                    request: Request::DataColumnsByRange(_),
                    ..
                } = command
                {
                    asked.push(peer);
                }
            }
            asked
        });
        request_beacon_data_columns_by_range(server, start_slot, 1).await;
        // Replaces the handle, and with it the only sender to the recorder.
        drop(capture(server));
        recorded.await.expect("recorded")
    }

    /// A node whose custody grew across a restart says its columns start at
    /// the slot after the highest block it stored, which can lie past its head
    /// and past the present both. It is taken at its word: an empty answer for
    /// an earlier block is no strike, and it is asked for that block after a
    /// custodian that has it. So is one whose floor is the last slot there is.
    #[tokio::test]
    async fn a_floor_past_the_head_and_the_present_is_taken_at_its_word() {
        let (mut server, roots) = held_to_empty_answers().await;
        let wire = server.wire.beacon().expect("a beacon wire");
        let now_ms = unix_now_ms();
        let fork_digest = transition::wall_clock_digest(wire, now_ms);
        let status = |earliest_available_slot| {
            BeaconStatus::V2(crate::beacon::messages::StatusV2 {
                fork_digest,
                finalized_root: H256::ZERO,
                finalized_epoch: 0,
                head_root: H256::repeat_byte(9),
                head_slot: WALL_SLOT - 10,
                earliest_available_slot,
            })
        };
        let peer = connect(&mut server, Instant::now());
        server.peer_custody.insert(peer, vec![5]);
        let over = connection(CONNECTION);
        let grown = status(WALL_SLOT + 2);
        let judged = accept_beacon_status(&mut server, peer, over, &grown, now_ms);
        assert_eq!(judged, Some(StatusDigest::Current));
        let ledger = &server.custody_ledger;
        assert!(!ledger.claims_to_serve(&peer, WALL_SLOT + 1));
        assert!(ledger.claims_to_serve(&peer, WALL_SLOT + 2));

        for slot in [WALL_SLOT - 10, WALL_SLOT - 9, WALL_SLOT - 5] {
            answer_empty(&mut server, peer, roots[&slot]);
        }
        assert!(!cooled(&server, &peer), "it said it has none of these");

        // Its turn comes first, but for a block it said it lacks.
        let other = connect(&mut server, Instant::now());
        server.peer_custody.insert(other, vec![5]);
        server.custody_ledger.assigned(other);
        let (by_peer, _) = group(&server, &[5], &[], &[], false);
        assert_eq!(by_peer, HashMap::from([(other, vec![5])]));

        let never = status(u64::MAX);
        let judged = accept_beacon_status(&mut server, peer, over, &never, now_ms);
        assert_eq!(judged, Some(StatusDigest::Current));
        assert!(!server.custody_ledger.claims_to_serve(&peer, u64::MAX - 1));
    }

    /// The wall-clock slot of [`held_to_empty_answers`], far enough into it
    /// that no test sees the next one begin.
    const WALL_SLOT: u64 = 1_000;

    /// A beacon server whose clock stands at [`WALL_SLOT`], holding a block at
    /// each slot from 10 before it up to it, and their roots by slot.
    async fn held_to_empty_answers() -> (P2PServer, HashMap<u64, H256>) {
        let mut server = beacon_server_with(&[]).await;
        let crate::Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        let slot_seconds = 3_600;
        wire.config.slot_duration_ms = slot_seconds * 1_000;
        let now = unix_now_ms() / 1_000;
        wire.genesis_time = now - WALL_SLOT * slot_seconds - slot_seconds / 2;
        assert_eq!(wire.wall_slot(), WALL_SLOT);
        let slots: Vec<u64> = (WALL_SLOT - 10..=WALL_SLOT).collect();
        server.store = beacon_store_anchored_at(slots[0], &slots);
        let root_at = |slot: &u64| (*slot, fulu_block_at(*slot).message_hash_tree_root());
        let roots = slots.iter().map(root_at).collect();
        (server, roots)
    }

    /// A lookup for column 5 of `root` asking `peer`, answered with nothing.
    fn answer_empty(server: &mut P2PServer, peer: PeerId, root: H256) {
        let lookup = column_lookup(vec![5], &[(5, peer)]);
        server.pending_column_requests.insert(root, lookup);
        let request = column_request(root, peer, &[5]);
        note_empty_column_answer(server, &request, Instant::now());
    }

    fn cooled(server: &P2PServer, peer: &PeerId) -> bool {
        server.custody_ledger.is_cooling(peer, 5, Instant::now())
    }

    /// Delivered as the swarm delivers them: three past blocks answered with
    /// nothing cool the column down. The same answers over a connection the
    /// peer no longer holds do not.
    #[tokio::test]
    async fn three_empty_answers_cool_a_custodians_column() {
        let (mut server, roots) = held_to_empty_answers().await;
        let context = elsewhere().await;
        let protocol = ReqRespProtocol::DataColumnSidecarsByRoot;
        for (over, cools) in [(CONNECTION, true), (99, false)] {
            let peer = connect(&mut server, Instant::now());
            server.peer_custody.insert(peer, vec![5]);
            for slot in WALL_SLOT - 10..WALL_SLOT - 7 {
                assert!(!cooled(&server, &peer), "before the block at {slot}");
                let root = roots[&slot];
                let id = request_id(&server, protocol).await;
                let lookup = column_lookup(vec![5], &[(5, peer)]);
                server.pending_column_requests.insert(root, lookup);
                let kind = PendingRequestKind::Columns(vec![ColumnAsk {
                    block_root: root,
                    columns: vec![5],
                    lookup: LOOKUP,
                }]);
                server.outbound_requests.insert(id, kind);
                let nothing = ResponsePayload::DataColumnSidecars(Vec::new());
                let response = Response::success(nothing);
                let from = (peer, connection(over));
                deliver(&mut server, &context.context(), from, id, response).await;
            }
            assert_eq!(cooled(&server, &peer), cools);
        }
    }

    /// An error chunk makes a column or envelope answer the error it is, read
    /// off the wire as the codec reads it, whatever came before it. It is no
    /// sign of life, and no empty answer to hold against a custodian: one
    /// short of a cooldown stays there.
    #[tokio::test]
    async fn an_error_chunk_off_the_wire_is_neither_life_nor_an_empty_answer() {
        use crate::beacon::protocols as beacon_protocols;
        use futures::io::Cursor;
        use libp2p::StreamProtocol;
        use libp2p::request_response::Codec as _;

        let (mut server, roots) = held_to_empty_answers().await;
        let context = elsewhere().await;
        let wire = server.wire.beacon().expect("a beacon wire");
        let mut codec = crate::req_resp::Codec::beacon(crate::beacon::BeaconContext {
            config: wire.config.clone(),
            genesis_validators_root: wire.genesis_validators_root,
        });
        let mut bytes = Cursor::new(Vec::new());
        let busy = error_message("busy");
        let code = ResponseCode::RESOURCE_UNAVAILABLE;
        crate::req_resp::codec::write_error_chunk(&mut bytes, "test", code, &busy)
            .await
            .expect("written");
        let bytes = bytes.into_inner();

        // A custodian two empty answers into its window.
        let start = Instant::now();
        let over = connection(CONNECTION);
        let peer = connect(&mut server, start);
        assert!(server.lifecycles.status_accepted(&peer, &over, start));
        server.peer_custody.insert(peer, vec![5]);
        for slot in [WALL_SLOT - 10, WALL_SLOT - 9] {
            answer_empty(&mut server, peer, roots[&slot]);
        }
        server.pending_column_requests.clear();

        let column_protocol =
            StreamProtocol::new(beacon_protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1);
        let read = codec
            .read_response(&column_protocol, &mut Cursor::new(bytes.clone()))
            .await
            .expect("reads");
        assert!(matches!(read, Response::Error { .. }), "read as {read:?}");
        let id = request_id(&server, ReqRespProtocol::DataColumnSidecarsByRoot).await;
        let root = roots[&(WALL_SLOT - 5)];
        let lookup = column_lookup(vec![5], &[(5, peer)]);
        server.pending_column_requests.insert(root, lookup);
        let kind = PendingRequestKind::Columns(vec![ColumnAsk {
            block_root: root,
            columns: vec![5],
            lookup: LOOKUP,
        }]);
        server.outbound_requests.insert(id, kind);
        deliver(&mut server, &context.context(), (peer, over), id, read).await;
        assert!(
            !cooled(&server, &peer),
            "held to an error as an empty answer"
        );

        let envelope_protocol =
            StreamProtocol::new(beacon_protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);
        let read = codec
            .read_response(&envelope_protocol, &mut Cursor::new(bytes))
            .await
            .expect("reads");
        assert!(matches!(read, Response::Error { .. }), "read as {read:?}");
        let id = request_id(&server, ReqRespProtocol::ExecutionPayloadEnvelopesByRoot).await;
        let kind = PendingRequestKind::EnvelopeRoot(H256::repeat_byte(3));
        server.outbound_requests.insert(id, kind);
        deliver(&mut server, &context.context(), (peer, over), id, read).await;

        // Neither answer put its first probe off.
        let first_probe = start + crate::peer_lifecycle::FIRST_PROBE_AFTER;
        let probe = crate::peer_lifecycle::Due::Probe(peer);
        assert!(server.lifecycles.sweep(first_probe, None).contains(&probe));
    }

    /// Everything that looks like a custodian failing and is not. Each is put
    /// to a peer one empty answer short of a cooldown: it has to leave the peer
    /// there, and the next real one has to cool it.
    #[tokio::test]
    async fn only_a_custodian_that_had_the_column_is_held_to_an_empty_answer() {
        type Neutral = fn(&mut P2PServer, PeerId, &HashMap<u64, H256>);
        let cases: [(&str, Neutral); 8] = [
            ("at the tip", |server, peer, roots| {
                answer_empty(server, peer, roots[&WALL_SLOT]);
            }),
            ("in the slot after the block's", |server, peer, roots| {
                answer_empty(server, peer, roots[&(WALL_SLOT - 1)]);
            }),
            ("for a block this node does not have", |server, peer, _| {
                answer_empty(server, peer, H256::repeat_byte(1));
            }),
            ("for a block already counted", |server, peer, roots| {
                answer_empty(server, peer, roots[&(WALL_SLOT - 10)]);
            }),
            ("to a lookup since replaced", |server, peer, roots| {
                let root = roots[&(WALL_SLOT - 5)];
                let lookup = column_lookup(vec![5], &[(5, peer)]);
                server.pending_column_requests.insert(root, lookup);
                let mut request = column_request(root, peer, &[5]);
                request.lookup = LOOKUP + 1;
                note_empty_column_answer(server, &request, Instant::now());
            }),
            ("to a lookup that has ended", |server, peer, roots| {
                let request = column_request(roots[&(WALL_SLOT - 5)], peer, &[5]);
                note_empty_column_answer(server, &request, Instant::now());
            }),
            ("from before what it can serve", |server, peer, roots| {
                server
                    .custody_ledger
                    .note_available_from(peer, WALL_SLOT - 4);
                answer_empty(server, peer, roots[&(WALL_SLOT - 5)]);
                server.custody_ledger.note_available_from(peer, 0);
            }),
            (
                "of a column it never said it keeps",
                |server, peer, roots| {
                    server.peer_custody.insert(peer, vec![6]);
                    answer_empty(server, peer, roots[&(WALL_SLOT - 5)]);
                    server.peer_custody.insert(peer, vec![5]);
                },
            ),
        ];
        let (mut server, roots) = held_to_empty_answers().await;
        for (what, neutral) in cases {
            let peer = connect(&mut server, Instant::now());
            server.peer_custody.insert(peer, vec![5]);
            for slot in [WALL_SLOT - 10, WALL_SLOT - 9] {
                answer_empty(&mut server, peer, roots[&slot]);
            }
            server.pending_column_requests.clear();
            neutral(&mut server, peer, &roots);
            assert!(!cooled(&server, &peer), "held to an answer {what}");
            answer_empty(&mut server, peer, roots[&(WALL_SLOT - 2)]);
            assert!(cooled(&server, &peer), "after one {what}");
        }
    }

    /// An answer with something in it is never an empty one, and only a column
    /// that passed the checks and was new here is to its sender's credit.
    #[tokio::test]
    async fn only_a_fresh_delivery_is_to_a_peers_credit() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![5]))]).await;
        let cool = |server: &mut P2PServer| {
            for byte in 1..=3 {
                let root = H256::repeat_byte(byte);
                let now = Instant::now();
                server.custody_ledger.note_empty_answer(peer, 5, root, now);
            }
        };
        let root = H256::repeat_byte(7);
        let ignored = |reason| ColumnVerdict::Dropped(GossipOutcome::Ignore(reason));
        for verdict in [
            ignored(GossipIgnoreReason::AlreadyStored),
            ignored(GossipIgnoreReason::Overloaded),
            ColumnVerdict::Dropped(GossipOutcome::Reject(GossipRejectReason::BadSignature)),
            ColumnVerdict::Parked,
            ColumnVerdict::Unjudged,
        ] {
            cool(&mut server);
            let reply = ColumnReply::Answered(vec![(5, verdict)]);
            let mut report = reported_by(&server, peer, &[5], reply);
            report.request.block_root = root;
            report_column_request(&mut server, &report);
            let ledger = &server.custody_ledger;
            assert!(!ledger.has_delivered(&peer, 5), "{verdict:?}");
            assert!(ledger.is_cooling(&peer, 5, Instant::now()));
        }
        // A column nobody asked it for is not one either.
        let reply = ColumnReply::Answered(vec![(9, ColumnVerdict::Delivered)]);
        let report = reported_by(&server, peer, &[5], reply);
        report_column_request(&mut server, &report);
        assert!(!server.custody_ledger.has_delivered(&peer, 9));

        let report = reported_by(&server, peer, &[5], delivering(&[5]));
        report_column_request(&mut server, &report);
        assert!(server.custody_ledger.has_delivered(&peer, 5));
        assert!(!server.custody_ledger.is_cooling(&peer, 5, Instant::now()));
    }

    /// What passed the checks is to its sender's credit, fetched by range or by
    /// root alike, unless the sender left while they ran: the peer that came
    /// back since has delivered nothing yet.
    #[tokio::test]
    async fn a_delivery_is_credited_to_the_stay_that_made_it() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![5, 6, 7]))]).await;
        let first = connection(CONNECTION);
        let stay = server.lifecycles.stay_of(&peer, &first);
        let delivered = |column| [(column, ColumnVerdict::Delivered)];
        settle_range_columns(&mut server, peer, stay, &delivered(5));
        assert!(server.custody_ledger.has_delivered(&peer, 5));
        let stored = GossipOutcome::Ignore(GossipIgnoreReason::AlreadyStored);
        let stored = [(6, ColumnVerdict::Dropped(stored))];
        settle_range_columns(&mut server, peer, stay, &stored);
        assert!(!server.custody_ledger.has_delivered(&peer, 6));

        // It leaves and comes back with its answers still being checked.
        let report = reported_by(&server, peer, &[7], delivering(&[7]));
        let second = connection(2);
        server.lifecycles.disconnected(&peer, &first);
        server.custody_ledger.forget(&peer);
        let inbound = ConnectionDirection::Inbound;
        server
            .lifecycles
            .connected(peer, second, inbound, Instant::now());
        settle_range_columns(&mut server, peer, stay, &delivered(6));
        report_column_request(&mut server, &report);
        assert!(!server.custody_ledger.has_delivered(&peer, 6));
        assert!(!server.custody_ledger.has_delivered(&peer, 7));

        let mut report = report;
        report.stay = server.lifecycles.stay_of(&peer, &second);
        report_column_request(&mut server, &report);
        assert!(server.custody_ledger.has_delivered(&peer, 7));
    }

    /// The transport an answer came over closing while its columns are checked
    /// costs the peer no credit, while its other one holds the same stay: the
    /// answer was given by the peer that is still here. A reconnect is another
    /// stay, though nothing else about the peer changed.
    #[tokio::test]
    async fn a_delivery_outlives_the_transport_it_came_over_but_not_the_stay() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![5, 6, 7]))]).await;
        let (first, second) = (connection(CONNECTION), connection(2));
        let outbound = ConnectionDirection::Outbound;
        server
            .lifecycles
            .connected(peer, second, outbound, Instant::now());
        let delivered = |column| [(column, ColumnVerdict::Delivered)];
        let stay = server.lifecycles.stay_of(&peer, &first);
        let report = reported_by(&server, peer, &[6], delivering(&[6]));

        server.lifecycles.disconnected(&peer, &first);
        settle_range_columns(&mut server, peer, stay, &delivered(5));
        report_column_request(&mut server, &report);
        assert!(server.custody_ledger.has_delivered(&peer, 5), "by range");
        assert!(server.custody_ledger.has_delivered(&peer, 6), "by root");

        server.lifecycles.disconnected(&peer, &second);
        server.custody_ledger.forget(&peer);
        let inbound = ConnectionDirection::Inbound;
        server
            .lifecycles
            .connected(peer, connection(3), inbound, Instant::now());
        settle_range_columns(&mut server, peer, stay, &delivered(5));
        report_column_request(&mut server, &report);
        assert!(!server.custody_ledger.has_delivered(&peer, 5));
        assert!(!server.custody_ledger.has_delivered(&peer, 6));
    }

    /// A by-range answer is credited by the checks' own completion, delivered
    /// to the actor that asked.
    #[tokio::test]
    async fn a_range_answer_reports_back_what_its_checks_made_of_it() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let (sender, _forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let (sidecar, _) = sidecar_of(1);
        let (reports, mut reported) = tokio::sync::mpsc::unbounded_channel();
        let asked = RangeAsked {
            peer,
            stay: server.lifecycles.stay_of(&peer, &connection(CONNECTION)),
            start_slot: 0,
            end_slot: 10,
            columns: &[1],
        };
        take_column_range_answer(&server, asked, vec![sidecar], move |verdicts| {
            let _ = reports.send(verdicts);
        });
        let verdicts = reported.recv().await.expect("the checks report back");
        assert_eq!(verdicts.len(), 1);
        assert_eq!(verdicts[0].0, 1);
    }

    /// A fulu sidecar of `index` at `slot`, of the block at that slot whose
    /// proposer is `proposer`: two proposers make two blocks of one slot.
    fn range_sidecar(slot: u64, index: u64, proposer: u64) -> DataColumnSidecar {
        let mut sidecar = crate::test_support::valid_shaped_sidecar(slot, index);
        sidecar.signed_block_header.message.proposer_index = proposer;
        DataColumnSidecar::Fulu(sidecar)
    }

    /// [`check_column_range_answer`] on an answer of one block's sidecar at
    /// each `(slot, column)`, in the order given.
    fn judged(
        answer: &[(u64, u64)],
        slots: std::ops::RangeInclusive<u64>,
        columns: &[u64],
    ) -> Result<(), String> {
        let sidecars: Vec<_> = answer
            .iter()
            .map(|&(slot, index)| range_sidecar(slot, index, 0))
            .collect();
        check_column_range_answer(&sidecars, *slots.start(), *slots.end(), columns)
    }

    fn refused(reason: &str) -> Result<(), String> {
        Err(reason.to_owned())
    }

    /// A range answer is judged whole: at most the requested columns of the
    /// requested slots, in `(slot, column_index)` order with no pair twice,
    /// and one block per slot. A skipped slot, or a column one block lacks,
    /// is no fault, whatever order the columns were asked in.
    #[test]
    fn a_range_answer_is_bounded_ordered_and_one_block_per_slot() {
        assert_eq!(judged(&[], 5..=8, &[1, 3]), Ok(()));
        assert_eq!(
            judged(&[(5, 1), (5, 3), (7, 3), (8, 1)], 5..=8, &[3, 1]),
            Ok(())
        );
        assert_eq!(
            judged(&[(5, 1), (5, 3), (6, 1), (6, 3)], 5..=6, &[1, 3]),
            Ok(())
        );

        // More than the requested columns of the requested slots.
        assert_eq!(
            judged(&[(5, 1), (5, 3), (6, 1), (6, 3), (7, 1)], 5..=6, &[1, 3]),
            refused("5 items, more than the 4 the request allows")
        );
        assert_eq!(
            judged(&[(5, 1), (6, 1), (7, 1)], 5..=6, &[1]),
            refused("3 items, more than the 2 the request allows")
        );
        assert_eq!(
            judged(&[(5, 1)], 5..=6, &[]),
            refused("1 items, more than the 0 the request allows")
        );
        // Slots out of order.
        assert_eq!(
            judged(&[(7, 1), (5, 1)], 5..=8, &[1]),
            refused("slot 5 follows slot 7")
        );
        assert_eq!(
            judged(&[(5, 1), (7, 1), (6, 3)], 5..=8, &[1, 3]),
            refused("slot 6 follows slot 7")
        );
        // Columns out of order within a slot, or one repeated.
        assert_eq!(
            judged(&[(5, 3), (5, 1)], 5..=8, &[1, 3]),
            refused("column 1 follows column 3 at slot 5")
        );
        assert_eq!(
            judged(&[(5, 1), (5, 1)], 5..=8, &[1, 3]),
            refused("column 1 follows column 1 at slot 5")
        );
        assert_eq!(
            judged(&[(5, 1), (6, 1), (6, 1)], 5..=8, &[1, 3]),
            refused("column 1 follows column 1 at slot 6")
        );

        // Two blocks' sidecars at one slot, whatever their columns.
        let judged =
            |sidecars: &[DataColumnSidecar]| check_column_range_answer(sidecars, 5, 8, &[1, 3]);
        let two_blocks = refused("two blocks' sidecars at slot 5");
        let forked = [range_sidecar(5, 1, 0), range_sidecar(5, 3, 1)];
        assert_eq!(judged(&forked), two_blocks);
        let gloas = |root: u8, index| gloas_column(H256::repeat_byte(root), index);
        assert_eq!(judged(&[gloas(1, 1), gloas(1, 3)]), Ok(()));
        assert_eq!(judged(&[gloas(1, 1), gloas(2, 3)]), two_blocks);
        assert_eq!(
            judged(&[range_sidecar(5, 1, 0), gloas(1, 3)]),
            two_blocks,
            "one slot is of one fork"
        );
    }

    /// A block has one slot, so a range answer that names one at two is
    /// refused, whichever columns it lists there and however far apart they
    /// are. A gloas sidecar is held to the fulu blocks before it too.
    #[test]
    fn a_range_answer_has_each_block_at_one_slot() {
        let gloas = |slot, root, index| {
            DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
                index,
                slot,
                beacon_block_root: root,
                ..Default::default()
            })
        };
        let judged =
            |sidecars: &[DataColumnSidecar]| check_column_range_answer(sidecars, 20, 23, &[1, 3]);
        let [one, two, three] = [1, 2, 3].map(H256::repeat_byte);
        let twice = |root: H256, slot| {
            refused(&format!(
                "block {root} at slot {slot} and at an earlier one"
            ))
        };

        let each_once = [
            gloas(20, one, 1),
            gloas(20, one, 3),
            gloas(21, two, 1),
            gloas(21, two, 3),
            gloas(23, three, 1),
        ];
        assert_eq!(judged(&each_once), Ok(()));
        assert_eq!(
            judged(&[gloas(20, one, 1), gloas(21, one, 1)]),
            twice(one, 21)
        );
        assert_eq!(
            judged(&[gloas(20, one, 1), gloas(20, one, 3), gloas(21, one, 3)]),
            twice(one, 21)
        );
        assert_eq!(
            judged(&[gloas(20, one, 1), gloas(21, two, 1), gloas(23, one, 1)]),
            twice(one, 23)
        );

        // The first gloas slot after two fulu ones.
        let fulu = [range_sidecar(20, 1, 0), range_sidecar(21, 1, 0)];
        let then = |sidecar| judged(&[fulu[0].clone(), fulu[1].clone(), sidecar]);
        assert_eq!(then(gloas(22, one, 1)), Ok(()));
        for block in &fulu {
            let root = block.block_root();
            assert_eq!(then(gloas(22, root, 1)), twice(root, 22));
        }
    }

    /// Two fulu sidecars of one slot are one block's only when their signed
    /// headers agree in every field, the signature included.
    #[test]
    fn sidecars_of_one_slot_share_their_whole_signed_header() {
        use ethlambda_types::beacon::containers::{fulu, shared::SignedBeaconBlockHeader};
        use ethlambda_types::beacon::primitives::BlsSignature;

        type Alter = fn(&mut SignedBeaconBlockHeader);
        let alterations: [(&str, Alter); 5] = [
            ("proposer_index", |header| {
                header.message.proposer_index += 1;
            }),
            ("parent_root", |header| {
                header.message.parent_root = H256::repeat_byte(1);
            }),
            ("state_root", |header| {
                header.message.state_root = H256::repeat_byte(1);
            }),
            ("body_root", |header| {
                header.message.body_root = H256::repeat_byte(1);
            }),
            ("signature", |header| {
                header.signature = BlsSignature(vec![1; 96].try_into().expect("96 bytes"));
            }),
        ];
        let sidecar = |index| crate::test_support::valid_shaped_sidecar(5, index);
        let judged = |second: fulu::DataColumnSidecar| {
            let sidecars = [
                DataColumnSidecar::Fulu(sidecar(1)),
                DataColumnSidecar::Fulu(second),
            ];
            check_column_range_answer(&sidecars, 5, 5, &[1, 3])
        };

        assert_eq!(judged(sidecar(3)), Ok(()));
        for (field, alter) in alterations {
            let mut second = sidecar(3);
            alter(&mut second.signed_block_header);
            assert_eq!(
                judged(second),
                refused("two blocks' sidecars at slot 5"),
                "{field}"
            );
        }
    }

    /// However many slots and columns a request names, an answer is held to
    /// the most any one request may be answered with.
    #[test]
    fn a_range_answer_is_bounded_by_the_request_ceiling() {
        let ceiling = usize::try_from(max_request_data_column_sidecars()).unwrap();
        let over = vec![gloas_column(H256::repeat_byte(1), 1); ceiling + 1];
        let all_columns: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
        assert_eq!(
            check_column_range_answer(&over, 0, u64::MAX, &all_columns),
            refused(&format!(
                "{} items, more than the {ceiling} the request allows",
                ceiling + 1
            ))
        );
    }

    /// A sidecar at a slot or a column nobody asked for fails the answer.
    /// Both ends of the span are in it, a span ending at `u64::MAX` included.
    #[test]
    fn a_range_answer_is_held_to_the_slots_and_columns_asked_for() {
        assert_eq!(judged(&[(5, 3), (7, 3)], 5..=7, &[1, 3]), Ok(()));
        assert_eq!(
            judged(&[(4, 1), (5, 1)], 5..=7, &[1, 3]),
            refused("slot 4 was not asked for")
        );
        assert_eq!(
            judged(&[(5, 1), (8, 1)], 5..=7, &[1, 3]),
            refused("slot 8 was not asked for")
        );
        assert_eq!(
            judged(&[(5, 1), (5, 2)], 5..=7, &[1, 3]),
            refused("column 2 was not asked for")
        );

        let top = u64::MAX;
        assert_eq!(
            judged(&[(top - 1, 1), (top, 1)], top - 1..=top, &[1]),
            Ok(())
        );
        assert_eq!(judged(&[(top, 1)], top..=top, &[1]), Ok(()));
        assert_eq!(
            judged(&[(top - 2, 1)], top - 1..=top, &[1]),
            refused(&format!("slot {} was not asked for", top - 2))
        );
        assert_eq!(
            judged(&[(0, 1)], top - 1..=top, &[1]),
            refused("slot 0 was not asked for"),
            "the span does not wrap"
        );
    }

    /// An answer that repeats a sidecar, or carries one nobody asked for, is
    /// refused before any of it reaches the checks: nothing is checked,
    /// forwarded or credited, and the same answer without the extra is.
    #[tokio::test]
    async fn a_range_answer_that_breaks_its_bounds_is_never_checked() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let (sender, _forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let stay = server.lifecycles.stay_of(&peer, &connection(CONNECTION));
        let (sidecar, _) = sidecar_of(1);
        let slot = sidecar.slot();
        let (unasked_column, _) = sidecar_of(3);
        let outside = range_sidecar(slot + 1, 1, 7);

        for (answer, checked) in [
            (vec![sidecar.clone(), sidecar.clone()], false),
            (vec![sidecar.clone(), unasked_column], false),
            (vec![sidecar.clone(), outside], false),
            (vec![sidecar], true),
        ] {
            let asked = RangeAsked {
                peer,
                stay,
                start_slot: slot - 1,
                end_slot: slot,
                columns: &[1],
            };
            let (reports, mut reported) = tokio::sync::mpsc::unbounded_channel();
            take_column_range_answer(&server, asked, answer, move |verdicts| {
                let _ = reports.send(verdicts);
            });
            let verdicts = reported.recv().await;
            assert_eq!(
                verdicts.map(|verdicts| verdicts.len()),
                checked.then_some(1),
                "a refused answer is dropped without reaching the checks"
            );
        }
    }

    /// A by-root answer is held to the columns asked for, each once, of the
    /// block asked for.
    #[test]
    fn a_root_answer_names_each_requested_column_once() {
        let (one, root) = sidecar_of(1);
        let (three, _) = sidecar_of(3);
        let judged = |sidecars: &[&DataColumnSidecar], requested: &[u64]| {
            let sidecars: Vec<_> = sidecars.iter().copied().cloned().collect();
            check_column_root_answer(&sidecars, root, requested)
        };
        assert_eq!(judged(&[], &[1, 3]), Ok(()));
        assert_eq!(judged(&[&one, &three], &[1, 3]), Ok(()));
        assert_eq!(judged(&[&three, &one], &[1, 3]), Ok(()), "in any order");
        assert_eq!(judged(&[&three], &[1, 3]), Ok(()), "with a column missing");

        assert_eq!(
            judged(&[&one, &one], &[1, 3]),
            refused("column 1 sent twice")
        );
        assert_eq!(
            judged(&[&one, &three, &one], &[1, 3]),
            refused("3 items, more than the 2 the request allows")
        );
        // More than asked, each once.
        assert_eq!(
            judged(&[&one, &three], &[1]),
            refused("2 items, more than the 1 the request allows")
        );
        // Within the count, but not what was asked for.
        assert_eq!(
            judged(&[&one, &three], &[1, 2]),
            refused("column 3 was not asked for")
        );
        let other_block = range_sidecar(5, 3, 1);
        assert_ne!(other_block.block_root(), root);
        assert_eq!(
            judged(&[&one, &other_block], &[1, 3]),
            refused("column 3 is another block's")
        );
        // No request is answered with more than the protocol's ceiling.
        let ceiling = usize::try_from(max_request_data_column_sidecars()).unwrap();
        let over = vec![gloas_column(root, 1); ceiling + 1];
        assert_eq!(
            check_column_root_answer(&over, root, &vec![1; ceiling + 1]),
            refused(&format!(
                "{} items, more than the {ceiling} the request allows",
                ceiling + 1
            ))
        );
    }

    /// An answer that repeats a requested column settles its request as a
    /// failure at once: none of it is checked, and its sender is not asked
    /// for the block's columns again in this lookup.
    #[tokio::test]
    async fn a_root_answer_that_repeats_a_column_fails_its_request() {
        let (sidecar, _) = sidecar_of(1);
        root_answer_fails_its_request(&[1, 2], vec![sidecar.clone(), sidecar]).await;
    }

    /// An answer is judged as it arrived, with nothing filtered out first:
    /// the requested column padded with one nobody asked for, or with another
    /// block's, fails its request, and so does an unrequested column on its
    /// own or sent twice, though the requested sidecar is there once.
    #[tokio::test]
    async fn a_root_answer_padded_with_unrequested_columns_fails_its_request() {
        let (one, root) = sidecar_of(1);
        let (three, three_root) = sidecar_of(3);
        assert_eq!(three_root, root, "both columns are the same block's");
        let other_block = range_sidecar(5, 2, 1);
        for (asked, answer) in [
            // Over the count.
            (&[1][..], vec![one.clone(), three.clone()]),
            // Within it.
            (&[1, 2], vec![one.clone(), three.clone()]),
            (&[1, 2], vec![one.clone(), other_block]),
            (&[1, 2, 5], vec![one, three.clone(), three]),
        ] {
            root_answer_fails_its_request(asked, answer).await;
        }
    }

    /// Asserts that `answer`, to a request for the columns `asked` of the
    /// block [`sidecar_of`] names, settles the request as a failure at once,
    /// with none of it checked: its columns are free to ask of another peer,
    /// and its sender is out of the lookup.
    async fn root_answer_fails_its_request(asked: &[u64], answer: Vec<DataColumnSidecar>) {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let (sender, _forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let (_, root) = sidecar_of(1);
        let asked_of: Vec<_> = asked.iter().map(|&column| (column, peer)).collect();
        server
            .pending_column_requests
            .insert(root, column_lookup(asked.to_vec(), &asked_of));

        let (reports, mut checked) = tokio::sync::mpsc::unbounded_channel();
        let outcome = take_column_answer(
            &mut server,
            column_request(root, peer, asked),
            column_answer(answer),
            move |report| {
                let _ = reports.send(report);
            },
        );

        assert!(
            matches!(outcome, Some(ColumnAttemptOutcome::Retry { .. })),
            "settled here, as a failure, for {asked:?}: {outcome:?}"
        );
        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.columns, asked, "nothing was delivered");
        assert!(pending.failed_peers.contains(&peer));
        assert!(
            pending.asked.is_empty(),
            "the columns are free to ask again"
        );
        assert!(checked.recv().await.is_none(), "nothing was checked");
    }

    /// The columns recorded for a peer are the ones the specification computes
    /// from its own count: from its record until it answers `metadata/3`, from
    /// that answer on, and from neither when the count is not one a node can
    /// have.
    #[tokio::test]
    async fn a_metadata_answer_replaces_the_record_and_is_not_replaced_by_it() {
        let secret = libp2p::identity::Keypair::generate_secp256k1();
        let peer = PeerId::from_public_key(&secret.public());
        let node_id = node_id_from_peer_id(&peer).expect("a node id");
        let custody_of = |count| das::custody_columns(node_id, count).expect("in range");
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let metadata = |count| {
            BeaconMetaData::V3(crate::beacon::messages::MetaDataV3 {
                seq_number: 1,
                attnets: Default::default(),
                syncnets: Default::default(),
                custody_group_count: count,
            })
        };

        for count in [4, 128] {
            seed_peer_custody(&mut server, peer, count);
            assert_eq!(server.peer_custody[&peer], custody_of(count));
        }
        for count in [0, 3, 129, u64::MAX] {
            seed_peer_custody(&mut server, peer, count);
            handle_metadata_response(&mut server, peer, metadata(count));
            assert_eq!(server.peer_custody[&peer], custody_of(128));
        }
        handle_metadata_response(&mut server, peer, metadata(8));
        assert_eq!(server.peer_custody[&peer], custody_of(8));
        seed_peer_custody(&mut server, peer, 128);
        assert_eq!(server.peer_custody[&peer], custody_of(8));
        // What this node samples is never less than what it custodies.
        let sampled = das::custody_columns(node_id, das::sampling_size(4)).expect("in range");
        assert!(custody_of(4).iter().all(|column| sampled.contains(column)));
    }

    /// A peer's first answer announces all its custody, even what its ENR had
    /// seeded; a later one announces only what it added.
    #[tokio::test]
    async fn a_metadata_answer_announces_each_column_once() {
        let secret = libp2p::identity::Keypair::generate_secp256k1();
        let peer = PeerId::from_public_key(&secret.public());
        let node_id = node_id_from_peer_id(&peer).expect("a node id");
        let custody_of = |count| das::custody_columns(node_id, count).expect("in range");
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let metadata = |seq_number, custody_group_count| {
            BeaconMetaData::V3(crate::beacon::messages::MetaDataV3 {
                seq_number,
                attnets: Default::default(),
                syncnets: Default::default(),
                custody_group_count,
            })
        };
        seed_peer_custody(&mut server, peer, 4);

        let first = handle_metadata_response(&mut server, peer, metadata(1, 4));
        assert_eq!(first, custody_of(4));
        assert!(handle_metadata_response(&mut server, peer, metadata(2, 4)).is_empty());
        let mut added = custody_of(8);
        added.retain(|column| !first.contains(column));
        let grown = handle_metadata_response(&mut server, peer, metadata(3, 8));
        assert_eq!(grown, added);
    }

    /// A batch needs a custodian and a peer to sync from, in either order: one
    /// held for want of the first goes when the `metadata/3` answer brings it,
    /// and one whose custodian is already known goes with the `Status`.
    #[tokio::test]
    async fn a_range_batch_goes_whichever_of_custody_and_status_comes_first() {
        for metadata_first in [true, false] {
            let mut server = crate::test_support::scheduled_beacon_server().await;
            let context = elsewhere().await;
            let ctx = context.context();
            let crate::Wire::Beacon(wire) = &mut server.wire else {
                panic!("a beacon wire");
            };
            wire.custody_columns = vec![5];
            let (ours, wall_slot) = (wire.fork_digest, wire.wall_slot());
            let peer =
                PeerId::from_public_key(&libp2p::identity::Keypair::generate_secp256k1().public());
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(peer, inbound);
            let over = connection(CONNECTION);
            let now = Instant::now();
            server.lifecycles.connected(peer, over, inbound, now);

            let status = status_on(ours, StatusVersion::V2, wall_slot);
            let status = Response::success(ResponsePayload::Status(status));
            let status = (ReqRespProtocol::BeaconStatusV2, status);
            let metadata = BeaconMetaData::V3(crate::beacon::messages::MetaDataV3 {
                seq_number: 1,
                attnets: Default::default(),
                syncnets: Default::default(),
                custody_group_count: 128,
            });
            let metadata = Response::success(ResponsePayload::MetaData(metadata));
            let metadata = (ReqRespProtocol::BeaconMetadataV3, metadata);
            let (first, second) = if metadata_first {
                (metadata, status)
            } else {
                (status, metadata)
            };
            let sent = |server: &P2PServer| {
                server
                    .outbound_requests
                    .values()
                    .filter(|kind| {
                        matches!(
                            kind,
                            PendingRequestKind::Range { .. }
                                | PendingRequestKind::ColumnRange { .. }
                        )
                    })
                    .count()
            };
            let id = request_id(&server, first.0).await;
            deliver(&mut server, &ctx, (peer, over), id, first.1).await;
            assert_eq!(sent(&server), 0, "metadata first: {metadata_first}");
            let id = request_id(&server, second.0).await;
            deliver(&mut server, &ctx, (peer, over), id, second.1).await;
            assert_eq!(sent(&server), 2, "the blocks and their columns");
        }
    }

    /// The id of a lookup built by hand. `next_column_lookup` starts at 1, so
    /// no lookup started through `fetch_data_columns_from_peer` has it.
    const LOOKUP: u64 = 0;

    const FIRST_BACKOFF: Duration = Duration::from_millis(INITIAL_BACKOFF_MS);

    fn column_lookup(columns: Vec<u64>, asked: &[(u64, PeerId)]) -> PendingColumnRequest {
        let mut pending = PendingColumnRequest::new(columns, LOOKUP);
        pending.asked = asked.iter().copied().collect();
        pending
    }

    fn column_request(block_root: H256, peer: PeerId, columns: &[u64]) -> ColumnRequest {
        ColumnRequest {
            block_root,
            lookup: LOOKUP,
            peer,
            columns: columns.to_vec(),
        }
    }

    /// An answer of `sidecars` over [`CONNECTION`], delivered now.
    fn column_answer(sidecars: Vec<DataColumnSidecar>) -> ColumnAnswer {
        ColumnAnswer {
            over: connection(CONNECTION),
            sidecars,
            received_at: Instant::now(),
        }
    }

    fn column_report(peer: PeerId, columns: &[u64], reply: ColumnReply) -> ColumnReport {
        ColumnReport {
            stay: None,
            request: column_request(H256::repeat_byte(0xC0), peer, columns),
            reply,
        }
    }

    /// [`column_report`] on an answer that came over [`CONNECTION`].
    fn reported_by(
        server: &P2PServer,
        peer: PeerId,
        columns: &[u64],
        reply: ColumnReply,
    ) -> ColumnReport {
        let mut report = column_report(peer, columns, reply);
        report.stay = server.lifecycles.stay_of(&peer, &connection(CONNECTION));
        report
    }

    /// An answer carrying `columns`, every one of which passed the checks.
    fn delivering(columns: &[u64]) -> ColumnReply {
        let verdicts = columns
            .iter()
            .map(|&column| (column, ColumnVerdict::Delivered))
            .collect();
        ColumnReply::Answered(verdicts)
    }

    #[test]
    fn failures_across_a_split_lookup_share_one_retry() {
        // Three requests open for one root, the shape custody-aware splitting
        // produces. Each failure used to be able to schedule its own fan-out,
        // so one unanswered lookup against eight custodians became eight
        // retries, then sixty-four. The first failure's leftover is asked
        // after the first backoff; the others ride on that retry.
        let [a, b, c] = [PeerId::random(), PeerId::random(), PeerId::random()];
        let mut pending = column_lookup(vec![1, 2, 3], &[(1, a), (2, b), (3, c)]);

        let failed = column_report(a, &[1], ColumnReply::Failed);
        assert_eq!(
            settle_column_report(&mut pending, &failed),
            ColumnAttemptOutcome::Retry {
                attempts: 1,
                backoff: FIRST_BACKOFF,
            }
        );
        let failed = column_report(b, &[2], ColumnReply::Failed);
        assert_eq!(
            settle_column_report(&mut pending, &failed),
            ColumnAttemptOutcome::Waiting { asked: 1 }
        );
        let failed = column_report(c, &[3], ColumnReply::Failed);
        assert_eq!(
            settle_column_report(&mut pending, &failed),
            ColumnAttemptOutcome::Waiting { asked: 0 }
        );

        assert_eq!(pending.attempts, 2, "one attempt for the three failures");
        assert_eq!(pending.failed_peers, HashSet::from([a, b, c]));
        assert_eq!(pending.unasked(), vec![1, 2, 3], "all for the one retry");
    }

    #[test]
    fn a_column_lookup_gives_up_once_the_ladder_is_exhausted() {
        let peer = PeerId::random();
        let mut pending = column_lookup(vec![1], &[(1, peer)]);
        pending.attempts = MAX_FETCH_RETRIES;

        let failed = column_report(peer, &[1], ColumnReply::Failed);
        assert_eq!(
            settle_column_report(&mut pending, &failed),
            ColumnAttemptOutcome::GiveUp {
                attempts: MAX_FETCH_RETRIES
            }
        );
    }

    #[test]
    fn an_answer_carrying_every_missing_column_completes_the_lookup() {
        let peer = PeerId::random();
        let mut pending = column_lookup(vec![1, 2], &[(1, peer), (2, peer)]);

        let answer = column_report(peer, &[1, 2], delivering(&[1, 2]));
        assert_eq!(
            settle_column_report(&mut pending, &answer),
            ColumnAttemptOutcome::Complete
        );
        assert!(pending.failed_peers.is_empty());
    }

    #[test]
    fn a_short_answer_has_its_leftover_asked_without_waiting_for_its_siblings() {
        // A custodian of column 1 whose request hangs, and a peer of unknown
        // custody asked for 2 and 3 that answers with 2 only: the devnet's
        // shape. The leftover used to wait out the hung request's 10 s
        // timeout before anything asked for it again.
        let custodian = PeerId::random();
        let other = PeerId::random();
        let mut pending = column_lookup(vec![1, 2, 3], &[(1, custodian), (2, other), (3, other)]);

        let short = column_report(other, &[2, 3], delivering(&[2]));
        assert_eq!(
            settle_column_report(&mut pending, &short),
            ColumnAttemptOutcome::Retry {
                attempts: 1,
                backoff: FIRST_BACKOFF,
            }
        );
        assert_eq!(pending.columns, vec![1, 3]);
        assert_eq!(
            pending.unasked(),
            vec![3],
            "1 is still on the wire with the custodian"
        );
        assert!(
            pending.failed_peers.is_empty(),
            "at the tip it may not have had 3 yet"
        );
        assert!(pending.missed.contains(&(other, 3)));
    }

    #[test]
    fn a_custodian_answering_without_its_own_column_is_not_written_off() {
        // At the tip a custodian often has not received every column yet. It
        // used to be excluded for the rest of the lookup, leaving its column
        // to peers known not to keep it.
        let custodian = PeerId::random();
        let mut pending = column_lookup(vec![1, 2], &[(1, custodian), (2, custodian)]);

        let short = column_report(custodian, &[1, 2], delivering(&[1]));
        assert_eq!(
            settle_column_report(&mut pending, &short),
            ColumnAttemptOutcome::Retry {
                attempts: 1,
                backoff: FIRST_BACKOFF,
            }
        );
        assert!(pending.failed_peers.is_empty());
        assert!(
            pending.missed.contains(&(custodian, 2)),
            "another custodian of 2 is tried first, when there is one"
        );
    }

    #[test]
    fn a_request_that_delivered_its_whole_share_spends_no_attempt() {
        // Column 4 merged into the lookup after the request for 1 went out.
        // Nobody failed, so the retry that asks for it is due at once and
        // spends nothing.
        let peer = PeerId::random();
        let mut pending = column_lookup(vec![1, 4], &[(1, peer)]);

        let whole = column_report(peer, &[1], delivering(&[1]));
        assert_eq!(
            settle_column_report(&mut pending, &whole),
            ColumnAttemptOutcome::Retry {
                attempts: 1,
                backoff: Duration::ZERO,
            }
        );
        assert_eq!(pending.columns, vec![4]);
        assert!(pending.failed_peers.is_empty());

        // However many such rounds a lookup takes, one column delivered and
        // another merged in each time, none of them reaches the end of the
        // ladder.
        let rounds = 2 * u64::from(MAX_FETCH_RETRIES);
        for column in 4..4 + rounds {
            pending.retry_due = false;
            pending.asked.insert(column, peer);
            pending.columns.push(column + 1);
            let whole = column_report(peer, &[column], delivering(&[column]));
            assert_eq!(
                settle_column_report(&mut pending, &whole),
                ColumnAttemptOutcome::Retry {
                    attempts: 1,
                    backoff: Duration::ZERO,
                }
            );
        }
        assert_eq!(pending.attempts, 1);
    }

    #[test]
    fn a_report_from_a_replaced_lookup_settles_nothing_of_the_new_one() {
        // `STALE_COLUMN_LOOKUP` (8 s) is shorter than the request timeout
        // (10 s), so a request of a replaced lookup can report after its
        // replacement has started. Its failure used to close one of the new
        // lookup's requests early.
        let new_peer = PeerId::random();
        let old_peer = PeerId::random();
        let mut pending = column_lookup(vec![1, 2], &[(1, new_peer), (2, new_peer)]);
        let mut late = column_report(old_peer, &[1, 2], ColumnReply::Failed);
        late.request.lookup = LOOKUP + 1;

        assert_eq!(
            settle_column_report(&mut pending, &late),
            ColumnAttemptOutcome::Waiting { asked: 2 }
        );
        assert_eq!(
            pending.asked.len(),
            2,
            "the new lookup's requests stay open"
        );
        assert_eq!(pending.attempts, 1);
        assert!(
            pending.failed_peers.is_empty(),
            "a failure may be what got the old lookup replaced"
        );

        // An invalid sidecar still writes its sender off for this root.
        late.reply = ColumnReply::Answered(vec![(
            1,
            ColumnVerdict::Dropped(GossipOutcome::Reject(GossipRejectReason::Kzg)),
        )]);
        settle_column_report(&mut pending, &late);
        assert_eq!(pending.failed_peers, HashSet::from([old_peer]));
        assert_eq!(pending.asked.len(), 2);

        // What such a request delivers is here all the same.
        late.reply = delivering(&[1, 2]);
        assert_eq!(
            settle_column_report(&mut pending, &late),
            ColumnAttemptOutcome::Complete
        );
    }

    #[test]
    fn a_sidecar_the_checks_refuse_stays_missing_and_is_held_against_its_sender() {
        // The right root and index used to be enough to take a column off the
        // lookup and clear its sender, whatever its cells and proofs were.
        let custodian = PeerId::random();
        let mut pending = column_lookup(vec![1, 2], &[(1, custodian), (2, custodian)]);

        let verdicts = vec![
            (1, ColumnVerdict::Delivered),
            (
                2,
                ColumnVerdict::Dropped(GossipOutcome::Reject(GossipRejectReason::Kzg)),
            ),
        ];
        let answer = column_report(custodian, &[1, 2], ColumnReply::Answered(verdicts));
        assert_eq!(
            settle_column_report(&mut pending, &answer),
            ColumnAttemptOutcome::Retry {
                attempts: 1,
                backoff: FIRST_BACKOFF,
            }
        );
        assert_eq!(pending.columns, vec![2]);
        assert!(pending.failed_peers.contains(&custodian));
    }

    #[test]
    fn an_undecided_sidecar_stays_missing_without_blaming_its_sender() {
        let peer = PeerId::random();
        let mut pending = column_lookup(vec![1], &[(1, peer)]);

        let verdicts = vec![(1, ColumnVerdict::Unjudged)];
        let answer = column_report(peer, &[1], ColumnReply::Answered(verdicts));
        assert!(matches!(
            settle_column_report(&mut pending, &answer),
            ColumnAttemptOutcome::Retry { .. }
        ));
        assert_eq!(pending.columns, vec![1]);
        assert!(pending.failed_peers.is_empty());
    }

    /// The widest request the wire list allows, naming one column of one
    /// block in every slot, asks for that sidecar once.
    #[test]
    fn a_by_root_request_naming_one_column_over_and_over_asks_for_it_once() {
        let root = H256::repeat_byte(0x11);
        let same_column =
            ColumnIndices::try_from(vec![0; ethlambda_types::beacon::preset::NUMBER_OF_COLUMNS])
                .expect("a full list of columns");
        let identifiers = vec![
            DataColumnsByRootIdentifier {
                block_root: root,
                columns: same_column,
            };
            MAX_REQUEST_BLOCKS_DENEB as usize
        ];

        assert_eq!(distinct_column_ids(&identifiers), vec![(root, 0)]);
    }

    #[test]
    fn distinct_column_ids_keep_the_order_first_named() {
        let a = H256::repeat_byte(0xa);
        let b = H256::repeat_byte(0xb);
        let identifier = |block_root, columns: Vec<u64>| DataColumnsByRootIdentifier {
            block_root,
            columns: columns.try_into().expect("within NUMBER_OF_COLUMNS"),
        };
        let identifiers = vec![
            identifier(a, vec![3, 1, 3]),
            identifier(b, vec![1]),
            identifier(a, vec![1, 2]),
        ];

        assert_eq!(
            distinct_column_ids(&identifiers),
            vec![(a, 3), (a, 1), (b, 1), (a, 2)]
        );
    }

    /// A stand-in block for [`check_range_chain`]: `(slot, parent_root,
    /// root)`, its root named outright.
    type Linked = (u64, H256, H256);

    fn chain_check(blocks: &[Linked]) -> Result<(), String> {
        check_range_chain(blocks, |b| b.0, |b| b.1, |b| b.2)
    }

    /// Roots `0x01`, `0x02`, ... for slots `slots`, each built on the one
    /// before, the first on `0xff`.
    fn linked(slots: &[u64]) -> Vec<Linked> {
        let mut parent = H256::repeat_byte(0xff);
        slots
            .iter()
            .enumerate()
            .map(|(i, &slot)| {
                let root = H256::repeat_byte(i as u8 + 1);
                let block = (slot, parent, root);
                parent = root;
                block
            })
            .collect()
    }

    #[test]
    fn a_chain_in_slot_order_with_skipped_slots_passes() {
        assert_eq!(chain_check(&linked(&[10, 11, 14, 20])), Ok(()));
        assert_eq!(chain_check(&linked(&[10])), Ok(()));
        assert_eq!(chain_check(&[]), Ok(()));
    }

    /// The report's answer: one block, repeated in every chunk.
    #[test]
    fn the_same_block_over_and_over_is_refused() {
        let block = (100, H256::repeat_byte(0xff), H256::repeat_byte(1));
        assert!(chain_check(&vec![block; MAX_REQUEST_BLOCKS_DENEB as usize]).is_err());
    }

    #[test]
    fn blocks_out_of_slot_order_are_refused() {
        let mut blocks = linked(&[10, 11, 12]);
        blocks.swap(1, 2);
        assert!(chain_check(&blocks).is_err());
    }

    /// Distinct, ascending slots, but every block built on the same older
    /// block: each would be a transition from that block's state.
    #[test]
    fn blocks_that_do_not_build_on_each_other_are_refused() {
        let old = H256::repeat_byte(0xee);
        let blocks: Vec<Linked> = (0..4)
            .map(|i| (10 + i, old, H256::repeat_byte(i as u8 + 1)))
            .collect();
        assert!(chain_check(&blocks).is_err());
    }

    /// Fulu blocks at `slots`, each built on the one before: a range answer
    /// that passes [`check_range_chain`].
    fn beacon_chain_at(slots: &[u64]) -> Vec<SignedBeaconBlock> {
        let mut parent = H256::repeat_byte(0xff);
        slots
            .iter()
            .map(|&slot| {
                let mut block = fulu_block_at(slot);
                if let SignedBeaconBlock::Fulu(fulu) = &mut block {
                    fulu.message.parent_root = parent;
                }
                parent = block.message_hash_tree_root();
                block
            })
            .collect()
    }

    fn range_chain_check(blocks: &[SignedBeaconBlock]) -> Result<H256, String> {
        check_beacon_range_chain(blocks)
    }

    /// A beacon server on a gloas-from-genesis chain, so a session's batch
    /// asks for its envelopes, with `peer` connected and a chain actor
    /// stand-in that reports the slot of every block it is handed.
    async fn range_answer_server(
        peer: PeerId,
    ) -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::beacon::envelope_checks::tests::Seen>,
    ) {
        use crate::beacon::envelope_checks::tests::Recorder;

        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let mut server = crate::test_support::unconnected_beacon_server(config, 0).await;
        server
            .connected_peers
            .insert(peer, ConnectionDirection::Outbound);
        let (sender, seen) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(Recorder(sender)));
        (server, seen)
    }

    fn forwarded_slots(
        seen: &mut tokio::sync::mpsc::UnboundedReceiver<
            crate::beacon::envelope_checks::tests::Seen,
        >,
    ) -> Vec<u64> {
        use crate::beacon::envelope_checks::tests::Seen;

        std::iter::from_fn(|| seen.try_recv().ok())
            .map(|seen| match seen {
                Seen::Block(slot) => slot,
                other => panic!("only blocks are forwarded, not {other:?}"),
            })
            .collect()
    }

    fn envelope_requests(server: &P2PServer) -> usize {
        server
            .outbound_requests
            .values()
            .filter(|kind| matches!(kind, PendingRequestKind::EnvelopeRange { .. }))
            .count()
    }

    /// Finding: the public `request_beacon_blocks_by_range` sent its request
    /// outside any range session, and the checked answer was dropped as one
    /// from a session that had ended, so none of its blocks ever reached the
    /// chain actor.
    #[tokio::test]
    async fn an_answer_no_session_asked_for_is_forwarded_with_no_session_running() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;

        let blocks = beacon_chain_at(&[10, 11, 13]);
        let checked = range_chain_check(&blocks);
        assert!(checked.is_ok());
        let next_batch =
            take_checked_beacon_range_answer(&mut server, peer, None, blocks, 10, 14, 3, checked)
                .await;

        assert_eq!(forwarded_slots(&mut seen), vec![10, 11, 13]);
        assert!(!next_batch);
        assert!(server.range_sync_state.is_none(), "no session is started");
        assert_eq!(server.range_fetched_through, 0);
        assert!(server.head_watch.reached(u64::MAX).is_empty());
        assert_eq!(envelope_requests(&server), 0);
    }

    /// The same answer while a session runs: still only forwarded.
    #[tokio::test]
    async fn an_answer_no_session_asked_for_is_forwarded_and_moves_no_session() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;

        let id = request_beacon_blocks_by_range(&mut server, peer, 10, 5)
            .await
            .expect("sent");
        assert!(matches!(
            server.outbound_requests.get(&id),
            Some(PendingRequestKind::Range {
                start_slot: 10,
                end_slot: 14,
                session: None,
            })
        ));
        // A session that starts and ends while it is out leaves it alone.
        server.range_sync_state = Some(RangeSyncState::new(1..2000, peer, 2000));
        server.end_range_session();
        assert!(server.outbound_requests.contains_key(&id));

        // Another runs, with its own batch out, when the answer comes back.
        server.range_sync_state = Some(RangeSyncState::new(1..2000, peer, 2000));
        server.range_sync_state.as_mut().expect("running").in_flight = true;
        let blocks = beacon_chain_at(&[10, 11, 13]);
        let checked = range_chain_check(&blocks);
        assert!(checked.is_ok());
        let next_batch =
            take_checked_beacon_range_answer(&mut server, peer, None, blocks, 10, 14, 3, checked)
                .await;

        assert_eq!(forwarded_slots(&mut seen), vec![10, 11, 13]);
        assert!(!next_batch, "no session's next batch is asked for");
        assert_eq!(server.range_fetched_through, 0);
        assert!(server.head_watch.reached(u64::MAX).is_empty());
        assert_eq!(envelope_requests(&server), 0);
        let state = server
            .range_sync_state
            .as_ref()
            .expect("the session goes on");
        assert_eq!(state.current_range, 1..2000);
        assert!(state.in_flight, "its own batch is still out");
        assert!(!state.envelopes_pending);
    }

    #[tokio::test]
    async fn a_sessionless_answer_or_failure_takes_no_peer_out_of_the_session() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;
        server.range_sync_state = Some(RangeSyncState::new(1..2000, peer, 2000));

        // Not one chain.
        let blocks = beacon_chain_at(&[10, 11]);
        let refused = Err("not one chain".to_string());
        let next_batch =
            take_checked_beacon_range_answer(&mut server, peer, None, blocks, 10, 14, 2, refused)
                .await;
        assert!(!next_batch);
        assert!(forwarded_slots(&mut seen).is_empty());
        // Refused by the peer, empty, or failed on the wire.
        fail_recorded_range_request(&mut server, &peer, 14, None);

        let state = server
            .range_sync_state
            .as_ref()
            .expect("the session goes on");
        assert!(state.peer_set.contains_key(&peer));
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);

        // The same failure of the session's own request takes its only peer
        // out, which ends it.
        let session = state.id;
        fail_recorded_range_request(&mut server, &peer, 14, Some(session));
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.peer_heads.failure_streak(&peer), 1);
    }

    /// The reader stops a block answer at its byte budget, so the slots after
    /// its last block are unread, not empty: the batch ends at that block and
    /// the next one starts right after it. An answer under the budget covers
    /// every slot it was asked for, empty ones included.
    #[tokio::test]
    async fn a_beacon_batch_cut_at_the_byte_budget_ends_at_its_last_block() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;
        server.range_sync_state = Some(RangeSyncState::new(10..2000, peer, 2000));
        let session = server.range_sync_state.as_ref().map(|state| state.id);

        let mut heavy = beacon_chain_at(&[10, 11, 13]);
        let transaction = vec![0_u8; BLOCKS_RESPONSE_BYTE_BUDGET / heavy.len()];
        for block in &mut heavy {
            let SignedBeaconBlock::Fulu(block) = block else {
                panic!("a chain of fulu blocks");
            };
            block.message.body.execution_payload.transactions =
                vec![transaction.clone().try_into().expect("within the limit")]
                    .try_into()
                    .expect("one transaction");
        }
        // Filled after they were linked, so not the chain the check wants.
        let checked = Ok(heavy[2].message_hash_tree_root());
        take_checked_beacon_range_answer(&mut server, peer, session, heavy, 10, 137, 3, checked)
            .await;
        assert_eq!(forwarded_slots(&mut seen), vec![10, 11, 13]);
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, 14..2000);

        take_checked_beacon_range_answer(
            &mut server,
            peer,
            session,
            beacon_chain_at(&[14, 15]),
            14,
            141,
            2,
            range_chain_check(&beacon_chain_at(&[14, 15])),
        )
        .await;
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, 142..2000);
    }

    /// The same on lean, whose proofs weigh up to 512 KiB a block.
    #[tokio::test]
    async fn a_lean_batch_cut_at_the_byte_budget_ends_at_its_last_block() {
        const PROOF: usize = 512 * 1024;
        let peer = PeerId::random();
        let (mut server, _seen) = range_answer_server(peer).await;
        server.range_sync_state = Some(RangeSyncState::new(1..5000, peer, 5000));

        let read = (BLOCKS_RESPONSE_BYTE_BUDGET / PROOF) as u64;
        let slots: Vec<u64> = (1..=read).collect();
        let mut heavy = lean_chain_at(&slots);
        for block in &mut heavy {
            block.proof.proof = vec![0_u8; PROOF].try_into().expect("at the limit");
        }
        take_lean_range_answer(&mut server, heavy, peer, 1, 1024).await;
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, read + 1..5000);

        let light = vec![signed_block(read + 1, H256::ZERO)];
        let end = read + 1024;
        take_lean_range_answer(&mut server, light, peer, read + 1, end).await;
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, end + 1..5000);
    }

    #[tokio::test]
    async fn a_checked_batch_counts_only_for_the_session_that_sent_it() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;

        // A session's batch is sent for it, and ending it drops the request.
        server.range_sync_state = Some(RangeSyncState::new(1..2000, peer, 2000));
        let ended = server.range_sync_state.as_ref().expect("running").id;
        let id = send_beacon_blocks_by_range(&mut server, peer, 10, 5, Some(ended))
            .await
            .expect("sent");
        assert!(matches!(
            server.outbound_requests.get(&id),
            Some(PendingRequestKind::Range { session, .. }) if *session == Some(ended)
        ));
        server.end_range_session();
        assert!(!server.outbound_requests.contains_key(&id));

        // Its batch, checked after the end, is dropped whole...
        let next_batch = take_checked_beacon_range_answer(
            &mut server,
            peer,
            Some(ended),
            beacon_chain_at(&[10, 11]),
            10,
            14,
            2,
            range_chain_check(&beacon_chain_at(&[10, 11])),
        )
        .await;
        assert!(!next_batch);
        assert!(forwarded_slots(&mut seen).is_empty());
        assert!(server.range_sync_state.is_none());

        // ...and so it is once a later session runs.
        server.range_sync_state = Some(RangeSyncState::new(10..2000, peer, 2000));
        let next_batch = take_checked_beacon_range_answer(
            &mut server,
            peer,
            Some(ended),
            beacon_chain_at(&[10, 11]),
            10,
            14,
            2,
            range_chain_check(&beacon_chain_at(&[10, 11])),
        )
        .await;
        assert!(!next_batch);
        assert!(forwarded_slots(&mut seen).is_empty());
        assert_eq!(server.range_fetched_through, 0);
        assert_eq!(envelope_requests(&server), 0);
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, 10..2000);

        // The later session's own batch moves it on and asks for the span's
        // envelopes, holding its next batch until they are delivered.
        let running = state.id;
        let next_batch = take_checked_beacon_range_answer(
            &mut server,
            peer,
            Some(running),
            beacon_chain_at(&[10, 11]),
            10,
            14,
            2,
            range_chain_check(&beacon_chain_at(&[10, 11])),
        )
        .await;
        assert_eq!(forwarded_slots(&mut seen), vec![10, 11]);
        assert!(!next_batch, "held for the envelopes");
        assert_eq!(server.range_fetched_through, 11);
        assert_eq!(envelope_requests(&server), 1);
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, 15..2000);
        assert!(state.envelopes_pending);
        assert_eq!(server.head_watch.reached(u64::MAX), vec![peer]);
    }

    /// A beacon server with `peers` connected, each with the custody it has
    /// told this node (`None`: nothing yet).
    async fn beacon_server_with(peers: &[(PeerId, Option<Vec<u64>>)]) -> P2PServer {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        for (peer, custody) in peers {
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(*peer, inbound);
            let over = connection(CONNECTION);
            server
                .lifecycles
                .connected(*peer, over, inbound, Instant::now());
            if let Some(custody) = custody {
                server.peer_custody.insert(*peer, custody.clone());
            }
        }
        server
    }

    /// A shaped fulu sidecar of `index`, with the root of the block it names.
    fn sidecar_of(index: u64) -> (DataColumnSidecar, H256) {
        let sidecar = DataColumnSidecar::Fulu(crate::test_support::valid_shaped_sidecar(5, index));
        let root = sidecar.block_root();
        (sidecar, root)
    }

    #[tokio::test]
    async fn a_column_no_known_custodian_covers_goes_only_to_a_peer_that_has_said_nothing() {
        // Uniformly random used to include peers whose recorded custody
        // excludes the column, and asking one of them is a round spent on a
        // request that cannot be answered.
        let holder = PeerId::random();
        let elsewhere = PeerId::random();
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[
            (holder, Some(vec![1])),
            (elsewhere, Some(vec![9])),
            (silent, None),
        ])
        .await;
        let root = H256::repeat_byte(0x51);

        assert!(fetch_data_columns_from_peer(&mut server, root, vec![1, 2, 3]).await);

        let pending = &server.pending_column_requests[&root];
        assert_eq!(
            pending.asked,
            HashMap::from([(1, holder), (2, silent), (3, silent)])
        );
        assert_eq!(server.outbound_requests.len(), 2);
        assert!(server.outbound_requests.values().all(|kind| matches!(
            kind,
            PendingRequestKind::Columns(asks)
                if asks.iter().all(|ask| ask.lookup == pending.lookup)
        )));
    }

    #[tokio::test]
    async fn a_column_nobody_is_known_to_keep_is_asked_beyond_custody_once_per_lookup() {
        // A held block's column that no connected peer keeps used to cost
        // every remaining rung of the ladder, a random peer a rung, then an
        // error and the max-retries count, once a slot. With nobody of unknown
        // custody connected, one peer that has said what it keeps is asked
        // once (it may hold more), and then the lookup ends quietly.
        let elsewhere = PeerId::random();
        let mut server = beacon_server_with(&[(elsewhere, Some(vec![9]))]).await;
        let root = H256::repeat_byte(0x52);

        assert!(fetch_data_columns_from_peer(&mut server, root, vec![2]).await);
        let pending = &server.pending_column_requests[&root];
        let lookup = pending.lookup;
        assert_eq!(pending.asked, HashMap::from([(2, elsewhere)]));
        assert!(pending.asked_beyond_custody);

        // It does not have 2 after all.
        let mut empty = column_report(elsewhere, &[2], delivering(&[]));
        empty.request.block_root = root;
        empty.request.lookup = lookup;
        assert!(matches!(
            report_column_request(&mut server, &empty),
            Some(ColumnAttemptOutcome::Retry { .. })
        ));

        let before = metrics::data_column_fetch_failures_total("no_custodian");
        retry_column_lookup(&mut server, root, lookup).await;

        assert!(server.pending_column_requests.is_empty());
        assert_eq!(
            server.outbound_requests.len(),
            1,
            "nobody was asked a second time"
        );
        assert!(
            metrics::data_column_fetch_failures_total("no_custodian") > before,
            "counted as having nobody to ask, not as running out of retries"
        );
    }

    #[tokio::test]
    async fn at_the_tip_a_peer_that_answered_short_is_asked_again() {
        // The devnet's shape: a custodian of one column, and the only peer of
        // unknown custody asked for the rest, which at the tip has 2 but not
        // yet 3. Writing it off would leave 3 nobody to ask until the next
        // slot's re-ask, the ~12 s hold this lookup exists to remove.
        let custodian = PeerId::random();
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(custodian, Some(vec![1])), (silent, None)]).await;
        let root = H256::repeat_byte(0x56);
        let now = server.wire.beacon().expect("a beacon wire").wall_slot();

        assert!(fetch_data_columns_from_peer(&mut server, root, vec![1, 2, 3]).await);
        let pending = server
            .pending_column_requests
            .get_mut(&root)
            .expect("a lookup");
        pending.slot = Some(now);
        let lookup = pending.lookup;
        let mut short = column_report(silent, &[2, 3], delivering(&[2]));
        short.request.block_root = root;
        short.request.lookup = lookup;
        assert!(matches!(
            report_column_request(&mut server, &short),
            Some(ColumnAttemptOutcome::Retry { .. })
        ));
        let mut whole = column_report(custodian, &[1], delivering(&[1]));
        whole.request.block_root = root;
        whole.request.lookup = lookup;
        report_column_request(&mut server, &whole);

        retry_column_lookup(&mut server, root, lookup).await;

        assert_eq!(
            server.pending_column_requests[&root].asked,
            HashMap::from([(3, silent)])
        );
    }

    #[tokio::test]
    async fn past_the_tip_each_peer_is_asked_for_a_column_once() {
        // The mainnet case: a held block re-asked a slot later for a
        // column no connected peer is known to keep. Nothing is still arriving
        // by then, so a peer that answered without it is not asked again: each
        // peer of unknown custody is asked once, and then the lookup ends
        // quietly instead of walking the ladder.
        let [first, second] = [PeerId::random(), PeerId::random()];
        let mut server = beacon_server_with(&[(first, None), (second, None)]).await;
        let root = H256::repeat_byte(0x58);

        assert!(fetch_data_columns_from_peer(&mut server, root, vec![2]).await);
        let pending = server
            .pending_column_requests
            .get_mut(&root)
            .expect("a lookup");
        pending.slot = Some(5);
        let lookup = pending.lookup;
        let before = metrics::data_column_fetch_failures_total("no_custodian");

        for _ in 0..2 {
            let asked = server.pending_column_requests[&root].asked[&2];
            let mut empty = column_report(asked, &[2], delivering(&[]));
            empty.request.block_root = root;
            empty.request.lookup = lookup;
            report_column_request(&mut server, &empty);
            retry_column_lookup(&mut server, root, lookup).await;
        }

        assert!(server.pending_column_requests.is_empty());
        assert_eq!(server.outbound_requests.len(), 2, "one ask each");
        assert!(metrics::data_column_fetch_failures_total("no_custodian") > before);
    }

    #[tokio::test]
    async fn past_the_tip_a_peer_is_still_asked_for_the_columns_it_has_not_missed() {
        // It used to be passed over for every uncovered column once it had
        // missed any one of them, so a column merged in after its short answer
        // went to nobody and waited for the next slot's re-ask.
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(silent, None)]).await;
        let root = H256::repeat_byte(0x59);
        let mut pending = column_lookup(vec![1, 2], &[]);
        pending.slot = Some(5);
        pending.missed.insert((silent, 1));
        server.pending_column_requests.insert(root, pending);

        ask_unasked_columns(&mut server, root).await;

        assert_eq!(
            server.pending_column_requests[&root].asked,
            HashMap::from([(2, silent)])
        );
    }

    #[tokio::test]
    async fn a_lookup_every_peer_failed_ends_as_peers_exhausted() {
        // Not "nobody holds the columns": nobody was left to say.
        let custodian = PeerId::random();
        let mut server = beacon_server_with(&[(custodian, Some(vec![1]))]).await;
        let root = H256::repeat_byte(0x5A);
        let mut pending = column_lookup(vec![1], &[]);
        pending.failed_peers.insert(custodian);
        server.pending_column_requests.insert(root, pending);
        let before = metrics::data_column_fetch_failures_total("peers_exhausted");

        ask_unasked_columns(&mut server, root).await;

        assert!(server.pending_column_requests.is_empty());
        assert!(metrics::data_column_fetch_failures_total("peers_exhausted") > before);
    }

    /// An empty fulu block at `slot`.
    /// The range decision on its own: an empty window is the asker's fault,
    /// a start below the floor (here raised by retention pruning) is
    /// `RESOURCE_UNAVAILABLE`, a start at it is served, and only the requested
    /// columns this node custodies are looked up.
    #[test]
    fn a_column_range_below_the_floor_is_refused_and_one_at_it_is_served() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Table};
        use ethlambda_types::checkpoint::Checkpoint;
        use libssz::SszEncode as _;

        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let store = Store::init_beacon(
            Arc::clone(&backend),
            0,
            Config::mainnet(),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        let root = H256::repeat_byte(0x44);
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(
                Table::BlockRoots,
                vec![(100u64.to_be_bytes().to_vec(), root.to_ssz())],
            )
            .expect("indexed");
        batch.commit().expect("committed");
        for column in [3, 9] {
            store
                .put_data_column_sidecar(100, &root, column, vec![column as u8; 4])
                .expect("stored");
        }
        store.prune_data_columns_before(100).expect("prune");
        let floor = store
            .anchor_slot()
            .max(store.data_columns_pruned_below().unwrap());
        assert_eq!(floor, 100);
        let request = |start_slot: u64, count: u64, columns: Vec<u64>| DataColumnsByRangeRequest {
            start_slot,
            count,
            columns: columns.try_into().expect("a short column list"),
        };

        let empty = data_columns_by_range(&store, floor, &request(100, 0, vec![3]));
        assert_eq!(empty.err(), Some(ColumnRangeRefusal::EmptyWindow));
        assert_eq!(
            ColumnRangeRefusal::EmptyWindow.code(),
            ResponseCode::INVALID_REQUEST
        );

        let below = data_columns_by_range(&store, floor, &request(99, 5, vec![3]));
        assert_eq!(below.err(), Some(ColumnRangeRefusal::BeforeEarliest));
        assert_eq!(
            ColumnRangeRefusal::BeforeEarliest.code(),
            ResponseCode::RESOURCE_UNAVAILABLE
        );

        // Every stored column asked for, whatever the custody set is now
        // (a node restarted with fewer groups keeps the dropped groups'
        // columns), ascending and once each; an index past the matrix names
        // nothing.
        let planned = data_columns_by_range(&store, floor, &request(100, 1, vec![9, 3, 4, 3, 200]))
            .expect("served");
        assert_eq!(planned.remaining(), 3, "columns 3, 4 and 9 are looked up");
        let served: Vec<Vec<u8>> = planned.map(|row| row.expect("read").ssz).collect();
        assert_eq!(served, vec![vec![3u8; 4], vec![9u8; 4]]);
    }

    fn fulu_block_at(slot: u64) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::electra;
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// A beacon store whose anchor state is at `anchor_slot`, on a chain that
    /// schedules no gloas, holding a fulu block at each of `slots`, each
    /// indexed as the canonical block of its slot. The first is the anchor
    /// block, indexed as `get_forkchoice_store` indexes it; the rest stand in
    /// for the head's later moves.
    fn beacon_store_anchored_at(anchor_slot: u64, slots: &[u64]) -> Store {
        beacon_store_on(Arc::new(InMemoryBackend::new()), anchor_slot, slots)
    }

    /// [`beacon_store_anchored_at`] on `backend`, for a test that reopens it.
    fn beacon_store_on(
        backend: Arc<dyn ethlambda_storage::StorageBackend>,
        anchor_slot: u64,
        slots: &[u64],
    ) -> Store {
        use ethlambda_storage::Table;
        use ethlambda_types::checkpoint::Checkpoint;
        use libssz::SszEncode as _;

        let unscheduled = Config::mainnet().with_fork_epoch(
            ForkName::Gloas,
            ethlambda_types::beacon::constants::FAR_FUTURE_EPOCH,
        );
        let mut store = Store::init_beacon(
            Arc::clone(&backend),
            0,
            unscheduled,
            H256::ZERO,
            Checkpoint::default(),
            anchor_slot,
        );
        let mut canonical = Vec::new();
        for (position, &slot) in slots.iter().enumerate() {
            let block = fulu_block_at(slot);
            let root = block.message_hash_tree_root();
            store.insert_signed_block(root, block).expect("stored");
            if position == 0 {
                store.index_beacon_anchor(root).expect("anchor indexed");
            } else {
                canonical.push((slot.to_be_bytes().to_vec(), root.to_ssz()));
            }
        }
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(Table::BlockRoots, canonical)
            .expect("indexed");
        batch.commit().expect("committed");
        store
    }

    fn blocks_by_range(start_slot: u64, count: u64, step: u64) -> BlocksByRangeRequest {
        BlocksByRangeRequest {
            start_slot,
            count,
            step,
        }
    }

    /// The slots of the blocks a range answer carries, or its refusal.
    fn served_slots(
        store: &Store,
        request: BlocksByRangeRequest,
    ) -> Result<Vec<u64>, BlocksRangeRefusal> {
        beacon_blocks_by_range(store, &request).map(|answer| {
            answer
                .map(|block| {
                    let block = block.expect("a stored block reads");
                    crate::beacon::decode::block_slot(&block.ssz).expect("a block names its slot")
                })
                .collect()
        })
    }

    #[test]
    fn a_block_range_starting_below_the_anchor_is_resource_unavailable() {
        let store = beacon_store_anchored_at(64, &[64, 65, 67]);

        // Wholly below the anchor: the window a peer one epoch behind the
        // checkpoint asks for.
        assert_eq!(
            served_slots(&store, blocks_by_range(0, 64, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(63, 1, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
        // Starting below it and ending above it: the first slots cannot be
        // served, so the window is refused rather than answered from the
        // anchor on.
        assert_eq!(
            served_slots(&store, blocks_by_range(60, 10, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
        assert_eq!(
            BlocksRangeRefusal::BeforeAnchor.code(),
            ResponseCode::RESOURCE_UNAVAILABLE
        );
    }

    #[test]
    fn a_block_range_at_or_above_the_anchor_is_served() {
        let store = beacon_store_anchored_at(64, &[64, 65, 67]);

        assert_eq!(
            served_slots(&store, blocks_by_range(64, 4, 1)),
            Ok(vec![64, 65, 67])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(65, 64, 1)),
            Ok(vec![65, 67])
        );
        // Past every stored block: an empty answer, not a refusal.
        assert_eq!(
            served_slots(&store, blocks_by_range(100, 8, 1)),
            Ok(Vec::new())
        );
    }

    #[test]
    fn a_block_range_on_a_chain_anchored_at_genesis_is_served_from_slot_zero() {
        let store = beacon_store_anchored_at(0, &[0, 1, 3]);

        assert_eq!(
            served_slots(&store, blocks_by_range(0, 4, 1)),
            Ok(vec![0, 1, 3])
        );
        assert_eq!(served_slots(&store, blocks_by_range(2, 2, 1)), Ok(vec![3]));
    }

    /// A window whose `start_slot + count` is past `u64::MAX` is cut there,
    /// not refused: the slots it names up to `u64::MAX` are served.
    #[test]
    fn a_block_range_running_past_the_last_slot_serves_up_to_it() {
        let top = u64::MAX;
        let store = beacon_store_anchored_at(top - 2, &[top - 2, top - 1, top]);

        assert_eq!(
            served_slots(&store, blocks_by_range(top - 2, 5, 1)),
            Ok(vec![top - 2, top - 1, top])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(top - 1, 64, 1)),
            Ok(vec![top - 1, top])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(top, MAX_BEACON_REQUEST_BLOCKS, 1)),
            Ok(vec![top])
        );
    }

    /// The columns of a window whose `start_slot + count` is past `u64::MAX`
    /// are served up to that slot, itself included, as its blocks are.
    #[test]
    fn a_column_range_running_past_the_last_slot_serves_up_to_it() {
        let top = u64::MAX;
        let slots = [top - 2, top - 1, top];
        let store = beacon_store_anchored_at(top - 2, &slots);
        for slot in slots {
            let root = fulu_block_at(slot).message_hash_tree_root();
            store
                .put_data_column_sidecar(slot, &root, 3, vec![3; 4])
                .expect("stored");
        }
        let served = |start_slot, count| -> Vec<u64> {
            let request = DataColumnsByRangeRequest {
                start_slot,
                count,
                columns: vec![3].try_into().expect("a short column list"),
            };
            data_columns_by_range(&store, top - 2, &request)
                .expect("served")
                .map(|row| row.expect("read").slot)
                .collect()
        };

        assert_eq!(served(top - 2, 5), slots);
        assert_eq!(served(top - 2, 2), slots[..2]);
        assert_eq!(served(top - 1, MAX_REQUEST_BLOCKS_DENEB), slots[1..]);
        assert_eq!(served(top, u64::MAX), slots[2..]);
    }

    /// A checkpoint state whose own slot was empty sits above its anchor
    /// block, which is held and indexed at the block's slot: a window from
    /// that block on is served, a skipped slot between the two included, and
    /// only a window starting below the block is refused.
    #[test]
    fn a_block_range_from_an_anchor_block_below_the_anchor_state_is_served() {
        // Anchor block at 60, checkpoint state at 64: slots 61 to 64 empty.
        let store = beacon_store_anchored_at(64, &[60, 65, 67]);

        assert_eq!(
            served_slots(&store, blocks_by_range(60, 8, 1)),
            Ok(vec![60, 65, 67])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(61, 8, 1)),
            Ok(vec![65, 67])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(61, 3, 1)),
            Ok(Vec::new())
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(59, 8, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
    }

    /// The boundary is read back from the index rather than held in memory,
    /// so a store reopened on the same backend serves from the anchor block,
    /// not from the anchor state's slot.
    #[test]
    fn a_reopened_store_serves_a_block_range_from_its_anchor_block() {
        let backend: Arc<dyn ethlambda_storage::StorageBackend> = Arc::new(InMemoryBackend::new());
        drop(beacon_store_on(Arc::clone(&backend), 64, &[60, 65, 67]));

        let store = Store::from_db_state(backend)
            .expect("same format")
            .expect("a stored chain");

        assert_eq!(store.anchor_slot(), 64);
        assert_eq!(
            served_slots(&store, blocks_by_range(60, 8, 1)),
            Ok(vec![60, 65, 67])
        );
        assert_eq!(
            served_slots(&store, blocks_by_range(59, 8, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
    }

    /// The boundary never rises above the anchor state's slot: an index with
    /// no row yet, or one whose first row is above that slot (a directory
    /// indexed before its anchor block's row was written), is served from
    /// the anchor slot on.
    #[test]
    fn a_block_range_from_the_anchor_slot_is_served_whatever_the_index_holds() {
        let unindexed = beacon_store_anchored_at(64, &[]);
        assert_eq!(
            served_slots(&unindexed, blocks_by_range(64, 8, 1)),
            Ok(Vec::new())
        );
        assert_eq!(
            served_slots(&unindexed, blocks_by_range(63, 8, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );

        let indexed_above = beacon_store_anchored_at(64, &[70, 71]);
        assert_eq!(
            served_slots(&indexed_above, blocks_by_range(64, 8, 1)),
            Ok(vec![70, 71])
        );
        assert_eq!(
            served_slots(&indexed_above, blocks_by_range(63, 8, 1)),
            Err(BlocksRangeRefusal::BeforeAnchor)
        );
    }

    /// The window's shape is judged ahead of the anchor: an empty, oversized
    /// or stepped window is the asker's fault wherever it starts.
    #[test]
    fn a_malformed_block_range_is_an_invalid_request_wherever_it_starts() {
        let store = beacon_store_anchored_at(64, &[64]);

        for start_slot in [0, 64] {
            assert_eq!(
                served_slots(&store, blocks_by_range(start_slot, 0, 1)),
                Err(BlocksRangeRefusal::InvalidCount)
            );
            assert_eq!(
                served_slots(
                    &store,
                    blocks_by_range(start_slot, MAX_BEACON_REQUEST_BLOCKS + 1, 1)
                ),
                Err(BlocksRangeRefusal::InvalidCount)
            );
            assert_eq!(
                served_slots(&store, blocks_by_range(start_slot, 1, 2)),
                Err(BlocksRangeRefusal::DeprecatedStep)
            );
        }
        assert_eq!(
            BlocksRangeRefusal::InvalidCount.code(),
            ResponseCode::INVALID_REQUEST
        );
        assert_eq!(
            BlocksRangeRefusal::DeprecatedStep.code(),
            ResponseCode::INVALID_REQUEST
        );
    }

    #[tokio::test]
    async fn a_lookup_reads_the_tip_from_its_held_block_in_the_store() {
        // Nothing tells a lookup its block's slot: a held envelope's block is
        // imported and a held fulu block is written as pending, so the store
        // has it, and a peer that answered short at the tip is asked again.
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(silent, None)]).await;
        let now = server.wire.beacon().expect("a beacon wire").wall_slot();
        let root = H256::repeat_byte(0x5B);
        server
            .store
            .insert_pending_block(root, fulu_block_at(now))
            .expect("stored");
        let mut pending = column_lookup(vec![1], &[]);
        pending.missed.insert((silent, 1));
        server.pending_column_requests.insert(root, pending);

        ask_unasked_columns(&mut server, root).await;

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.slot, Some(now));
        assert_eq!(pending.asked, HashMap::from([(1, silent)]));
    }

    #[tokio::test]
    async fn a_retry_asks_only_for_what_the_store_does_not_have() {
        // Gossip often delivers a column while a lookup started at the tip is
        // still asking for it.
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(silent, None)]).await;
        let (stored, root) = sidecar_of(1);
        server.store.put_data_column(&stored).expect("stored");
        let mut pending = column_lookup(vec![1, 2], &[]);
        pending.slot = Some(5);
        pending.retry_due = true;
        server.pending_column_requests.insert(root, pending);

        retry_column_lookup(&mut server, root, LOOKUP).await;

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.columns, vec![2]);
        assert_eq!(pending.asked, HashMap::from([(2, silent)]));
        assert!(!pending.retry_due);

        // Once the store has everything, the lookup is complete and the next
        // retry asks nobody.
        let (also_stored, _) = sidecar_of(2);
        server.store.put_data_column(&also_stored).expect("stored");
        let asked_before = server.outbound_requests.len();
        retry_column_lookup(&mut server, root, LOOKUP).await;
        assert!(server.pending_column_requests.is_empty());
        assert_eq!(server.outbound_requests.len(), asked_before);
    }

    #[tokio::test]
    async fn a_retry_for_a_lookup_that_was_replaced_does_nothing() {
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(silent, None)]).await;
        let root = H256::repeat_byte(0x53);
        let mut pending = column_lookup(vec![1], &[]);
        pending.retry_due = true;
        server.pending_column_requests.insert(root, pending);

        retry_column_lookup(&mut server, root, LOOKUP + 1).await;

        assert!(server.outbound_requests.is_empty());
        assert!(server.pending_column_requests[&root].retry_due);
    }

    #[tokio::test]
    async fn a_column_merged_into_a_lookup_is_asked_at_once() {
        // The re-ask that merges it used to send nothing while the lookup was
        // younger than `STALE_COLUMN_LOOKUP`, leaving it to the lookup's next
        // retry, which a hung request could hold back for its whole timeout.
        let holder = PeerId::random();
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(holder, Some(vec![1])), (silent, None)]).await;
        let root = H256::repeat_byte(0x54);
        server
            .pending_column_requests
            .insert(root, column_lookup(vec![1, 2], &[(1, holder)]));

        ask_unasked_columns(&mut server, root).await;

        assert_eq!(
            server.pending_column_requests[&root].asked,
            HashMap::from([(1, holder), (2, silent)])
        );
        let sent: Vec<_> = server.outbound_requests.values().collect();
        assert!(matches!(
            sent.as_slice(),
            [PendingRequestKind::Columns(asks)]
                if matches!(asks.as_slice(), [ColumnAsk { columns, lookup: LOOKUP, .. }] if *columns == vec![2])
        ));
    }

    /// An ask of `columns` of `block_root` by the lookup [`LOOKUP`].
    fn ask(block_root: H256, columns: &[u64]) -> ColumnAsk {
        ColumnAsk {
            block_root,
            columns: columns.to_vec(),
            lookup: LOOKUP,
        }
    }

    /// `asks` of `peer`, as [`queue_column_lookup`] plans them.
    fn batch_of(asks: &[(PeerId, ColumnAsk)]) -> ColumnBatch {
        ColumnBatch {
            asks: asks.to_vec(),
            ..Default::default()
        }
    }

    #[test]
    fn a_peers_asks_for_several_blocks_go_in_one_request() {
        let [a, b] = [PeerId::random(), PeerId::random()];
        let [x, y, z] = [0x81, 0x82, 0x83].map(H256::repeat_byte);
        let batch = batch_of(&[
            (a, ask(x, &[1])),
            (b, ask(x, &[2])),
            (a, ask(y, &[1, 3])),
            (b, ask(z, &[2])),
            (a, ask(z, &[1])),
        ]);

        assert_eq!(
            batch.into_requests(),
            vec![
                (a, vec![ask(x, &[1]), ask(y, &[1, 3]), ask(z, &[1])]),
                (b, vec![ask(x, &[2]), ask(z, &[2])]),
            ]
        );
    }

    #[test]
    fn two_asks_of_one_peer_about_one_block_are_one_identifier() {
        // A root asked twice in one step (a held block and its held envelope)
        // has its second ask merged into the lookup the first started, which
        // may send the rest to the same custodian.
        let peer = PeerId::random();
        let x = H256::repeat_byte(0x84);
        let batch = batch_of(&[(peer, ask(x, &[1])), (peer, ask(x, &[2, 1]))]);

        assert_eq!(batch.into_requests(), vec![(peer, vec![ask(x, &[1, 2])])]);
    }

    /// Two identifiers for one block would have its whole share of the answer
    /// go to the first, and the second held to an empty one. Of two lookups
    /// only the later can still be waiting.
    #[test]
    fn a_peer_is_asked_about_a_block_once_whatever_lookups_asked() {
        let [peer, other] = [PeerId::random(), PeerId::random()];
        let [x, y] = [0x90, 0x91].map(H256::repeat_byte);
        let of_lookup = |root, columns: &[u64], lookup| ColumnAsk {
            lookup,
            ..ask(root, columns)
        };
        let batch = batch_of(&[
            (peer, of_lookup(x, &[1], 7)),
            (peer, of_lookup(y, &[1], 8)),
            (other, of_lookup(x, &[3], 7)),
            (peer, of_lookup(x, &[2], 9)),
            (peer, of_lookup(x, &[4], 9)),
        ]);

        assert_eq!(
            batch.into_requests(),
            vec![
                (peer, vec![of_lookup(x, &[2, 4], 9), of_lookup(y, &[1], 8)]),
                (other, vec![of_lookup(x, &[3], 7)]),
            ]
        );
    }

    /// Three asks about one block in one step, whose first column landed in
    /// the store before the second ask was planned: that ends the lookup the
    /// first ask started, and the third would start another. They are one ask
    /// instead, so nothing goes out for a lookup nobody waits on, and an
    /// honest answer is held against no one.
    #[tokio::test]
    async fn one_block_asked_about_thrice_in_one_step_is_one_lookup() {
        let (mut server, _) = held_to_empty_answers().await;
        let context = elsewhere().await;
        let slot = WALL_SLOT - 5;
        let landed = sidecar_at(slot, 1);
        server.store.put_data_column(&landed).expect("stored");
        let second = sidecar_at(slot, 2);
        let root = landed.block_root();
        let both = connect(&mut server, Instant::now());
        server.peer_custody.insert(both, vec![1, 2]);
        let third = connect(&mut server, Instant::now());
        server.peer_custody.insert(third, vec![3]);

        let requests = [vec![1], vec![1], vec![2, 3]]
            .map(|columns| ethlambda_network_api::FetchRequest {
                block_root: root,
                needs_block: false,
                needs_envelope: false,
                columns,
            })
            .to_vec();
        crate::fetch_missing(&mut server, requests).await;

        let lookup = server.pending_column_requests[&root].lookup;
        let mut asked: Vec<Vec<ColumnAsk>> = sent_column_asks(&server);
        asked.sort_by_key(|asks| asks[0].columns.clone());
        let ask_of = |columns: &[u64]| ColumnAsk {
            lookup,
            ..ask(root, columns)
        };
        assert_eq!(asked, vec![vec![ask_of(&[1, 2])], vec![ask_of(&[3])]]);

        // One short of a cooldown for column 2, were it held to an empty
        // answer it never gave.
        let strike = |server: &mut P2PServer, byte| {
            let root = H256::repeat_byte(byte);
            let now = Instant::now();
            server.custody_ledger.note_empty_answer(both, 2, root, now)
        };
        assert!(!strike(&mut server, 1) && !strike(&mut server, 2));
        let id = *server
            .outbound_requests
            .iter()
            .find(|(_, kind)| {
                matches!(kind, PendingRequestKind::Columns(asks) if asks[0].columns == [1, 2])
            })
            .expect("asked")
            .0;
        let answer = ResponsePayload::DataColumnSidecars(vec![landed, second]);
        let from = (both, connection(CONNECTION));
        let response = Response::success(answer);
        deliver(&mut server, &context.context(), from, id, response).await;
        let cooling = |server: &P2PServer| {
            let ledger = &server.custody_ledger;
            ledger.is_cooling(&both, 2, Instant::now())
        };
        assert!(!cooling(&server), "it delivered the column");
        let pending = &server.pending_column_requests[&root];
        assert!(pending.missed.is_empty() && pending.failed_peers.is_empty());
        assert!(strike(&mut server, 3), "the next empty answer is the third");
    }

    /// The asks of every `DataColumnsByRoot` request on the wire.
    fn sent_column_asks(server: &P2PServer) -> Vec<Vec<ColumnAsk>> {
        server
            .outbound_requests
            .values()
            .filter_map(|kind| match kind {
                PendingRequestKind::Columns(asks) => Some(asks.clone()),
                _ => None,
            })
            .collect()
    }

    /// Column `index` of the block [`fulu_block_at`] puts at `slot`, its
    /// header the block's own.
    fn sidecar_at(slot: u64, index: u64) -> DataColumnSidecar {
        use ethlambda_types::beacon::containers::electra::BeaconBlockBody;
        let mut sidecar = crate::test_support::valid_shaped_sidecar(slot, index);
        let header = &mut sidecar.signed_block_header.message;
        header.proposer_index = 0;
        header.parent_root = H256::ZERO;
        header.state_root = H256::ZERO;
        header.body_root = BeaconBlockBody::empty().hash_tree_root();
        let sidecar = DataColumnSidecar::Fulu(sidecar);
        let block = fulu_block_at(slot);
        assert_eq!(sidecar.block_root(), block.message_hash_tree_root());
        sidecar
    }

    #[test]
    fn a_request_asks_for_at_most_one_blocks_worth_of_sidecars() {
        let peer = PeerId::random();
        // Twenty blocks of eight columns: 160 sidecars, two requests.
        let columns: Vec<u64> = (0..8).collect();
        let asks: Vec<(PeerId, ColumnAsk)> = (0..20u8)
            .map(|byte| (peer, ask(H256::repeat_byte(byte), &columns)))
            .collect();

        let requests = batch_of(&asks).into_requests();

        let sizes: Vec<(usize, usize)> = requests
            .iter()
            .map(|(_, asks)| {
                let sidecars = asks.iter().map(|ask| ask.columns.len()).sum();
                (asks.len(), sidecars)
            })
            .collect();
        assert_eq!(sizes, vec![(16, 128), (4, 32)]);
        let sent: Vec<ColumnAsk> = requests.into_iter().flat_map(|(_, asks)| asks).collect();
        let planned: Vec<ColumnAsk> = asks.into_iter().map(|(_, ask)| ask).collect();
        assert_eq!(sent, planned, "every ask once, whole, in order");
    }

    /// Both bounds are 128, so blocks asked for one column each meet them
    /// together. Asks for no column, which nothing plans, count towards the
    /// blocks alone, and hold that bound to splitting on its own.
    #[test]
    fn a_request_names_at_most_max_request_blocks_deneb_blocks() {
        let peer = PeerId::random();
        let root = |n: usize| {
            let mut bytes = [0u8; 32];
            bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
            H256(bytes)
        };
        for columns in [&[0][..], &[]] {
            let asks: Vec<(PeerId, ColumnAsk)> = (0..MAX_BLOCKS_PER_COLUMN_REQUEST + 2)
                .map(|n| (peer, ask(root(n), columns)))
                .collect();

            let requests = batch_of(&asks).into_requests();

            let blocks: Vec<usize> = requests.iter().map(|(_, asks)| asks.len()).collect();
            assert_eq!(blocks, vec![MAX_BLOCKS_PER_COLUMN_REQUEST, 2]);
            for (_, asks) in &requests {
                let identifiers = column_identifiers(asks).expect("each is one block's columns");
                assert!(
                    crate::beacon::messages::DataColumnsByRootIdentifiers::try_from(identifiers)
                        .is_ok()
                );
            }
        }
    }

    #[test]
    fn a_block_whose_columns_fill_a_request_goes_alone() {
        // A supernode's ask of one custodian can be every column of a block:
        // it gets a request of its own, as it always did.
        let peer = PeerId::random();
        let every: Vec<u64> = (0..NUMBER_OF_COLUMNS as u64).collect();
        let [x, y] = [0x85, 0x86].map(H256::repeat_byte);
        let batch = batch_of(&[(peer, ask(x, &[1])), (peer, ask(y, &every))]);

        assert_eq!(
            batch.into_requests(),
            vec![(peer, vec![ask(x, &[1])]), (peer, vec![ask(y, &every)])]
        );
    }

    #[test]
    fn an_answer_is_split_by_the_block_each_sidecar_names() {
        let (one, x) = sidecar_of(1);
        let (three, _) = sidecar_of(3);
        let elsewhere = range_sidecar(6, 1, 1);
        let y = elsewhere.block_root();
        let silent = H256::repeat_byte(0x87);
        let asks = [ask(silent, &[1]), ask(y, &[1, 2]), ask(x, &[1, 3])];
        let split = |sidecars: &[&DataColumnSidecar]| {
            split_column_answer(sidecars.iter().copied().cloned().collect(), &asks)
        };

        assert_eq!(
            split(&[&three, &elsewhere, &one]),
            Ok(vec![
                Vec::new(),
                vec![elsewhere.clone()],
                vec![three.clone(), one.clone()]
            ])
        );
        assert_eq!(split(&[]), Ok(vec![Vec::new(); 3]));

        // Refused whole for one block's fault, whatever the others brought.
        let refused = |reason: String| Err(reason);
        let stray = range_sidecar(7, 1, 1);
        assert_eq!(
            split(&[&one, &stray]),
            refused(format!(
                "column 1 is of block {}, which was not asked about",
                stray.block_root()
            ))
        );
        assert_eq!(
            split(&[&elsewhere, &one, &one]),
            refused(format!("block {x}: column 1 sent twice"))
        );
        // Asked of another block of the request, not of this one.
        let swapped = range_sidecar(6, 3, 1);
        assert_eq!(swapped.block_root(), y);
        assert_eq!(
            split(&[&one, &swapped]),
            refused(format!("block {y}: column 3 was not asked for"))
        );
        // Five columns asked for in all: a sixth sidecar is over the count
        // before any is looked at.
        assert_eq!(
            split(&[&stray; 6]),
            refused("6 items, more than the 5 the request allows".to_string())
        );
    }

    #[tokio::test]
    async fn a_combined_answer_settles_each_block_on_its_own_share() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let context = elsewhere().await;
        let (sidecar, delivered) = sidecar_of(1);
        let left_out = H256::repeat_byte(0x88);
        for root in [delivered, left_out] {
            let lookup = column_lookup(vec![1], &[(1, peer)]);
            server.pending_column_requests.insert(root, lookup);
        }
        let id = request_id(&server, ReqRespProtocol::DataColumnSidecarsByRoot).await;
        let asks = vec![ask(delivered, &[1]), ask(left_out, &[1])];
        server
            .outbound_requests
            .insert(id, PendingRequestKind::Columns(asks));

        let answer = ResponsePayload::DataColumnSidecars(vec![sidecar]);
        let from = (peer, connection(CONNECTION));
        let response = Response::success(answer);
        deliver(&mut server, &context.context(), from, id, response).await;

        // Its sidecar is with the checks, so its column is still on the wire.
        let pending = &server.pending_column_requests[&delivered];
        assert_eq!(pending.asked, HashMap::from([(1, peer)]));
        assert!(pending.missed.is_empty());
        // The answer carried nothing for the other block, as a request of its
        // own could have come back: missed, not written off, asked again.
        let pending = &server.pending_column_requests[&left_out];
        assert!(pending.asked.is_empty());
        assert_eq!(pending.missed, HashSet::from([(peer, 1)]));
        assert!(pending.failed_peers.is_empty());
        assert!(pending.retry_due);
        assert_eq!(pending.attempts, 2);
        assert!(server.outbound_requests.is_empty());
    }

    /// `answer`, over [`CONNECTION`], to a request of `peer` for each of
    /// `asks`, taken as [`handle_data_column_sidecars_response`] takes it.
    /// Returns what was settled at once, and every report the checks gave.
    async fn taken(
        server: &mut P2PServer,
        peer: PeerId,
        asks: &[ColumnAsk],
        answer: Vec<DataColumnSidecar>,
    ) -> (
        Vec<(ColumnRequest, ColumnAttemptOutcome)>,
        Vec<ColumnReport>,
    ) {
        let asks = asks.to_vec();
        let (reports, mut checked) = tokio::sync::mpsc::unbounded_channel();
        let settled = take_combined_column_answer(
            server,
            SentColumnRequest { peer, asks },
            column_answer(answer),
            move |report| {
                let _ = reports.send(report);
            },
        );
        let mut reported = Vec::new();
        while let Some(report) = checked.recv().await {
            reported.push(report);
        }
        (settled, reported)
    }

    /// Two held blocks past the tip, one custodian asked for column 5 of
    /// both, one empty answer from it already counted: what a second and a
    /// third would do is what tells whom an answer was held against.
    async fn two_blocks_asked_of_one_custodian() -> (P2PServer, PeerId, [u64; 2], [H256; 2]) {
        use crate::beacon::column_checks::tests::RecordingChain;

        let (mut server, roots) = held_to_empty_answers().await;
        let (sender, _) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let peer = connect(&mut server, Instant::now());
        server.peer_custody.insert(peer, vec![5]);
        answer_empty(&mut server, peer, roots[&(WALL_SLOT - 10)]);
        server.pending_column_requests.clear();
        let slots = [WALL_SLOT - 6, WALL_SLOT - 5];
        let asked = slots.map(|slot| roots[&slot]);
        for root in asked {
            let lookup = column_lookup(vec![5], &[(5, peer)]);
            server.pending_column_requests.insert(root, lookup);
        }
        (server, peer, slots, asked)
    }

    /// Both blocks want the same column and the answer has it for one of them.
    /// The checks report by column index alone, so the other block must not
    /// hear of it: it is answered empty, and that alone is held against the
    /// custodian.
    #[tokio::test]
    async fn one_blocks_column_never_answers_for_another_blocks() {
        let (mut server, peer, slots, [a, b]) = two_blocks_asked_of_one_custodian().await;
        let context = elsewhere().await;
        let sidecar = sidecar_at(slots[0], 5);
        server.store.put_data_column(&sidecar).expect("stored");

        let asks = [ask(a, &[5]), ask(b, &[5])];
        let (settled, reports) = taken(&mut server, peer, &asks, vec![sidecar]).await;

        let [(empty, ColumnAttemptOutcome::Retry { .. })] = settled.as_slice() else {
            panic!("one block settled at once: {settled:?}");
        };
        assert_eq!(empty.block_root, b);
        let [report] = reports.as_slice() else {
            panic!("one block was checked: {reports:?}");
        };
        assert_eq!(report.request, column_request(a, peer, &[5]));
        settle_column_request(&mut server, report.clone(), &context.context());

        assert!(!server.pending_column_requests.contains_key(&a), "complete");
        let pending = &server.pending_column_requests[&b];
        assert_eq!(pending.columns, vec![5], "still missing");
        assert_eq!(pending.missed, HashSet::from([(peer, 5)]));
        assert!(pending.failed_peers.is_empty());

        // Two strikes: the one it had and the block left out. The block it
        // delivered for is not a third.
        assert!(!cooled(&server, &peer), "held to a block it delivered for");
        let another = fulu_block_at(WALL_SLOT - 9).message_hash_tree_root();
        answer_empty(&mut server, peer, another);
        assert!(cooled(&server, &peer), "the block left out was counted");
    }

    /// One block's sidecar passes the checks and the other's, of the same
    /// column, is refused by them: only the second block writes the peer off.
    #[tokio::test]
    async fn an_invalid_sidecar_writes_its_sender_off_for_its_own_block_only() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let context = elsewhere().await;
        let (sender, _) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let (valid, a) = sidecar_of(1);
        server.store.put_data_column(&valid).expect("stored");
        let mut invalid = crate::test_support::valid_shaped_sidecar(6, 1);
        invalid.kzg_commitments = Default::default();
        let invalid = DataColumnSidecar::Fulu(invalid);
        let b = invalid.block_root();
        assert_ne!(a, b);
        for root in [a, b] {
            // Column 2 is with another request, so neither lookup ends here.
            let lookup = column_lookup(vec![1, 2], &[(1, peer), (2, PeerId::random())]);
            server.pending_column_requests.insert(root, lookup);
        }

        let asks = [ask(a, &[1]), ask(b, &[1])];
        let (settled, reports) = taken(&mut server, peer, &asks, vec![valid, invalid]).await;
        assert!(settled.is_empty(), "both had something to check");
        assert_eq!(reports.len(), 2, "each block reports on its own");
        for report in reports {
            settle_column_request(&mut server, report, &context.context());
        }

        let pending = &server.pending_column_requests[&a];
        assert_eq!(pending.columns, vec![2], "delivered");
        assert!(pending.failed_peers.is_empty() && pending.missed.is_empty());
        let pending = &server.pending_column_requests[&b];
        assert_eq!(pending.columns, vec![1, 2]);
        assert_eq!(pending.failed_peers, HashSet::from([peer]));
    }

    /// A fulu sidecar of column 1 the chain checks refuse: no commitments.
    fn forged_sidecar() -> DataColumnSidecar {
        let mut sidecar = crate::test_support::valid_shaped_sidecar(6, 1);
        sidecar.kzg_commitments = Default::default();
        DataColumnSidecar::Fulu(sidecar)
    }

    /// Whether any way of choosing a peer for `column` can pick `peer`: as a
    /// known custodian, as one of unknown custody, or beyond its custody.
    fn could_be_asked(server: &mut P2PServer, peer: PeerId, column: u64) -> bool {
        let known = server.peer_custody.remove(&peer);
        let as_unknown = peers_of_unknown_custody(server).contains(&peer);
        server.peer_custody.insert(peer, vec![column + 1]);
        let beyond = plan_column_requests(server, H256::repeat_byte(9), &[column])
            .by_peer
            .contains_key(&peer);
        server.peer_custody.insert(peer, vec![column]);
        let as_custodian = columns_custodied_by(server, column).contains(&peer);
        match known {
            Some(known) => server.peer_custody.insert(peer, known),
            None => server.peer_custody.remove(&peer),
        };
        assert_eq!([as_unknown, beyond], [as_custodian; 2], "all three agree");
        as_custodian
    }

    #[tokio::test]
    async fn a_forged_column_by_root_keeps_its_sender_from_being_asked_again() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let (forger, honest) = (PeerId::random(), PeerId::random());
        let peers = [(forger, Some(vec![1])), (honest, Some(vec![1]))];
        let mut server = beacon_server_with(&peers).await;
        let context = elsewhere().await;
        let (sender, _) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let forged = forged_sidecar();
        let root = forged.block_root();
        let lookup = column_lookup(vec![1, 2], &[(1, forger), (2, honest)]);
        server.pending_column_requests.insert(root, lookup);
        assert!(columns_custodied_by(&server, 1).contains(&forger));

        let (_, reports) = taken(&mut server, forger, &[ask(root, &[1])], vec![forged]).await;
        for report in reports {
            settle_column_request(&mut server, report, &context.context());
        }

        assert_eq!(columns_custodied_by(&server, 1), vec![honest]);
        // Another block's lookup, which has heard nothing of the forger.
        let plan = plan_column_requests(&server, H256::repeat_byte(7), &[1]);
        assert_eq!(plan.by_peer, HashMap::from([(honest, vec![1])]));
    }

    /// The same by range, though the peer left while its answer was checked:
    /// reconnecting does not clear it.
    #[tokio::test]
    async fn a_forged_column_by_range_is_held_against_its_sender_across_a_reconnect() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let (sender, _forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        let (first, second) = (connection(CONNECTION), connection(2));
        let stay = server.lifecycles.stay_of(&peer, &first);
        let (reports, mut reported) = tokio::sync::mpsc::unbounded_channel();
        let asked = RangeAsked {
            peer,
            stay,
            start_slot: 0,
            end_slot: 10,
            columns: &[1],
        };
        take_column_range_answer(&server, asked, vec![forged_sidecar()], move |verdicts| {
            let _ = reports.send(verdicts);
        });
        let verdicts = reported.recv().await.expect("checked");

        server.lifecycles.disconnected(&peer, &first);
        let inbound = ConnectionDirection::Inbound;
        server
            .lifecycles
            .connected(peer, second, inbound, Instant::now());
        settle_range_columns(&mut server, peer, stay, &verdicts);
        assert!(!could_be_asked(&mut server, peer, 1));

        server.bad_column_peers.insert(peer, Instant::now());
        assert!(could_be_asked(&mut server, peer, 1), "for a while only");
    }

    /// A peer held back for a forged column that comes back and says what it
    /// keeps is no new custodian: the columns nobody was asked for go on
    /// waiting as they were, and no other peer is asked again on its account.
    /// Any other peer that says the same has them asked for.
    #[tokio::test]
    async fn a_peer_not_asked_for_columns_sets_off_no_lookup_by_reconnecting() {
        let context = elsewhere().await;
        let ctx = context.context();
        let root = H256::repeat_byte(0x74);
        for excluded in [true, false] {
            let peer =
                PeerId::from_public_key(&libp2p::identity::Keypair::generate_secp256k1().public());
            // Known not to keep column 1, but it may be asked beyond its custody.
            let other = PeerId::random();
            let mut server = beacon_server_with(&[(peer, None), (other, Some(vec![5]))]).await;
            if excluded {
                let refused =
                    ColumnVerdict::Dropped(GossipOutcome::Reject(GossipRejectReason::Kzg));
                settle_range_columns(&mut server, peer, None, &[(1, refused)]);
            }
            let (first, second) = (connection(CONNECTION), connection(2));
            server.lifecycles.disconnected(&peer, &first);
            let inbound = ConnectionDirection::Inbound;
            server
                .lifecycles
                .connected(peer, second, inbound, Instant::now());
            let since = Instant::now();
            server.unasked_columns.insert(root, (since, vec![1]));

            let metadata = BeaconMetaData::V3(crate::beacon::messages::MetaDataV3 {
                seq_number: 1,
                attnets: Default::default(),
                syncnets: Default::default(),
                custody_group_count: 128,
            });
            let answer = Response::success(ResponsePayload::MetaData(metadata));
            let id = request_id(&server, ReqRespProtocol::BeaconMetadataV3).await;
            deliver(&mut server, &ctx, (peer, second), id, answer).await;

            assert_eq!(server.peer_custody[&peer].len(), NUMBER_OF_COLUMNS);
            if excluded {
                assert!(server.outbound_requests.is_empty());
                assert!(server.pending_column_requests.is_empty());
                assert_eq!(server.unasked_columns[&root], (since, vec![1]));
            } else {
                let asked = &server.pending_column_requests[&root].asked;
                assert_eq!(*asked, HashMap::from([(1, peer)]));
                assert!(server.unasked_columns.is_empty());
            }
        }
    }

    /// What is this node's own doing, or not judged, costs a peer nothing.
    #[tokio::test]
    async fn only_a_refused_column_is_held_against_its_sender() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let innocent = [
            ColumnVerdict::Delivered,
            ColumnVerdict::Parked,
            ColumnVerdict::Unjudged,
            ColumnVerdict::Dropped(GossipOutcome::Ignore(GossipIgnoreReason::AlreadyStored)),
            ColumnVerdict::Dropped(GossipOutcome::Ignore(GossipIgnoreReason::Overloaded)),
        ];
        settle_range_columns(
            &mut server,
            peer,
            None,
            &innocent.map(|verdict| (1, verdict)),
        );
        assert!(could_be_asked(&mut server, peer, 1));
    }

    /// A column of a branch this node finalized away from is refused, but may be
    /// a valid one its sender follows: that costs the peer no column request, by
    /// range or by root, and a column refused for what it is does.
    #[tokio::test]
    async fn a_finality_disagreement_is_not_held_against_a_columns_sender() {
        for (reason, held) in [
            (GossipRejectReason::FinalizedNotAncestor, false),
            (GossipRejectReason::Kzg, true),
            (GossipRejectReason::InclusionProof, true),
            (GossipRejectReason::BadSignature, true),
            (GossipRejectReason::WrongProposer, true),
            (GossipRejectReason::Malformed, true),
        ] {
            let verdicts = vec![(1, ColumnVerdict::Dropped(GossipOutcome::Reject(reason)))];
            for by_root in [false, true] {
                let peer = PeerId::random();
                let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
                if by_root {
                    let request = ask(H256::repeat_byte(6), &[1]);
                    let report = ColumnReport {
                        request: ColumnRequest {
                            block_root: request.block_root,
                            lookup: request.lookup,
                            peer,
                            columns: request.columns,
                        },
                        reply: ColumnReply::Answered(verdicts.clone()),
                        stay: None,
                    };
                    report_column_request(&mut server, &report);
                } else {
                    settle_range_columns(&mut server, peer, None, &verdicts);
                }
                let what = format!("{reason:?}, by root: {by_root}");
                assert_eq!(server.bad_column_peers.contains_key(&peer), held, "{what}");
                assert_eq!(could_be_asked(&mut server, peer, 1), !held, "{what}");
            }
        }
    }

    /// The same with columns that go through the chain checks: one naming a
    /// parent from before finality, off the finalized chain, costs its sender
    /// nothing if its proposer signed it, and one made up on that parent is
    /// held against its sender, whichever validator it names.
    #[tokio::test]
    async fn a_column_made_up_on_an_old_parent_is_held_against_its_sender() {
        use crate::beacon::column_checks::tests::RecordingChain;
        use ethlambda_state_transition::beacon::constants::DOMAIN_BEACON_PROPOSER;
        use ethlambda_state_transition::beacon::helpers::misc::{
            compute_domain, compute_signing_root,
        };
        use ethlambda_state_transition::beacon::helpers::test_state::{
            sign_for, with_signing_validators_at,
        };

        const PROPOSER: u64 = 7;
        const FINALIZED: u64 = 32;
        let mut state = with_signing_validators_at(ForkName::Fulu, 16);
        state.apply_pending_mutations();
        let state = Arc::new(state);
        for (what, proposer, signer, held) in [
            ("signed", PROPOSER, Some(PROPOSER), false),
            ("unsigned", PROPOSER, None, true),
            ("signed by another", PROPOSER, Some(PROPOSER + 1), true),
            ("naming no validator", u64::MAX, Some(PROPOSER), true),
        ] {
            for by_root in [false, true] {
                let what = format!("{what}, by root: {by_root}");
                let peer = PeerId::random();
                let config = Config::mainnet();
                let mut server =
                    crate::test_support::unconnected_beacon_server(config.clone(), FINALIZED).await;
                server
                    .connected_peers
                    .insert(peer, ConnectionDirection::Inbound);
                server.peer_custody.insert(peer, vec![1]);
                let (sender, mut forwarded) = tokio::sync::mpsc::unbounded_channel();
                server.blockchain = Some(Arc::new(RecordingChain(sender)));
                let head = server.store.head().expect("a head");
                server
                    .store
                    .cache_state(ethlambda_storage::CacheKey::BlockState(head), state.clone());
                // Not the finalized block, and from before it.
                let old = fulu_block_at(5);
                let old_root = old.message_hash_tree_root();
                server
                    .store
                    .insert_signed_block(old_root, old)
                    .expect("insert");

                let mut sidecar = crate::test_support::valid_shaped_sidecar(FINALIZED + 8, 1);
                let header = &mut sidecar.signed_block_header;
                header.message.parent_root = old_root;
                header.message.proposer_index = proposer;
                if let Some(signer) = signer {
                    let epoch =
                        header.message.slot / ethlambda_types::beacon::preset::slots_per_epoch();
                    let version = config.fork_version(config.fork_at_epoch(epoch));
                    let validators = state.genesis_validators_root();
                    let domain = compute_domain(DOMAIN_BEACON_PROPOSER, version, validators);
                    let message = compute_signing_root(header.message.hash_tree_root(), domain);
                    header.signature = sign_for(signer as usize, message);
                }
                let sidecar = DataColumnSidecar::Fulu(sidecar);
                let root = sidecar.block_root();

                if by_root {
                    let lookup = column_lookup(vec![1], &[(1, peer)]);
                    server.pending_column_requests.insert(root, lookup);
                    let (_, reports) =
                        taken(&mut server, peer, &[ask(root, &[1])], vec![sidecar]).await;
                    assert_eq!(reports.len(), 1, "{what}");
                    for report in &reports {
                        report_column_request(&mut server, report);
                    }
                } else {
                    let (reports, mut reported) = tokio::sync::mpsc::unbounded_channel();
                    let asked = RangeAsked {
                        peer,
                        stay: None,
                        start_slot: FINALIZED,
                        end_slot: FINALIZED + 10,
                        columns: &[1],
                    };
                    take_column_range_answer(&server, asked, vec![sidecar], move |verdicts| {
                        let _ = reports.send(verdicts);
                    });
                    let verdicts = reported.recv().await.expect("checked");
                    assert!(verdicts[0].1.is_rejected(), "{what}: {verdicts:?}");
                    settle_range_columns(&mut server, peer, None, &verdicts);
                }
                assert_eq!(server.bad_column_peers.contains_key(&peer), held, "{what}");
                assert_eq!(could_be_asked(&mut server, peer, 1), !held, "{what}");
                assert!(forwarded.try_recv().is_err(), "{what}: none is kept");
            }
        }
    }

    /// A combined answer is refused whole, whichever block the fault is
    /// about: none of it is checked, not even what it had for a block it
    /// answered as asked, and every block the request named writes its sender
    /// off. It is no empty answer, so it is no strike against the custodian.
    #[tokio::test]
    async fn a_combined_answer_the_request_does_not_allow_fails_every_block_it_named() {
        let slots = [WALL_SLOT - 6, WALL_SLOT - 5];
        let [good, other] = slots.map(|slot| sidecar_at(slot, 5));
        let stray = range_sidecar(7, 5, 1);
        for (what, answer) in [
            ("a block not asked about", vec![good.clone(), stray.clone()]),
            ("nothing but a block not asked about", vec![stray]),
            (
                "a column not asked of the block",
                vec![good.clone(), sidecar_at(slots[1], 6)],
            ),
            ("one block's column twice", vec![good.clone(), good.clone()]),
            (
                "more than asked in all",
                vec![good.clone(), other.clone(), other],
            ),
        ] {
            let (mut server, peer, _, roots) = two_blocks_asked_of_one_custodian().await;
            let asks = roots.map(|root| ask(root, &[5]));
            let (settled, reports) = taken(&mut server, peer, &asks, answer).await;

            assert!(reports.is_empty(), "{what}: nothing is checked");
            assert_eq!(settled.len(), 2, "{what}: every block is settled");
            for root in roots {
                let pending = &server.pending_column_requests[&root];
                assert_eq!(pending.columns, vec![5], "{what}: nothing is delivered");
                assert!(pending.asked.is_empty(), "{what}: free to ask again");
                assert_eq!(pending.failed_peers, HashSet::from([peer]), "{what}");
            }
            // One strike before, and one more leaves it short of the third.
            let another = fulu_block_at(WALL_SLOT - 9).message_hash_tree_root();
            answer_empty(&mut server, peer, another);
            assert!(!cooled(&server, &peer), "{what}: held as an empty answer");
        }
    }

    /// Two blocks each asked for a column, answered with each other's: both
    /// columns were asked for, but neither of the block it came for.
    #[tokio::test]
    async fn a_combined_answer_with_its_columns_swapped_delivers_neither() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1, 2]))]).await;
        let (_, a) = sidecar_of(1);
        let b = range_sidecar(6, 1, 1).block_root();
        for (root, column) in [(a, 1), (b, 2)] {
            let lookup = column_lookup(vec![column], &[(column, peer)]);
            server.pending_column_requests.insert(root, lookup);
        }

        let asks = [ask(a, &[1]), ask(b, &[2])];
        let answer = vec![sidecar_of(2).0, range_sidecar(6, 1, 1)];
        let (settled, reports) = taken(&mut server, peer, &asks, answer).await;

        assert!(reports.is_empty(), "nothing is checked");
        assert_eq!(settled.len(), 2);
        for (root, column) in [(a, 1), (b, 2)] {
            let pending = &server.pending_column_requests[&root];
            assert_eq!(pending.columns, vec![column], "nothing is delivered");
            assert_eq!(pending.failed_peers, HashSet::from([peer]));
        }
    }

    #[tokio::test]
    async fn a_combined_request_that_fails_fails_every_block_it_named() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let context = elsewhere().await;
        let roots = [0x89, 0x8A, 0x8B].map(H256::repeat_byte);
        let busy = Response::error(ResponseCode::RESOURCE_UNAVAILABLE, error_message("busy"));
        let ends = [
            OutboundOutcome::Failed {
                connection_id: None,
                error: request_response::OutboundFailure::Timeout,
            },
            // Its peer left.
            OutboundOutcome::Failed {
                connection_id: Some(connection(CONNECTION)),
                error: request_response::OutboundFailure::ConnectionClosed,
            },
            // An answer of another protocol, which `retire_unanswered` ends.
            OutboundOutcome::Answered {
                connection_id: connection(CONNECTION),
                response: Response::success(ResponsePayload::Blocks(Vec::new())),
            },
            OutboundOutcome::Answered {
                connection_id: connection(CONNECTION),
                response: busy,
            },
        ];
        for outcome in ends {
            for root in roots {
                let lookup = column_lookup(vec![1], &[(1, peer)]);
                server.pending_column_requests.insert(root, lookup);
            }
            // The last one's lookup ended while the request was out.
            server.pending_column_requests.remove(&roots[2]);
            let request_id = request_id(&server, ReqRespProtocol::DataColumnSidecarsByRoot).await;
            let asks = roots.iter().map(|&root| ask(root, &[1])).collect();
            server
                .outbound_requests
                .insert(request_id, PendingRequestKind::Columns(asks));

            let end = OutboundEnd {
                peer,
                request_id,
                outcome,
            };
            handle_outbound_end(&mut server, end, &context.context()).await;

            for root in &roots[..2] {
                let pending = &server.pending_column_requests[root];
                assert!(pending.asked.is_empty());
                assert_eq!(pending.failed_peers, HashSet::from([peer]));
                assert_eq!(pending.missed, HashSet::from([(peer, 1)]));
                assert_eq!(pending.attempts, 2, "each spent an attempt of its own");
                assert!(pending.retry_due);
            }
            assert!(
                !server.pending_column_requests.contains_key(&roots[2]),
                "an ended lookup is not brought back"
            );
            assert!(server.outbound_requests.is_empty());
            server.pending_column_requests.clear();
        }
    }

    #[tokio::test]
    async fn retries_due_together_are_asked_in_one_request_per_peer() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1, 2]))]).await;
        let roots = [0x8C, 0x8D].map(H256::repeat_byte);
        for root in roots {
            let mut pending = column_lookup(vec![1, 2], &[]);
            pending.retry_due = true;
            server.pending_column_requests.insert(root, pending);
        }

        let lookups = roots.iter().map(|&root| (root, LOOKUP)).collect();
        retry_column_lookups(&mut server, lookups).await;

        let sent: Vec<&PendingRequestKind> = server.outbound_requests.values().collect();
        let [PendingRequestKind::Columns(asks)] = sent.as_slice() else {
            panic!("one request, got {}", sent.len());
        };
        assert_eq!(*asks, vec![ask(roots[0], &[1, 2]), ask(roots[1], &[1, 2])]);
        for root in &roots {
            let pending = &server.pending_column_requests[root];
            assert!(!pending.retry_due);
            assert_eq!(pending.asked, HashMap::from([(1, peer), (2, peer)]));
        }
    }

    /// Blocks whose request failed together are asked again together only when
    /// they back off alike: one further up its ladder waits longer.
    #[tokio::test]
    async fn lookups_that_fail_together_retry_together_only_after_the_same_backoff() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let roots = [0x92, 0x93, 0x94].map(H256::repeat_byte);
        for (root, attempts) in roots.into_iter().zip([1, 2, 1]) {
            let mut lookup = column_lookup(vec![1], &[(1, peer)]);
            lookup.attempts = attempts;
            server.pending_column_requests.insert(root, lookup);
        }

        let asks = roots.map(|root| ask(root, &[1])).to_vec();
        let settled = fail_column_request(&mut server, SentColumnRequest { peer, asks });

        assert_eq!(
            column_retries_due(settled),
            vec![
                (FIRST_BACKOFF, vec![(roots[0], LOOKUP), (roots[2], LOOKUP)]),
                (FIRST_BACKOFF * 2, vec![(roots[1], LOOKUP)]),
            ]
        );
    }

    /// A lookup that ended, or was replaced, while a shared retry waited is
    /// passed over, and the others of the retry still go out together.
    #[tokio::test]
    async fn a_shared_retry_passes_over_lookups_that_ended_or_were_replaced() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let [ended, replaced, one, two] = [0x95, 0x96, 0x97, 0x98].map(H256::repeat_byte);
        for root in [replaced, one, two] {
            let mut lookup = column_lookup(vec![1], &[]);
            lookup.retry_due = true;
            server.pending_column_requests.insert(root, lookup);
        }

        let lookups = vec![
            (ended, LOOKUP),
            (replaced, LOOKUP + 1),
            (one, LOOKUP),
            (two, LOOKUP),
        ];
        retry_column_lookups(&mut server, lookups).await;

        let expected = vec![vec![ask(one, &[1]), ask(two, &[1])]];
        assert_eq!(sent_column_asks(&server), expected);
        assert!(!server.pending_column_requests.contains_key(&ended));
        let pending = &server.pending_column_requests[&replaced];
        assert!(pending.retry_due, "its own retry is still to come");
        assert!(pending.asked.is_empty());
    }

    #[tokio::test]
    async fn a_lookup_none_of_whose_requests_went_out_ends() {
        // The swarm adapter has stopped. No request will report back to the
        // lookup and no retry is due, so it is not left holding the root: the
        // next ask starts a new one.
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1]))]).await;
        let running = std::mem::replace(
            &mut server.swarm_handle,
            crate::swarm_adapter::SwarmHandle::capturing().0,
        );
        let roots = [0x8E, 0x8F].map(H256::repeat_byte);

        // Asked for the first time, and asked again after a backoff.
        fetch_data_columns_from_peer(&mut server, roots[0], vec![1]).await;
        let mut lookup = column_lookup(vec![1], &[]);
        lookup.retry_due = true;
        server.pending_column_requests.insert(roots[1], lookup);
        retry_column_lookup(&mut server, roots[1], LOOKUP).await;

        assert!(server.pending_column_requests.is_empty());
        assert!(server.outbound_requests.is_empty());

        server.swarm_handle = running;
        fetch_data_columns_from_peer(&mut server, roots[0], vec![1]).await;
        let pending = &server.pending_column_requests[&roots[0]];
        assert_eq!(pending.asked, HashMap::from([(1, peer)]));
        assert_eq!(server.outbound_requests.len(), 1);
    }

    /// Have the swarm take every request but the ones to `refused`, whose
    /// sends fail as they do once it has stopped.
    fn refuse_requests_to(server: &mut P2PServer, refused: PeerId) {
        use crate::swarm_adapter::SwarmCommand;
        let mut commands = capture(server);
        tokio::spawn(async move {
            let mut taken = 0;
            while let Some(command) = commands.recv().await {
                if let SwarmCommand::SendRequest {
                    peer,
                    protocol,
                    request_id_tx: Some(id_tx),
                    ..
                } = command
                    && peer != refused
                {
                    taken += 1;
                    let id = crate::RequestId(taken);
                    let _ = id_tx.send(ReqRespRequestId { protocol, id });
                }
            }
        });
    }

    /// Of one lookup's two requests one goes out and one does not. Only the
    /// second is undone: its column counts as unasked, the lookup's one ask
    /// beyond custody is still to be spent, and its peer keeps its place in
    /// line.
    #[tokio::test]
    async fn only_the_request_that_did_not_go_out_is_undone() {
        let [holder, elsewhere] = [PeerId::random(), PeerId::random()];
        let custody = [(holder, Some(vec![1])), (elsewhere, Some(vec![9]))];
        let mut server = beacon_server_with(&custody).await;
        refuse_requests_to(&mut server, elsewhere);
        server.custody_ledger.assigned(elsewhere);
        let root = H256::repeat_byte(0x99);
        let stood = |server: &P2PServer, peer| server.custody_ledger.turn(peer, &root).0;
        let before = [&holder, &elsewhere].map(|peer| stood(&server, peer));
        // Column 2 is kept by nobody, and the holder of 1 has said it has no 2.
        let mut lookup = column_lookup(vec![1, 2], &[]);
        lookup.missed.insert((holder, 2));
        server.pending_column_requests.insert(root, lookup);

        ask_unasked_columns(&mut server, root).await;

        let expected = vec![vec![ask(root, &[1])]];
        assert_eq!(sent_column_asks(&server), expected);
        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.asked, HashMap::from([(1, holder)]));
        assert_eq!(pending.unasked(), vec![2]);
        assert!(!pending.asked_beyond_custody, "nobody was asked beyond it");
        assert!(stood(&server, &holder) > before[0], "its turn was taken");
        assert_eq!(stood(&server, &elsewhere), before[1], "its turn was not");

        // So the next ask can still spend it, and once it has gone out it is
        // spent.
        refuse_requests_to(&mut server, holder);
        ask_unasked_columns(&mut server, root).await;
        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.asked[&2], elsewhere);
        assert!(pending.asked_beyond_custody);
        assert!(stood(&server, &elsewhere) > before[1]);
    }

    /// Asks taken back name the lookup they were planned for. One that took
    /// its place is left alone, though it asked the same peer for the same
    /// column.
    #[tokio::test]
    async fn an_unsent_ask_is_not_taken_back_from_a_later_lookup() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let root = H256::repeat_byte(0x9A);
        let mut lookup = column_lookup(vec![1], &[(1, peer)]);
        lookup.asked_beyond_custody = true;
        server.pending_column_requests.insert(root, lookup);

        let unsent = ColumnAsk {
            lookup: LOOKUP + 1,
            ..ask(root, &[1])
        };
        let beyond_custody = HashSet::from([(peer, unsent.lookup)]);
        take_back_unsent_asks(&mut server, peer, &[unsent], &beyond_custody);

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.asked, HashMap::from([(1, peer)]));
        assert!(pending.asked_beyond_custody);
    }

    /// An identifier lists [`NUMBER_OF_COLUMNS`] columns at most. Repeats do
    /// not count towards that, so they are dropped before anything is planned.
    #[tokio::test]
    async fn a_column_named_over_and_over_is_asked_for_once() {
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1, 2]))]).await;
        let root = H256::repeat_byte(0x9B);
        let mut columns = vec![1; NUMBER_OF_COLUMNS + 1];
        columns.extend([2, 1]);

        fetch_data_columns_from_peer(&mut server, root, columns).await;

        let pending = &server.pending_column_requests[&root];
        assert_eq!(pending.columns, vec![1, 2]);
        let expected = vec![vec![ColumnAsk {
            lookup: pending.lookup,
            ..ask(root, &[1, 2])
        }]];
        assert_eq!(sent_column_asks(&server), expected);
    }

    /// More distinct columns than an identifier lists can never be asked of
    /// one peer. The lookup ends rather than stay behind with nothing on the
    /// wire, and the other blocks of the batch are asked for all the same.
    #[tokio::test]
    async fn an_ask_no_identifier_can_carry_ends_its_lookup_alone() {
        let peer = PeerId::random();
        let too_many: Vec<u64> = (0..=NUMBER_OF_COLUMNS as u64).collect();
        let mut server = beacon_server_with(&[(peer, Some(too_many.clone()))]).await;
        let [x, y] = [0x9C, 0x9D].map(H256::repeat_byte);

        let mut batch = ColumnBatch::default();
        assert!(queue_column_lookup(&mut server, x, too_many, &mut batch));
        assert!(queue_column_lookup(&mut server, y, vec![1], &mut batch));
        send_column_batch(&mut server, batch).await;

        assert!(!server.pending_column_requests.contains_key(&x));
        let pending = &server.pending_column_requests[&y];
        assert_eq!(pending.asked, HashMap::from([(1, peer)]));
        assert_eq!(server.outbound_requests.len(), 1);
    }

    #[tokio::test]
    async fn an_answer_settles_its_lookup_once_its_sidecars_are_checked() {
        use crate::beacon::column_checks::tests::RecordingChain;

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let (sender, _forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        // Stored already, so the checks find the column here without the
        // parent state a sidecar of a new block would need.
        let (sidecar, root) = sidecar_of(1);
        server.store.put_data_column(&sidecar).expect("stored");
        server
            .pending_column_requests
            .insert(root, column_lookup(vec![1], &[(1, peer)]));

        let (reports, mut checked) = tokio::sync::mpsc::unbounded_channel();
        let request = column_request(root, peer, &[1]);
        let outcome = take_column_answer(
            &mut server,
            request,
            column_answer(vec![sidecar]),
            move |report| {
                let _ = reports.send(report);
            },
        );

        assert_eq!(outcome, None, "nothing is settled before the checks");
        assert_eq!(
            server.pending_column_requests[&root].asked,
            HashMap::from([(1, peer)]),
            "a column being checked is not asked of anyone else"
        );

        let report = checked.recv().await.expect("the checks report back");
        // Already stored, which the lookup counts as here.
        let stored =
            ColumnVerdict::Dropped(GossipOutcome::Ignore(GossipIgnoreReason::AlreadyStored));
        assert_eq!(report.reply, ColumnReply::Answered(vec![(1, stored)]));
        assert_eq!(
            report_column_request(&mut server, &report),
            Some(ColumnAttemptOutcome::Complete)
        );
        assert!(
            server.pending_column_requests.is_empty(),
            "a complete lookup is retired"
        );
    }

    #[tokio::test]
    async fn an_answer_no_lookup_waits_on_is_still_checked_and_forwarded() {
        use crate::beacon::column_checks::tests::{Forwarded, RecordingChain};

        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, None)]).await;
        let (sender, mut forwarded) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(RecordingChain(sender)));
        // Its parent is not in the store, so the chain actor parks it.
        let (sidecar, root) = sidecar_of(1);

        let (reports, mut checked) = tokio::sync::mpsc::unbounded_channel();
        let request = column_request(root, peer, &[1]);
        let outcome = take_column_answer(
            &mut server,
            request,
            column_answer(vec![sidecar.clone()]),
            move |report| {
                let _ = reports.send(report);
            },
        );

        assert_eq!(outcome, None);
        assert_eq!(
            forwarded.recv().await,
            Some(Forwarded::AwaitingParent(vec![sidecar]))
        );
        let report = checked.recv().await.expect("the checks report back");
        assert_eq!(report_column_request(&mut server, &report), None);
        assert!(
            server.pending_column_requests.is_empty(),
            "nothing is resurrected"
        );
    }

    #[tokio::test]
    async fn an_answer_at_the_end_of_the_ladder_gives_the_lookup_up() {
        // A custodian, so running out is a failure to fetch what someone
        // should have had.
        let peer = PeerId::random();
        let mut server = beacon_server_with(&[(peer, Some(vec![1, 2]))]).await;
        let root = H256::repeat_byte(0x55);
        let mut pending = column_lookup(vec![1, 2], &[(1, peer), (2, peer)]);
        pending.attempts = MAX_FETCH_RETRIES;
        server.pending_column_requests.insert(root, pending);
        let before = metrics::data_column_fetch_failures_total("max_retries");

        let request = column_request(root, peer, &[1, 2]);
        let outcome = take_column_answer(&mut server, request, column_answer(Vec::new()), |_| {
            unreachable!("an empty answer has nothing to check")
        });

        assert_eq!(
            outcome,
            Some(ColumnAttemptOutcome::GiveUp {
                attempts: MAX_FETCH_RETRIES
            })
        );
        assert!(server.pending_column_requests.is_empty());
        assert!(metrics::data_column_fetch_failures_total("max_retries") > before);
    }

    #[tokio::test]
    async fn a_ladder_spent_on_columns_nobody_keeps_ends_as_no_custodian() {
        // Not an error: nobody connected was known to hold them.
        let silent = PeerId::random();
        let mut server = beacon_server_with(&[(silent, None)]).await;
        let root = H256::repeat_byte(0x57);
        let mut pending = column_lookup(vec![1], &[(1, silent)]);
        pending.attempts = MAX_FETCH_RETRIES;
        server.pending_column_requests.insert(root, pending);
        let before = metrics::data_column_fetch_failures_total("no_custodian");

        let request = column_request(root, silent, &[1]);
        let outcome = take_column_answer(&mut server, request, column_answer(Vec::new()), |_| {
            unreachable!("an empty answer has nothing to check")
        });

        assert!(matches!(outcome, Some(ColumnAttemptOutcome::GiveUp { .. })));
        assert!(server.pending_column_requests.is_empty());
        assert!(metrics::data_column_fetch_failures_total("no_custodian") > before);
    }

    #[test]
    fn an_out_of_range_custody_group_count_records_nothing() {
        // A count outside CUSTODY_REQUIREMENT..=NUMBER_OF_CUSTODY_GROUPS
        // describes no custody set the spec defines. Recording a guess would
        // aim requests at a peer that never agreed to hold those columns.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        let mut server = runtime.block_on(unconnected_server());
        let peer = PeerId::random();

        record_peer_custody(&mut server, peer, 0);
        assert!(!server.peer_custody.contains_key(&peer));

        record_peer_custody(&mut server, peer, constants::NUMBER_OF_CUSTODY_GROUPS + 1);
        assert!(!server.peer_custody.contains_key(&peer));
    }

    fn signed_block(slot: u64, parent_root: H256) -> SignedBlock {
        SignedBlock {
            message: Block {
                slot,
                proposer_index: 0,
                parent_root,
                state_root: H256::ZERO,
                body: BlockBody::default(),
            },
            proof: MultiMessageAggregate::default(),
        }
    }

    #[test]
    fn blocks_by_range_returns_canonical_blocks_in_requested_order() {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );

        let block_1 = signed_block(1, store.head().expect("head block exists"));
        let root_1 = block_1.message.hash_tree_root();
        store
            .insert_signed_block(root_1, SignedBeaconBlock::Lean(block_1))
            .expect("insert test block should succeed");

        let block_2 = signed_block(2, root_1);
        let root_2 = block_2.message.hash_tree_root();
        store
            .insert_signed_block(root_2, SignedBeaconBlock::Lean(block_2))
            .expect("insert test block should succeed");

        let side_block_3 = signed_block(3, root_1);
        let side_root_3 = side_block_3.message.hash_tree_root();
        store
            .insert_signed_block(side_root_3, SignedBeaconBlock::Lean(side_block_3))
            .expect("insert test block should succeed");

        let block_4 = signed_block(4, root_2);
        let root_4 = block_4.message.hash_tree_root();
        store
            .insert_signed_block(root_4, SignedBeaconBlock::Lean(block_4))
            .expect("insert test block should succeed");
        store
            .update_checkpoints(ForkCheckpoints::head_only(root_4))
            .expect("update_checkpoints should succeed");

        use libssz::SszDecode as _;

        let answer = lean_blocks_by_range(&store, 1, 4).expect("planned");
        let blocks: Vec<_> = answer
            .map(|block| {
                let block = block.expect("read");
                assert_eq!(block.fork, ForkName::Lean);
                SignedBlock::from_ssz_bytes(&block.ssz).expect("a lean block")
            })
            .collect();
        let slots: Vec<_> = blocks.iter().map(|block| block.message.slot).collect();
        let roots: Vec<_> = blocks
            .iter()
            .map(|block| block.message.hash_tree_root())
            .collect();

        assert_eq!(slots, vec![1, 2, 4]);
        assert_eq!(roots, vec![root_1, root_2, root_4]);
        assert!(!roots.contains(&side_root_3));
    }

    /// A lean store holding blocks at slots 1 and 2, with their roots.
    fn lean_store_with_two_blocks() -> (Store, H256, H256) {
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let block_1 = signed_block(1, store.head().expect("head block exists"));
        let root_1 = block_1.message.hash_tree_root();
        store
            .insert_signed_block(root_1, SignedBeaconBlock::Lean(block_1))
            .expect("insert test block should succeed");
        let block_2 = signed_block(2, root_1);
        let root_2 = block_2.message.hash_tree_root();
        store
            .insert_signed_block(root_2, SignedBeaconBlock::Lean(block_2))
            .expect("insert test block should succeed");
        (store, root_1, root_2)
    }

    /// A lean window whose `start_slot + count` is past `u64::MAX` is cut
    /// there, as a beacon one is: the slots it names up to that one are served.
    #[test]
    fn a_lean_block_range_running_past_the_last_slot_serves_up_to_it() {
        use ethlambda_storage::{StorageBackend as _, Table};
        use libssz::SszEncode as _;

        let top = u64::MAX;
        let backend = Arc::new(InMemoryBackend::new());
        let mut store = Store::from_anchor_state(
            Arc::clone(&backend) as Arc<dyn ethlambda_storage::StorageBackend>,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut roots = Vec::new();
        for slot in [top - 1, top] {
            let block = signed_block(slot, H256::ZERO);
            let root = block.message.hash_tree_root();
            store
                .insert_signed_block(root, SignedBeaconBlock::Lean(block))
                .expect("insert test block should succeed");
            let mut batch = backend.begin_write().expect("write batch");
            batch
                .put_batch(
                    Table::BlockRoots,
                    vec![(slot.to_be_bytes().to_vec(), root.to_ssz())],
                )
                .expect("indexed");
            batch.commit().expect("committed");
            roots.push(root);
        }
        let served = |start_slot, count| -> Vec<H256> {
            lean_blocks_by_range(&store, start_slot, count)
                .expect("planned")
                .map(|block| block.expect("read").root)
                .collect()
        };

        assert_eq!(served(top - 1, 5), roots);
        assert_eq!(served(top - 1, 1), roots[..1]);
        assert_eq!(served(top, MAX_REQUEST_BLOCKS), roots[1..]);
        assert!(served(top, 0).is_empty());
    }

    /// A lean by-root request naming one root over and over is answered with
    /// that block once, in the order the roots were first named.
    #[test]
    fn a_lean_by_root_answer_names_a_repeated_root_once() {
        let (store, root_1, root_2) = lean_store_with_two_blocks();

        let answer = lean_blocks_by_root(&store, &[root_1, root_2, root_1, root_1, root_2]);
        assert_eq!(answer.remaining(), 2, "each root is planned once");
        let served: Vec<_> = answer.map(|block| block.expect("read").root).collect();
        assert_eq!(served, vec![root_1, root_2]);
    }

    /// A lean by-root answer looks at no more than `MAX_REQUEST_BLOCKS` of
    /// the roots named, whatever the list holds: a block this node does hold,
    /// named past that many, is not answered.
    #[test]
    fn a_lean_by_root_answer_looks_at_no_more_than_max_request_blocks_roots() {
        let (store, root_1, _) = lean_store_with_two_blocks();
        let mut roots: Vec<H256> = (0..MAX_REQUEST_BLOCKS)
            .map(|index| {
                let mut root = H256::repeat_byte(0xee);
                root.0[..8].copy_from_slice(&index.to_be_bytes());
                root
            })
            .collect();
        roots.push(root_1);

        let answer = lean_blocks_by_root(&store, &roots);
        assert_eq!(answer.remaining(), MAX_REQUEST_BLOCKS as usize);
        assert_eq!(
            answer.count(),
            0,
            "only the roots within the cap are looked at, and none is held"
        );
    }

    /// A beacon by-root answer looks at no more than `MAX_REQUEST_BLOCKS_DENEB`
    /// of the roots named, though a request read before deneb may name
    /// `MAX_REQUEST_BLOCKS`: the specification lets the answer hold fewer, and a
    /// block this node does hold, named past that many, is not answered.
    #[test]
    fn a_beacon_by_root_answer_looks_at_no_more_than_max_request_blocks_deneb_roots() {
        let store = beacon_store_anchored_at(0, &[0]);
        let held = fulu_block_at(0).message_hash_tree_root();
        let mut roots: Vec<H256> = (1..MAX_BEACON_REQUEST_BLOCKS)
            .map(|index| {
                let mut root = H256::repeat_byte(0xee);
                root.0[..8].copy_from_slice(&index.to_be_bytes());
                root
            })
            .collect();
        roots.push(held);

        let answer = beacon_blocks_by_root(&store, &roots);
        assert_eq!(answer.remaining(), MAX_REQUEST_BLOCKS_DENEB as usize);
        assert_eq!(
            answer.count(),
            0,
            "only the roots within the cap are looked at, and none is held"
        );
    }

    #[test]
    fn range_sync_target_keys_off_fetched_through_while_the_head_lags() {
        // A batch already handed to the chain actor but not yet imported
        // leaves the store's own head behind `fetched_through`; the sync
        // target must still be computed from `fetched_through`. See
        // `range_sync_target`'s own doc comment for why the store's head
        // alone is the wrong signal to drive this off: it is what pulled
        // 11,213 blocks off the wire to import 100 on the live follower.
        assert_eq!(range_sync_target(100, 40, 150), Some(101..151));
        // A peer at or behind what has already been fetched has nothing to
        // offer, regardless of what the store's own (possibly much lower)
        // head happens to be.
        assert_eq!(range_sync_target(150, 40, 150), None);
        assert_eq!(range_sync_target(150, 40, 100), None);
    }

    #[test]
    fn range_sync_target_starts_after_a_head_gossip_moved_past_fetched_through() {
        // A caught-up follower imports from gossip, which leaves
        // `fetched_through` at its last range batch. A peer one block ahead
        // is owed that one block, not every block since that batch.
        assert_eq!(range_sync_target(100, 149, 150), Some(150..151));
        // A peer at or behind the head has nothing to offer, however far
        // behind `fetched_through` is.
        assert_eq!(range_sync_target(100, 150, 150), None);
        assert_eq!(range_sync_target(100, 160, 150), None);
    }

    #[test]
    fn range_sync_target_is_bounded_by_max_sync_range() {
        let target = range_sync_target(0, 0, u64::MAX).expect("peer is far ahead");
        assert_eq!(target, 1..(1 + MAX_SYNC_RANGE));
    }

    #[test]
    fn a_handshake_answer_starts_a_range_sync_at_any_lead() {
        assert_eq!(status_sync_target(0, 10, 11, None), Some(11..12));
    }

    #[test]
    fn a_refresh_answer_starts_one_only_past_the_peer_lead() {
        let lead = SyncThresholds::beacon().peer_lead;
        assert_eq!(status_sync_target(0, 100, 100 + lead, Some(lead)), None);
        assert_eq!(
            status_sync_target(0, 100, 101 + lead, Some(lead)),
            Some(101..(102 + lead))
        );
    }

    #[test]
    fn a_refresh_answer_measures_its_lead_past_what_was_fetched() {
        // Finding: a lean catch-up handed slots up to 2000 to the chain actor,
        // which has imported only up to 1200. A peer at 2050 is 50 past what
        // was fetched, so the range starts at 2001, not back at 1201.
        let lead = SyncThresholds::LEAN.peer_lead;
        assert_eq!(
            status_sync_target(2000, 1200, 2050, Some(lead)),
            Some(2001..2051)
        );
        assert_eq!(
            status_sync_target(2000, 1200, 2000 + lead, Some(lead)),
            None
        );
    }

    fn lean_status_at(root: H256, slot: u64) -> Status {
        Status {
            finalized: Checkpoint::default(),
            head: Checkpoint { root, slot },
        }
    }

    /// A peer this server counts as connected, which is what lets its
    /// `Status` count.
    fn connected_peer(server: &mut P2PServer) -> PeerId {
        let peer = PeerId::random();
        server
            .connected_peers
            .insert(peer, ConnectionDirection::Inbound);
        peer
    }

    #[tokio::test]
    async fn a_lean_refresh_answer_starts_range_sync_only_past_the_lead() {
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let lead = SyncThresholds::LEAN.peer_lead;
        let unknown = H256::repeat_byte(0x11);
        let our_head = server.store.head().expect("head exists");
        // The handshake's answer, level with us: every later one is to a
        // refresh.
        handle_lean_status_response(&mut server, lean_status_at(our_head, 0), peer).await;

        handle_lean_status_response(&mut server, lean_status_at(unknown, lead), peer).await;
        assert!(server.range_sync_state.is_none());
        // The answer still counts towards the network head the gate reads.
        assert_eq!(server.store.network_head(), Some(lead));

        handle_lean_status_response(&mut server, lean_status_at(unknown, lead + 1), peer).await;
        let state = server.range_sync_state.as_ref().expect("past the lead");
        assert_eq!(state.current_range, 1..(lead + 2));
    }

    #[tokio::test]
    async fn a_lean_status_answer_skips_blocks_already_handed_to_the_chain() {
        // Finding: lean had no fetched-through watermark, so every answer
        // during a catch-up re-requested blocks still queued for import.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        server.range_fetched_through = 2000;

        handle_lean_status_response(&mut server, lean_status_at(unknown, 2000), peer).await;
        assert!(server.range_sync_state.is_none());

        handle_lean_status_response(&mut server, lean_status_at(unknown, 2050), peer).await;
        let state = server
            .range_sync_state
            .as_ref()
            .expect("past what was fetched");
        assert_eq!(state.current_range.start, 2001);
    }

    #[tokio::test]
    async fn a_lean_answer_naming_a_block_this_node_holds_is_no_lead() {
        // Finding: a peer whose head we already imported (here our own head,
        // under any slot it likes) is not ahead of us, so it neither moves the
        // network head nor starts a range sync.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let our_head = server.store.head().expect("head exists");

        handle_lean_status_response(&mut server, lean_status_at(our_head, 50), peer).await;
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.store.network_head(), None);
    }

    #[tokio::test]
    async fn a_lean_status_request_past_the_lead_starts_range_sync() {
        // Finding: a request postpones our own refresh to its sender, so
        // between two nodes one may only ever receive requests. The request's
        // head starts the sync, held to a refresh answer's lead (the lead the
        // request handler passes).
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let lead = SyncThresholds::LEAN.peer_lead;
        let unknown = H256::repeat_byte(0x11);

        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, lead)).await;
        assert!(server.range_sync_state.is_none());

        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        let state = server.range_sync_state.as_ref().expect("past the lead");
        assert_eq!(state.current_range, 1..501);
        assert!(state.in_flight, "the first batch goes out at once");
    }

    #[tokio::test]
    async fn a_peer_that_failed_a_range_request_is_not_synced_towards_at_once() {
        // Finding: a peer's requests are not rate limited and the highest head
        // gets the next batch, so a peer claiming a head it does not serve
        // rejoined after every failure and took every batch.
        let mut server = unconnected_server().await;
        let liar = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 500)).await;
        assert!(server.range_sync_state.is_some());

        fail_range_request(&mut server, &liar, 10);
        assert!(server.range_sync_state.is_none());
        on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 501)).await;
        assert!(server.range_sync_state.is_none());
        // Nor does its claim count towards the network head the gate reads.
        assert_eq!(server.store.network_head(), None);

        // An honest peer is synced from meanwhile.
        let honest = connected_peer(&mut server);
        on_lean_status_request(&mut server, honest, &lean_status_at(unknown, 400)).await;
        let state = server.range_sync_state.as_ref().expect("honest peer");
        assert!(state.peer_set.contains_key(&honest));
        assert!(!state.peer_set.contains_key(&liar));
    }

    /// Take `blocks` as `peer`'s answer for `start_slot..=end_slot` to the
    /// session running now: checked, then finished, as the actor and its
    /// blocking task do between them.
    async fn take_lean_range_answer(
        server: &mut P2PServer,
        blocks: Vec<SignedBlock>,
        peer: PeerId,
        start_slot: u64,
        end_slot: u64,
    ) {
        let session = server.range_sync_state.as_ref().map(|state| state.id);
        let checked = check_lean_range_answer(&blocks, start_slot, end_slot);
        finish_lean_blocks_by_range_response(
            server, peer, session, blocks, start_slot, end_slot, checked,
        )
        .await;
    }

    /// Lean blocks at `slots`, each built on the one before: a range answer
    /// that passes [`check_lean_range_answer`].
    fn lean_chain_at(slots: &[u64]) -> Vec<SignedBlock> {
        let mut parent = H256::repeat_byte(0xff);
        slots
            .iter()
            .map(|&slot| {
                let block = signed_block(slot, parent);
                parent = block.message.hash_tree_root();
                block
            })
            .collect()
    }

    /// A range answer holds at most one block a slot asked for, every one at
    /// one of those slots, on either chain. One stray block refuses the whole
    /// answer, where it used to be dropped and the rest taken.
    #[test]
    fn a_block_range_answer_its_request_does_not_allow_is_refused() {
        let check = |slots: &[u64], start: u64, end: u64| {
            let beacon = beacon_chain_at(slots);
            let beacon =
                check_block_range_answer(&beacon, SignedBeaconBlock::slot, start, end).map(|_| ());
            let lean = check_lean_range_answer(&lean_chain_at(slots), start, end).map(|_| ());
            assert_eq!(lean, beacon, "{slots:?} for {start}..={end}");
            beacon
        };
        assert_eq!(check(&[10, 11, 12], 10, 12), Ok(()));
        assert_eq!(check(&[11], 10, 12), Ok(()));
        assert_eq!(check(&[u64::MAX], u64::MAX, u64::MAX), Ok(()));

        for (slots, start, end, reason) in [
            (&[][..], 10, 12, "no block"),
            (&[9, 10, 11], 10, 12, "slot 9 was not asked for"),
            (&[10, 11, 13], 10, 12, "slot 13 was not asked for"),
            (
                &[10, 11, 12],
                10,
                11,
                "3 items, more than the 2 the request allows",
            ),
        ] {
            assert_eq!(check(slots, start, end), Err(reason.to_string()));
        }
    }

    /// A lean range answer is held to being one chain in slot order, as a
    /// beacon one is, and a good one yields its last block's root.
    #[test]
    fn a_lean_range_answer_that_is_not_one_chain_is_refused() {
        let blocks = lean_chain_at(&[10, 11, 14]);
        let last_root = blocks[2].message.hash_tree_root();
        assert_eq!(check_lean_range_answer(&blocks, 10, 20), Ok(last_root));

        let mut out_of_order = blocks.clone();
        out_of_order.swap(0, 1);
        let repeated = vec![blocks[0].clone(); 3];
        let unlinked = [10, 11, 12].map(|slot| signed_block(slot, H256::ZERO));
        for refused in [out_of_order, repeated, unlinked.to_vec()] {
            assert!(check_lean_range_answer(&refused, 10, 20).is_err());
        }
    }

    /// Lean's range answer is hashed on the blocking pool, and so is its
    /// by-root answer: the p2p actor's thread computes no root for either.
    /// Lean merkleizes its `Block` through the convenience trait, so this
    /// counts every root.
    #[tokio::test]
    async fn lean_block_answers_are_hashed_off_the_actor() {
        use ethlambda_types::primitives::hash_tree_roots_computed;

        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let context = elsewhere().await;
        let ctx = context.context();
        let blocks = lean_chain_at(&[10, 11, 12]);
        let wanted = blocks[0].clone();
        let root = wanted.message.hash_tree_root();
        let request = request_id(&server, ReqRespProtocol::LeanBlocksByRoot).await;
        await_block(&mut server, root, request);

        let before = hash_tree_roots_computed::on_this_thread();
        handle_lean_blocks_by_range_response(blocks, peer, 10, 12, None, &ctx);
        let answer = vec![SignedBeaconBlock::Lean(wanted)];
        handle_blocks_by_root_response(&mut server, answer, peer, root, request, &ctx).await;
        assert_eq!(
            hash_tree_roots_computed::on_this_thread(),
            before,
            "a root was computed on the actor"
        );
        // Neither charged nor resolved before its check is back.
        assert_eq!(root_fetch(&server, root), (1, 0, Some(request)));
    }

    /// Record a first attempt at `root`, whose request is `request`.
    fn await_block(server: &mut P2PServer, root: H256, request: ReqRespRequestId) {
        server.pending_root_requests.insert(
            root,
            PendingRequest {
                attempts: 1,
                failed_peers: HashSet::new(),
                in_flight: Some(request),
                busy_retries: 0,
            },
        );
    }

    /// A by-root request names one block, so an answer of more is refused on
    /// its count, whatever it carries: a failed attempt charged to its peer,
    /// with nothing hashed. On both wires.
    #[tokio::test]
    async fn a_by_root_answer_of_more_than_one_block_is_a_failed_attempt() {
        use ethlambda_types::primitives::hash_tree_roots_computed;

        let lean = |blocks: Vec<SignedBlock>| -> Vec<SignedBeaconBlock> {
            blocks.into_iter().map(SignedBeaconBlock::Lean).collect()
        };
        for (mut server, protocol, blocks) in [
            (
                beacon_server_with(&[]).await,
                ReqRespProtocol::BeaconBlocksByRoot,
                beacon_chain_at(&[10, 11]),
            ),
            (
                unconnected_server().await,
                ReqRespProtocol::LeanBlocksByRoot,
                lean(lean_chain_at(&[10, 11])),
            ),
        ] {
            let context = elsewhere().await;
            let ctx = context.context();
            let peer = connected_peer(&mut server);
            // The block asked for is there, first.
            let root = blocks[0].message_hash_tree_root();
            let request = request_id(&server, protocol).await;
            await_block(&mut server, root, request);

            let before = hash_tree_roots_computed::on_this_thread();
            let repeated = vec![blocks[0].clone(); 2];
            for answer in [blocks.clone(), repeated] {
                await_block(&mut server, root, request);
                handle_blocks_by_root_response(&mut server, answer, peer, root, request, &ctx)
                    .await;
                // Charged, and waiting out the backoff before it asks again.
                assert_eq!(
                    root_fetch(&server, root),
                    (2, 1, Some(request)),
                    "{protocol:?}"
                );
                assert_eq!(
                    server.by_root_check_permits.available_permits(),
                    crate::BY_ROOT_CHECK_PERMITS
                );
            }
            assert_eq!(hash_tree_roots_computed::on_this_thread(), before);

            // The block alone goes on to its check, its peer not charged.
            await_block(&mut server, root, request);
            let answer = vec![blocks[0].clone()];
            handle_blocks_by_root_response(&mut server, answer, peer, root, request, &ctx).await;
            assert_eq!(root_fetch(&server, root), (1, 0, Some(request)));
        }
    }

    /// A beacon range answer its request does not allow fails the batch, and
    /// none of its blocks reaches the chain actor, the ones asked for
    /// included.
    #[tokio::test]
    async fn a_padded_beacon_range_answer_fails_its_batch() {
        let context = elsewhere().await;
        let ctx = context.context();
        for slots in [&[10, 11, 500][..], &[9, 10], &[10, 11, 12, 13, 14, 15]] {
            let peer = PeerId::random();
            let (mut server, mut seen) = range_answer_server(peer).await;
            server.range_sync_state = Some(RangeSyncState::new(10..2000, peer, 2000));
            let session = server.range_sync_state.as_ref().map(|state| state.id);

            let blocks = beacon_chain_at(slots);
            handle_beacon_blocks_by_range_response(
                &mut server,
                peer,
                blocks,
                10,
                14,
                session,
                &ctx,
            )
            .await;

            assert!(server.range_sync_state.is_none(), "its only peer failed");
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{slots:?}");
            assert!(forwarded_slots(&mut seen).is_empty());
        }
    }

    /// A lean batch checked off the actor counts only for the session that
    /// asked for it: one that ended meanwhile has its batch dropped, good or
    /// bad, and the running session's own is forwarded and moves it on.
    #[tokio::test]
    async fn a_checked_lean_batch_counts_only_for_the_session_that_sent_it() {
        use crate::beacon::envelope_checks::tests::Recorder;

        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let (sender, mut seen) = tokio::sync::mpsc::unbounded_channel();
        server.blockchain = Some(Arc::new(Recorder(sender)));
        server.range_sync_state = Some(RangeSyncState::new(10..5000, peer, 5000));
        let ended = server.range_sync_state.as_ref().map(|state| state.id);
        server.range_sync_state = Some(RangeSyncState::new(10..5000, peer, 5000));
        assert_ne!(server.range_sync_state.as_ref().map(|s| s.id), ended);

        let blocks = lean_chain_at(&[10, 11, 13]);
        for checked in [
            check_lean_range_answer(&blocks, 10, 20),
            Err("refused".to_string()),
        ] {
            let blocks = blocks.clone();
            finish_lean_blocks_by_range_response(&mut server, peer, ended, blocks, 10, 20, checked)
                .await;
            assert!(forwarded_slots(&mut seen).is_empty());
            let state = server.range_sync_state.as_ref().expect("still running");
            assert_eq!(state.current_range, 10..5000);
            assert_eq!(server.peer_heads.failure_streak(&peer), 0);
        }

        take_lean_range_answer(&mut server, blocks, peer, 10, 20).await;
        assert_eq!(forwarded_slots(&mut seen), vec![10, 11, 13]);
        assert_eq!(server.range_fetched_through, 13);
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range, 21..5000);
        assert_eq!(server.head_watch.reached(u64::MAX), vec![peer]);
    }

    #[tokio::test]
    async fn an_answer_with_no_block_in_range_is_a_failure() {
        // Finding: one stray block counted as a successful answer, which
        // cleared the peer's cooldown without serving anything, so a liar
        // kept the highest head and took every batch.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let stray = vec![signed_block(500, H256::ZERO)];
        take_lean_range_answer(&mut server, stray, peer, 10, 20).await;
        let wall = crate::wall_clock_slot(&server.store);
        let interval = SyncThresholds::LEAN.status_refresh_slots;
        assert!(server.peer_heads.range_cooling_down(&peer, wall, interval));
    }

    /// What a peer answers a range request with.
    enum Serves {
        /// Its chain, up to its head.
        Chain(Vec<SignedBlock>),
        /// Nothing, whatever it is asked for.
        Nothing,
    }

    /// A lean server with a chain actor stand-in, and `peers` connected and in
    /// a range session, each claiming the head given.
    async fn gap_server(
        peers: &[(PeerId, u64)],
    ) -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::beacon::envelope_checks::tests::Seen>,
    ) {
        let mut server = unconnected_server().await;
        let (sender, seen) = tokio::sync::mpsc::unbounded_channel();
        let recorder = crate::beacon::envelope_checks::tests::Recorder(sender);
        server.blockchain = Some(Arc::new(recorder));
        for (peer, head) in peers {
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(*peer, inbound);
            match &mut server.range_sync_state {
                Some(state) => state.merge_peer(*peer, *head, head + 1),
                None => {
                    server.range_sync_state = Some(RangeSyncState::new(1..head + 1, *peer, *head))
                }
            }
        }
        request_next_range_batch(&mut server).await;
        (server, seen)
    }

    /// The batch in flight, and the peer asked for it.
    fn batch_in_flight(server: &mut P2PServer) -> Option<(PeerId, std::ops::Range<u64>)> {
        let state = server.range_sync_state.as_mut().filter(|s| s.in_flight)?;
        state.in_flight = false;
        let batch = state.next_batch(&server.contradictions);
        state.in_flight = true;
        batch
    }

    /// Answer every request of the lean session as `peers` do until it ends or
    /// goes idle. Returns who was asked for what, in order.
    async fn run_lean_session(
        server: &mut P2PServer,
        peers: &[(PeerId, Serves)],
    ) -> Vec<(PeerId, std::ops::Range<u64>)> {
        let mut asked = Vec::new();
        while let Some((peer, batch)) = batch_in_flight(server) {
            assert!(asked.len() < 200, "the session does not end");
            let (_, serves) = peers.iter().find(|(id, _)| *id == peer).expect("known");
            let blocks = match serves {
                Serves::Chain(chain) => chain
                    .iter()
                    .filter(|block| batch.contains(&block.message.slot))
                    .cloned()
                    .collect(),
                Serves::Nothing => Vec::new(),
            };
            asked.push((peer, batch.clone()));
            take_lean_range_answer(server, blocks, peer, batch.start, batch.end - 1).await;
        }
        asked
    }

    /// Lean blocks at `slots` on top of the server's own head.
    fn chain_on_head(server: &P2PServer, slots: impl IntoIterator<Item = u64>) -> Vec<SignedBlock> {
        let mut parent = server.store.head().expect("a head");
        slots
            .into_iter()
            .map(|slot| {
                let block = signed_block(slot, parent);
                parent = block.message.hash_tree_root();
                block
            })
            .collect()
    }

    /// Finding (#812): an answer with no block failed its peer and moved
    /// nothing, so range sync never passed a batch-long run of missed slots,
    /// and every honest peer asked for it became a suspect.
    #[tokio::test]
    async fn range_sync_passes_a_gap_longer_than_a_batch() {
        let peer = PeerId::random();
        let (mut server, mut seen) = gap_server(&[(peer, 5_010)]).await;
        // None of the blocks is imported here, as when they are still queued:
        // the block above the gap links to the last one handed over.
        let slots: Vec<u64> = (1..=10).chain(5_001..=5_010).collect();
        let chain = chain_on_head(&server, slots.clone());
        run_lean_session(&mut server, &[(peer, Serves::Chain(chain))]).await;

        assert_eq!(forwarded_slots(&mut seen), slots);
        assert_eq!(server.range_fetched_through, 5_010);
        assert!(server.range_sync_state.is_none(), "nothing left to fetch");
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);
    }

    /// The gap starts right above the head, so nothing was handed over below
    /// it: the block above it links to one this node has imported.
    #[tokio::test]
    async fn range_sync_passes_a_gap_right_above_the_head() {
        let peer = PeerId::random();
        let (mut server, mut seen) = gap_server(&[(peer, 3_000)]).await;
        let chain = chain_on_head(&server, [3_000]);
        run_lean_session(&mut server, &[(peer, Serves::Chain(chain))]).await;
        assert_eq!(forwarded_slots(&mut seen), vec![3_000]);
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);
    }

    #[tokio::test]
    async fn range_sync_passes_a_gap_longer_than_a_sessions_range() {
        let peer = PeerId::random();
        let head = crate::MAX_SYNC_RANGE + 5_000;
        let (mut server, mut seen) = gap_server(&[(peer, head)]).await;
        let state = server.range_sync_state.as_mut().expect("running");
        state.current_range.end = 1 + crate::MAX_SYNC_RANGE;
        let chain = chain_on_head(&server, [head]);
        run_lean_session(&mut server, &[(peer, Serves::Chain(chain))]).await;
        assert_eq!(forwarded_slots(&mut seen), vec![head]);
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);
    }

    /// Every honest peer asked for the gap keeps its standing, whichever of
    /// them delivers the block above it.
    #[tokio::test]
    async fn a_gap_costs_no_honest_peer_its_standing() {
        let ids: Vec<PeerId> = (0..4).map(|_| PeerId::random()).collect();
        let claims: Vec<_> = ids.iter().map(|id| (*id, 3_010)).collect();
        let (mut server, mut seen) = gap_server(&claims).await;
        let slots: Vec<u64> = (1..=10).chain(3_001..=3_010).collect();
        let chain = chain_on_head(&server, slots.clone());
        let peers: Vec<_> = ids
            .iter()
            .map(|id| (*id, Serves::Chain(chain.clone())))
            .collect();
        run_lean_session(&mut server, &peers).await;
        assert_eq!(forwarded_slots(&mut seen), slots);
        for id in &ids {
            assert_eq!(server.peer_heads.failure_streak(id), 0);
        }
    }

    /// A peer answering empty for slots that have blocks takes one batch, not
    /// every one below the head it claims, and it alone is failed for it.
    #[tokio::test]
    async fn a_peer_answering_empty_takes_one_batch_from_an_honest_one() {
        let (liar, honest) = (PeerId::random(), PeerId::random());
        let (mut server, mut seen) = gap_server(&[(liar, 60_000), (honest, 2_500)]).await;
        let chain = chain_on_head(&server, 1..=2_500);
        let peers = [(liar, Serves::Nothing), (honest, Serves::Chain(chain))];
        let asked = run_lean_session(&mut server, &peers).await;

        assert_eq!(forwarded_slots(&mut seen), (1..=2_500).collect::<Vec<_>>());
        let shared = |batch: &std::ops::Range<u64>| batch.start <= 2_500;
        let to_liar = asked
            .iter()
            .filter(|(peer, batch)| *peer == liar && shared(batch))
            .count();
        assert_eq!(to_liar, 1, "{asked:?}");
        // Past the honest peer's head it is asked alone, up to the head it
        // claims, and failed there for answering that empty too.
        let alone = server.peer_heads.failure_streak(&liar);
        assert_eq!(alone, 1);
        // For the slots the honest peer had blocks for, once one imports.
        import_lean_block(&mut server, 1);
        server.expire_range_watermark(crate::wall_clock_slot(&server.store));
        assert_eq!(server.peer_heads.failure_streak(&liar), alone + 1);
        assert_eq!(server.peer_heads.failure_streak(&honest), 0);
    }

    /// The two lean peers of a session that both answered `1..=1_024` empty,
    /// the first of them out on the batch above.
    async fn batch_out_above_a_gap() -> (
        P2PServer,
        tokio::sync::mpsc::UnboundedReceiver<crate::beacon::envelope_checks::tests::Seen>,
        [PeerId; 2],
    ) {
        let peers = [PeerId::random(), PeerId::random()];
        let (mut server, seen) = gap_server(&[(peers[0], 5_000), (peers[1], 4_000)]).await;
        for peer in peers {
            let asked = batch_in_flight(&mut server).expect("in flight");
            assert_eq!(asked, (peer, 1..1_025));
            take_lean_range_answer(&mut server, Vec::new(), peer, 1, 1_024).await;
        }
        let asked = batch_in_flight(&mut server).expect("in flight");
        assert_eq!(asked, (peers[0], 1_025..2_049));
        (server, seen, peers)
    }

    /// A batch that arrives after its sender left the session, while another
    /// peer keeps it open: its empty answers went with it, so nothing says any
    /// more that the slots below the batch were never shown empty. None of it
    /// is forwarded, whatever it builds on, the cursor stays, and the slots are
    /// asked of the peer that is left.
    #[tokio::test]
    async fn a_batch_from_a_peer_that_left_the_session_is_dropped() {
        for (disconnected, linked) in [(true, false), (true, true), (false, false), (false, true)] {
            let (mut server, mut seen, [gone, other]) = batch_out_above_a_gap().await;
            if disconnected {
                server.connected_peers.remove(&gone);
                peer_heads::forget(&mut server, &gone);
            } else {
                peer_heads::drop_claim(&mut server, &gone);
            }
            let failures = server.peer_heads.failure_streak(&gone);
            let parent = if linked {
                server.store.head().expect("a head")
            } else {
                H256::repeat_byte(0xaa)
            };
            let blocks = vec![signed_block(2_000, parent)];
            take_lean_range_answer(&mut server, blocks, gone, 1_025, 2_048).await;

            assert!(forwarded_slots(&mut seen).is_empty(), "linked: {linked}");
            assert_eq!(server.range_fetched_through, 0);
            let state = server.range_sync_state.as_ref().expect("still running");
            assert_eq!(state.current_range.start, 1);
            let asked = batch_in_flight(&mut server).expect("asked again");
            assert_eq!(asked, (other, 1_025..2_049));
            // Judged when it left, not again for the batch.
            assert_eq!(server.peer_heads.failure_streak(&gone), failures);
            assert_eq!(server.peer_heads.failure_streak(&other), 0);
        }
    }

    /// How a peer in a range session takes back the claim it joined it on.
    #[derive(Debug, Clone, Copy)]
    enum Withdraws {
        /// It names a block this node has held all along.
        Held,
        /// It names one past the clock.
        Future,
        /// It turns up on another fork digest.
        Digest,
        /// It disconnects.
        Gone,
        /// It names a head below the slots the session asks for next.
        BelowTheCursor,
    }

    /// `peer` takes its claim back, on either chain.
    fn withdraw(server: &mut P2PServer, peer: PeerId, how: Withdraws) {
        let unknown = H256::repeat_byte(0x22);
        let (slot, root) = match how {
            Withdraws::Held => {
                // At the slot of the claim it takes back: only the block's own
                // tells the two apart.
                let ours = server.store.head().expect("a head");
                (5_000, ours)
            }
            Withdraws::Future => (crate::wall_clock_slot(&server.store) + 100, unknown),
            Withdraws::Digest => return peer_heads::drop_claim(server, &peer),
            Withdraws::Gone => {
                server.connected_peers.remove(&peer);
                return peer_heads::forget(server, &peer);
            }
            Withdraws::BelowTheCursor => {
                let state = server.range_sync_state.as_mut().expect("running");
                state.current_range.start = 11;
                (10, unknown)
            }
        };
        peer_heads::observe(server, peer, slot, root);
    }

    const WITHDRAWALS: [Withdraws; 5] = [
        Withdraws::Held,
        Withdraws::Future,
        Withdraws::Digest,
        Withdraws::Gone,
        Withdraws::BelowTheCursor,
    ];

    /// A peer that takes its claim back with a batch asked of it is failed for
    /// the batch there and then, alone in the session or not: its answer finds
    /// no session, or no place in it. Unpunished, two peers could take every
    /// batch in turn, leave, and claim a new head a slot later. What it still
    /// answers, or fails to, counts for nothing more, and it is not asked again
    /// while it cools down.
    #[tokio::test]
    async fn a_peer_that_withdraws_with_a_batch_out_is_failed_for_it_once() {
        let unknown = H256::repeat_byte(0x11);
        let interval = SyncThresholds::LEAN.status_refresh_slots;
        for (how, alone) in WITHDRAWALS
            .into_iter()
            .flat_map(|how| [(how, true), (how, false)])
        {
            let what = format!("{how:?}, alone: {alone}");
            let mut server = unconnected_server().await;
            let (sender, mut seen) = tokio::sync::mpsc::unbounded_channel();
            let recorder = crate::beacon::envelope_checks::tests::Recorder(sender);
            server.blockchain = Some(Arc::new(recorder));
            let peer = connected_peer(&mut server);
            on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 5_000)).await;
            let asked = batch_in_flight(&mut server).expect("in flight");
            assert_eq!(asked, (peer, 1..1_025), "{what}");
            let other = connected_peer(&mut server);
            if !alone {
                let status = lean_status_at(unknown, 400);
                on_lean_status_request(&mut server, other, &status).await;
            }
            let session = server.range_sync_state.as_ref().map(|state| state.id);

            withdraw(&mut server, peer, how);
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{what}");
            assert_eq!(server.range_sync_state.is_none(), alone, "{what}");

            // Whatever it still answers, garbage or nothing.
            let garbage = vec![signed_block(700, H256::repeat_byte(0xaa))];
            for blocks in [garbage, Vec::new()] {
                let checked = check_lean_range_answer(&blocks, 1, 1_024);
                finish_lean_blocks_by_range_response(
                    &mut server,
                    peer,
                    session,
                    blocks,
                    1,
                    1_024,
                    checked,
                )
                .await;
            }
            fail_recorded_range_request(&mut server, &peer, 1_024, session);
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{what}");
            assert!(forwarded_slots(&mut seen).is_empty(), "{what}");

            // Back with a new claim: cooling down, so not asked.
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(peer, inbound);
            let wall = crate::wall_clock_slot(&server.store);
            assert!(server.peer_heads.range_cooling_down(&peer, wall, interval));
            on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 5_001)).await;
            let state = server.range_sync_state.as_ref();
            assert!(state.is_none_or(|state| !state.peer_set.contains_key(&peer)));
            assert_eq!(state.is_none(), alone, "{what}");
            assert_eq!(server.peer_heads.failure_streak(&other), 0, "{what}");
        }
    }

    /// The same on the beacon wire, whose answers come in through two handlers:
    /// the peer can leave before its answer arrives, or while its blocks are
    /// being checked.
    #[tokio::test]
    async fn a_beacon_peer_that_withdraws_with_a_batch_out_is_failed_for_it_once() {
        let context = elsewhere().await;
        let ctx = context.context();
        let unknown = H256::repeat_byte(0x11);
        for (how, alone) in WITHDRAWALS
            .into_iter()
            .flat_map(|how| [(how, true), (how, false)])
        {
            let what = format!("{how:?}, alone: {alone}");
            let (peer, other) = (PeerId::random(), PeerId::random());
            let (mut server, mut seen) = range_answer_server(peer).await;
            peer_heads::observe(&mut server, peer, 5_000, unknown);
            let mut state = RangeSyncState::new(10..5_001, peer, 5_000);
            if !alone {
                let inbound = ConnectionDirection::Inbound;
                server.connected_peers.insert(other, inbound);
                state.merge_peer(other, 400, 401);
            }
            state.batch_sent(peer, 137, Instant::now());
            let session = Some(state.id);
            server.range_sync_state = Some(state);

            withdraw(&mut server, peer, how);
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{what}");
            assert_eq!(server.range_sync_state.is_none(), alone, "{what}");

            for blocks in [
                Vec::new(),
                beacon_chain_at(&[2_000]),
                beacon_chain_at(&[20]),
            ] {
                handle_beacon_blocks_by_range_response(
                    &mut server,
                    peer,
                    blocks,
                    10,
                    137,
                    session,
                    &ctx,
                )
                .await;
            }
            let refused = Err("not one chain".to_string());
            let blocks = beacon_chain_at(&[20, 30]);
            take_checked_beacon_range_answer(
                &mut server,
                peer,
                session,
                blocks,
                10,
                137,
                2,
                refused,
            )
            .await;
            fail_recorded_range_request(&mut server, &peer, 137, session);
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{what}");
            assert_eq!(server.peer_heads.failure_streak(&other), 0, "{what}");
            assert!(forwarded_slots(&mut seen).is_empty(), "{what}");
            let wall = crate::wall_clock_slot(&server.store);
            let interval = SyncThresholds::beacon().status_refresh_slots;
            assert!(server.peer_heads.range_cooling_down(&peer, wall, interval));
            let state = server.range_sync_state.as_ref();
            assert!(state.is_none_or(|state| !state.peer_set.contains_key(&peer)));
        }
    }

    /// A peer whose claimed block gossip delivers while a batch is out leaves
    /// the session with nothing held against it, and neither does its answer
    /// count, though it be empty: its chain has no block there, and says so.
    /// The other peer keeps the session, and is asked for the batch.
    #[tokio::test]
    async fn an_honest_peers_late_answer_after_its_block_imported_is_dropped() {
        let unknown = H256::repeat_byte(0x11);
        for (batches_before, late) in [
            (0, "empty"),
            (1, "empty"),
            (0, "blocks"),
            (0, "refused"),
            (0, "failed"),
        ] {
            let what = format!("{late}, after {batches_before}");
            let mut server = unconnected_server().await;
            let (sender, mut seen) = tokio::sync::mpsc::unbounded_channel();
            let recorder = crate::beacon::envelope_checks::tests::Recorder(sender);
            server.blockchain = Some(Arc::new(recorder));
            let honest = connected_peer(&mut server);
            let other = connected_peer(&mut server);
            // The next block of its chain, all the slots before it skipped.
            let head = server.store.head().expect("a head");
            let claimed = signed_block(5_000, head).message.hash_tree_root();
            on_lean_status_request(&mut server, honest, &lean_status_at(claimed, 5_000)).await;
            let mut start = 1;
            for _ in 0..batches_before {
                take_lean_range_answer(&mut server, Vec::new(), honest, start, start + 1_023).await;
                start += 1_024;
            }
            let end = start + 1_023;
            on_lean_status_request(&mut server, other, &lean_status_at(unknown, 4_000)).await;
            let state = server.range_sync_state.as_ref().expect("running");
            let session = Some(state.id);
            assert_eq!(state.batch_owed_by(&honest), Some(end), "{what}");

            assert_eq!(import_lean_block(&mut server, 5_000), claimed);
            peer_heads::publish(&mut server);
            let state = server.range_sync_state.as_ref().expect("the other's");
            assert!(!state.peer_set.contains_key(&honest), "{what}");
            assert!(state.in_flight, "its request is still out");

            if late == "failed" {
                fail_recorded_range_request(&mut server, &honest, end, session);
            } else {
                let blocks = match late {
                    "empty" => Vec::new(),
                    _ => vec![signed_block(start, H256::repeat_byte(0xaa))],
                };
                let checked = match late {
                    "refused" => Err("refused".to_string()),
                    _ => check_lean_range_answer(&blocks, start, end),
                };
                finish_lean_blocks_by_range_response(
                    &mut server,
                    honest,
                    session,
                    blocks,
                    start,
                    end,
                    checked,
                )
                .await;
                let asked = batch_in_flight(&mut server).expect("asked again");
                assert_eq!(asked, (other, 1..1_025), "{what}");
            }
            for peer in [honest, other] {
                assert_eq!(server.peer_heads.failure_streak(&peer), 0, "{what}");
            }
            assert!(forwarded_slots(&mut seen).is_empty(), "{what}");
        }
    }

    /// A claim on a block about to import, at a slot made up for it, is no way
    /// out of a batch: the block is from below the batch's end, so its import
    /// shows nothing of what was asked for.
    #[tokio::test]
    async fn a_claim_imported_from_below_the_batch_leaves_it_behind() {
        let unknown = H256::repeat_byte(0x11);
        for (imported_slot, failures) in [(5, 1), (1_023, 1), (1_024, 0)] {
            let mut server = unconnected_server().await;
            let peer = connected_peer(&mut server);
            let head = server.store.head().expect("a head");
            let claimed = signed_block(imported_slot, head).message.hash_tree_root();
            on_lean_status_request(&mut server, peer, &lean_status_at(claimed, 5_000)).await;
            let other = connected_peer(&mut server);
            on_lean_status_request(&mut server, other, &lean_status_at(unknown, 4_000)).await;

            assert_eq!(import_lean_block(&mut server, imported_slot), claimed);
            peer_heads::publish(&mut server);
            let state = server.range_sync_state.as_ref().expect("the other's");
            assert!(!state.peer_set.contains_key(&peer), "{imported_slot}");
            let streak = server.peer_heads.failure_streak(&peer);
            assert_eq!(streak, failures, "{imported_slot}");
        }
    }

    /// [`an_honest_peers_late_answer_after_its_block_imported_is_dropped`] on the
    /// beacon wire.
    #[tokio::test]
    async fn an_honest_beacon_peers_late_answer_after_its_block_imported_is_dropped() {
        let context = elsewhere().await;
        let ctx = context.context();
        for empty in [true, false] {
            let (honest, other) = (PeerId::random(), PeerId::random());
            let (mut server, mut seen) = range_answer_server(honest).await;
            let inbound = ConnectionDirection::Inbound;
            server.connected_peers.insert(other, inbound);
            let mut block = fulu_block_at(400);
            if let SignedBeaconBlock::Fulu(fulu) = &mut block {
                fulu.message.parent_root = server.store.head().expect("a head");
            }
            let claimed = block.message_hash_tree_root();
            peer_heads::observe(&mut server, honest, 400, claimed);
            let mut state = RangeSyncState::new(10..401, honest, 400);
            state.merge_peer(other, 300, 301);
            state.batch_sent(honest, 137, Instant::now());
            let session = Some(state.id);
            server.range_sync_state = Some(state);

            let store = &mut server.store;
            let anchor = store.head().expect("a head");
            store
                .insert_signed_block(anchor, fulu_block_at(0))
                .expect("insert the anchor");
            store.insert_signed_block(claimed, block).expect("insert");
            store
                .update_checkpoints(ForkCheckpoints::head_only(claimed))
                .expect("advance head");
            peer_heads::publish(&mut server);
            let state = server.range_sync_state.as_ref().expect("the other's");
            assert!(!state.peer_set.contains_key(&honest));
            assert_eq!(server.peer_heads.failure_streak(&honest), 0);

            if empty {
                let blocks = Vec::new();
                handle_beacon_blocks_by_range_response(
                    &mut server,
                    honest,
                    blocks,
                    10,
                    137,
                    session,
                    &ctx,
                )
                .await;
            } else {
                // It left while its blocks were being checked.
                let blocks = beacon_chain_at(&[20, 30]);
                let next = take_checked_beacon_range_answer(
                    &mut server,
                    honest,
                    session,
                    blocks,
                    10,
                    137,
                    2,
                    Err("refused".to_string()),
                )
                .await;
                assert!(next, "asked of the other peer");
            }
            let state = server.range_sync_state.as_ref().expect("the other's");
            assert_eq!(state.batch_owed_by(&honest), None);
            assert_eq!(state.current_range.start, 10);
            for peer in [honest, other] {
                assert_eq!(server.peer_heads.failure_streak(&peer), 0, "empty: {empty}");
            }
            assert!(forwarded_slots(&mut seen).is_empty());
        }
    }

    /// A range request that ends with no answer after its peer left the session
    /// has its batch asked of the peer still there at once, on either chain and
    /// whichever way it ends, rather than leave the session idle until the next
    /// `Status`. One whose peer is still in the session is that peer's failure,
    /// and waits for that `Status`.
    #[tokio::test]
    async fn a_departed_peers_failed_range_request_is_asked_of_another_peer_at_once() {
        let context = elsewhere().await;
        let ctx = context.context();
        let over = ConnectionId::new_unchecked(1);
        for (beacon, how, departs) in [true, false].into_iter().flat_map(|beacon| {
            ["failed", "refused", "answered with columns"]
                .into_iter()
                .flat_map(move |how| [(beacon, how, true), (beacon, how, false)])
        }) {
            let what = format!("beacon: {beacon}, {how}, departs: {departs}");
            let (peer, other) = (PeerId::random(), PeerId::random());
            let (mut server, protocol) = if beacon {
                let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, u64::MAX);
                let server = crate::test_support::unconnected_beacon_server(config, 0).await;
                (server, ReqRespProtocol::BeaconBlocksByRange)
            } else {
                (
                    unconnected_server().await,
                    ReqRespProtocol::LeanBlocksByRange,
                )
            };
            for id in [peer, other] {
                let inbound = ConnectionDirection::Inbound;
                server.connected_peers.insert(id, inbound);
            }
            let mut state = RangeSyncState::new(10..401, peer, 400);
            state.merge_peer(other, 300, 301);
            state.batch_sent(peer, 137, Instant::now());
            let session = Some(state.id);
            server.range_sync_state = Some(state);
            let id = request_id(&server, protocol).await;
            let batch = PendingRequestKind::Range {
                start_slot: 10,
                end_slot: 137,
                session,
            };
            server.outbound_requests.insert(id, batch);
            if departs {
                server.connected_peers.remove(&peer);
                peer_heads::forget(&mut server, &peer);
            }

            let outcome = match how {
                "failed" => OutboundOutcome::Failed {
                    connection_id: Some(over),
                    error: request_response::OutboundFailure::ConnectionClosed,
                },
                "refused" => OutboundOutcome::Answered {
                    connection_id: over,
                    response: Response::error(ResponseCode::SERVER_ERROR, error_message("busy")),
                },
                _ => OutboundOutcome::Answered {
                    connection_id: over,
                    response: Response::success(ResponsePayload::DataColumnSidecars(Vec::new())),
                },
            };
            let end = OutboundEnd {
                peer,
                request_id: id,
                outcome,
            };
            handle_outbound_end(&mut server, end, &ctx).await;

            let state = server.range_sync_state.as_ref().expect("the other's");
            assert!(!state.peer_set.contains_key(&peer), "{what}");
            assert_eq!(state.in_flight, departs, "{what}");
            assert_eq!(state.batch_owed_by(&other).is_some(), departs, "{what}");
            assert_eq!(state.current_range.start, 10, "{what}");
            let asked = |kind: &PendingRequestKind| {
                matches!(kind, PendingRequestKind::Range { start_slot: 10, session: sent_for, .. }
                    if *sent_for == session)
            };
            let requests = server.outbound_requests.values();
            assert_eq!(
                requests.filter(|kind| asked(kind)).count(),
                usize::from(departs),
                "{what}"
            );
            assert_eq!(server.peer_heads.failure_streak(&peer), 1, "{what}");
            assert_eq!(server.peer_heads.failure_streak(&other), 0, "{what}");
        }
    }

    /// The same with the peer back in the session by the time its batch
    /// arrives, and nothing on record of what it answered empty: the batch
    /// still starts above slots nobody has shown empty, so it has to link below
    /// them.
    #[tokio::test]
    async fn a_batch_from_above_the_cursor_links_below_it_whoever_sent_it() {
        let unknown = H256::repeat_byte(0x11);
        let (mut server, mut seen, [back, _]) = batch_out_above_a_gap().await;
        // It leaves unpunished, on a head this node holds from the end of the
        // batch, and joins again on another.
        let held = import_lean_block(&mut server, 2_048);
        on_lean_status_request(&mut server, back, &lean_status_at(held, 2_048)).await;
        let state = server.range_sync_state.as_ref().expect("still running");
        assert!(!state.peer_set.contains_key(&back));
        on_lean_status_request(&mut server, back, &lean_status_at(unknown, 5_000)).await;
        let state = server.range_sync_state.as_ref().expect("still running");
        assert!(state.peer_set.contains_key(&back));
        assert_eq!(state.empty_through(&back), None);
        assert_eq!(server.peer_heads.failure_streak(&back), 0);

        let blocks = vec![signed_block(2_000, H256::repeat_byte(0xaa))];
        take_lean_range_answer(&mut server, blocks, back, 1_025, 2_048).await;
        assert!(forwarded_slots(&mut seen).is_empty());
        assert_eq!(server.range_fetched_through, 0);
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.current_range.start, 1);
        assert_eq!(server.peer_heads.failure_streak(&back), 1);
    }

    /// Both on the beacon wire, whose handler is another one.
    #[tokio::test]
    async fn a_beacon_batch_is_dropped_with_its_peer_and_links_below_the_cursor() {
        // What the peer did while its batch was out, and its failures.
        for (comes_back, linked) in [(false, false), (false, true), (true, false)] {
            let (gone, other) = (PeerId::random(), PeerId::random());
            let (mut server, mut seen) = range_answer_server(gone).await;
            server
                .connected_peers
                .insert(other, ConnectionDirection::Inbound);
            let mut state = RangeSyncState::new(10..401, gone, 400);
            state.merge_peer(other, 400, 401);
            assert!(state.note_empty_answer(&gone, 137, 0));
            state.batch_sent(gone, 265, Instant::now());
            state.remove_peer(&gone);
            if comes_back {
                state.merge_peer(gone, 400, 401);
            }
            let session = Some(state.id);
            server.range_sync_state = Some(state);
            let blocks = beacon_chain_at(&[200, 201]);
            if linked {
                // What the first of them builds on, as handed over before.
                server.range_tail = Some(BatchBlock {
                    slot: 9,
                    root: blocks[0].parent_root(),
                });
            }
            let checked = range_chain_check(&blocks);
            let next_batch = take_checked_beacon_range_answer(
                &mut server,
                gone,
                session,
                blocks,
                138,
                265,
                2,
                checked,
            )
            .await;

            assert!(next_batch, "asked of the other peer");
            assert!(forwarded_slots(&mut seen).is_empty());
            assert_eq!(server.range_fetched_through, 0);
            assert_eq!(envelope_requests(&server), 0);
            let state = server.range_sync_state.as_ref().expect("still running");
            assert_eq!(state.current_range.start, 10);
            assert!(!state.in_flight);
            let failures = u32::from(comes_back);
            assert_eq!(server.peer_heads.failure_streak(&gone), failures);
            assert_eq!(server.peer_heads.failure_streak(&other), 0);
        }
    }

    /// What comes back for a session that has ended says nothing about the one
    /// running, an answer with no block and one refused before its blocks are
    /// looked at included, nor does its request's failure.
    #[tokio::test]
    async fn a_beacon_answer_from_an_ended_session_moves_no_later_one() {
        let context = elsewhere().await;
        let ctx = context.context();
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;
        let ended = Some(RangeSyncState::new(10..2_000, peer, 2_000).id);
        let mut state = RangeSyncState::new(10..2_000, peer, 2_000);
        state.batch_sent(peer, 137, Instant::now());
        server.range_sync_state = Some(state);

        for blocks in [Vec::new(), beacon_chain_at(&[500])] {
            handle_beacon_blocks_by_range_response(&mut server, peer, blocks, 10, 137, ended, &ctx)
                .await;
        }
        fail_recorded_range_request(&mut server, &peer, 137, ended);

        let state = server.range_sync_state.as_ref().expect("still running");
        assert!(state.in_flight, "its own batch is still out");
        assert!(state.peer_set.contains_key(&peer));
        assert_eq!(state.empty_through(&peer), None);
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);
        assert!(forwarded_slots(&mut seen).is_empty());
    }

    /// One block another peer made up, in slots honest peers rightly answered
    /// empty, is no proof against them: it was handed over, not verified. They
    /// are asked again when nobody else is left to ask, and go unpunished when
    /// the block turns out never to import; its sender does not.
    #[tokio::test]
    async fn a_block_that_never_imports_fails_no_peer_that_answered_it_empty() {
        let honest = [PeerId::random(), PeerId::random()];
        let forger = PeerId::random();
        let claims = [(honest[0], 5_000), (honest[1], 4_500), (forger, 4_000)];
        let (mut server, mut seen) = gap_server(&claims).await;
        for peer in honest {
            take_lean_range_answer(&mut server, Vec::new(), peer, 1, 1_024).await;
        }
        let forged = vec![signed_block(500, H256::repeat_byte(0xaa))];
        let forged_root = forged[0].message.hash_tree_root();
        take_lean_range_answer(&mut server, forged, forger, 1, 1_024).await;
        assert_eq!(forwarded_slots(&mut seen), vec![500]);
        let unpunished = |server: &P2PServer| {
            honest
                .iter()
                .all(|peer| server.peer_heads.failure_streak(peer) == 0)
        };
        assert!(unpunished(&server));
        assert_eq!(server.contradictions.len(), 2);
        assert!(server.contradictions.iter().all(|c| c.block == forged_root));

        // The one nothing contradicts goes first, though its head is lowest,
        // and once it is gone the honest ones are asked.
        let asked = batch_in_flight(&mut server).expect("in flight");
        assert_eq!(asked, (forger, 1_025..2_049));
        fail_range_request(&mut server, &forger, 2_048);
        request_next_range_batch(&mut server).await;
        let asked = batch_in_flight(&mut server).expect("in flight");
        assert_eq!(asked, (honest[0], 1_025..2_049));

        let window = SyncThresholds::LEAN.stall_window;
        let wall = crate::wall_clock_slot(&server.store);
        expire_through(&mut server, wall..=wall + window);
        assert_eq!(server.contradictions.len(), 2);
        server.expire_range_watermark(wall + window + 1);
        assert_eq!(server.range_fetched_through, 0, "dropped to the head");
        assert!(server.contradictions.is_empty());
        assert!(unpunished(&server));
        assert!(server.peer_heads.is_suspect(&forger));
        assert!(!honest.iter().any(|peer| server.peer_heads.is_suspect(peer)));
    }

    /// A block that does import is proof: the peers that answered its slot
    /// empty are failed then, once each, whether they are still connected or
    /// not. One whose empty answers end below it is not contradicted at all.
    #[tokio::test]
    async fn a_block_imported_in_a_gap_fails_the_peers_that_answered_it_empty() {
        for disconnected in [false, true] {
            let (liar, below, honest) = (PeerId::random(), PeerId::random(), PeerId::random());
            let claims = [(liar, 5_000), (honest, 4_000)];
            let (mut server, mut seen) = gap_server(&claims).await;
            server
                .connected_peers
                .insert(below, ConnectionDirection::Inbound);
            take_lean_range_answer(&mut server, Vec::new(), liar, 1, 1_024).await;
            let state = server.range_sync_state.as_mut().expect("running");
            state.merge_peer(below, 3_000, 3_001);
            assert!(state.note_empty_answer(&below, 499, 0));
            let blocks = chain_on_head(&server, [500, 501]);
            take_lean_range_answer(&mut server, blocks, honest, 1, 1_024).await;
            assert_eq!(forwarded_slots(&mut seen), vec![500, 501]);
            assert_eq!(server.contradictions.len(), 1);

            if disconnected {
                server.connected_peers.remove(&liar);
                peer_heads::forget(&mut server, &liar);
            }
            let wall = crate::wall_clock_slot(&server.store);
            server.expire_range_watermark(wall);
            assert_eq!(server.peer_heads.failure_streak(&liar), 0, "not yet");
            import_lean_block(&mut server, 500);
            server.expire_range_watermark(wall);
            server.expire_range_watermark(wall + 1);

            assert_eq!(server.peer_heads.failure_streak(&liar), 1);
            assert!(server.contradictions.is_empty());
            let state = server.range_sync_state.as_ref().expect("still running");
            assert!(!state.peer_set.contains_key(&liar));
            for peer in [below, honest] {
                assert!(state.peer_set.contains_key(&peer));
                assert_eq!(server.peer_heads.failure_streak(&peer), 0);
            }
        }
    }

    /// The beacon handler holds the contradiction to the batch's first block,
    /// by its own root, whether or not another follows it.
    #[tokio::test]
    async fn a_beacon_block_in_a_gap_contradicts_only_once_it_imports() {
        for slots in [&[20][..], &[20, 21, 100]] {
            let (empty, sender) = (PeerId::random(), PeerId::random());
            let (mut server, mut seen) = range_answer_server(sender).await;
            server
                .connected_peers
                .insert(empty, ConnectionDirection::Inbound);
            let mut state = RangeSyncState::new(10..401, empty, 400);
            state.merge_peer(sender, 400, 401);
            assert!(state.note_empty_answer(&empty, 137, 0));
            let session = Some(state.id);
            server.range_sync_state = Some(state);
            let blocks = beacon_chain_at(slots);
            let first = blocks[0].clone();
            let first_root = first.message_hash_tree_root();
            let checked = range_chain_check(&blocks);
            take_checked_beacon_range_answer(
                &mut server,
                sender,
                session,
                blocks,
                10,
                137,
                slots.len(),
                checked,
            )
            .await;
            assert_eq!(forwarded_slots(&mut seen), slots);
            let pending: Vec<_> = server
                .contradictions
                .iter()
                .map(|c| (c.peer, c.through, c.block))
                .collect();
            assert_eq!(pending, vec![(empty, 137, first_root)]);
            // On record, but parked: its signature is not checked yet.
            server
                .store
                .insert_pending_block(first_root, first.clone())
                .expect("park");
            server.expire_range_watermark(100);
            assert_eq!(server.peer_heads.failure_streak(&empty), 0);

            server
                .store
                .insert_signed_block(first_root, first)
                .expect("import");
            server.expire_range_watermark(100);
            assert_eq!(server.peer_heads.failure_streak(&empty), 1);
            assert_eq!(server.peer_heads.failure_streak(&sender), 0);
        }
    }

    /// A peer gone before anything settled its empty answers, by a disconnect
    /// or on another fork digest, is failed for them, once. Unpunished, it could take
    /// a batch, reconnect, and be asked first again for as long as it liked.
    /// One that leaves with nothing to settle is failed for nothing.
    #[tokio::test]
    async fn a_peer_that_leaves_with_its_empty_answers_unsettled_cools_down() {
        let unknown = H256::repeat_byte(0x11);
        let interval = SyncThresholds::LEAN.status_refresh_slots;
        for (disconnects, answered_empty, others) in [
            (true, true, false),
            (true, true, true),
            (false, true, false),
            (false, true, true),
            (true, false, false),
            (false, false, true),
        ] {
            let mut server = unconnected_server().await;
            let peer = connected_peer(&mut server);
            on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 5_000)).await;
            if others {
                let other = connected_peer(&mut server);
                on_lean_status_request(&mut server, other, &lean_status_at(unknown, 400)).await;
            }
            if answered_empty {
                take_lean_range_answer(&mut server, Vec::new(), peer, 1, 1_024).await;
            } else {
                // Nor does it owe the batch it was asked for on joining.
                let state = server.range_sync_state.as_mut().expect("running");
                state.end_batch();
            }
            if disconnects {
                server.connected_peers.remove(&peer);
                peer_heads::forget(&mut server, &peer);
                server
                    .connected_peers
                    .insert(peer, ConnectionDirection::Inbound);
            } else {
                peer_heads::drop_claim(&mut server, &peer);
            }
            assert_eq!(server.range_sync_state.is_some(), others);
            let wall = crate::wall_clock_slot(&server.store);
            assert_eq!(
                server.peer_heads.failure_streak(&peer),
                u32::from(answered_empty)
            );
            assert_eq!(
                server.peer_heads.range_cooling_down(&peer, wall, interval),
                answered_empty
            );
            // Back, on a head as high: synced towards only if it owes nothing.
            on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 5_001)).await;
            let joined = server
                .range_sync_state
                .as_ref()
                .is_some_and(|state| state.peer_set.contains_key(&peer));
            assert_eq!(joined, !answered_empty);
        }
    }

    /// Peers are asked for a gap in turn, so the time one takes to answer is
    /// its own: a slow one runs out its window, and the honest one waiting
    /// behind it does not. The honest one's own time still counts.
    #[tokio::test]
    async fn time_spent_waiting_on_another_peer_is_not_held_against_empty_answers() {
        let mut server = unconnected_server().await;
        let honest = connected_peer(&mut server);
        let slow = connected_peer(&mut server);
        let window = SyncThresholds::LEAN.stall_window;
        let waited = window + 4;
        let slot_ms = server.store.config().time_grid().milliseconds_per_slot;
        let asked_at = Instant::now()
            .checked_sub(Duration::from_millis(slot_ms * waited))
            .expect("the clock is past the wait");
        let first = crate::wall_clock_slot(&server.store);
        let mut state = RangeSyncState::new(1..60_001, slow, 60_000);
        state.merge_peer(honest, 50_000, 50_001);
        assert!(state.note_empty_answer(&honest, 1_024, first));
        assert!(state.note_empty_answer(&slow, 1_024, first));
        state.batch_sent(slow, 2_048, asked_at);
        server.range_sync_state = Some(state);

        server.expire_range_watermark(first + waited);
        assert_eq!(server.peer_heads.failure_streak(&slow), 1);
        assert_eq!(server.peer_heads.failure_streak(&honest), 0);
        let state = server.range_sync_state.as_mut().expect("still running");
        assert_eq!(state.empty_through(&honest), Some(1_024));

        // The slow one's request ends, and the wait is the honest one's.
        state.end_batch();
        state.batch_sent(honest, 2_048, Instant::now());
        server.expire_range_watermark(first + waited + window);
        assert_eq!(server.peer_heads.failure_streak(&honest), 0);
        server.expire_range_watermark(first + waited + window + 2);
        assert_eq!(server.peer_heads.failure_streak(&honest), 1);
        assert!(server.range_sync_state.is_none());
    }

    /// Nor is the time this node holds the next batch back for its own import.
    /// Time nobody is asked anything is.
    #[test]
    fn an_import_hold_is_not_held_against_empty_answers() {
        let peer = PeerId::random();
        let now = Instant::now();
        let (window, slot_ms) = (32, 1_000);
        let overdue = |state: &RangeSyncState, slots: u64| {
            let at = now + Duration::from_millis(slots * slot_ms);
            state.overdue_empty_answers(slots, window, at, slot_ms)
        };
        let mut idle = RangeSyncState::new(1..5_001, peer, 5_000);
        assert!(idle.note_empty_answer(&peer, 128, 0));
        assert!(overdue(&idle, window).is_empty());
        assert_eq!(overdue(&idle, window + 1), vec![peer]);

        let mut held = RangeSyncState::new(1..5_001, peer, 5_000);
        assert!(held.note_empty_answer(&peer, 128, 0));
        assert!(held.wait_for_import(now));
        assert!(overdue(&held, 100).is_empty());
        held.end_import_wait(now + Duration::from_millis(100 * slot_ms));
        assert!(overdue(&held, 100 + window).is_empty());
        assert_eq!(overdue(&held, 100 + window + 1), vec![peer]);
    }

    /// Alone, it is asked up to the head it claims, and failed there: a chain
    /// has a block at its head.
    #[tokio::test]
    async fn a_peer_empty_at_its_own_head_is_failed() {
        let liar = PeerId::random();
        let (mut server, _seen) = gap_server(&[(liar, 3_000)]).await;
        let asked = run_lean_session(&mut server, &[(liar, Serves::Nothing)]).await;
        let batches: Vec<_> = asked.into_iter().map(|(_, batch)| batch).collect();
        assert_eq!(batches, vec![1..1_025, 1_025..2_049, 2_049..3_001]);
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.peer_heads.failure_streak(&liar), 1);
        // What it answered empty was never taken for fetched.
        assert_eq!(server.range_fetched_through, 0);
    }

    /// Blocks above the gap that do not build on one from before it show the
    /// gap is not empty: none is forwarded, their sender is failed, and the
    /// gap is asked of the next peer from its start.
    #[tokio::test]
    async fn blocks_that_do_not_link_below_the_gap_are_refused() {
        let (liar, honest) = (PeerId::random(), PeerId::random());
        let (mut server, mut seen) = gap_server(&[(liar, 3_000)]).await;
        let chain = chain_on_head(&server, 1..=3_000);
        // It has the whole chain, and leaves out the first batch.
        let withheld = chain[1_024..].to_vec();
        run_lean_session(&mut server, &[(liar, Serves::Chain(withheld.clone()))]).await;
        assert!(forwarded_slots(&mut seen).is_empty());
        assert_eq!(server.peer_heads.failure_streak(&liar), 1);
        assert_eq!(server.range_fetched_through, 0);

        // With an honest peer in the session, its blocks are what counts.
        let (mut server, mut seen) = gap_server(&[(liar, 3_001), (honest, 3_000)]).await;
        let peers = [
            (liar, Serves::Chain(withheld)),
            (honest, Serves::Chain(chain)),
        ];
        run_lean_session(&mut server, &peers).await;
        assert_eq!(forwarded_slots(&mut seen), (1..=3_000).collect::<Vec<_>>());
        assert_eq!(server.peer_heads.failure_streak(&honest), 0);
    }

    /// A parent this node has, but inside the slots answered empty, is a
    /// contradiction too.
    #[tokio::test]
    async fn a_parent_inside_the_gap_does_not_prove_it_empty() {
        let peer = PeerId::random();
        let (mut server, mut seen) = gap_server(&[(peer, 2_000)]).await;
        let inside = signed_block(500, server.store.head().expect("a head"));
        let parent = inside.message.hash_tree_root();
        // Handed over by a session since dropped, whose blocks never imported.
        server.range_tail = Some(BatchBlock {
            slot: 500,
            root: parent,
        });
        let peers = [(peer, Serves::Chain(vec![signed_block(2_000, parent)]))];
        run_lean_session(&mut server, &peers).await;
        assert!(forwarded_slots(&mut seen).is_empty());
        assert_eq!(server.peer_heads.failure_streak(&peer), 1);
    }

    /// Excusing an empty answer below the head a peer claims once let a liar
    /// take a batch on every `Status` it sent, with nothing held against it.
    /// Its place in the session is kept across a `Status`, and one that takes
    /// its claim back is a failure.
    #[tokio::test]
    async fn a_status_does_not_reset_what_a_peer_answered_empty() {
        let unknown = H256::repeat_byte(0x11);
        let ours = |server: &P2PServer| server.store.head().expect("a head");
        for taken_back in ["lowered", "held", "future"] {
            let mut server = unconnected_server().await;
            let liar = connected_peer(&mut server);
            on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 5_000)).await;
            take_lean_range_answer(&mut server, Vec::new(), liar, 1, 1_024).await;
            on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 5_001)).await;
            let state = server.range_sync_state.as_ref().expect("still running");
            assert_eq!(state.empty_through(&liar), Some(1_024));
            assert_eq!(server.peer_heads.failure_streak(&liar), 0);

            let status = match taken_back {
                "lowered" => lean_status_at(unknown, 1_000),
                "held" => lean_status_at(ours(&server), 0),
                _ => lean_status_at(unknown, crate::wall_clock_slot(&server.store) + 100),
            };
            on_lean_status_request(&mut server, liar, &status).await;
            assert!(server.range_sync_state.is_none(), "{taken_back}");
            assert_eq!(server.peer_heads.failure_streak(&liar), 1, "{taken_back}");
            // Its next `Status` starts no session towards it.
            on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 5_002)).await;
            assert!(server.range_sync_state.is_none(), "{taken_back}");
        }
    }

    /// Import a block at `slot`, on the head, and return its root.
    fn import_lean_block(server: &mut P2PServer, slot: u64) -> H256 {
        let block = signed_block(slot, server.store.head().expect("a head"));
        let root = block.message.hash_tree_root();
        server
            .store
            .insert_signed_block(root, SignedBeaconBlock::Lean(block))
            .expect("insert");
        let head = ForkCheckpoints::head_only(root);
        server.store.update_checkpoints(head).expect("advance head");
        root
    }

    /// A `Status` naming a block this node holds, at a slot above the empty
    /// answers, once let its sender leave the session with them unsettled. The
    /// block's own slot decides: in the gap or below it, the word is taken
    /// back; between it and the end of the batch the peer was asked for since,
    /// the batch is left behind; from there on the peer has nothing left to give
    /// and goes unpunished.
    #[tokio::test]
    async fn a_held_head_is_judged_by_its_blocks_slot_not_the_claimed_one() {
        let unknown = H256::repeat_byte(0x11);
        for (batch_out, held_slot, claimed_slot, failures) in [
            (false, 1, 5_000, 1),
            (false, 1_024, 1_025, 1),
            (false, 1_025, 1_025, 0),
            (true, 1_025, 5_000, 1),
            (true, 2_047, 2_048, 1),
            (true, 2_048, 2_048, 0),
        ] {
            let mut server = unconnected_server().await;
            let peer = connected_peer(&mut server);
            on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 5_000)).await;
            take_lean_range_answer(&mut server, Vec::new(), peer, 1, 1_024).await;
            let state = server.range_sync_state.as_mut().expect("still running");
            assert_eq!(state.empty_through(&peer), Some(1_024));
            assert_eq!(state.batch_owed_by(&peer), Some(2_048));
            if !batch_out {
                state.end_batch();
            }

            let held = import_lean_block(&mut server, held_slot);
            on_lean_status_request(&mut server, peer, &lean_status_at(held, claimed_slot)).await;
            assert!(server.range_sync_state.is_none(), "{held_slot}");
            let streak = server.peer_heads.failure_streak(&peer);
            assert_eq!(streak, failures, "{held_slot}, claimed at {claimed_slot}");
        }
    }

    /// The same for a claim whose block is imported only after the peer
    /// answered empty, which the next publish finds with no `Status` sent,
    /// below a higher claim or not. Every such peer is failed once, and the
    /// honest one stays in the session.
    #[tokio::test]
    async fn a_claim_imported_inside_the_gap_takes_the_empty_answers_back() {
        let unknown = H256::repeat_byte(0x11);
        for (imported_slot, failures, honest_head) in [
            (1_024, 1, 4_000),
            (1_025, 0, 4_000),
            (1_024, 1, 6_000),
            (1_025, 0, 6_000),
        ] {
            let mut server = unconnected_server().await;
            let peers = [connected_peer(&mut server), connected_peer(&mut server)];
            let honest = connected_peer(&mut server);
            let block = signed_block(imported_slot, server.store.head().expect("a head"));
            let claimed = block.message.hash_tree_root();
            for peer in peers {
                on_lean_status_request(&mut server, peer, &lean_status_at(claimed, 5_000)).await;
            }
            let status = lean_status_at(unknown, honest_head);
            on_lean_status_request(&mut server, honest, &status).await;
            let state = server.range_sync_state.as_mut().expect("running");
            for peer in peers {
                assert!(state.note_empty_answer(&peer, 1_024, 0));
            }
            assert_eq!(server.store.network_head(), Some(honest_head.max(5_000)));

            assert_eq!(import_lean_block(&mut server, imported_slot), claimed);
            peer_heads::publish(&mut server);
            assert_eq!(server.store.network_head(), Some(honest_head));
            let state = server.range_sync_state.as_ref().expect("still running");
            assert_eq!(state.peer_set.keys().collect::<Vec<_>>(), vec![&honest]);
            for peer in peers {
                let streak = server.peer_heads.failure_streak(&peer);
                assert_eq!(streak, failures, "{imported_slot}");
            }
            assert_eq!(server.peer_heads.failure_streak(&honest), 0);
        }
    }

    /// Answering as slowly as it can, up to a head far above, would keep a
    /// peer's claim counting towards the network head for the whole walk.
    #[tokio::test]
    async fn empty_answers_nothing_settles_are_a_failure_after_a_window() {
        let mut server = unconnected_server().await;
        let liar = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 50_000)).await;
        let window = SyncThresholds::LEAN.stall_window;
        let first = crate::wall_clock_slot(&server.store);
        let state = server.range_sync_state.as_mut().expect("running");
        assert!(state.note_empty_answer(&liar, 1_024, first));
        // A later answer does not start the window over.
        assert!(state.note_empty_answer(&liar, 2_048, first + window));

        server.expire_range_watermark(first + window);
        assert_eq!(server.store.network_head(), Some(50_000));
        server.expire_range_watermark(first + window + 1);
        assert_eq!(server.store.network_head(), None);
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.peer_heads.failure_streak(&liar), 1);
    }

    /// The beacon wire: the empty answer comes in through its own handler, in
    /// batches of [`MAX_REQUEST_BLOCKS_DENEB`].
    #[tokio::test]
    async fn beacon_range_sync_passes_a_gap_longer_than_a_batch() {
        let context = elsewhere().await;
        let ctx = context.context();
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;
        server.range_sync_state = Some(RangeSyncState::new(10..401, peer, 400));
        let session = server.range_sync_state.as_ref().map(|state| state.id);
        let chain = beacon_chain_at(&[10, 11, 400]);
        let answer = |slots: std::ops::RangeInclusive<u64>| -> Vec<SignedBeaconBlock> {
            chain
                .iter()
                .filter(|block| slots.contains(&block.slot()))
                .cloned()
                .collect()
        };

        let blocks = answer(10..=137);
        let checked = range_chain_check(&blocks);
        take_checked_beacon_range_answer(&mut server, peer, session, blocks, 10, 137, 2, checked)
            .await;
        server
            .range_sync_state
            .as_mut()
            .expect("running")
            .envelopes_pending = false;
        for (start, end) in [(138, 265), (266, 393)] {
            handle_beacon_blocks_by_range_response(
                &mut server,
                peer,
                answer(start..=end),
                start,
                end,
                session,
                &ctx,
            )
            .await;
            let state = server.range_sync_state.as_mut().expect("still running");
            assert_eq!(state.empty_through(&peer), Some(end));
            assert_eq!(state.current_range.start, 138, "only blocks move it");
            state.in_flight = false;
            let (_, next) = state.next_batch(&[]).expect("a batch");
            assert_eq!(next.start, end + 1);
        }
        let blocks = answer(394..=400);
        let checked = range_chain_check(&blocks);
        take_checked_beacon_range_answer(&mut server, peer, session, blocks, 394, 400, 1, checked)
            .await;

        assert_eq!(forwarded_slots(&mut seen), vec![10, 11, 400]);
        assert_eq!(server.range_fetched_through, 400);
        assert_eq!(server.peer_heads.failure_streak(&peer), 0);
    }

    /// A server whose session has just been handed as many batches as may
    /// wait for import, with none of them imported.
    async fn server_behind_on_import(peer: PeerId) -> P2PServer {
        let (mut server, _seen) = range_answer_server(peer).await;
        let (first, batch) = (1, MAX_REQUEST_BLOCKS_DENEB);
        let batches = MAX_RANGE_BATCHES_AWAITING_IMPORT as u64;
        server.range_sync_state = Some(RangeSyncState::new(first..5_001, peer, 5_000));
        let session = server.range_sync_state.as_ref().map(|state| state.id);
        let ends: Vec<u64> = (1..=batches).map(|n| n * batch).collect();
        for (block, end) in beacon_chain_at(&ends).into_iter().zip(ends) {
            let blocks = vec![block];
            let checked = range_chain_check(&blocks);
            let start = end - batch + 1;
            take_checked_beacon_range_answer(
                &mut server,
                peer,
                session,
                blocks,
                start,
                end,
                1,
                checked,
            )
            .await;
        }
        let state = server.range_sync_state.as_mut().expect("still running");
        state.envelopes_pending = false;
        assert_eq!(server.batches_awaiting_import.len() as u64, batches);
        server
    }

    fn block_range_requests(server: &P2PServer) -> usize {
        server
            .outbound_requests
            .values()
            .filter(|kind| matches!(kind, PendingRequestKind::Range { .. }))
            .count()
    }

    #[tokio::test]
    async fn a_range_batch_waits_while_too_many_before_it_are_not_imported() {
        let context = elsewhere().await;
        let ctx = context.context();
        let mut server = server_behind_on_import(PeerId::random()).await;

        assert!(request_next_beacon_range_batch(&mut server, &ctx).await);
        assert_eq!(block_range_requests(&server), 0, "held");
        assert!(
            server
                .range_sync_state
                .as_ref()
                .expect("held")
                .is_held_back()
        );

        // The second batch imports, which answers for the first as well. The
        // head stands in for its last block.
        server.batches_awaiting_import[1] = server.store.head().expect("a head");
        resume_held_range_batch(&mut server, &ctx).await;
        assert_eq!(block_range_requests(&server), 1, "sent");
        assert_eq!(server.batches_awaiting_import.len(), 1);
        assert!(
            !server
                .range_sync_state
                .as_ref()
                .expect("running")
                .is_held_back()
        );
    }

    /// Batches that never import must not hold range sync back for good.
    #[tokio::test]
    async fn batches_that_never_import_are_forgotten_after_a_stall_window() {
        let context = elsewhere().await;
        let ctx = context.context();
        let peer = PeerId::random();
        let mut server = server_behind_on_import(peer).await;
        assert!(request_next_beacon_range_batch(&mut server, &ctx).await);
        assert_eq!(block_range_requests(&server), 0, "held");

        let window = peer_heads::thresholds(&server.store).stall_window;
        for wall_slot in 10_000..=10_002 + window {
            server.expire_range_watermark(wall_slot);
        }
        assert!(server.batches_awaiting_import.is_empty());

        server.range_sync_state = Some(RangeSyncState::new(1..5_001, peer, 5_000));
        assert!(request_next_beacon_range_batch(&mut server, &ctx).await);
        assert_eq!(block_range_requests(&server), 1, "asked for again");
    }

    #[test]
    fn a_batch_held_for_import_has_one_poll_scheduled_at_a_time() {
        let mut state = RangeSyncState::new(1..100, PeerId::random(), 99);
        let now = Instant::now();
        assert!(state.wait_for_import(now));
        assert!(!state.wait_for_import(now), "one is due already");
        assert!(state.wait_for_import(now + RANGE_BATCH_IMPORT_POLL));
        state.end_import_wait(now);
        assert!(!state.is_held_back());
    }

    #[tokio::test]
    async fn beacon_blocks_that_do_not_link_below_the_gap_are_refused() {
        let peer = PeerId::random();
        let (mut server, mut seen) = range_answer_server(peer).await;
        let mut state = RangeSyncState::new(10..401, peer, 400);
        assert!(state.note_empty_answer(&peer, 137, 0));
        let session = Some(state.id);
        server.range_sync_state = Some(state);
        // Its parent is a block this node has never seen.
        let blocks = beacon_chain_at(&[200]);
        let checked = range_chain_check(&blocks);
        let next_batch = take_checked_beacon_range_answer(
            &mut server,
            peer,
            session,
            blocks,
            138,
            265,
            1,
            checked,
        )
        .await;
        assert!(!next_batch, "its only peer failed");
        assert!(forwarded_slots(&mut seen).is_empty());
        assert_eq!(server.peer_heads.failure_streak(&peer), 1);
        assert_eq!(server.range_fetched_through, 0);
    }

    /// The columns of a span are asked for once, with the first request for
    /// its blocks, not again with every peer asked for the same slots.
    #[tokio::test]
    async fn a_gap_asked_of_several_peers_asks_for_its_columns_once() {
        let context = elsewhere().await;
        let ctx = context.context();
        let columns: Vec<u64> = (0..128).collect();
        let (first, second) = (PeerId::random(), PeerId::random());
        let custody = Some(columns);
        let mut server = beacon_server_with(&[(first, custody.clone()), (second, custody)]).await;
        let config = Config::mainnet().with_fork_epoch(ForkName::Fulu, 0);
        let crate::Wire::Beacon(wire) = &mut server.wire else {
            panic!("a beacon wire");
        };
        wire.config = config;
        wire.custody_columns = vec![5];
        let mut state = RangeSyncState::new(1..1_001, first, 1_000);
        state.merge_peer(second, 1_000, 1_001);
        let session = Some(state.id);
        server.range_sync_state = Some(state);
        let column_requests = |server: &P2PServer| {
            server
                .outbound_requests
                .values()
                .filter(|kind| matches!(kind, PendingRequestKind::ColumnRange { .. }))
                .count()
        };
        request_next_beacon_range_batch(&mut server, &ctx).await;
        let once = column_requests(&server);
        assert!(once > 0);
        let (asked, _) = batch_in_flight(&mut server).expect("in flight");
        handle_beacon_blocks_by_range_response(
            &mut server,
            asked,
            Vec::new(),
            1,
            128,
            session,
            &ctx,
        )
        .await;
        let (other, batch) = batch_in_flight(&mut server).expect("in flight");
        assert_ne!(other, asked, "the same slots, of the other peer");
        assert_eq!(batch.start, 1);
        assert_eq!(column_requests(&server), once);
    }

    #[tokio::test]
    async fn a_peer_whose_claim_lapsed_is_suspected_through_its_session_head() {
        // Finding: a peer whose claim expired while its third failing
        // request was out escaped suspicion, there being no head to suspect
        // it through.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        fail_range_request(&mut server, &peer, 10);
        fail_range_request(&mut server, &peer, 10);
        server.range_sync_state = Some(RangeSyncState::new(1..500, peer, 500));
        server.peer_heads.expire(u64::MAX, 0);
        assert_eq!(server.peer_heads.claimed_head(&peer), None);
        assert!(!server.peer_heads.is_suspect(&peer));
        fail_range_request(&mut server, &peer, 10);
        assert!(server.peer_heads.is_suspect(&peer));
    }

    #[tokio::test]
    async fn a_peer_that_left_the_session_is_suspected_through_its_session_head() {
        // Finding: a peer whose claim was dropped (and with it its place in
        // the range session) while its third failing request was out had no
        // head left to suspect it through. The request is held against it as it
        // leaves, while its place in the session is still known.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let other = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        fail_range_request(&mut server, &peer, 10);
        fail_range_request(&mut server, &peer, 10);
        // Back in a session another peer keeps alive, then out of it with its
        // claim, its third request still out.
        let mut session = RangeSyncState::new(1..501, other, 500);
        session.merge_peer(peer, 500, 501);
        session.batch_sent(peer, 20, Instant::now());
        let id = Some(session.id);
        server.range_sync_state = Some(session);
        assert!(!server.peer_heads.is_suspect(&peer));
        peer_heads::drop_claim(&mut server, &peer);
        let state = server.range_sync_state.as_ref().expect("kept alive");
        assert!(!state.peer_set.contains_key(&peer));
        assert!(server.peer_heads.is_suspect(&peer));
        // The request's own end ends the batch, and is no fourth failure.
        fail_recorded_range_request(&mut server, &peer, 20, id);
        assert_eq!(server.peer_heads.failure_streak(&peer), 3);
        let state = server.range_sync_state.as_ref().expect("kept alive");
        assert!(!state.in_flight);
        // Through the session's head: cleared once ours passes it.
        let wall = crate::wall_clock_slot(&server.store);
        peer_heads::clear_suspects(&mut server, 499, wall);
        assert!(server.peer_heads.is_suspect(&peer));
        peer_heads::clear_suspects(&mut server, 500, wall);
        assert!(!server.peer_heads.is_suspect(&peer));
    }

    #[tokio::test]
    async fn a_peer_that_lowers_its_claim_is_suspected_through_its_session_head() {
        // Finding: suspicion ran through the peer's current claim first, which
        // the peer controls. One that joined the session on a high head, then
        // sent a `Status` with a head just above ours and a root this node
        // does not hold, kept its place in the session at the high head (that
        // `Status` syncs towards nothing, so it is never merged), and its
        // suspicion, through the lowered claim, cleared at the next tick.
        let mut server = unconnected_server().await;
        let liar = connected_peer(&mut server);
        let high = lean_status_at(H256::repeat_byte(0x11), 5_000);
        on_lean_status_request(&mut server, liar, &high).await;
        fail_range_request(&mut server, &liar, 64);
        fail_range_request(&mut server, &liar, 64);
        // Back in the session on its high head, as once its cooldown runs
        // out, then a claim lowered to slot 1.
        server.range_sync_state = Some(RangeSyncState::new(1..5_001, liar, 5_000));
        let lowered = lean_status_at(H256::repeat_byte(0x22), 1);
        on_lean_status_request(&mut server, liar, &lowered).await;
        assert_eq!(server.peer_heads.claimed_head(&liar), Some(1));
        let state = server.range_sync_state.as_ref().expect("still running");
        assert_eq!(state.peer_set.get(&liar), Some(&5_000));
        fail_range_request(&mut server, &liar, 64);
        assert!(server.peer_heads.is_suspect(&liar));
        // Through the session's head: a head past the claim and past the
        // failed request does not clear it, one at the session's head does.
        let wall = crate::wall_clock_slot(&server.store);
        peer_heads::clear_suspects(&mut server, 64, wall);
        assert!(server.peer_heads.is_suspect(&liar));
        peer_heads::clear_suspects(&mut server, 4_999, wall);
        assert!(server.peer_heads.is_suspect(&liar));
        peer_heads::clear_suspects(&mut server, 5_000, wall);
        assert!(!server.peer_heads.is_suspect(&liar));
    }

    #[tokio::test]
    async fn a_claim_found_held_at_a_publish_takes_its_peer_out_of_the_session() {
        // Finding: a claim whose head was imported after it was counted was
        // dropped at the next publish, but its peer stayed in the range
        // session, to be sent a batch on a head it had nothing above.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let block = signed_block(5, server.store.head().expect("a head"));
        let root = block.message.hash_tree_root();
        on_lean_status_request(&mut server, peer, &lean_status_at(root, 5)).await;
        assert!(server.range_sync_state.is_some());
        server
            .store
            .insert_signed_block(root, SignedBeaconBlock::Lean(block))
            .expect("insert");
        let head = ForkCheckpoints::head_only(root);
        server.store.update_checkpoints(head).expect("advance head");
        peer_heads::publish(&mut server);
        assert_eq!(server.store.network_head(), None);
        assert!(server.range_sync_state.is_none());
    }

    #[tokio::test]
    async fn a_disconnected_peer_leaves_the_range_session() {
        // A member that had no batch in flight stayed in the session after
        // its disconnect, to be picked for a batch it could not answer.
        let mut server = unconnected_server().await;
        let (gone, other) = (connected_peer(&mut server), connected_peer(&mut server));
        let mut session = RangeSyncState::new(1..501, other, 500);
        session.merge_peer(gone, 600, 601);
        server.range_sync_state = Some(session);
        server.connected_peers.remove(&gone);
        peer_heads::forget(&mut server, &gone);
        let state = server.range_sync_state.as_ref().expect("kept alive");
        assert!(!state.peer_set.contains_key(&gone));
        assert!(state.peer_set.contains_key(&other));
    }

    #[tokio::test]
    async fn a_disconnect_that_empties_the_session_ends_it_with_its_batch() {
        // libp2p reports the closed connection before the batch's own
        // failure, which then finds no request: nothing is left in flight to
        // answer for a later session.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        assert!(server.range_sync_state.is_some());
        server.connected_peers.remove(&peer);
        peer_heads::forget(&mut server, &peer);
        assert!(server.range_sync_state.is_none());
        let batch_in_flight = server
            .outbound_requests
            .values()
            .any(|kind| matches!(kind, PendingRequestKind::Range { .. }));
        assert!(!batch_in_flight);
    }

    #[tokio::test]
    async fn a_peer_whose_head_this_node_holds_leaves_the_range_session() {
        // Its session head was merged in on an earlier claim: it has nothing
        // left to give, and a batch to it would fail on a head it left.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        assert!(server.range_sync_state.is_some());
        let ours = server.store.head().expect("a head");
        on_lean_status_request(&mut server, peer, &lean_status_at(ours, 0)).await;
        assert!(server.range_sync_state.is_none());
        let batch_in_flight = server
            .outbound_requests
            .values()
            .any(|kind| matches!(kind, PendingRequestKind::Range { .. }));
        assert!(!batch_in_flight);
    }

    #[tokio::test]
    async fn a_peer_whose_claim_is_dropped_leaves_the_range_session() {
        // Finding: a peer whose claim was dropped (a head past the clock, a
        // digest this node does not sync from) stayed in the range session,
        // where the next batch could still go to it on the head it merged
        // in before.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        let batch_in_flight = |server: &P2PServer| {
            server
                .outbound_requests
                .values()
                .any(|kind| matches!(kind, PendingRequestKind::Range { .. }))
        };
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        assert!(server.range_sync_state.is_some());
        assert!(batch_in_flight(&server));
        let future = crate::wall_clock_slot(&server.store) + 100;
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, future)).await;
        assert!(server.range_sync_state.is_none());
        // Its batch goes with the session: answered after another peer
        // started one, it would complete that session's batch.
        assert!(!batch_in_flight(&server));

        let peer = connected_peer(&mut server);
        on_lean_status_request(&mut server, peer, &lean_status_at(unknown, 500)).await;
        assert!(server.range_sync_state.is_some());
        peer_heads::drop_claim(&mut server, &peer);
        assert!(server.range_sync_state.is_none());
    }

    /// A `MetaData` v2 answer naming `subnets`.
    fn metadata_on(subnets: &[usize]) -> BeaconMetaData {
        let mut attnets = AttnetsBits::default();
        for subnet in subnets {
            attnets.set(*subnet, true).expect("a subnet in range");
        }
        BeaconMetaData::V2(crate::beacon::messages::MetaDataV2 {
            seq_number: 1,
            attnets,
            syncnets: Default::default(),
        })
    }

    #[tokio::test]
    async fn a_metadata_answer_names_the_subnets_of_a_peer_that_dialed_us() {
        // Such a peer never shows us an ENR, so this answer is the only place
        // it names its subnets. Left unread, every inbound peer counts for
        // nothing and the subnet hunt looks for peers this node already has.
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);

        handle_metadata_response(&mut server, peer, metadata_on(&[3, 41]));

        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.attnets_of(&peer), Some([3, 41].as_slice()));
    }

    /// A `MetaData` v2 answer naming `subnets` under `seq_number`.
    fn metadata_at(seq_number: u64, subnets: &[usize]) -> BeaconMetaData {
        let BeaconMetaData::V2(mut metadata) = metadata_on(subnets) else {
            unreachable!("metadata_on answers in v2");
        };
        metadata.seq_number = seq_number;
        BeaconMetaData::V2(metadata)
    }

    /// Make the last `MetaData` request to `peer` look `ago` old.
    fn age_metadata_request(server: &mut P2PServer, peer: &PeerId, ago: Duration) {
        let age = server.peer_metadata.get_mut(peer).expect("a peer asked");
        age.asked_at = Instant::now().checked_sub(ago).expect("a recent instant");
    }

    #[tokio::test]
    async fn a_ping_naming_a_later_metadata_has_the_peer_asked_again() {
        use crate::beacon::handler::{
            METADATA_REFRESH_INTERVAL, refresh_metadata_if_newer, request_metadata,
        };
        // Three peers on a subscribed subnet when they connect would cover it
        // for as long as they stayed, whatever they did afterwards, if the
        // sequence number in their pings were only logged.
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);
        request_metadata(&mut server, peer).await;
        handle_metadata_response(&mut server, peer, metadata_at(4, &[3]));
        age_metadata_request(&mut server, &peer, METADATA_REFRESH_INTERVAL);

        // The number it already gave, or an older one, is no news.
        assert!(!refresh_metadata_if_newer(&mut server, peer, 4).await);
        assert!(!refresh_metadata_if_newer(&mut server, peer, 3).await);
        // A later one is, and the answer replaces what was recorded.
        assert!(refresh_metadata_if_newer(&mut server, peer, 5).await);
        handle_metadata_response(&mut server, peer, metadata_at(5, &[]));
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.attnets_of(&peer), Some([].as_slice()));
        assert_eq!(server.peer_metadata[&peer].seq_number, Some(5));
    }

    #[tokio::test]
    async fn a_peer_cannot_have_its_metadata_asked_for_at_the_rate_it_pings() {
        use crate::beacon::handler::{
            METADATA_REFRESH_INTERVAL, refresh_metadata_if_newer, request_metadata,
        };
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);
        request_metadata(&mut server, peer).await;
        handle_metadata_response(&mut server, peer, metadata_at(1, &[3]));

        // Just asked: a ping raising the number is not answered with another
        // request, however high it goes.
        assert!(!refresh_metadata_if_newer(&mut server, peer, 2).await);
        assert!(!refresh_metadata_if_newer(&mut server, peer, u64::MAX).await);

        age_metadata_request(&mut server, &peer, METADATA_REFRESH_INTERVAL);
        assert!(refresh_metadata_if_newer(&mut server, peer, 2).await);
        // Asking restarts the interval, before any answer.
        assert!(!refresh_metadata_if_newer(&mut server, peer, 3).await);
    }

    #[tokio::test]
    async fn a_peer_whose_first_metadata_request_got_no_answer_is_asked_again() {
        use crate::beacon::handler::{
            METADATA_REFRESH_INTERVAL, refresh_metadata_if_newer, request_metadata,
        };
        // One request at connection is all a peer used to get. A request that
        // timed out left the peer covering no subnet and custodying nothing
        // known for as long as it stayed.
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let silent = connected_peer(&mut server);
        request_metadata(&mut server, silent).await;

        // Not at the rate it pings, whatever number the ping carries.
        assert!(!refresh_metadata_if_newer(&mut server, silent, 0).await);
        age_metadata_request(&mut server, &silent, METADATA_REFRESH_INTERVAL);
        assert!(refresh_metadata_if_newer(&mut server, silent, 0).await);
        assert!(!refresh_metadata_if_newer(&mut server, silent, 0).await);

        // Once it answers, only a later number is news.
        handle_metadata_response(&mut server, silent, metadata_at(0, &[3]));
        age_metadata_request(&mut server, &silent, METADATA_REFRESH_INTERVAL);
        assert!(!refresh_metadata_if_newer(&mut server, silent, 0).await);
    }

    #[tokio::test]
    async fn nothing_is_asked_of_or_recorded_for_a_peer_that_has_gone() {
        use crate::beacon::handler::{refresh_metadata_if_newer, request_metadata};
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        // A peer discovery can name, so its custody could be computed.
        let gone =
            PeerId::from_public_key(&libp2p::identity::Keypair::generate_secp256k1().public());

        // A ping handled after its peer left asks nothing.
        assert!(!refresh_metadata_if_newer(&mut server, gone, 9).await);
        // Neither does its `metadata/3` answer leave anything behind: no
        // sequence number, no subnets, and no custody, which nothing would
        // ever drop again.
        let BeaconMetaData::V2(v2) = metadata_at(9, &[3]) else {
            unreachable!("metadata_at answers in v2");
        };
        let answer = BeaconMetaData::V3(crate::beacon::messages::MetaDataV3 {
            seq_number: v2.seq_number,
            attnets: v2.attnets,
            syncnets: v2.syncnets,
            custody_group_count: constants::CUSTODY_REQUIREMENT,
        });
        handle_metadata_response(&mut server, gone, answer.clone());
        assert!(!server.peer_metadata.contains_key(&gone));
        assert!(!server.peer_custody.contains_key(&gone));
        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.attnets_of(&gone), None);

        // The same answer from the peer while connected records all three.
        server
            .connected_peers
            .insert(gone, ConnectionDirection::Inbound);
        handle_metadata_response(&mut server, gone, answer);
        assert!(server.peer_metadata.contains_key(&gone));
        assert!(server.peer_custody.contains_key(&gone));

        // And all of it goes with the peer.
        request_metadata(&mut server, gone).await;
        server.connected_peers.remove(&gone);
        crate::discovery::dial::forget_discovered_peer(&mut server, &gone);
        assert!(!server.peer_metadata.contains_key(&gone));
        assert!(!server.peer_custody.contains_key(&gone));
    }

    #[tokio::test]
    async fn a_later_metadata_answer_replaces_the_subnets_recorded_before() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);

        handle_metadata_response(&mut server, peer, metadata_on(&[3, 41]));
        handle_metadata_response(&mut server, peer, metadata_on(&[7]));

        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.attnets_of(&peer), Some([7].as_slice()));
    }

    #[tokio::test]
    async fn a_metadata_answer_from_a_peer_already_gone_records_no_subnets() {
        // The peer's bookkeeping was dropped when it left; an answer handled
        // after that must not put an entry back that nothing would remove.
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let gone = PeerId::random();

        handle_metadata_response(&mut server, gone, metadata_on(&[3]));

        let discovery = server.discovery.as_ref().expect("discovery runs");
        assert_eq!(discovery.attnets_of(&gone), None);
    }

    #[tokio::test]
    async fn a_peer_refusing_both_status_versions_is_no_longer_refreshed() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);
        server.peer_heads.due_for_refresh([peer], 10, 2);
        server.peer_heads.begin_status_request(peer, 10);
        // The handshake opens on `status/2`. Refused, it goes on on
        // `status/1`, still out.
        let v2 = ReqRespProtocol::BeaconStatusV2;
        assert!(on_status_failure(&mut server, peer, v2, true));
        assert!(server.peer_heads.is_awaiting_answer(&peer));
        // Refused too: the handshake is over, and the peer is not asked again.
        let v1 = ReqRespProtocol::BeaconStatusV1;
        assert!(!on_status_failure(&mut server, peer, v1, true));
        assert!(!server.peer_heads.is_awaiting_answer(&peer));
        assert!(
            server
                .peer_heads
                .due_for_refresh([peer], 1_000, 2)
                .is_empty()
        );
    }

    #[tokio::test]
    async fn a_refusal_from_a_peer_already_gone_records_nothing() {
        // Handled after the disconnect, a refusal would mute the peer, or note
        // its version, past `forget` and into its next connection.
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let gone = PeerId::random();
        let v1 = ReqRespProtocol::BeaconStatusV1;
        assert!(!on_status_failure(&mut server, gone, v1, true));
        let v2 = ReqRespProtocol::BeaconStatusV2;
        assert!(!on_status_failure(&mut server, gone, v2, true));
        assert_eq!(server.peer_heads.status_version(&gone), StatusVersion::V2);
        server.peer_heads.due_for_refresh([gone], 10, 2);
        assert_eq!(
            server.peer_heads.due_for_refresh([gone], 1_000, 2),
            vec![gone]
        );
    }

    #[tokio::test]
    async fn a_peer_that_refuses_status_2_is_asked_in_status_1() {
        let mut server = crate::test_support::unconnected_beacon_server(Config::mainnet(), 0).await;
        let peer = connected_peer(&mut server);
        server.peer_heads.due_for_refresh([peer], 10, 2);
        server.peer_heads.begin_status_request(peer, 10);
        // A failure other than a refusal (a timeout) says nothing of what the
        // peer speaks, and only ends the request.
        let v2 = ReqRespProtocol::BeaconStatusV2;
        assert!(!on_status_failure(&mut server, peer, v2, false));
        assert!(!server.peer_heads.is_awaiting_answer(&peer));
        assert_eq!(server.peer_heads.status_version(&peer), StatusVersion::V2);

        server.peer_heads.begin_status_request(peer, 10);
        assert!(on_status_failure(&mut server, peer, v2, true));
        assert_eq!(server.peer_heads.status_version(&peer), StatusVersion::V1);
        // Its `status/1` answer came: the request is over, and the refresh
        // goes on.
        server.peer_heads.end_status_request(&peer);
        assert_eq!(
            server.peer_heads.due_for_refresh([peer], 1_000, 2),
            vec![peer]
        );
        server.peer_heads.begin_status_request(peer, 1_000);
        let v1 = ReqRespProtocol::BeaconStatusV1;
        assert!(!on_status_failure(&mut server, peer, v1, false));
        assert!(!server.peer_heads.is_awaiting_answer(&peer));
        assert_eq!(server.peer_heads.status_version(&peer), StatusVersion::V1);
    }

    #[tokio::test]
    async fn a_peer_that_keeps_failing_becomes_a_suspect_for_its_claim() {
        // Finding: a cooldown runs out, and with the head moving on by gossip
        // each return of the claim started the stall window over, so a peer
        // failing every range request kept duties flapping off.
        let mut server = unconnected_server().await;
        let liar = connected_peer(&mut server);
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 500)).await;
        for _ in 0..2 {
            fail_range_request(&mut server, &liar, 10);
            assert!(!server.peer_heads.is_suspect(&liar));
        }
        fail_range_request(&mut server, &liar, 10);
        assert!(server.peer_heads.is_suspect(&liar));
    }

    #[tokio::test]
    async fn a_head_past_the_clock_starts_no_range_sync() {
        // Finding: a head past the clock was left out of the network head but
        // still merged into the range sync, where `next_batch` prefers the
        // highest head, so the liar got the next batch on every refresh.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let future = crate::wall_clock_slot(&server.store) + 100;
        let unknown = H256::repeat_byte(0x11);

        handle_lean_status_response(&mut server, lean_status_at(unknown, future), peer).await;
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.store.network_head(), None);
    }

    #[tokio::test]
    async fn a_status_from_a_peer_no_longer_connected_is_ignored() {
        // Finding: a `Status` handled after its sender's disconnect left a
        // head that `forget` had already run for, so nothing removed it.
        let mut server = unconnected_server().await;
        let gone = PeerId::random();
        let unknown = H256::repeat_byte(0x11);

        handle_lean_status_response(&mut server, lean_status_at(unknown, 500), gone).await;
        assert!(server.range_sync_state.is_none());
        assert_eq!(server.store.network_head(), None);
    }

    #[tokio::test]
    async fn the_refresh_asks_one_slots_share_of_the_due_peers() {
        let mut server = unconnected_server().await;
        let interval = SyncThresholds::LEAN.status_refresh_slots;
        let wall = crate::wall_clock_slot(&server.store);
        // Five, so that asking nobody (five still due, three returned) and
        // asking the share (three awaiting an answer) cannot look alike.
        let peers: Vec<PeerId> = (0..5).map(|_| PeerId::random()).collect();
        for &peer in &peers {
            server
                .connected_peers
                .insert(peer, ConnectionDirection::Inbound);
            // Last heard from an interval ago, so due now.
            server
                .peer_heads
                .record(peer, 0, H256::ZERO, wall.saturating_sub(interval), false);
        }

        server.refresh_due_peer_statuses_at(wall).await;

        // This slot's share was asked, and awaits its answers.
        let share = peers.len().div_ceil(interval as usize);
        let asked = peers
            .iter()
            .filter(|peer| server.peer_heads.is_awaiting_answer(peer))
            .count();
        assert_eq!(asked, share);
    }

    /// [`crate::HeadWatch::flat_for`] once a slot through `walls`, as the
    /// refresh timer calls it, returning the last count.
    fn flat_through(
        watch: &mut crate::HeadWatch,
        head: u64,
        walls: std::ops::RangeInclusive<u64>,
        delivering: bool,
    ) -> u64 {
        walls
            .map(|wall| watch.flat_for(head, wall, delivering))
            .last()
            .expect("at least one slot")
    }

    /// [`P2PServer::expire_range_watermark`] once a slot through `walls`, as
    /// the refresh timer runs it.
    fn expire_through(server: &mut P2PServer, walls: std::ops::RangeInclusive<u64>) {
        for wall in walls {
            server.expire_range_watermark(wall);
        }
    }

    #[test]
    fn a_head_watch_counts_from_the_first_delivery_since_the_head_moved() {
        let mut watch = crate::HeadWatch::default();
        assert_eq!(watch.flat_for(5, 10, false), 0);
        assert_eq!(flat_through(&mut watch, 5, 11..=20, false), 10);
        // A delivery starts the count afresh, once: later ones do not move it.
        flat_through(&mut watch, 5, 21..=29, false);
        assert_eq!(watch.flat_for(5, 30, true), 0);
        assert_eq!(flat_through(&mut watch, 5, 31..=40, true), 10);
        assert_eq!(flat_through(&mut watch, 5, 41..=45, false), 15);
        // A head that keeps moving, however slowly, is never flat for long.
        for (head, wall) in [(6, 50), (7, 65), (8, 80)] {
            assert_eq!(watch.flat_for(head, wall, true), 0);
            assert_eq!(
                flat_through(&mut watch, head, wall + 1..=wall + 14, true),
                14
            );
        }
        // Moving back counts as moving.
        assert_eq!(watch.flat_for(4, 100, false), 0);
        // The head reaching what a peer handed over takes it off the list:
        // that, not an answer reaching the chain actor, clears its failures.
        let served = PeerId::random();
        watch.note_whole_batch(served, 105);
        assert!(watch.reached(104).is_empty());
        assert_eq!(watch.reached(105), vec![served]);
        // A peer whose blocks the head has not reached is still on the hook
        // after the head moves: a valid prefix does not clear the rest.
        let partly_valid = PeerId::random();
        watch.note_whole_batch(partly_valid, 120);
        assert_eq!(watch.flat_for(110, 101, false), 0);
        assert_eq!(watch.note_drop(110, 102), vec![(partly_valid, 120)]);
        assert_eq!(watch.flat_for(4, 103, false), 0);
        // A drop hands back who delivered; each drop at a head doubles the
        // wait, and moving resets it.
        watch.note_whole_batch(PeerId::random(), 200);
        assert_eq!(watch.patience(16), 16);
        assert_eq!(watch.note_drop(4, 110).len(), 1);
        assert_eq!(watch.patience(16), 32);
        assert!(watch.note_drop(4, 140).is_empty());
        assert_eq!(watch.patience(16), 64);
        assert_eq!(watch.flat_for(5, 150, false), 0);
        assert_eq!(watch.patience(16), 16);
        // The wait is capped.
        for wall in 0..10 {
            watch.note_drop(5, 200 + wall);
        }
        assert_eq!(watch.patience(16), 16 * 16);
    }

    #[test]
    fn a_drop_blames_only_the_lowest_batch_the_head_never_reached() {
        // Finding: every deliverer since the head last moved was made a
        // suspect, an honest peer serving later batches too, whose blocks
        // could not connect without the bad batch below them.
        let mut watch = crate::HeadWatch::default();
        let (first, later) = (PeerId::random(), PeerId::random());
        watch.note_whole_batch(first, 164);
        watch.note_whole_batch(later, 228);
        watch.note_whole_batch(later, 292);
        watch.note_whole_batch(first, 356);
        assert_eq!(watch.note_drop(100, 200), vec![(first, 356)]);
        // The rest are forgotten, not held for the next drop.
        assert!(watch.note_drop(100, 300).is_empty());
    }

    #[test]
    fn a_long_run_of_batches_keeps_its_lowest_end_for_the_blame() {
        // Finding: over the cap, a peer's oldest (and lowest) batch end was
        // forgotten first, so a liar delivering a bad batch and then many
        // more had a lowest end above an honest peer's and escaped the blame.
        let mut watch = crate::HeadWatch::default();
        let (liar, honest) = (PeerId::random(), PeerId::random());
        watch.note_whole_batch(liar, 1_124);
        watch.note_whole_batch(honest, 2_148);
        for batch in 3..=20u64 {
            watch.note_whole_batch(liar, batch * 1_024 + 100);
        }
        assert_eq!(watch.note_drop(100, 200), vec![(liar, 20 * 1_024 + 100)]);
    }

    #[test]
    fn over_the_cap_the_only_lowest_or_highest_end_is_kept_wherever_it_sits() {
        // Finding: with every end the lowest or the highest, the one at index
        // 1 was forgotten, which can be the only copy of either.
        let (low, mid, high) = (300, 400, 500);
        let over_cap = 17;

        // The only lowest at index 1: forgotten, the drop blamed the honest
        // peer in between.
        let mut watch = crate::HeadWatch::default();
        let (liar, honest) = (PeerId::random(), PeerId::random());
        watch.note_whole_batch(honest, mid);
        watch.note_whole_batch(liar, high);
        watch.note_whole_batch(liar, low);
        for _ in 2..over_cap {
            watch.note_whole_batch(liar, high);
        }
        assert_eq!(watch.note_drop(100, 200), vec![(liar, high)]);

        // The only highest at index 1: forgotten, the suspicion ran only
        // through the lowest.
        let mut watch = crate::HeadWatch::default();
        watch.note_whole_batch(liar, low);
        watch.note_whole_batch(liar, high);
        for _ in 2..over_cap {
            watch.note_whole_batch(liar, low);
        }
        assert_eq!(watch.note_drop(100, 200), vec![(liar, high)]);
    }

    #[test]
    fn a_short_batch_the_next_one_builds_on_is_held_to_its_last_block() {
        // Finding: a batch whose last slots were missed on the chain was held
        // to the end it was asked for, which the head never reaches, so its
        // honest sender took the blame when the batch above never imported.
        let (honest, liar) = (PeerId::random(), PeerId::random());
        let last = BatchBlock {
            slot: 560,
            root: H256::repeat_byte(0x56),
        };
        let deliver_short = |watch: &mut crate::HeadWatch| {
            let first = BatchBlock {
                slot: 501,
                root: H256::repeat_byte(0x50),
            };
            watch.note_delivery(honest, 564, first, Some(last));
        };

        // The batch above names its last block as the parent, past its end:
        // slots 561 to 564 are empty on that chain.
        let mut watch = crate::HeadWatch::default();
        deliver_short(&mut watch);
        let builds_on = BatchBlock {
            slot: 565,
            root: last.root,
        };
        watch.note_delivery(liar, 628, builds_on, None);
        assert_eq!(watch.reached(560), vec![honest]);
        assert_eq!(watch.note_drop(560, 600), vec![(liar, 628)]);

        // Any other parent, or a first block within its span, leaves it held
        // to its end: the chain has a block there it did not hand over.
        let elsewhere = [
            BatchBlock {
                slot: 565,
                root: H256::repeat_byte(0x99),
            },
            BatchBlock {
                slot: 563,
                root: last.root,
            },
        ];
        for first in elsewhere {
            let mut watch = crate::HeadWatch::default();
            deliver_short(&mut watch);
            watch.note_delivery(liar, 628, first, None);
            assert!(watch.reached(560).is_empty());
            assert_eq!(watch.note_drop(560, 600), vec![(honest, 564)]);
        }
    }

    #[tokio::test]
    async fn a_range_failure_after_the_disconnect_leaves_no_cooldown() {
        // Finding: libp2p reports a closed connection before the request it
        // failed, so the failure was noted after `forget` and held back the
        // peer's next handshake.
        let mut server = unconnected_server().await;
        let peer = PeerId::random();
        fail_range_request(&mut server, &peer, 10);
        let wall = crate::wall_clock_slot(&server.store);
        assert!(!server.peer_heads.range_cooling_down(&peer, wall, 2));
    }

    #[tokio::test]
    async fn a_watermark_the_head_never_reaches_is_dropped_after_a_stall_window() {
        // Finding: the watermark only ever rose, so blocks handed over above
        // the head that never imported were never range-requested again.
        let mut server = unconnected_server().await;
        let head = server.store.head_slot();
        let window = SyncThresholds::LEAN.stall_window;
        // The count starts at the first tick that sees blocks handed over,
        // however long the head was flat before, so they get a whole window.
        server.range_fetched_through = 2000;
        expire_through(&mut server, 100..=100 + window);
        assert_eq!(server.range_fetched_through, 2000);
        server.expire_range_watermark(101 + window);
        assert_eq!(server.range_fetched_through, head);

        // Handed over again at the same head: a window twice as long.
        server.range_fetched_through = 2000;
        let delivered = 102 + window;
        expire_through(&mut server, delivered..=delivered + 2 * window);
        assert_eq!(server.range_fetched_through, 2000);
        server.expire_range_watermark(delivered + 2 * window + 1);
        assert_eq!(server.range_fetched_through, head);
    }

    #[tokio::test]
    async fn a_pause_is_not_time_the_head_sat_flat() {
        // Finding: the count was a difference of wall-clock slots, so a
        // process paused for longer than the window (`docker pause`, a host
        // suspend) found it spent on its first tick after the resume, before
        // the chain actor had imported anything: the session was purged and
        // the lowest batch's sender suspected, its blocks being fine.
        let mut server = unconnected_server().await;
        let head = server.store.head_slot();
        let window = SyncThresholds::LEAN.stall_window;
        let honest = connected_peer(&mut server);
        server.range_sync_state = Some(RangeSyncState::new(1..2000, honest, 2000));
        server.range_fetched_through = 64;
        server.head_watch.note_whole_batch(honest, 64);
        expire_through(&mut server, 100..=103);
        // Paused for ten windows: the resume's tick counts a step.
        let resumed = 103 + 10 * window;
        server.expire_range_watermark(resumed);
        assert_eq!(server.range_fetched_through, 64);
        assert!(server.range_sync_state.is_some());
        assert!(!server.peer_heads.is_suspect(&honest));
        // A head that stays flat while watched still runs the window out:
        // three slots before the pause, two for the resume, the rest after.
        let last_watched = resumed + window - 5;
        expire_through(&mut server, resumed + 1..=last_watched);
        assert_eq!(server.range_fetched_through, 64);
        server.expire_range_watermark(last_watched + 1);
        assert_eq!(server.range_fetched_through, head);
        assert!(server.peer_heads.is_suspect(&honest));
    }

    #[test]
    fn a_clock_stepped_back_does_not_stop_the_head_watch() {
        // Finding: the count was a difference of wall-clock slots, so a clock
        // that ran ahead and was then stepped back read zero until it passed
        // the old reading again, and blocks that never imported were not
        // fetched again for as long as the step.
        let mut watch = crate::HeadWatch::default();
        assert_eq!(watch.flat_for(5, 100, true), 0);
        assert_eq!(flat_through(&mut watch, 5, 101..=103, true), 3);
        // One tick with the clock a hundred slots ahead, a gap counted as
        // two slots; then the clock is stepped back to the right time.
        assert_eq!(watch.flat_for(5, 203, true), 5);
        assert_eq!(watch.flat_for(5, 104, true), 5);
        assert_eq!(flat_through(&mut watch, 5, 105..=110, true), 11);
    }

    #[tokio::test]
    async fn a_head_that_moves_back_below_the_watermark_lowers_it_at_once() {
        // Finding: after a range sync completed, a head moved back (an
        // `INVALID` cut) left the watermark above it, so the cut-out range
        // was never asked for again from the branch the head now follows.
        let mut server = unconnected_server().await;
        server.store.set_judged_head_slot(Some(100));
        server.range_fetched_through = 100;
        server.expire_range_watermark(200);
        assert_eq!(server.range_fetched_through, 100);
        // A session was running, with a batch delivered by a peer.
        let peer = connected_peer(&mut server);
        server.range_sync_state = Some(RangeSyncState::new(101..200, peer, 200));
        server.head_watch.note_whole_batch(peer, 100);
        server.store.set_judged_head_slot(Some(90));
        server.expire_range_watermark(201);
        assert_eq!(server.range_fetched_through, 90);
        // The session goes, its cursor being past the cut-out span, and the
        // delivery is held against nobody.
        assert!(server.range_sync_state.is_none());
        assert!(server.head_watch.reached(u64::MAX).is_empty());
        assert!(!server.peer_heads.has_suspects());
    }

    #[tokio::test]
    async fn the_count_waits_for_blocks_above_the_head() {
        // Finding: a session that delivered nothing, or the watermark seeded
        // at the anchor on startup, started the count, so the first real
        // batch, a window later, was dropped at the next tick and its honest
        // sender made a suspect.
        let mut server = unconnected_server().await;
        let head = server.store.head_slot();
        let window = SyncThresholds::LEAN.stall_window;
        let honest = connected_peer(&mut server);
        server.range_sync_state = Some(RangeSyncState::new(1..2000, honest, 2000));
        for wall in 100..=100 + 2 * window {
            server.expire_range_watermark(wall);
        }
        // The first batch lands: it gets a whole window from here.
        server.range_fetched_through = 64;
        server.head_watch.note_whole_batch(honest, 64);
        let delivered = 101 + 2 * window;
        expire_through(&mut server, delivered..=delivered + window);
        assert_eq!(server.range_fetched_through, 64);
        assert!(!server.peer_heads.is_suspect(&honest));
        server.expire_range_watermark(delivered + window + 1);
        assert_eq!(server.range_fetched_through, head);
    }

    #[tokio::test]
    async fn a_peer_whose_blocks_never_import_is_cut_off_after_a_window() {
        // Finding: a peer answering every batch with in-range blocks that
        // never import kept the watermark rising and its count restarting,
        // so honest peers' heads stayed below it and were never synced from.
        let mut server = unconnected_server().await;
        let liar = connected_peer(&mut server);
        let honest = connected_peer(&mut server);
        let window = SyncThresholds::LEAN.stall_window;
        server.range_sync_state = Some(RangeSyncState::new(1..2000, liar, 2000));
        // Its next batch is in flight when the drop comes.
        let in_flight = server
            .swarm_handle
            .send_request(
                liar,
                Request::BlocksByRange(BlocksByRangeRequest::new(1, 10)),
                ReqRespProtocol::LeanBlocksByRange,
            )
            .await
            .expect("a request id");
        let session = server.range_sync_state.as_ref().map(|state| state.id);
        let batch = PendingRequestKind::Range {
            start_slot: 1,
            end_slot: 10,
            session,
        };
        server.outbound_requests.insert(in_flight, batch);
        // And its envelope request, for the same blocks.
        let envelopes_in_flight = server
            .swarm_handle
            .send_request(
                liar,
                Request::BlocksByRange(BlocksByRangeRequest::new(1, 10)),
                ReqRespProtocol::LeanBlocksByRange,
            )
            .await
            .expect("a request id");
        let envelopes = PendingRequestKind::EnvelopeRange {
            start_slot: 1,
            end_slot: 10,
            session,
            follow_ups_until: Instant::now(),
        };
        server
            .outbound_requests
            .insert(envelopes_in_flight, envelopes);
        // A batch every slot, none of which moves the head.
        for (batch, wall) in (100..=101 + window).enumerate() {
            server.range_fetched_through = 100 * (batch as u64 + 1);
            server
                .head_watch
                .note_whole_batch(liar, server.range_fetched_through);
            server.expire_range_watermark(wall);
        }
        let head = server.store.head_slot();
        assert_eq!(server.range_fetched_through, head);
        assert!(server.range_sync_state.is_none(), "the session ends");
        assert!(
            !server.outbound_requests.contains_key(&in_flight),
            "its answer is not taken"
        );
        assert!(!server.outbound_requests.contains_key(&envelopes_in_flight));
        assert!(server.peer_heads.is_suspect(&liar));
        // Its claims do not count, and its requests start nothing.
        let unknown = H256::repeat_byte(0x11);
        on_lean_status_request(&mut server, liar, &lean_status_at(unknown, 900)).await;
        assert_eq!(server.store.network_head(), None);
        assert!(server.range_sync_state.is_none());

        // The honest peer is synced from, starting at the head.
        on_lean_status_request(&mut server, honest, &lean_status_at(unknown, 500)).await;
        let state = server.range_sync_state.as_ref().expect("honest peer");
        assert_eq!(state.current_range.start, head + 1);
        assert!(!state.peer_set.contains_key(&liar));
    }

    #[tokio::test]
    async fn a_claim_whose_head_was_imported_since_is_no_lead() {
        // Finding: whether a claim's head is held was checked only when its
        // `Status` arrived, so a head imported later (a lighter branch) went
        // on counting as a lead until the peer's next `Status`.
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let wall = crate::wall_clock_slot(&server.store);
        let our_head = server.store.head().expect("head exists");
        // Counted when it arrived, as if the block was not held then...
        server.peer_heads.record(peer, 50, our_head, wall, false);
        // ...and held now: the next publish drops it.
        peer_heads::publish(&mut server);
        assert_eq!(server.store.network_head(), None);
    }

    #[tokio::test]
    async fn the_refresh_timer_ages_out_a_claim_nobody_repeats() {
        let mut server = unconnected_server().await;
        let peer = connected_peer(&mut server);
        let wall = crate::wall_clock_slot(&server.store);
        let lifetime = SyncThresholds::LEAN.report_lifetime();
        let reported_at = wall.saturating_sub(lifetime + 1);
        server
            .peer_heads
            .record(peer, 100, H256::ZERO, reported_at, false);
        // As published when the report arrived.
        let published = server.peer_heads.network_head(reported_at, 2);
        server.store.set_network_head(published);
        assert_eq!(server.store.network_head(), Some(100));

        server.refresh_due_peer_statuses().await;
        assert_eq!(server.store.network_head(), None);
    }

    #[test]
    fn a_range_session_is_exhausted_by_an_empty_range_or_an_empty_peer_set() {
        let peer = PeerId::random();
        // Far more range than one batch covers.
        let mut state = RangeSyncState::new(10..1074, peer, 2000);
        state.in_flight = true;
        state.complete_batch(73);
        assert!(!range_session_exhausted(&state));

        // The whole range in one batch, which leaves nothing to ask for.
        let mut whole_range = RangeSyncState::new(10..74, peer, 200);
        whole_range.in_flight = true;
        whole_range.complete_batch(73);
        assert!(range_session_exhausted(&whole_range));

        // The range itself is not exhausted, but its only peer is gone.
        let lone_peer = PeerId::random();
        let mut peer_gone = RangeSyncState::new(10..20, lone_peer, 15);
        peer_gone.fail_peer(&lone_peer);
        assert!(range_session_exhausted(&peer_gone));
    }

    fn gloas_column(block_root: H256, index: u64) -> DataColumnSidecar {
        DataColumnSidecar::Gloas(gloas::DataColumnSidecar {
            index,
            slot: 5,
            beacon_block_root: block_root,
            ..Default::default()
        })
    }

    /// A beacon by-root answer is hashed on the blocking pool: the calling
    /// thread, the p2p actor's in the node, computes no block root, and the
    /// block under the requested root comes back however many others the
    /// peer sent ahead of it.
    #[tokio::test]
    async fn a_beacon_by_root_answer_is_hashed_off_the_calling_thread() {
        use ethlambda_types::beacon::containers::message_roots_computed;

        let block_at = |slot: u64| {
            SignedBeaconBlock::Phase0(
                ethlambda_types::beacon::containers::phase0::SignedBeaconBlock {
                    message: ethlambda_types::beacon::containers::phase0::BeaconBlock {
                        slot,
                        proposer_index: 0,
                        parent_root: H256::ZERO,
                        state_root: H256::ZERO,
                        body: Default::default(),
                    },
                    signature: Default::default(),
                },
            )
        };
        let wanted = block_at(7);
        let wanted_root = wanted.message_hash_tree_root();
        let answer = vec![block_at(5), block_at(6), wanted];

        let before = message_roots_computed::on_this_thread();
        let (found_tx, found_rx) = tokio::sync::oneshot::channel();
        let permits = Arc::new(tokio::sync::Semaphore::new(1));
        assert!(check_beacon_by_root_answer(
            &permits,
            answer,
            wanted_root,
            move |found| {
                let _ = found_tx.send(found);
            }
        ));
        assert_eq!(
            message_roots_computed::on_this_thread(),
            before,
            "a block root was computed on the calling thread"
        );
        let found = tokio::time::timeout(Duration::from_secs(10), found_rx)
            .await
            .expect("the check reports back")
            .expect("the check reports once");
        assert_eq!(
            found.map(|block| block.message_hash_tree_root()),
            Some(wanted_root)
        );

        let (none_tx, none_rx) = tokio::sync::oneshot::channel();
        assert!(check_beacon_by_root_answer(
            &permits,
            vec![block_at(5)],
            wanted_root,
            move |found| {
                let _ = none_tx.send(found);
            }
        ));
        let none = tokio::time::timeout(Duration::from_secs(10), none_rx)
            .await
            .expect("the check reports back")
            .expect("the check reports once");
        assert!(none.is_none(), "an answer without the block finds none");
    }

    /// By-root answers are hashed under a bounded pool of permits: with every
    /// permit held, an answer is not hashed or queued, and is handed back
    /// unreported for the caller to ask again; a permit comes back once its
    /// check has reported.
    #[tokio::test]
    async fn by_root_answers_are_hashed_under_a_bounded_number_of_permits() {
        use ethlambda_types::beacon::containers::message_roots_computed;
        let block_at = |slot| {
            SignedBeaconBlock::Phase0(
                ethlambda_types::beacon::containers::phase0::SignedBeaconBlock {
                    message: ethlambda_types::beacon::containers::phase0::BeaconBlock {
                        slot,
                        proposer_index: 0,
                        parent_root: H256::ZERO,
                        state_root: H256::ZERO,
                        body: Default::default(),
                    },
                    signature: Default::default(),
                },
            )
        };
        let wanted = block_at(7);
        let wanted_root = wanted.message_hash_tree_root();
        let permits = Arc::new(tokio::sync::Semaphore::new(crate::BY_ROOT_CHECK_PERMITS));
        let held = Arc::clone(&permits)
            .try_acquire_many_owned(crate::BY_ROOT_CHECK_PERMITS as u32)
            .expect("every permit is free");

        let before = message_roots_computed::on_this_thread();
        let reported = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let sink = Arc::clone(&reported);
        let taken =
            check_beacon_by_root_answer(&permits, vec![wanted.clone()], wanted_root, move |_| {
                sink.store(true, std::sync::atomic::Ordering::SeqCst);
            });
        assert!(!taken, "with no permit free the answer is not taken");
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(
            !reported.load(std::sync::atomic::Ordering::SeqCst),
            "an answer turned away is not checked"
        );
        assert_eq!(message_roots_computed::on_this_thread(), before);

        drop(held);
        let (found_tx, found_rx) = tokio::sync::oneshot::channel();
        assert!(check_beacon_by_root_answer(
            &permits,
            vec![wanted],
            wanted_root,
            move |found| {
                let _ = found_tx.send(found);
            }
        ));
        let found = tokio::time::timeout(Duration::from_secs(10), found_rx)
            .await
            .expect("the check reports back")
            .expect("the check reports once");
        assert_eq!(
            found.map(|block| block.message_hash_tree_root()),
            Some(wanted_root)
        );
        tokio::time::timeout(Duration::from_secs(10), async {
            while permits.available_permits() < crate::BY_ROOT_CHECK_PERMITS {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("the check's permit comes back");
    }

    /// An answer checked off the actor is taken only while its fetch still
    /// waits on the request it answers: not once the fetch was resolved, and
    /// not once the fetch has another request on the wire.
    #[tokio::test]
    async fn a_by_root_answer_is_taken_only_while_its_request_is_in_flight() {
        let mut server = beacon_server_with(&[]).await;
        let root = H256::repeat_byte(0x51);
        let mint = |n| ReqRespRequestId {
            protocol: ReqRespProtocol::BeaconBlocksByRoot,
            id: crate::RequestId(n),
        };
        let request = mint(1);
        let later = mint(2);
        assert_ne!(request, later);

        assert!(!by_root_answer_is_current(&server, root, request));
        server.pending_root_requests.insert(
            root,
            PendingRequest {
                attempts: 1,
                failed_peers: HashSet::new(),
                in_flight: Some(request),
                busy_retries: 0,
            },
        );
        assert!(by_root_answer_is_current(&server, root, request));
        server
            .pending_root_requests
            .get_mut(&root)
            .expect("pending")
            .in_flight = Some(later);
        assert!(!by_root_answer_is_current(&server, root, request));
        assert!(by_root_answer_is_current(&server, root, later));
    }

    /// Spending an attempt for this node's own load charges no peer and
    /// starts the run of free retries over; retiring one for a peer's answer
    /// charges that peer. Both spend from the same ladder.
    #[test]
    fn an_attempt_spent_for_local_load_charges_no_peer() {
        let mut pending = PendingRequest {
            attempts: 1,
            failed_peers: HashSet::new(),
            in_flight: None,
            busy_retries: MAX_BUSY_BY_ROOT_RETRIES + 1,
        };
        assert!(spend_root_attempt(&mut pending).is_some());
        assert!(pending.failed_peers.is_empty(), "no peer charged");
        assert_eq!(pending.busy_retries, 0);
        assert_eq!(pending.attempts, 2);

        let peer = PeerId::random();
        pending.busy_retries = 3;
        assert!(retire_root_attempt(&mut pending, peer).is_some());
        assert!(pending.failed_peers.contains(&peer));
        assert_eq!(pending.busy_retries, 0);
        assert_eq!(pending.attempts, 3);

        pending.attempts = MAX_FETCH_RETRIES;
        assert_eq!(spend_root_attempt(&mut pending), None, "the ladder ends");
    }

    /// A request sent through the exported `request_beacon_block_by_root`,
    /// with no fetch behind it, is registered as the request its root's fetch
    /// waits on, so its answer is taken rather than dropped as stale.
    #[tokio::test]
    async fn an_answer_to_the_exported_by_root_request_is_taken() {
        let mut server = beacon_server_with(&[]).await;
        let root = H256::repeat_byte(0x52);
        let request = request_beacon_block_by_root(&mut server, PeerId::random(), root)
            .await
            .expect("the swarm takes the request");
        assert!(
            by_root_answer_is_current(&server, root, request),
            "the answer to the exported request would be dropped"
        );
        assert!(matches!(
            server.outbound_requests.get(&request),
            Some(PendingRequestKind::Root(r)) if *r == root
        ));
    }

    /// A fetch's attempts, the peers it charged, and the request it waits on.
    fn root_fetch(server: &P2PServer, root: H256) -> (u32, usize, Option<ReqRespRequestId>) {
        let pending = &server.pending_root_requests[&root];
        (
            pending.attempts,
            pending.failed_peers.len(),
            pending.in_flight,
        )
    }

    /// A by-root request that waited for a place longer than its response
    /// timeout comes back as the timeout it would have had on the wire, and
    /// the fetch settles it the same way: the peer is charged, the retry asks
    /// another, and once no attempt is left the root's entry is freed, so a
    /// request that never went out cannot hold the root for good.
    #[tokio::test]
    async fn a_by_root_request_that_waited_too_long_is_retried_then_freed() {
        let (stalled, other) = (PeerId::random(), PeerId::random());
        let mut server = beacon_server_with(&[(stalled, None), (other, None)]).await;
        let context = elsewhere().await;
        let ctx = context.context();
        let live = crate::swarm_adapter::LiveConnections::default();
        let root = H256::repeat_byte(0x55);
        let waited = request_beacon_block_by_root(&mut server, stalled, root)
            .await
            .expect("the swarm takes the request");
        assert_eq!(root_fetch(&server, root), (1, 0, Some(waited)));

        let expired = crate::swarm_adapter::waited_too_long(stalled, waited, None, &live);
        handle_outbound_end(&mut server, expired, &ctx).await;
        assert_eq!(root_fetch(&server, root), (2, 1, Some(waited)));
        assert!(
            server.pending_root_requests[&root]
                .failed_peers
                .contains(&stalled)
        );

        // The retry the failure scheduled, once its backoff is over.
        retry_block_fetch(&mut server, root, waited).await;
        let retried = root_fetch(&server, root).2.expect("the retry is out");
        assert_ne!(retried, waited);
        assert_eq!(retried.protocol, ReqRespProtocol::BeaconBlocksByRoot);

        server
            .pending_root_requests
            .get_mut(&root)
            .expect("pending")
            .attempts = MAX_FETCH_RETRIES;
        let expired = crate::swarm_adapter::waited_too_long(other, retried, None, &live);
        handle_outbound_end(&mut server, expired, &ctx).await;
        assert!(!server.pending_root_requests.contains_key(&root));
        assert!(!server.outbound_requests.contains_key(&retried));
    }

    /// A late failure of a by-root request its fetch no longer waits on, one
    /// a second call of the exported `request_beacon_block_by_root`
    /// superseded, spends none of the fetch's attempts, charges no peer and
    /// leaves the later request the one the fetch waits on, even when the
    /// fetch has no attempt left. A failure of the request it does wait on is
    /// retired as before.
    #[tokio::test]
    async fn a_superseded_by_root_requests_failure_spends_and_cancels_nothing() {
        let mut server = beacon_server_with(&[]).await;
        let root = H256::repeat_byte(0x53);
        let peer = PeerId::random();
        let superseded = request_beacon_block_by_root(&mut server, peer, root)
            .await
            .expect("the swarm takes the request");
        let current = request_beacon_block_by_root(&mut server, peer, root)
            .await
            .expect("the swarm takes the request");
        assert_ne!(superseded, current);
        assert_eq!(root_fetch(&server, root), (1, 0, Some(current)));

        assert_eq!(
            retire_failed_root_request(&mut server, root, superseded, peer),
            None,
            "a retry was scheduled for a superseded request"
        );
        assert_eq!(root_fetch(&server, root), (1, 0, Some(current)));

        server
            .pending_root_requests
            .get_mut(&root)
            .expect("pending")
            .attempts = MAX_FETCH_RETRIES;
        assert_eq!(
            retire_failed_root_request(&mut server, root, superseded, peer),
            None
        );
        assert!(
            by_root_answer_is_current(&server, root, current),
            "the fetch was given up while its later request was still out"
        );

        server
            .pending_root_requests
            .get_mut(&root)
            .expect("pending")
            .attempts = 1;
        assert!(retire_failed_root_request(&mut server, root, current, peer).is_some());
        assert_eq!(root_fetch(&server, root), (2, 1, Some(current)));
    }

    /// A retry scheduled after a request the fetch no longer waits on does
    /// nothing: it neither puts another request on the wire over the later
    /// one nor gives the fetch up. One scheduled after the request it still
    /// waits on goes ahead; with no peer connected to ask, that gives the
    /// fetch up, which is what shows it went ahead.
    #[tokio::test]
    async fn a_retry_scheduled_after_a_superseded_by_root_request_does_nothing() {
        let mut server = beacon_server_with(&[]).await;
        let root = H256::repeat_byte(0x54);
        let peer = PeerId::random();
        let superseded = request_beacon_block_by_root(&mut server, peer, root)
            .await
            .expect("the swarm takes the request");
        let current = request_beacon_block_by_root(&mut server, peer, root)
            .await
            .expect("the swarm takes the request");

        retry_block_fetch(&mut server, root, superseded).await;
        assert!(
            by_root_answer_is_current(&server, root, current),
            "a retry for a superseded request disturbed the fetch"
        );
        assert_eq!(root_fetch(&server, root), (1, 0, Some(current)));

        retry_block_fetch(&mut server, root, current).await;
        assert!(!server.pending_root_requests.contains_key(&root));
    }
}
