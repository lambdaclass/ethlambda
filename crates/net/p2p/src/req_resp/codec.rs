use std::io;
use std::sync::Arc;

use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libssz::{SszDecode, SszEncode};
use tracing::trace;

use super::{
    encoding::{decode_payload, invalid, write_payload},
    messages::{ErrorMessage, Request, Response, ResponseCode, ResponsePayload},
};

use crate::beacon::messages::{
    BeaconBlocksByRangeRequest, DataColumnsByRangeRequest, DataColumnsByRootIdentifiers,
    ExecutionPayloadEnvelopeRoots, ExecutionPayloadEnvelopesByRangeRequest, Goodbye, Ping,
};
use crate::beacon::{BeaconContext, encoding as beacon_encoding, protocols};
use crate::lean::messages::{BlocksByRootRequest, RequestedBlockRoots};
use crate::lean::{encoding as lean_encoding, protocols as lean_protocols};
use crate::metrics;

/// Protocols whose response payload has one shape forever write no context
/// bytes, which is every protocol here except the two beacon block ones, the
/// two beacon data column sidecar ones and the two gloas envelope ones.
const NO_CONTEXT: &[u8] = &[];

/// Short label extracted from a libp2p protocol id, used as the `protocol`
/// label on req/resp size metrics.
fn protocol_label(protocol: &str) -> &'static str {
    lean_protocols::label(protocol)
        .or_else(|| protocols::label(protocol))
        .unwrap_or("unknown")
}

/// Write one success chunk: the code byte, the context bytes, then the
/// compressed payload.
///
/// `response_chunk ::= <result> | <context-bytes> | <encoding-dependent-header>
/// | <encoded-payload>`, and this writes it in that order. `context` is empty
/// on every lean protocol and on the beacon protocols whose payload shape does
/// not depend on the fork; it is the four-byte `ForkDigest` on the two block
/// protocols and the two data column sidecar protocols. Passing an empty slice
/// emits nothing, which is exactly what "`<context-bytes>` is empty by
/// default" means.
///
/// The single-chunk response payloads differ only in how their body is encoded,
/// so they all end here. The block and data column sidecar payloads write a
/// chunk per item, which is why this is a helper rather than the tail of
/// `write_response`.
pub(crate) async fn write_success_chunk<T>(
    io: &mut T,
    label: &'static str,
    context: &[u8],
    encoded: Vec<u8>,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    io.write_all(&[ResponseCode::SUCCESS.into()]).await?;
    if !context.is_empty() {
        io.write_all(context).await?;
    }
    let compressed_size = write_payload(io, &encoded).await?;
    metrics::observe_reqresp_response_chunk_size(label, encoded.len(), compressed_size);
    Ok(())
}

/// Write one error chunk: the result code, then the SSZ `ErrorMessage`, with
/// no `<context-bytes>` (the spec carries them on success chunks only).
///
/// A whole error response is one such chunk. It may also end a multi-chunk
/// answer after its success chunks, as the responder's "terminal error"
/// (phase0 `p2p-interface.md`, "Responding side"): what a streamed answer
/// that fails partway sends, so the peer is told the answer stopped short
/// rather than seeing a stream that looks complete.
pub(crate) async fn write_error_chunk<T>(
    io: &mut T,
    label: &'static str,
    code: ResponseCode,
    message: &ErrorMessage,
) -> io::Result<()>
where
    T: AsyncWrite + Unpin + Send,
{
    io.write_all(&[code.into()]).await?;
    // Error messages are SSZ-encoded as List[byte, 256]
    let encoded = message.to_ssz();
    let compressed_size = write_payload(io, &encoded).await?;
    metrics::observe_reqresp_response_chunk_size(label, encoded.len(), compressed_size);
    Ok(())
}

/// The request/response codec, for whichever chain the node is on.
///
/// One codec for both, mirroring the single [`Request`] and the single
/// dispatch above it. It is stateless for lean and for most of beacon's
/// protocols; the two block protocols and the two data column sidecar
/// protocols are the exception, because a chunk's `<context-bytes>` are a
/// function of the chunk's own slot, the fork schedule and the chain, none of
/// which the payload alone supplies.
///
/// Deliberately not `Default`. `request_response::Behaviour::new` would
/// construct one through that impl, and a beacon node whose codec came out
/// contextless would negotiate the block protocols and then fail every chunk;
/// [`crate::build_swarm`] uses `with_codec` and [`Codec::lean`] or
/// [`Codec::beacon`] instead, so
/// the context is decided in the same match that decides the protocol set.
#[derive(Debug, Clone)]
pub struct Codec {
    /// `None` on a lean node, which registers none of the protocols that read
    /// it.
    beacon: Option<Arc<BeaconContext>>,
}

impl Codec {
    /// The codec for a lean node: no beacon protocol is registered, so there is
    /// no context to carry.
    pub fn lean() -> Self {
        Self { beacon: None }
    }

    /// The codec for a beacon node, holding what the block protocols need.
    pub fn beacon(context: BeaconContext) -> Self {
        Self {
            beacon: Some(Arc::new(context)),
        }
    }

    /// The beacon context, or the error a block or sidecar chunk cannot be
    /// framed without.
    ///
    /// Unreachable in a correctly built node: the block and data column
    /// sidecar protocols are only registered on the beacon arm of
    /// [`crate::build_swarm`], which is the same arm that supplies the
    /// context. Surfaced as an error rather than an `expect` because it is
    /// reachable from a peer's stream, and a codec panic takes the whole swarm
    /// down.
    fn beacon_context(&self, protocol: &str) -> io::Result<&BeaconContext> {
        self.beacon.as_deref().ok_or_else(|| {
            invalid(format!(
                "{protocol} needs a beacon fork context, which this node has none of"
            ))
        })
    }
}

impl libp2p::request_response::Codec for Codec {
    type Protocol = libp2p::StreamProtocol;
    type Request = Request;
    type Response = Response;

    async fn read_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        // MetaData's request body is empty on the wire by spec: no varint, no
        // snappy frame, nothing to read at all. Every other protocol's body is
        // a real SSZ field (possibly itself zero bytes, like an empty
        // BlocksByRoot root list), which the spec still frames the normal way,
        // so only this arm returns before `decode_payload` runs. Resolved to
        // the `'static` constant so the variant can hold it.
        let metadata_protocol = match protocol.as_ref() {
            protocols::METADATA_V1 => Some(protocols::METADATA_V1),
            protocols::METADATA_V2 => Some(protocols::METADATA_V2),
            protocols::METADATA_V3 => Some(protocols::METADATA_V3),
            _ => None,
        };
        if let Some(metadata_protocol) = metadata_protocol {
            metrics::observe_reqresp_request_size(protocol_label(protocol.as_ref()), 0, 0);
            return Ok(Request::MetaData(metadata_protocol));
        }

        let decoded = decode_payload(io).await?;
        let payload = decoded.uncompressed;
        let label = protocol_label(protocol.as_ref());
        metrics::observe_reqresp_request_size(label, payload.len(), decoded.compressed_size);

        // Each chain answers for its own protocol ids and `None` for anything
        // else, so neither module needs to know the other exists.
        if let Some(request) = lean_encoding::decode_request(protocol.as_ref(), &payload) {
            return request;
        }
        match protocol.as_ref() {
            protocols::STATUS_V1 | protocols::STATUS_V2 => Ok(Request::Status(
                beacon_encoding::decode_status(protocol.as_ref(), &payload)?,
            )),
            protocols::PING_V1 => Ok(Request::Ping(
                Ping::from_ssz_bytes(&payload).map_err(|err| invalid(format!("{err:?}")))?,
            )),
            // METADATA_V1/V2/V3 are handled above, before any bytes are read.
            protocols::GOODBYE_V1 => Ok(Request::Goodbye(
                Goodbye::from_ssz_bytes(&payload).map_err(|err| invalid(format!("{err:?}")))?,
            )),
            // Twenty-four bytes here against lean's sixteen, the third of them
            // the deprecated `step`. It is carried up rather than checked here:
            // a peer that sets it wrong is answered with INVALID_REQUEST by the
            // handler, which refusing at decode could not do.
            protocols::BLOCKS_BY_RANGE_V2 => {
                let wire = BeaconBlocksByRangeRequest::from_ssz_bytes(&payload)
                    .map_err(|err| invalid(format!("{err:?}")))?;
                Ok(Request::BlocksByRange(wire.into()))
            }
            // The bare list, with no container around it: this body is an SSZ
            // *field* where lean's is an SSZ container holding the same list.
            protocols::BLOCKS_BY_ROOT_V2 => Ok(Request::BlocksByRoot(BlocksByRootRequest {
                roots: RequestedBlockRoots::from_ssz_bytes(&payload)
                    .map_err(|err| invalid(format!("{err:?}")))?,
            })),
            // The bare list again, this time of identifiers rather than
            // roots; unwrapped into a plain `Vec` because nothing above the
            // codec needs the SSZ bound once decode has already enforced it.
            protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1 => {
                let identifiers = DataColumnsByRootIdentifiers::from_ssz_bytes(&payload)
                    .map_err(|err| invalid(format!("{err:?}")))?;
                Ok(Request::DataColumnsByRoot(identifiers.into_inner()))
            }
            protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1 => Ok(Request::DataColumnsByRange(
                DataColumnsByRangeRequest::from_ssz_bytes(&payload)
                    .map_err(|err| invalid(format!("{err:?}")))?,
            )),
            protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1 => {
                Ok(Request::ExecutionPayloadEnvelopesByRange(
                    ExecutionPayloadEnvelopesByRangeRequest::from_ssz_bytes(&payload)
                        .map_err(|err| invalid(format!("{err:?}")))?,
                ))
            }
            protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1 => {
                let roots = ExecutionPayloadEnvelopeRoots::from_ssz_bytes(&payload)
                    .map_err(|err| invalid(format!("{err:?}")))?;
                Ok(Request::ExecutionPayloadEnvelopesByRoot(roots.into_inner()))
            }
            _ => Err(invalid(format!("unknown protocol: {}", protocol.as_ref()))),
        }
    }

    async fn read_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
    ) -> io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        let label = protocol_label(protocol.as_ref());
        match protocol.as_ref() {
            lean_protocols::STATUS_V1 => {
                decode_single_chunk(io, protocol.as_ref(), label, |_, payload| {
                    lean_encoding::decode_status_response(payload)
                })
                .await
            }
            lean_protocols::BLOCKS_BY_ROOT_V1 | lean_protocols::BLOCKS_BY_RANGE_V1 => {
                lean_encoding::decode_blocks_response(io, label).await
            }
            protocols::STATUS_V1 | protocols::STATUS_V2 => {
                decode_single_chunk(io, protocol.as_ref(), label, |protocol, payload| {
                    beacon_encoding::decode_status(protocol, payload).map(ResponsePayload::Status)
                })
                .await
            }
            protocols::PING_V1 => {
                decode_single_chunk(io, protocol.as_ref(), label, |_, payload| {
                    Ping::from_ssz_bytes(payload)
                        .map(ResponsePayload::Pong)
                        .map_err(|err| invalid(format!("{err:?}")))
                })
                .await
            }
            protocols::METADATA_V1 | protocols::METADATA_V2 | protocols::METADATA_V3 => {
                decode_single_chunk(io, protocol.as_ref(), label, |protocol, payload| {
                    beacon_encoding::decode_metadata(protocol, payload)
                        .map(ResponsePayload::MetaData)
                })
                .await
            }
            protocols::BLOCKS_BY_RANGE_V2 | protocols::BLOCKS_BY_ROOT_V2 => {
                let context = self.beacon_context(protocol.as_ref())?;
                let blocks = beacon_encoding::decode_blocks_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                )
                .await?;
                Ok(Response::success(ResponsePayload::Blocks(blocks)))
            }
            protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1
            | protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1 => {
                let context = self.beacon_context(protocol.as_ref())?;
                let sidecars = beacon_encoding::decode_data_column_sidecars_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                )
                .await?;
                Ok(Response::success(ResponsePayload::DataColumnSidecars(
                    sidecars,
                )))
            }
            protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1
            | protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1 => {
                let context = self.beacon_context(protocol.as_ref())?;
                let envelopes = beacon_encoding::decode_execution_payload_envelopes_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                )
                .await?;
                Ok(Response::success(
                    ResponsePayload::ExecutionPayloadEnvelopes(envelopes),
                ))
            }
            _ => Err(invalid(format!("unknown protocol: {}", protocol.as_ref()))),
        }
    }

    async fn write_request<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        req: Self::Request,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        trace!(?req, "Writing request");

        // MetaData has no request body at all by spec, unlike, say, an empty
        // BlocksByRoot root list, which is still a real, if zero-length, SSZ
        // field the spec frames the normal way. `write_payload` always writes
        // a varint length and a snappy stream header even for an empty slice,
        // so encoding this to `Vec::new()` and falling into the shared
        // `write_payload` call below would put eleven bytes on the wire where
        // the spec puts none. Returning here keeps this the only variant that
        // skips it.
        if let Request::MetaData(_) = &req {
            let label = protocol_label(protocol.as_ref());
            metrics::observe_reqresp_request_size(label, 0, 0);
            return Ok(());
        }

        // One arm per variant, each delegating to its own chain's module: this
        // is the whole of what the codec knows about either encoding. The two
        // block requests are the exception, because one variant is carried by
        // both wires and only the negotiated protocol says which framing to
        // write.
        let encoded = match &req {
            Request::LeanStatus(status) => lean_encoding::encode_status(status),
            Request::BlocksByRoot(request) => match protocol.as_ref() {
                lean_protocols::BLOCKS_BY_ROOT_V1 => lean_encoding::encode_blocks_by_root(request),
                // The bare list: beacon's body is an SSZ field, so the
                // container lean wraps it in comes back off here.
                protocols::BLOCKS_BY_ROOT_V2 => request.roots.to_ssz(),
                other => return Err(invalid(format!("not a blocks_by_root protocol: {other}"))),
            },
            Request::BlocksByRange(request) => match protocol.as_ref() {
                lean_protocols::BLOCKS_BY_RANGE_V1 => {
                    lean_encoding::encode_blocks_by_range(request)
                }
                protocols::BLOCKS_BY_RANGE_V2 => BeaconBlocksByRangeRequest::from(request).to_ssz(),
                other => return Err(invalid(format!("not a blocks_by_range protocol: {other}"))),
            },
            Request::Status(status) => beacon_encoding::encode_status(protocol.as_ref(), status)?,
            // Versionless bodies, so there is nothing for the beacon module to
            // decide and they encode straight from the container.
            Request::Ping(ping) => ping.to_ssz(),
            // Handled and returned from above, before this match is reached.
            Request::MetaData(_) => unreachable!("Request::MetaData returns earlier in this fn"),
            Request::Goodbye(goodbye) => goodbye.to_ssz(),
            // The bound is re-applied here rather than trusted from wherever
            // the `Vec` was built: it is only enforced on the way in by
            // `read_request`'s `DataColumnsByRootIdentifiers::from_ssz_bytes`,
            // and nothing stops a caller building an oversized `Vec` directly.
            Request::DataColumnsByRoot(identifiers) => {
                DataColumnsByRootIdentifiers::try_from(identifiers.clone())
                    .map_err(|err| invalid(format!("{err:?}")))?
                    .to_ssz()
            }
            Request::DataColumnsByRange(request) => request.to_ssz(),
            Request::ExecutionPayloadEnvelopesByRange(request) => request.to_ssz(),
            Request::ExecutionPayloadEnvelopesByRoot(roots) => {
                ExecutionPayloadEnvelopeRoots::try_from(roots.clone())
                    .map_err(|err| invalid(format!("{err:?}")))?
                    .to_ssz()
            }
        };

        let compressed_size = write_payload(io, &encoded).await?;
        let label = protocol_label(protocol.as_ref());
        metrics::observe_reqresp_request_size(label, encoded.len(), compressed_size);
        Ok(())
    }

    async fn write_response<T>(
        &mut self,
        protocol: &Self::Protocol,
        io: &mut T,
        resp: Self::Response,
    ) -> io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        let label = protocol_label(protocol.as_ref());
        match resp {
            // By `&mut`: this node's envelope and stored column answers are
            // consumed as they are written. Every other payload is only read.
            Response::Success { mut payload } => match &mut payload {
                ResponsePayload::LeanStatus(status) => {
                    write_success_chunk(io, label, NO_CONTEXT, lean_encoding::encode_status(status))
                        .await
                }
                // One payload, two framings, picked by the negotiated
                // protocol the same way the two block requests are.
                ResponsePayload::Blocks(blocks) => match protocol.as_ref() {
                    lean_protocols::BLOCKS_BY_ROOT_V1 | lean_protocols::BLOCKS_BY_RANGE_V1 => {
                        lean_encoding::write_blocks_response(io, label, blocks).await
                    }
                    protocols::BLOCKS_BY_RANGE_V2 | protocols::BLOCKS_BY_ROOT_V2 => {
                        let context = self.beacon_context(protocol.as_ref())?;
                        beacon_encoding::write_blocks_response(
                            io,
                            label,
                            &context.config,
                            context.genesis_validators_root,
                            blocks,
                        )
                        .await
                    }
                    other => Err(invalid(format!("not a block protocol: {other}"))),
                },
                ResponsePayload::Status(status) => {
                    let encoded = beacon_encoding::encode_status(protocol.as_ref(), status)?;
                    write_success_chunk(io, label, NO_CONTEXT, encoded).await
                }
                ResponsePayload::Pong(ping) => {
                    write_success_chunk(io, label, NO_CONTEXT, ping.to_ssz()).await
                }
                ResponsePayload::MetaData(metadata) => {
                    let encoded = beacon_encoding::encode_metadata(protocol.as_ref(), metadata)?;
                    write_success_chunk(io, label, NO_CONTEXT, encoded).await
                }
                ResponsePayload::DataColumnSidecars(sidecars) => {
                    let context = self.beacon_context(protocol.as_ref())?;
                    beacon_encoding::write_data_column_sidecars_response(
                        io,
                        label,
                        &context.config,
                        context.genesis_validators_root,
                        sidecars,
                    )
                    .await
                }
                ResponsePayload::StoredDataColumnSidecars(answer) => {
                    let context = self.beacon_context(protocol.as_ref())?;
                    beacon_encoding::write_stored_data_column_sidecars_response(
                        io,
                        label,
                        &context.config,
                        context.genesis_validators_root,
                        answer,
                    )
                    .await
                }
                ResponsePayload::ExecutionPayloadEnvelopes(envelopes) => {
                    let context = self.beacon_context(protocol.as_ref())?;
                    beacon_encoding::write_execution_payload_envelopes_response(
                        io,
                        label,
                        &context.config,
                        context.genesis_validators_root,
                        envelopes,
                    )
                    .await
                }
                ResponsePayload::ExecutionPayloadEnvelopesByRange(answer) => {
                    let context = self.beacon_context(protocol.as_ref())?;
                    beacon_encoding::write_stored_envelopes_response(
                        io,
                        label,
                        &context.config,
                        context.genesis_validators_root,
                        answer,
                    )
                    .await
                }
                ResponsePayload::ExecutionPayloadEnvelopesByRoot(answer) => {
                    let context = self.beacon_context(protocol.as_ref())?;
                    beacon_encoding::write_stored_envelopes_response(
                        io,
                        label,
                        &context.config,
                        context.genesis_validators_root,
                        answer,
                    )
                    .await
                }
            },
            Response::Error { code, message } => write_error_chunk(io, label, code, &message).await,
        }
    }
}

/// Read a single-chunk response: one result-code byte, then one payload.
///
/// Lean's `Status` and every beacon protocol but the two block ones answer with
/// exactly one chunk, so there is no EOF loop here; the multi-chunk shape is
/// [`crate::lean::encoding::decode_blocks_response`] and its beacon
/// counterpart, both of which run the shared
/// [`crate::req_resp::encoding::read_chunked_response`] loop. `decode` turns the
/// body into a payload, and is handed the negotiated protocol id because the
/// beacon containers pick their version off it.
async fn decode_single_chunk<T, F>(
    io: &mut T,
    protocol: &str,
    protocol_label: &str,
    decode: F,
) -> io::Result<Response>
where
    T: AsyncRead + Unpin + Send,
    F: FnOnce(&str, &[u8]) -> io::Result<ResponsePayload>,
{
    let mut result_byte = 0_u8;
    io.read_exact(std::slice::from_mut(&mut result_byte))
        .await?;
    let code = ResponseCode::from(result_byte);

    let decoded = decode_payload(io).await?;
    let payload = decoded.uncompressed;
    metrics::observe_reqresp_response_chunk_size(
        protocol_label,
        payload.len(),
        decoded.compressed_size,
    );

    if code != ResponseCode::SUCCESS {
        let message = ErrorMessage::from_ssz_bytes(&payload)
            .map_err(|err| invalid(format!("Invalid error message: {err:?}")))?;
        let error_str = String::from_utf8_lossy(&message).into_owned();
        trace!(?code, %error_str, "Received error response");
        return Ok(Response::error(code, message));
    }

    Ok(Response::success(decode(protocol, &payload)?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::messages::{
        AttnetsBits, BeaconMetaData, BeaconStatus, DataColumnsByRangeRequest, Goodbye, MetaDataV3,
        Ping, StatusV1, SyncnetsBits,
    };
    use crate::beacon::protocols;
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::containers::fulu::{
        self, ColumnIndices, DataColumnsByRootIdentifier,
    };
    use ethlambda_types::beacon::containers::shared;
    use ethlambda_types::beacon::containers::{DataColumnSidecar, gloas};
    use ethlambda_types::beacon::fork_choice::PayloadStatus;
    use ethlambda_types::beacon::fork_digest::compute_fork_digest;
    use ethlambda_types::beacon::preset;
    use ethlambda_types::beacon::primitives::Root;
    use futures::io::Cursor;
    use libp2p::StreamProtocol;
    use libp2p::request_response::Codec as _;

    /// Ethereum mainnet's `genesis_validators_root`.
    fn mainnet_gvr() -> Root {
        Root::from_slice(
            &hex::decode("4b363db94e286120d76eb905340fdd4e54bfe9f06bf33ff6cf5ad27f511bfe95")
                .expect("valid hex"),
        )
    }

    /// A codec built the way `build_swarm`'s beacon arm builds one.
    fn codec() -> Codec {
        Codec::beacon(BeaconContext {
            config: Config::mainnet(),
            genesis_validators_root: mainnet_gvr(),
        })
    }

    fn status() -> BeaconStatus {
        BeaconStatus::V1(StatusV1 {
            fork_digest: [0x8c, 0x9f, 0x62, 0xfe],
            finalized_root: Root::ZERO,
            finalized_epoch: 0,
            head_root: Root::ZERO,
            head_slot: 0,
        })
    }

    /// Write a request, then read it back off the same buffer.
    async fn request_round_trip(protocol: &'static str, request: Request) -> Request {
        let stream_protocol = StreamProtocol::new(protocol);
        let mut buffer = Cursor::new(Vec::new());
        codec()
            .write_request(&stream_protocol, &mut buffer, request)
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        codec()
            .read_request(&stream_protocol, &mut buffer)
            .await
            .expect("reads")
    }

    /// Write a response, then read it back off the same buffer.
    async fn response_round_trip(protocol: &'static str, response: Response) -> Response {
        let stream_protocol = StreamProtocol::new(protocol);
        let mut buffer = Cursor::new(Vec::new());
        codec()
            .write_response(&stream_protocol, &mut buffer, response)
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        codec()
            .read_response(&stream_protocol, &mut buffer)
            .await
            .expect("reads")
    }

    #[tokio::test]
    async fn a_status_v1_request_round_trips_through_the_snappy_framing() {
        let decoded = request_round_trip(protocols::STATUS_V1, Request::Status(status())).await;
        assert!(matches!(decoded, Request::Status(BeaconStatus::V1(_))));
    }

    #[tokio::test]
    async fn the_protocol_version_selects_the_status_shape() {
        // A v1 payload on a v2 stream would be eight bytes short, so the
        // version has to come from the negotiated protocol rather than from
        // whichever variant the caller happened to build.
        let stream_protocol = StreamProtocol::new(protocols::STATUS_V2);
        let mut buffer = Cursor::new(Vec::new());
        let result = codec()
            .write_request(&stream_protocol, &mut buffer, Request::Status(status()))
            .await;
        assert!(
            result.is_err(),
            "writing a v1 Status on a v2 stream must be refused, not truncated"
        );
    }

    #[tokio::test]
    async fn a_ping_round_trips() {
        let decoded =
            request_round_trip(protocols::PING_V1, Request::Ping(Ping { seq_number: 5 })).await;
        assert!(matches!(decoded, Request::Ping(Ping { seq_number: 5 })));

        let decoded = response_round_trip(
            protocols::PING_V1,
            Response::success(ResponsePayload::Pong(Ping { seq_number: 5 })),
        )
        .await;
        assert!(matches!(
            decoded,
            Response::Success {
                payload: ResponsePayload::Pong(Ping { seq_number: 5 })
            }
        ));
    }

    #[tokio::test]
    async fn a_metadata_request_carries_no_payload() {
        // The spec's MetaData request is empty: `write_request` returns before
        // writing anything, and `read_request` returns before reading
        // anything, so the two agree on an empty stream without either side
        // touching `write_payload`/`decode_payload`. This round-trip alone
        // would pass even with the old, wrong framing (a varint zero plus a
        // bare snappy header), since both ends of one process agree with
        // themselves either way; see `a_metadata_request_writes_zero_bytes_on_the_wire`
        // below for the assertion that actually pins the wire bytes.
        let decoded = request_round_trip(
            protocols::METADATA_V3,
            Request::MetaData(protocols::METADATA_V3),
        )
        .await;
        assert!(matches!(decoded, Request::MetaData(protocols::METADATA_V3)));
    }

    #[tokio::test]
    async fn a_metadata_request_writes_zero_bytes_on_the_wire() {
        // What the round-trip test above cannot catch: a peer sending the
        // spec's empty body would see exactly zero bytes, not the eleven a
        // varint-zero-plus-snappy-header framing used to put on the wire.
        let stream_protocol = StreamProtocol::new(protocols::METADATA_V3);
        let mut buffer = Cursor::new(Vec::new());
        codec()
            .write_request(
                &stream_protocol,
                &mut buffer,
                Request::MetaData(protocols::METADATA_V3),
            )
            .await
            .expect("writes");
        assert!(
            buffer.into_inner().is_empty(),
            "a MetaData request must write zero bytes, not a varint+snappy header"
        );
    }

    #[tokio::test]
    async fn read_request_does_not_block_on_a_truly_empty_metadata_stream() {
        // The regression this whole fix is about: a peer that actually sends
        // the spec's zero bytes must decode cleanly rather than hang
        // `read_varint` waiting for a length byte that will never arrive.
        // An empty buffer stands in for "the peer wrote nothing and closed",
        // which is exactly what `read_request` must accept without reading
        // past it.
        let stream_protocol = StreamProtocol::new(protocols::METADATA_V3);
        let mut buffer = Cursor::new(Vec::<u8>::new());
        let decoded = codec()
            .read_request(&stream_protocol, &mut buffer)
            .await
            .expect("reads a truly empty MetaData body");
        assert!(matches!(decoded, Request::MetaData(protocols::METADATA_V3)));
    }

    #[tokio::test]
    async fn a_metadata_v3_response_round_trips() {
        let metadata = BeaconMetaData::V3(MetaDataV3 {
            seq_number: 0,
            attnets: AttnetsBits::default(),
            syncnets: SyncnetsBits::default(),
            custody_group_count: 4,
        });
        let decoded = response_round_trip(
            protocols::METADATA_V3,
            Response::success(ResponsePayload::MetaData(metadata)),
        )
        .await;
        let Response::Success {
            payload: ResponsePayload::MetaData(BeaconMetaData::V3(v3)),
        } = decoded
        else {
            panic!("expected a v3 MetaData");
        };
        assert_eq!(v3.custody_group_count, 4);
    }

    #[tokio::test]
    async fn a_goodbye_round_trips() {
        let decoded = request_round_trip(
            protocols::GOODBYE_V1,
            Request::Goodbye(Goodbye { reason: 128 }),
        )
        .await;
        assert!(matches!(decoded, Request::Goodbye(Goodbye { reason: 128 })));
    }

    #[tokio::test]
    async fn a_by_root_column_request_round_trips() {
        let request = Request::DataColumnsByRoot(vec![DataColumnsByRootIdentifier {
            block_root: Root::repeat_byte(1),
            columns: ColumnIndices::try_from(vec![0, 3]).unwrap(),
        }]);
        let decoded = request_round_trip(protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1, request).await;
        match decoded {
            Request::DataColumnsByRoot(identifiers) => {
                assert_eq!(identifiers.len(), 1);
                assert_eq!(identifiers[0].columns.to_vec(), vec![0, 3]);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[tokio::test]
    async fn a_by_range_column_request_round_trips() {
        let request = Request::DataColumnsByRange(DataColumnsByRangeRequest {
            start_slot: 10,
            count: 5,
            columns: ColumnIndices::try_from(vec![1, 2, 3]).unwrap(),
        });
        let decoded =
            request_round_trip(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1, request).await;
        match decoded {
            Request::DataColumnsByRange(wire) => {
                assert_eq!(wire.start_slot, 10);
                assert_eq!(wire.count, 5);
                assert_eq!(wire.columns.to_vec(), vec![1, 2, 3]);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    /// A minimal sidecar naming `slot` and `index`; every other field is its
    /// type's default, since neither test below reads past what
    /// `write_data_column_sidecars_response` and
    /// `decode_data_column_sidecars_response` themselves touch: the slot
    /// (for the per-item context digest) and the index (to tell sidecars
    /// apart).
    fn data_column_sidecar(slot: u64, index: u64) -> fulu::DataColumnSidecar {
        fulu::DataColumnSidecar {
            index,
            column: Default::default(),
            kzg_commitments: Default::default(),
            kzg_proofs: Default::default(),
            signed_block_header: shared::SignedBeaconBlockHeader {
                message: shared::BeaconBlockHeader {
                    slot,
                    ..Default::default()
                },
                signature: Default::default(),
            },
            kzg_commitments_inclusion_proof: vec![
                Root::ZERO;
                preset::KZG_COMMITMENTS_INCLUSION_PROOF_DEPTH
            ]
            .try_into()
            .expect("exactly the required depth"),
        }
    }

    /// A config scheduling gloas shortly after mainnet's fulu, so fulu and gloas
    /// sidecars get different digests.
    fn gloas_config() -> Config {
        let base = Config::mainnet();
        Config {
            gloas_fork_epoch: base.fulu_fork_epoch + 64,
            ..base
        }
    }

    fn codec_for(config: Config) -> Codec {
        Codec::beacon(BeaconContext {
            config,
            genesis_validators_root: mainnet_gvr(),
        })
    }

    fn fulu_slot() -> u64 {
        Config::mainnet().fulu_fork_epoch * preset::slots_per_epoch() + 1
    }

    fn gloas_slot() -> u64 {
        gloas_config().gloas_fork_epoch * preset::slots_per_epoch() + 1
    }

    fn gloas_data_column_sidecar(slot: u64, index: u64) -> gloas::DataColumnSidecar {
        gloas::DataColumnSidecar {
            index,
            slot,
            ..Default::default()
        }
    }

    /// Exercises `write_data_column_sidecars_response` into
    /// `decode_data_column_sidecars_response` directly, unlike
    /// [`a_by_range_column_request_round_trips`] and
    /// [`a_by_root_column_request_round_trips`] above, which only round-trip
    /// the thin SSZ-derive request wrappers and never touch this pair.
    ///
    /// The two sidecars straddle the fulu and gloas boundary on purpose, so
    /// their digests actually differ and so do their shapes: each chunk's
    /// `<context-bytes>` is derived from *that sidecar's own* slot
    /// (`write_data_column_sidecars_response`'s doc explains why: a backfill
    /// answer labels each chunk with its own fork), and the context is what
    /// selects the decoder. An implementation that computed one digest for the
    /// whole response would fail this batch.
    #[tokio::test]
    async fn a_data_column_sidecars_response_round_trips_with_a_per_item_context() {
        let sidecar_a = DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), 0));
        let sidecar_b = DataColumnSidecar::Gloas(gloas_data_column_sidecar(gloas_slot(), 7));
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        codec_for(gloas_config())
            .write_response(
                &stream_protocol,
                &mut buffer,
                Response::success(ResponsePayload::DataColumnSidecars(vec![
                    sidecar_a.clone(),
                    sidecar_b.clone(),
                ])),
            )
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        let decoded = codec_for(gloas_config())
            .read_response(&stream_protocol, &mut buffer)
            .await
            .expect("reads");

        match decoded {
            Response::Success {
                payload: ResponsePayload::DataColumnSidecars(sidecars),
            } => {
                assert_eq!(sidecars, vec![sidecar_a, sidecar_b]);
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    /// This node's own stored answer writes the same chunks the in-hand one
    /// does: each row's bytes as stored, under the context bytes of that
    /// row's own slot, so an answer straddling the fulu and gloas boundary
    /// decodes back to the sidecars that were stored, each as its own fork.
    /// A column nobody stored (4, here) is simply absent.
    #[tokio::test]
    async fn a_stored_column_answer_round_trips_with_a_per_item_context() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Store, Table};
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::H256;
        use std::sync::Arc;

        let config = gloas_config();
        let backend: Arc<dyn StorageBackend> = Arc::new(InMemoryBackend::new());
        let gloas_root = H256::repeat_byte(0x91);
        // The gloas block is the head, on its FULL node: a gloas block's
        // columns are served only while its payload is canonical.
        let store = Store::init_beacon(
            Arc::clone(&backend),
            0,
            config.clone(),
            gloas_root,
            Checkpoint::default(),
            0,
        );
        store.set_head_payload_status(gloas_root, PayloadStatus::Full);
        let fulu = DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), 3));
        let fulu_root = fulu.block_root();
        let mut gloas_sidecar = gloas_data_column_sidecar(gloas_slot(), 3);
        gloas_sidecar.beacon_block_root = gloas_root;
        let gloas = DataColumnSidecar::Gloas(gloas_sidecar);
        store.put_data_columns(&[&fulu, &gloas]).expect("stored");
        // Both slots canonical (the `BlockRoots` row `update_checkpoints`
        // writes: the slot big-endian, the root's SSZ), so the range answer
        // serves them.
        let mut batch = backend.begin_write().expect("write batch");
        let canonical = vec![
            (fulu_slot().to_be_bytes().to_vec(), fulu_root.to_ssz()),
            (gloas_slot().to_be_bytes().to_vec(), gloas_root.to_ssz()),
        ];
        batch
            .put_batch(Table::BlockRoots, canonical)
            .expect("indexed");
        batch.commit().expect("committed");

        let range = store
            .canonical_data_column_sidecars(fulu_slot(), gloas_slot() + 1, &[3, 4], usize::MAX)
            .expect("plan");
        let decoded = round_trip_stored(config.clone(), range).await;
        assert_eq!(decoded, vec![fulu.clone(), gloas.clone()]);
    }

    /// A by-root answer names blocks, not slots: each root's slot comes from
    /// its stored block row, and each chunk's context bytes from that slot,
    /// so a fulu and a gloas block asked for in one request come back each as
    /// its own fork, in the order asked, a column nobody stored left out, and
    /// a root with no block skipped whole.
    #[tokio::test]
    async fn a_stored_by_root_answer_round_trips_with_a_per_item_context() {
        use ethlambda_storage::Store;
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_types::beacon::containers::{SignedBeaconBlock, electra};
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::H256;
        use std::sync::Arc;

        let config = gloas_config();
        let mut store = Store::init_beacon(
            Arc::new(InMemoryBackend::new()),
            0,
            config.clone(),
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        // The served rows are checked against the key they are stored under,
        // so the fulu block's row is keyed by the root its sidecar's header
        // hashes to.
        let fulu_root = DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), 5)).block_root();
        let gloas_root = H256::repeat_byte(0x22);
        let fulu_block = SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot: fulu_slot(),
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        });
        let gloas_block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: gloas_slot(),
                proposer_index: 0,
                parent_root: H256::ZERO,
                state_root: H256::ZERO,
                body: Default::default(),
            },
            signature: Default::default(),
        });
        store
            .insert_pending_block(fulu_root, fulu_block)
            .expect("block row");
        store
            .insert_pending_block(gloas_root, gloas_block)
            .expect("block row");
        let fulu = DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), 5));
        let mut gloas_sidecar = gloas_data_column_sidecar(gloas_slot(), 2);
        gloas_sidecar.beacon_block_root = gloas_root;
        let gloas = DataColumnSidecar::Gloas(gloas_sidecar);
        store
            .put_data_column_sidecar(fulu_slot(), &fulu_root, 5, fulu.to_ssz())
            .expect("stored");
        store
            .put_data_column_sidecar(gloas_slot(), &gloas_root, 2, gloas.to_ssz())
            .expect("stored");

        let named = vec![
            (gloas_root, vec![2, 3]),
            (H256::repeat_byte(0x99), vec![1]),
            (fulu_root, vec![5]),
        ];
        let answer = store
            .data_column_sidecars_of(named, usize::MAX)
            .expect("plan");
        let decoded = round_trip_stored(config, answer).await;
        assert_eq!(decoded, vec![gloas, fulu]);
    }

    /// Writes `answer` as a `DataColumnSidecarsByRange` response and reads it
    /// back as a peer would.
    async fn round_trip_stored(
        config: Config,
        answer: ethlambda_storage::StoredDataColumns,
    ) -> Vec<DataColumnSidecar> {
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);
        let mut buffer = Cursor::new(Vec::new());
        codec_for(config.clone())
            .write_response(
                &stream_protocol,
                &mut buffer,
                Response::success(ResponsePayload::StoredDataColumnSidecars(answer)),
            )
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        match codec_for(config)
            .read_response(&stream_protocol, &mut buffer)
            .await
            .expect("reads")
        {
            Response::Success {
                payload: ResponsePayload::DataColumnSidecars(sidecars),
            } => sidecars,
            other => panic!("decoded as {other:?}"),
        }
    }

    /// One response chunk as it went out: the result code, then the payload
    /// (a sidecar's SSZ for a success chunk, the `ErrorMessage` text for an
    /// error one).
    #[derive(Debug, Clone, PartialEq)]
    enum WrittenChunk {
        Success(Vec<u8>),
        Error(ResponseCode, String),
    }

    /// Every chunk of a written response, read off the raw bytes rather than
    /// through `read_response`, which skips error chunks.
    async fn written_chunks(bytes: Vec<u8>) -> Vec<WrittenChunk> {
        use futures::AsyncReadExt;
        let mut io = Cursor::new(bytes);
        let mut chunks = Vec::new();
        loop {
            let mut code = 0_u8;
            if io
                .read_exact(std::slice::from_mut(&mut code))
                .await
                .is_err()
            {
                return chunks;
            }
            let code = ResponseCode::from(code);
            if code == ResponseCode::SUCCESS {
                let mut context = [0_u8; 4];
                io.read_exact(&mut context).await.expect("context bytes");
                let payload = decode_payload(&mut io).await.expect("payload");
                chunks.push(WrittenChunk::Success(payload.uncompressed));
            } else {
                let payload = decode_payload(&mut io).await.expect("payload");
                let message =
                    ErrorMessage::from_ssz_bytes(&payload.uncompressed).expect("an error message");
                let text = String::from_utf8_lossy(&message).into_owned();
                chunks.push(WrittenChunk::Error(code, text));
            }
        }
    }

    /// The backend's error type, which the storage crate does not name.
    type BackendError = Box<dyn std::error::Error + Send + Sync>;

    /// An in-memory backend whose reads of one data column (any block's)
    /// fail, as a RocksDB read of a damaged blob file would.
    struct FailingColumnReads {
        inner: ethlambda_storage::backend::InMemoryBackend,
        failing_column: u64,
    }

    struct FailingColumnView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        failing_column: u64,
    }

    impl ethlambda_storage::StorageBackend for FailingColumnReads {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, BackendError> {
            Ok(Box::new(FailingColumnView {
                inner: self.inner.begin_read()?,
                failing_column: self.failing_column,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for FailingColumnView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            // A column key ends in its eight-byte big-endian index.
            if table == ethlambda_storage::Table::DataColumns
                && key.ends_with(&self.failing_column.to_be_bytes())
            {
                return Err("the blob file holding this sidecar is unreadable".into());
            }
            self.inner.read(table, key, read_fn)
        }

        fn prefix_iterator(
            &self,
            table: ethlambda_storage::Table,
            prefix: &[u8],
        ) -> Result<
            Box<dyn Iterator<Item = Result<ethlambda_storage::StorageEntry, BackendError>> + '_>,
            BackendError,
        > {
            self.inner.prefix_iterator(table, prefix)
        }

        fn first_at_or_after(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
        ) -> Result<Option<ethlambda_storage::StorageEntry>, BackendError> {
            self.inner.first_at_or_after(table, key)
        }
    }

    /// A stored answer that meets a row it cannot serve ends with a
    /// `SERVER_ERROR` chunk after the success chunks before it, rather than
    /// sending the row as a `SUCCESS` chunk or ending as if complete: a row
    /// whose bytes decode as no sidecar, a row holding another column's
    /// sidecar, and a row that fails to read alike. Nothing after the failure
    /// is sent.
    #[tokio::test]
    async fn a_stored_answer_ends_with_a_server_error_at_a_row_it_cannot_serve() {
        use ethlambda_storage::backend::InMemoryBackend;
        use ethlambda_storage::{StorageBackend, Store, StoredDataColumns, Table};
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::H256;
        use std::sync::Arc;

        let config = gloas_config();
        let backend: Arc<dyn StorageBackend> = Arc::new(FailingColumnReads {
            inner: InMemoryBackend::new(),
            failing_column: 3,
        });
        let root = H256::repeat_byte(0x91);
        // The gloas block is the head, on its FULL node: a gloas block's
        // columns are served only while its payload is canonical.
        let store = Store::init_beacon(
            Arc::clone(&backend),
            0,
            config.clone(),
            root,
            Checkpoint::default(),
            0,
        );
        store.set_head_payload_status(root, PayloadStatus::Full);
        let sidecar = |index| {
            let mut sidecar = gloas_data_column_sidecar(gloas_slot(), index);
            sidecar.beacon_block_root = root;
            DataColumnSidecar::Gloas(sidecar)
        };
        store
            .put_data_columns(&[&sidecar(0), &sidecar(3), &sidecar(5)])
            .expect("stored");
        // Column 1 holds bytes no sidecar decodes from; column 2 holds
        // column 3's sidecar.
        store
            .put_data_column_sidecar(gloas_slot(), &root, 1, vec![0xff; 9])
            .expect("stored");
        store
            .put_data_column_sidecar(gloas_slot(), &root, 2, sidecar(3).to_ssz())
            .expect("stored");
        let mut batch = backend.begin_write().expect("write batch");
        let canonical = vec![(gloas_slot().to_be_bytes().to_vec(), root.to_ssz())];
        batch
            .put_batch(Table::BlockRoots, canonical)
            .expect("indexed");
        batch.commit().expect("committed");

        let write = |answer: StoredDataColumns| {
            let config = config.clone();
            async move {
                let stream_protocol =
                    StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);
                let mut buffer = Cursor::new(Vec::new());
                codec_for(config)
                    .write_response(
                        &stream_protocol,
                        &mut buffer,
                        Response::success(ResponsePayload::StoredDataColumnSidecars(answer)),
                    )
                    .await
                    .expect("the stream closes cleanly");
                written_chunks(buffer.into_inner()).await
            }
        };
        let plan = |columns: &[u64]| {
            store
                .canonical_data_column_sidecars(gloas_slot(), gloas_slot() + 1, columns, usize::MAX)
                .expect("plan")
        };
        let server_error = WrittenChunk::Error(
            ResponseCode::SERVER_ERROR,
            "failed to read data column sidecars".to_owned(),
        );

        // Every row sound: success chunks only, a miss (4) left out.
        assert_eq!(
            write(plan(&[0, 4, 5])).await,
            vec![
                WrittenChunk::Success(sidecar(0).to_ssz()),
                WrittenChunk::Success(sidecar(5).to_ssz()),
            ]
        );
        // An undecodable row, a misplaced one, and one whose read fails: the
        // rows before go out, then the error, and column 5 never does.
        for corrupt in [1, 2, 3] {
            assert_eq!(
                write(plan(&[0, corrupt, 5])).await,
                vec![
                    WrittenChunk::Success(sidecar(0).to_ssz()),
                    server_error.clone(),
                ],
                "column {corrupt}"
            );
        }
    }

    /// A fulu sidecar with more cells than any block may carry blobs is
    /// refused before it is decoded: its type allows thousands, megabytes a
    /// chunk, and no valid sidecar comes near that.
    #[tokio::test]
    async fn a_fulu_sidecar_heavier_than_the_blob_schedule_allows_aborts_the_stream() {
        use ethlambda_types::beacon::containers::fulu::Cell;
        let config = gloas_config();
        let root = mainnet_gvr();
        let fulu_digest = compute_fork_digest(&config, root, config.fulu_fork_epoch);
        let max_blobs = config
            .blob_schedule
            .iter()
            .map(|entry| entry.max_blobs_per_block)
            .fold(config.max_blobs_per_block_electra, u64::max) as usize;
        let cell = Cell::try_from(vec![0u8; preset::BYTES_PER_CELL]).expect("one cell's bytes");
        let mut sidecar = data_column_sidecar(fulu_slot(), 1);
        sidecar.column = vec![cell; max_blobs + 1]
            .try_into()
            .expect("within the type's limit");
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &fulu_digest, sidecar.to_ssz())
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        let result = codec_for(config)
            .read_response(&stream_protocol, &mut buffer)
            .await;

        assert!(result.is_err());
    }

    /// A gloas sidecar under a fulu chunk's context bytes is a shape the
    /// context does not name, so the stream aborts rather than handing back a
    /// sidecar decoded as the wrong fork.
    #[tokio::test]
    async fn a_gloas_sidecar_under_a_fulu_context_aborts_the_stream() {
        let config = gloas_config();
        let root = mainnet_gvr();
        let fulu_digest = compute_fork_digest(&config, root, config.fulu_fork_epoch);
        let payload = gloas_data_column_sidecar(gloas_slot(), 1).to_ssz();
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &fulu_digest, payload)
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        let result = codec_for(config)
            .read_response(&stream_protocol, &mut buffer)
            .await;

        assert!(result.is_err());
    }

    /// A chunk's context must also be the digest of its sidecar's own slot: a
    /// fulu-shaped sidecar carrying a gloas slot, sent under the fulu digest,
    /// decodes cleanly as fulu and is still refused.
    #[tokio::test]
    async fn a_fulu_shaped_sidecar_at_a_gloas_slot_under_the_fulu_digest_aborts_the_stream() {
        let config = gloas_config();
        let root = mainnet_gvr();
        let fulu_digest = compute_fork_digest(&config, root, config.fulu_fork_epoch);
        let payload = data_column_sidecar(gloas_slot(), 1).to_ssz();
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &fulu_digest, payload)
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        let result = codec_for(config)
            .read_response(&stream_protocol, &mut buffer)
            .await;

        assert!(result.is_err());
    }

    /// A digest no scheduled fork uses names no shape at all.
    #[tokio::test]
    async fn a_data_column_chunk_under_an_unscheduled_digest_aborts_the_stream() {
        let payload = data_column_sidecar(fulu_slot(), 1).to_ssz();
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &[0xde, 0xad, 0xbe, 0xef], payload)
            .await
            .expect("writes");
        let mut buffer = Cursor::new(buffer.into_inner());
        let result = codec().read_response(&stream_protocol, &mut buffer).await;

        assert!(result.is_err());
    }

    /// A peer's `genesis_validators_root` differing from ours means every
    /// digest it labels a chunk with is for the wrong chain, even though the
    /// chunk decodes cleanly on its own. The digest matches no scheduled one
    /// under our root, so reading the same bytes back through a codec built
    /// with a different root must abort the stream rather than hand back a
    /// sidecar under the wrong context, mirroring the block response's own
    /// fork-mismatch check.
    #[tokio::test]
    async fn a_data_column_sidecars_response_aborts_on_a_fork_digest_mismatch() {
        let sidecar = DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), 0));
        let stream_protocol = StreamProtocol::new(protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        codec()
            .write_response(
                &stream_protocol,
                &mut buffer,
                Response::success(ResponsePayload::DataColumnSidecars(vec![sidecar])),
            )
            .await
            .expect("writes");

        let mut buffer = Cursor::new(buffer.into_inner());
        let mut mismatched_gvr_codec = Codec::beacon(BeaconContext {
            config: Config::mainnet(),
            genesis_validators_root: Root::repeat_byte(0xee),
        });
        let result = mismatched_gvr_codec
            .read_response(&stream_protocol, &mut buffer)
            .await;

        assert!(
            result.is_err(),
            "a fork digest mismatch must abort the stream rather than decode successfully"
        );
    }

    fn envelope_at(slot: u64, byte: u8) -> gloas::SignedExecutionPayloadEnvelope {
        crate::beacon::encoding::test_support::envelope(
            Root::repeat_byte(byte),
            slot,
            Root::repeat_byte(byte),
        )
    }

    #[tokio::test]
    async fn an_envelope_by_range_request_round_trips() {
        let request = Request::ExecutionPayloadEnvelopesByRange(
            crate::beacon::messages::ExecutionPayloadEnvelopesByRangeRequest {
                start_slot: 9,
                count: 128,
            },
        );
        let decoded =
            request_round_trip(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1, request).await;
        match decoded {
            Request::ExecutionPayloadEnvelopesByRange(wire) => {
                assert_eq!((wire.start_slot, wire.count), (9, 128));
            }
            other => panic!("decoded as {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_envelope_by_root_request_round_trips_as_a_bare_list() {
        let roots = vec![Root::repeat_byte(1), Root::repeat_byte(2)];
        let decoded = request_round_trip(
            protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
            Request::ExecutionPayloadEnvelopesByRoot(roots.clone()),
        )
        .await;
        match decoded {
            Request::ExecutionPayloadEnvelopesByRoot(decoded) => assert_eq!(decoded, roots),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_envelope_by_root_request_over_the_limit_is_refused_on_write() {
        let roots = vec![Root::ZERO; protocols::MAX_REQUEST_PAYLOADS as usize + 1];
        let stream_protocol =
            StreamProtocol::new(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);
        let mut buffer = Cursor::new(Vec::new());
        let result = codec()
            .write_request(
                &stream_protocol,
                &mut buffer,
                Request::ExecutionPayloadEnvelopesByRoot(roots),
            )
            .await;
        assert!(result.is_err());
    }

    /// Each chunk's context is the digest of its own envelope's epoch; for
    /// gloas envelopes that is the gloas digest.
    #[tokio::test]
    async fn an_envelope_response_round_trips_under_the_gloas_digest() {
        let envelopes = vec![
            envelope_at(gloas_slot(), 1),
            envelope_at(gloas_slot() + 1, 2),
        ];
        let stream_protocol =
            StreamProtocol::new(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1);

        let mut buffer = Cursor::new(Vec::new());
        codec_for(gloas_config())
            .write_response(
                &stream_protocol,
                &mut buffer,
                Response::success(ResponsePayload::ExecutionPayloadEnvelopes(
                    envelopes.clone(),
                )),
            )
            .await
            .expect("writes");
        let bytes = buffer.into_inner();
        // The result code, then the four context bytes.
        let config = gloas_config();
        let expected = compute_fork_digest(&config, mainnet_gvr(), config.gloas_fork_epoch);
        assert_eq!(bytes[0], 0);
        assert_eq!(bytes[1..5], expected);

        let decoded = codec_for(gloas_config())
            .read_response(&stream_protocol, &mut Cursor::new(bytes))
            .await
            .expect("reads");
        match decoded {
            Response::Success {
                payload: ResponsePayload::ExecutionPayloadEnvelopes(decoded),
            } => assert_eq!(decoded, envelopes),
            other => panic!("decoded as {other:?}"),
        }
    }

    #[tokio::test]
    async fn an_envelope_chunk_under_a_fulu_digest_aborts_the_stream() {
        let config = gloas_config();
        let fulu_digest = compute_fork_digest(&config, mainnet_gvr(), config.fulu_fork_epoch);
        let payload = envelope_at(gloas_slot(), 1).to_ssz();
        let stream_protocol =
            StreamProtocol::new(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &fulu_digest, payload)
            .await
            .expect("writes");
        let result = codec_for(config)
            .read_response(&stream_protocol, &mut Cursor::new(buffer.into_inner()))
            .await;

        assert!(result.is_err());
    }

    #[tokio::test]
    async fn an_envelope_chunk_under_an_unscheduled_digest_aborts_the_stream() {
        let payload = envelope_at(gloas_slot(), 1).to_ssz();
        let stream_protocol =
            StreamProtocol::new(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);

        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &[0xde, 0xad, 0xbe, 0xef], payload)
            .await
            .expect("writes");
        let result = codec_for(gloas_config())
            .read_response(&stream_protocol, &mut Cursor::new(buffer.into_inner()))
            .await;

        assert!(result.is_err());
    }
}
