use std::io;
use std::sync::Arc;

use ethlambda_types::beacon::fork::ForkName;
use ethlambda_types::time::unix_now_ms;
use libp2p::futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use libssz::{SszDecode, SszEncode};
use tracing::trace;

use super::{
    bounds,
    encoding::{ErrorChunk, decode_payload_within, invalid, read_error_chunk, write_payload},
    messages::{ErrorMessage, Request, Response, ResponseCode, ResponsePayload},
};

use crate::beacon::messages::{
    BeaconBlocksByRangeRequest, DataColumnsByRangeRequest, DataColumnsByRootIdentifiers,
    ExecutionPayloadEnvelopeRoots, ExecutionPayloadEnvelopesByRangeRequest, Goodbye, Ping,
};
use crate::beacon::transition::epoch_at_ms;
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
/// which the payload alone supplies. So is `beacon_blocks_by_root/2`'s
/// request, whose list holds as many roots as the fork the wall clock is in
/// allows.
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
    /// The wall clock, in Unix milliseconds, that [`Self::fork_now`] reads.
    now_ms: fn() -> u64,
    /// The most items the request this codec wrote asks for, which is the most
    /// its answer may carry; `usize::MAX` until it writes one, which leaves an
    /// answer to its protocol's own ceiling.
    ///
    /// libp2p clones the behaviour's codec for each outbound stream and has
    /// that clone both write the request and read its answer, so what the one
    /// records is the other's own request.
    asked: usize,
}

impl Codec {
    /// The codec for a lean node: no beacon protocol is registered, so there is
    /// no context to carry.
    pub fn lean() -> Self {
        Self {
            beacon: None,
            now_ms: unix_now_ms,
            asked: usize::MAX,
        }
    }

    /// The codec for a beacon node, holding what the block protocols need.
    pub fn beacon(context: BeaconContext) -> Self {
        Self {
            beacon: Some(Arc::new(context)),
            now_ms: unix_now_ms,
            asked: usize::MAX,
        }
    }

    /// The same codec, reading `now_ms` for the time.
    #[cfg(test)]
    fn at(self, now_ms: fn() -> u64) -> Self {
        Self { now_ms, ..self }
    }

    /// The beacon fork the wall clock is in, or `None` on a lean node.
    ///
    /// Read off the network config, whose `genesis_time` startup takes from
    /// the genesis state, so this changes at the boundary where the node's
    /// own fork digest does.
    fn fork_now(&self) -> Option<ForkName> {
        let config = &self.beacon.as_deref()?.config;
        let epoch = epoch_at_ms(config, config.genesis_time, (self.now_ms)());
        Some(config.fork_at_epoch(epoch))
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
        // so only this arm returns before `decode_payload_within` runs.
        // Resolved to the `'static` constant so the variant can hold it.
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

        // The body is refused by the length it declares, before any of it is
        // read: a peer opens these streams unasked, and the decoders below
        // would only refuse a wrong size once all of it was decompressed.
        // `beacon_blocks_by_root/2`'s bound is the active fork's, which a lean
        // node has none of, so there it is refused here too.
        let Some(bounds) = bounds::request(protocol.as_ref(), self.fork_now()) else {
            return Err(invalid(format!("unknown protocol: {}", protocol.as_ref())));
        };
        let decoded = decode_payload_within(io, bounds).await?;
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
                lean_encoding::decode_blocks_response(io, label, self.asked).await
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
            // The specification gives `Goodbye` an answer of its own shape, and
            // most clients send none: the stream then ends before the first
            // byte, which is the error `decode_single_chunk` makes of it. The
            // sender takes either for the end of the exchange.
            protocols::GOODBYE_V1 => {
                decode_single_chunk(io, protocol.as_ref(), label, |_, payload| {
                    Goodbye::from_ssz_bytes(payload)
                        .map(ResponsePayload::Goodbye)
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
                let answer = beacon_encoding::decode_blocks_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                    self.asked,
                )
                .await?;
                Ok(lean_encoding::blocks_response(answer))
            }
            protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1
            | protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1 => {
                let context = self.beacon_context(protocol.as_ref())?;
                let answer = beacon_encoding::decode_data_column_sidecars_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                    self.asked,
                )
                .await?;
                Ok(lean_encoding::chunked_response(
                    answer,
                    ResponsePayload::DataColumnSidecars,
                ))
            }
            protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1
            | protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1 => {
                let context = self.beacon_context(protocol.as_ref())?;
                let answer = beacon_encoding::decode_execution_payload_envelopes_response(
                    io,
                    label,
                    &context.config,
                    context.genesis_validators_root,
                    self.asked,
                )
                .await?;
                Ok(lean_encoding::chunked_response(
                    answer,
                    ResponsePayload::ExecutionPayloadEnvelopes,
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
        self.asked = req.items_asked();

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
                ResponsePayload::StoredBeaconBlocks(answer) => match protocol.as_ref() {
                    protocols::BLOCKS_BY_RANGE_V2 | protocols::BLOCKS_BY_ROOT_V2 => {
                        let context = self.beacon_context(protocol.as_ref())?;
                        beacon_encoding::write_stored_blocks_response(
                            io,
                            label,
                            &context.config,
                            context.genesis_validators_root,
                            answer,
                        )
                        .await
                    }
                    other => Err(invalid(format!("not a beacon block protocol: {other}"))),
                },
                ResponsePayload::StoredLeanBlocks(answer) => match protocol.as_ref() {
                    lean_protocols::BLOCKS_BY_ROOT_V1 | lean_protocols::BLOCKS_BY_RANGE_V1 => {
                        lean_encoding::write_stored_blocks_response(io, label, answer).await
                    }
                    other => Err(invalid(format!("not a lean block protocol: {other}"))),
                },
                ResponsePayload::Status(status) => {
                    let encoded = beacon_encoding::encode_status(protocol.as_ref(), status)?;
                    write_success_chunk(io, label, NO_CONTEXT, encoded).await
                }
                ResponsePayload::Pong(ping) => {
                    write_success_chunk(io, label, NO_CONTEXT, ping.to_ssz()).await
                }
                ResponsePayload::Goodbye(goodbye) => {
                    write_success_chunk(io, label, NO_CONTEXT, goodbye.to_ssz()).await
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
///
/// The code decides what the payload is before any of it is read: an
/// `ErrorMessage` of at most 256 bytes ([`read_error_chunk`]) under a
/// non-success code, or else the protocol's own fixed-size container
/// ([`bounds::single_chunk_response`]).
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

    if code != ResponseCode::SUCCESS {
        let ErrorChunk { code, message } = read_error_chunk(io, protocol_label, code).await?;
        return Ok(Response::error(code, message));
    }

    let Some(bounds) = bounds::single_chunk_response(protocol) else {
        return Err(invalid(format!(
            "{protocol} does not answer with a single chunk"
        )));
    };
    let decoded = decode_payload_within(io, bounds).await?;
    let payload = decoded.uncompressed;
    metrics::observe_reqresp_response_chunk_size(
        protocol_label,
        payload.len(),
        decoded.compressed_size,
    );

    Ok(Response::success(decode(protocol, &payload)?))
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;
    use crate::beacon::fork_schedule::ForkSchedule;
    use crate::beacon::messages::{
        AttnetsBits, BeaconMetaData, BeaconStatus, DataColumnsByRangeRequest, Goodbye, MetaDataV3,
        Ping, StatusV1, SyncnetsBits,
    };
    use crate::beacon::protocols;
    use crate::beacon::size_bounds;
    use crate::req_resp::bounds::test_support::{
        REQUEST_SIZES, SINGLE_CHUNK_RESPONSE_SIZES, largest_block, smallest_block,
    };
    use crate::req_resp::encoding::test_support::{NothingMore, length_prefix};
    use crate::req_resp::encoding::{MAX_PAYLOAD_SIZE, decode_payload};
    use ethlambda_types::beacon::config::{Config, HezeForkEpoch};
    use ethlambda_types::beacon::containers::fulu::{
        self, ColumnIndices, DataColumnsByRootIdentifier,
    };
    use ethlambda_types::beacon::containers::shared;
    use ethlambda_types::beacon::containers::{
        DataColumnSidecar, SignedBeaconBlock, SignedExecutionPayloadEnvelope, gloas,
    };
    use ethlambda_types::beacon::fork::ForkName;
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

    /// The answer the specification gives a `Goodbye`, and the far commoner one:
    /// a stream closed without a byte, which reads as an error rather than as
    /// a reason nobody gave.
    #[tokio::test]
    async fn a_goodbye_answer_is_read_and_a_closed_stream_is_not_one() {
        use libp2p::request_response::Codec as _;

        let protocol = libp2p::StreamProtocol::new(protocols::GOODBYE_V1);
        let mut codec = Codec::lean();
        let answer = Response::success(ResponsePayload::Goodbye(Goodbye { reason: 3 }));
        let mut wire = libp2p::futures::io::Cursor::new(Vec::new());
        codec
            .write_response(&protocol, &mut wire, answer)
            .await
            .expect("written");
        wire.set_position(0);
        let read = codec
            .read_response(&protocol, &mut wire)
            .await
            .expect("read back");
        let Response::Success {
            payload: ResponsePayload::Goodbye(goodbye),
        } = read
        else {
            panic!("a goodbye: {read}");
        };
        assert_eq!(goodbye.reason, 3);

        let mut closed = libp2p::futures::io::Cursor::new(Vec::new());
        let error = codec
            .read_response(&protocol, &mut closed)
            .await
            .expect_err("nothing was said");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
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
            .canonical_data_column_sidecars(fulu_slot(), gloas_slot(), &[3, 4], usize::MAX)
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
            .insert_signed_block(fulu_root, fulu_block)
            .expect("block row");
        store
            .insert_signed_block(gloas_root, gloas_block)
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

    /// An in-memory backend that counts value reads of the block table.
    #[derive(Default)]
    struct CountingBlockReads {
        inner: ethlambda_storage::backend::InMemoryBackend,
        reads: std::sync::atomic::AtomicUsize,
    }

    impl CountingBlockReads {
        fn reads(&self) -> usize {
            self.reads.load(std::sync::atomic::Ordering::SeqCst)
        }

        fn reset(&self) {
            self.reads.store(0, std::sync::atomic::Ordering::SeqCst);
        }
    }

    struct CountingBlockView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        backend: &'a CountingBlockReads,
    }

    impl ethlambda_storage::StorageBackend for CountingBlockReads {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, BackendError> {
            Ok(Box::new(CountingBlockView {
                inner: self.inner.begin_read()?,
                backend: self,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for CountingBlockView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            if table == ethlambda_storage::Table::BlockHeaders {
                self.backend
                    .reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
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

    /// A peer that takes `budget` bytes and then stops reading: every later
    /// write is pending, and nothing wakes it.
    struct StalledPeer {
        written: Vec<u8>,
        budget: usize,
    }

    impl futures::AsyncWrite for StalledPeer {
        fn poll_write(
            mut self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
            buf: &[u8],
        ) -> std::task::Poll<io::Result<usize>> {
            let room = self.budget.saturating_sub(self.written.len());
            if room == 0 {
                return std::task::Poll::Pending;
            }
            let taken = room.min(buf.len());
            self.written.extend_from_slice(&buf[..taken]);
            std::task::Poll::Ready(Ok(taken))
        }

        fn poll_flush(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn poll_close(
            self: std::pin::Pin<&mut Self>,
            _cx: &mut std::task::Context<'_>,
        ) -> std::task::Poll<io::Result<()>> {
            std::task::Poll::Ready(Ok(()))
        }
    }

    /// A fulu block at `slot` whose root `parent` (a stand-in) sets apart.
    fn fulu_block(slot: u64, parent: u8) -> SignedBeaconBlock {
        use ethlambda_types::beacon::containers::electra;
        SignedBeaconBlock::Fulu(electra::SignedBeaconBlock {
            message: electra::BeaconBlock {
                slot,
                proposer_index: 0,
                parent_root: Root::repeat_byte(parent),
                state_root: Root::ZERO,
                body: electra::BeaconBlockBody::empty(),
            },
            signature: Default::default(),
        })
    }

    /// A beacon store on `config` over `backend`, holding `blocks`, each
    /// indexed as canonical at its own slot.
    fn store_with_canonical(
        backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend>,
        config: Config,
        blocks: &[SignedBeaconBlock],
    ) -> ethlambda_storage::Store {
        use ethlambda_types::checkpoint::Checkpoint;
        use ethlambda_types::primitives::H256;

        let mut store = ethlambda_storage::Store::init_beacon(
            std::sync::Arc::clone(&backend),
            0,
            config,
            H256::ZERO,
            Checkpoint::default(),
            0,
        );
        index_canonical(backend.as_ref(), &mut store, blocks);
        store
    }

    /// Store `blocks` and index each as canonical at its slot, replacing
    /// whatever the index held there.
    fn index_canonical(
        backend: &dyn ethlambda_storage::StorageBackend,
        store: &mut ethlambda_storage::Store,
        blocks: &[SignedBeaconBlock],
    ) {
        let mut canonical = Vec::new();
        for block in blocks {
            let root = block.message_hash_tree_root();
            store
                .insert_signed_block(root, block.clone())
                .expect("stored");
            canonical.push((block.slot().to_be_bytes().to_vec(), root.to_ssz()));
        }
        let mut batch = backend.begin_write().expect("write batch");
        batch
            .put_batch(ethlambda_storage::Table::BlockRoots, canonical)
            .expect("indexed");
        batch.commit().expect("committed");
    }

    /// A stored block answer reads one block ahead of what its peer has
    /// taken, never the whole answer: with a peer that stops after the first
    /// chunk, the second block is read and its write waits, and the rest of
    /// the eight planned are never read.
    #[tokio::test]
    async fn a_stored_block_answer_reads_one_block_ahead_of_a_stalled_peer() {
        let backend = std::sync::Arc::new(CountingBlockReads::default());
        let config = Config::mainnet();
        let blocks: Vec<_> = (0..8)
            .map(|offset| fulu_block(fulu_slot() + offset, 1))
            .collect();
        let store = store_with_canonical(backend.clone(), config.clone(), &blocks);
        let mut answer = store
            .canonical_beacon_blocks(fulu_slot(), fulu_slot() + 7)
            .expect("planned");
        assert_eq!(answer.remaining(), 8);

        let mut first_chunk = Cursor::new(Vec::new());
        beacon_encoding::write_blocks_response(
            &mut first_chunk,
            "test",
            &config,
            mainnet_gvr(),
            &blocks[..1],
        )
        .await
        .expect("written");
        let first_chunk = first_chunk.into_inner();
        let mut peer = StalledPeer {
            written: Vec::new(),
            budget: first_chunk.len(),
        };

        backend.reset();
        let stalled = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            beacon_encoding::write_stored_blocks_response(
                &mut peer,
                "test",
                &config,
                mainnet_gvr(),
                &mut answer,
            ),
        )
        .await;
        assert!(
            stalled.is_err(),
            "the peer stopped reading, so the answer waits"
        );
        assert_eq!(peer.written, first_chunk, "the first chunk went out whole");
        assert!(
            backend.reads() <= 2,
            "{} blocks were read for a peer that took one",
            backend.reads()
        );
    }

    /// What the armed block read of a [`ControlledBlockReads`] does.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ArmedRead {
        /// Waits until [`ControlledBlockReads::release`], or ten seconds at
        /// most: a read made on the thread that would release it (a writer
        /// that reads on its own task, not the blocking pool) then fails its
        /// test instead of hanging it.
        Hold,
        /// Fails, as a read of a damaged file would.
        Fail,
        /// Panics inside the read.
        Panic,
    }

    /// An in-memory backend whose block-table value reads, once armed, are
    /// counted, and whose `nth` one holds, fails or panics.
    #[derive(Default)]
    struct ControlledBlockReads {
        inner: ethlambda_storage::backend::InMemoryBackend,
        armed: std::sync::Mutex<Option<(usize, ArmedRead)>>,
        reads: std::sync::atomic::AtomicUsize,
        holding: std::sync::atomic::AtomicBool,
        released: (std::sync::Mutex<bool>, std::sync::Condvar),
    }

    impl ControlledBlockReads {
        fn arm(&self, nth: usize, what: ArmedRead) {
            self.reads.store(0, std::sync::atomic::Ordering::SeqCst);
            *self.armed.lock().unwrap() = Some((nth, what));
        }

        fn release(&self) {
            *self.released.0.lock().unwrap() = true;
            self.released.1.notify_all();
        }

        fn is_holding(&self) -> bool {
            self.holding.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    struct ControlledBlockView<'a> {
        inner: Box<dyn ethlambda_storage::StorageReadView + 'a>,
        backend: &'a ControlledBlockReads,
    }

    impl ethlambda_storage::StorageBackend for ControlledBlockReads {
        fn begin_read(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageReadView + '_>, BackendError> {
            Ok(Box::new(ControlledBlockView {
                inner: self.inner.begin_read()?,
                backend: self,
            }))
        }

        fn begin_write(
            &self,
        ) -> Result<Box<dyn ethlambda_storage::StorageWriteBatch + 'static>, BackendError> {
            self.inner.begin_write()
        }
    }

    impl ethlambda_storage::StorageReadView for ControlledBlockView<'_> {
        fn read(
            &self,
            table: ethlambda_storage::Table,
            key: &[u8],
            read_fn: &mut dyn FnMut(&[u8]) -> Result<(), BackendError>,
        ) -> Result<bool, BackendError> {
            let armed = *self.backend.armed.lock().unwrap();
            if table == ethlambda_storage::Table::BlockHeaders
                && let Some((nth, what)) = armed
            {
                let read = self
                    .backend
                    .reads
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
                    + 1;
                if read == nth {
                    match what {
                        ArmedRead::Hold => {
                            self.backend
                                .holding
                                .store(true, std::sync::atomic::Ordering::SeqCst);
                            let (released, wake) = &self.backend.released;
                            let released = released.lock().unwrap();
                            let _ = wake
                                .wait_timeout_while(
                                    released,
                                    std::time::Duration::from_secs(10),
                                    |released| !*released,
                                )
                                .unwrap();
                        }
                        ArmedRead::Fail => return Err("the block file is damaged".into()),
                        ArmedRead::Panic => panic!("the block read panicked"),
                    }
                }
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

    /// Waits until every stored-block reader permit is free again. The
    /// permits are shared by every answer in the process, other tests'
    /// included, so this waits for them all to finish rather than reading
    /// the count once; a permit that never comes back times it out.
    async fn every_block_reader_permit_returns() {
        use crate::beacon::encoding::{MAX_STORED_BLOCK_READERS, STORED_BLOCK_READERS};
        tokio::time::timeout(std::time::Duration::from_secs(10), async {
            while STORED_BLOCK_READERS.available_permits() < MAX_STORED_BLOCK_READERS {
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("every stored block reader permit comes back");
    }

    /// A store of eight canonical fulu blocks over `backend`, and the answer
    /// planned for all of them.
    fn eight_block_answer(
        backend: std::sync::Arc<ControlledBlockReads>,
    ) -> ethlambda_storage::StoredBlocks {
        let blocks: Vec<_> = (0..8)
            .map(|offset| fulu_block(fulu_slot() + offset, 1))
            .collect();
        let store = store_with_canonical(backend, Config::mainnet(), &blocks);
        store
            .canonical_beacon_blocks(fulu_slot(), fulu_slot() + 7)
            .expect("planned")
    }

    /// A stored block answer whose writer is dropped while a block read is
    /// under way (the peer gone, the stream reset) gives that read's reader
    /// permit back once the read ends: the permit travels with the read,
    /// not with the writer.
    #[tokio::test]
    async fn a_cancelled_block_answer_gives_its_reader_permit_back() {
        let backend = std::sync::Arc::new(ControlledBlockReads::default());
        let mut answer = eight_block_answer(backend.clone());
        backend.arm(2, ArmedRead::Hold);
        struct ReleaseOnDrop<'a>(&'a ControlledBlockReads);
        impl Drop for ReleaseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.release();
            }
        }
        let _release = ReleaseOnDrop(&backend);

        let mut written = Cursor::new(Vec::new());
        let config = Config::mainnet();
        let write = beacon_encoding::write_stored_blocks_response(
            &mut written,
            "test",
            &config,
            mainnet_gvr(),
            &mut answer,
        );
        tokio::select! {
            _ = write => panic!("the answer finished with a read held"),
            _ = async {
                while !backend.is_holding() {
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
            } => {}
        }
        // The writer is gone; the read it started still holds its permit.
        backend.release();
        every_block_reader_permit_returns().await;
    }

    /// A stored block answer that meets a block read that fails, or one that
    /// panics, ends with a `SERVER_ERROR` chunk and gives every reader permit
    /// back.
    #[tokio::test]
    async fn a_block_answer_ending_on_a_failed_or_panicking_read_gives_every_permit_back() {
        for what in [ArmedRead::Fail, ArmedRead::Panic] {
            let backend = std::sync::Arc::new(ControlledBlockReads::default());
            let mut answer = eight_block_answer(backend.clone());
            backend.arm(3, what);

            let mut written = Cursor::new(Vec::new());
            beacon_encoding::write_stored_blocks_response(
                &mut written,
                "test",
                &Config::mainnet(),
                mainnet_gvr(),
                &mut answer,
            )
            .await
            .expect("the stream closes cleanly");
            let chunks = written_chunks(written.into_inner()).await;
            assert_eq!(chunks.len(), 3, "{what:?}: two blocks, then the error");
            assert!(
                matches!(
                    chunks.last(),
                    Some(WrittenChunk::Error(code, _)) if *code == ResponseCode::SERVER_ERROR
                ),
                "{what:?}: the answer ends with a SERVER_ERROR chunk"
            );
            every_block_reader_permit_returns().await;
        }
    }

    /// A stored block answer is the answer written from the decoded blocks,
    /// byte for byte, across a fork boundary (each chunk under its own
    /// block's digest) and over skipped slots, and it reads back as the same
    /// blocks.
    #[tokio::test]
    async fn a_stored_block_answer_matches_the_decoded_one_byte_for_byte() {
        let config = gloas_config();
        let gloas_block = SignedBeaconBlock::Gloas(gloas::SignedBeaconBlock {
            message: gloas::BeaconBlock {
                slot: gloas_slot(),
                ..Default::default()
            },
            signature: Default::default(),
        });
        // A skipped slot between the two fulu blocks, and many between them
        // and the gloas one.
        let blocks = vec![
            fulu_block(fulu_slot(), 1),
            fulu_block(fulu_slot() + 2, 2),
            gloas_block,
        ];
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let store = store_with_canonical(backend, config.clone(), &blocks);

        let mut expected = Cursor::new(Vec::new());
        beacon_encoding::write_blocks_response(
            &mut expected,
            "test",
            &config,
            mainnet_gvr(),
            &blocks,
        )
        .await
        .expect("written");
        let expected = expected.into_inner();

        let mut range = store
            .canonical_beacon_blocks(fulu_slot(), gloas_slot())
            .expect("planned");
        let mut roots_answer =
            store.beacon_blocks_of(blocks.iter().map(|block| block.message_hash_tree_root()));
        for answer in [&mut range, &mut roots_answer] {
            let mut written = Cursor::new(Vec::new());
            beacon_encoding::write_stored_blocks_response(
                &mut written,
                "test",
                &config,
                mainnet_gvr(),
                answer,
            )
            .await
            .expect("written");
            let written = written.into_inner();
            assert_eq!(written, expected);
            let read_back = beacon_encoding::decode_blocks_response(
                &mut Cursor::new(written),
                "test",
                &config,
                mainnet_gvr(),
                usize::MAX,
            )
            .await
            .expect("decodes");
            assert_eq!(read_back.error, None);
            assert_eq!(read_back.items, blocks);
        }
    }

    /// A range answer is planned from one view of the canonical index and
    /// names its blocks by root, so a head change after it is planned (the
    /// index rewritten to another branch at the same slots) cannot splice
    /// that branch into it: every block it writes is the planned branch's.
    #[tokio::test]
    async fn a_range_answer_planned_before_a_head_change_serves_only_the_planned_branch() {
        let config = Config::mainnet();
        let branch = |parent: u8| -> Vec<SignedBeaconBlock> {
            (0..4)
                .map(|offset| fulu_block(fulu_slot() + offset, parent))
                .collect()
        };
        let (planned, other) = (branch(0xa), branch(0xb));
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let mut store = store_with_canonical(backend.clone(), config.clone(), &planned);
        let mut answer = store
            .canonical_beacon_blocks(fulu_slot(), fulu_slot() + 3)
            .expect("planned");

        index_canonical(backend.as_ref(), &mut store, &other);

        let mut written = Cursor::new(Vec::new());
        beacon_encoding::write_stored_blocks_response(
            &mut written,
            "test",
            &config,
            mainnet_gvr(),
            &mut answer,
        )
        .await
        .expect("written");
        let read_back = beacon_encoding::decode_blocks_response(
            &mut Cursor::new(written.into_inner()),
            "test",
            &config,
            mainnet_gvr(),
            usize::MAX,
        )
        .await
        .expect("decodes");
        assert_eq!(read_back.error, None);
        assert_eq!(read_back.items, planned);
    }

    /// A lean store over `backend` holding a chain of lean blocks at `slots`
    /// (ascending), each the parent of the next, with the last one as head:
    /// every one of them is canonical. Returns the store and the blocks.
    fn lean_store_with_chain(
        backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend>,
        slots: &[u64],
    ) -> (ethlambda_storage::Store, Vec<SignedBeaconBlock>) {
        use ethlambda_storage::ForkCheckpoints;
        use ethlambda_types::block::{Block, BlockBody, MultiMessageAggregate, SignedBlock};
        use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
        use ethlambda_types::primitives::HashTreeRoot as _;
        use ethlambda_types::state::State;

        let mut store = ethlambda_storage::Store::from_anchor_state(
            backend,
            State::from_genesis(0, vec![]),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        let mut parent_root = store.head().expect("the anchor is the head");
        let mut blocks = Vec::new();
        for &slot in slots {
            let block = SignedBlock {
                message: Block {
                    slot,
                    proposer_index: 0,
                    parent_root,
                    state_root: Default::default(),
                    body: BlockBody::default(),
                },
                proof: MultiMessageAggregate::default(),
            };
            let root = block.message.hash_tree_root();
            let block = SignedBeaconBlock::Lean(block);
            store
                .insert_signed_block(root, block.clone())
                .expect("stored");
            blocks.push(block);
            parent_root = root;
        }
        store
            .update_checkpoints(ForkCheckpoints::head_only(parent_root))
            .expect("the last block is the head");
        (store, blocks)
    }

    /// A stored lean block answer reads one block ahead of what its peer has
    /// taken, never the whole answer: with a peer that stops after the first
    /// chunk, the second block is read and its write waits, and the rest of
    /// the eight planned are never read.
    #[tokio::test]
    async fn a_stored_lean_block_answer_reads_one_block_ahead_of_a_stalled_peer() {
        let backend = std::sync::Arc::new(CountingBlockReads::default());
        let slots: Vec<u64> = (1..=8).collect();
        let (store, blocks) = lean_store_with_chain(backend.clone(), &slots);
        let mut answer = store.canonical_blocks(1, 8).expect("planned");
        assert_eq!(answer.remaining(), 8);

        let mut first_chunk = Cursor::new(Vec::new());
        lean_encoding::write_blocks_response(&mut first_chunk, "test", &blocks[..1])
            .await
            .expect("written");
        let first_chunk = first_chunk.into_inner();
        let mut peer = StalledPeer {
            written: Vec::new(),
            budget: first_chunk.len(),
        };

        backend.reset();
        let stalled = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            lean_encoding::write_stored_blocks_response(&mut peer, "test", &mut answer),
        )
        .await;
        assert!(
            stalled.is_err(),
            "the peer stopped reading, so the answer waits"
        );
        assert_eq!(peer.written, first_chunk, "the first chunk went out whole");
        assert!(
            backend.reads() <= 2,
            "{} blocks were read for a peer that took one",
            backend.reads()
        );
    }

    /// A stored lean block answer, by range (over a skipped slot) or by root,
    /// is the answer written from the decoded blocks byte for byte, and reads
    /// back as the same blocks.
    #[tokio::test]
    async fn a_stored_lean_block_answer_matches_the_decoded_one_byte_for_byte() {
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let (store, blocks) = lean_store_with_chain(backend, &[1, 3, 4]);

        let mut expected = Cursor::new(Vec::new());
        lean_encoding::write_blocks_response(&mut expected, "test", &blocks)
            .await
            .expect("written");
        let expected = expected.into_inner();

        let mut range = store.canonical_blocks(1, 4).expect("planned");
        let mut roots_answer =
            store.blocks_of(blocks.iter().map(|block| block.message_hash_tree_root()));
        for answer in [&mut range, &mut roots_answer] {
            let mut written = Cursor::new(Vec::new());
            lean_encoding::write_stored_blocks_response(&mut written, "test", answer)
                .await
                .expect("written");
            let written = written.into_inner();
            assert_eq!(written, expected);
            let read_back = lean_encoding::decode_blocks_response(
                &mut Cursor::new(written),
                "test",
                usize::MAX,
            )
            .await
            .expect("decodes");
            let Response::Success {
                payload: ResponsePayload::Blocks(read_back),
            } = read_back
            else {
                panic!("a lean block answer reads back as blocks");
            };
            assert_eq!(read_back, blocks);
        }
    }

    /// The same for a column and an envelope answer: what came before the error
    /// does not make it a short answer, and an error alone is not an empty one.
    #[tokio::test]
    async fn a_column_or_envelope_answer_that_stops_on_an_error_chunk_reads_as_that_error() {
        let config = gloas_config();
        let columns: Vec<DataColumnSidecar> = (0..2)
            .map(|index| DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), index)))
            .collect();
        let envelopes: Vec<_> = (0..2)
            .map(|offset| envelope_at(gloas_slot() + offset, 1))
            .collect();
        let message = crate::req_resp::messages::error_message("busy");
        let code = ResponseCode::RESOURCE_UNAVAILABLE;
        for prefix in [0, 2] {
            let mut column_wire = Cursor::new(Vec::new());
            beacon_encoding::write_data_column_sidecars_response(
                &mut column_wire,
                "test",
                &config,
                mainnet_gvr(),
                &columns[..prefix],
            )
            .await
            .expect("written");
            let mut envelope_wire = Cursor::new(Vec::new());
            beacon_encoding::write_execution_payload_envelopes_response(
                &mut envelope_wire,
                "test",
                &config,
                mainnet_gvr(),
                &envelopes[..prefix],
            )
            .await
            .expect("written");
            for (protocol, wire) in [
                (protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1, &column_wire),
                (protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1, &column_wire),
                (
                    protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1,
                    &envelope_wire,
                ),
                (
                    protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
                    &envelope_wire,
                ),
            ] {
                let what = format!("{protocol}, {prefix} chunks first");
                let read = async |bytes: Vec<u8>| {
                    codec_for(config.clone())
                        .read_response(&StreamProtocol::new(protocol), &mut Cursor::new(bytes))
                        .await
                        .expect("reads")
                };
                // Whole, it is the answer it says it is.
                let whole = read(wire.get_ref().clone()).await;
                let items = match &whole {
                    Response::Success {
                        payload: ResponsePayload::DataColumnSidecars(sidecars),
                    } => sidecars.len(),
                    Response::Success {
                        payload: ResponsePayload::ExecutionPayloadEnvelopes(envelopes),
                    } => envelopes.len(),
                    other => panic!("{what}: read as {other:?}"),
                };
                assert_eq!(items, prefix, "{what}");

                let mut cut_short = Cursor::new(wire.get_ref().clone());
                cut_short.set_position(wire.get_ref().len() as u64);
                write_error_chunk(&mut cut_short, "test", code, &message)
                    .await
                    .expect("written");
                match read(cut_short.into_inner()).await {
                    Response::Error {
                        code: got,
                        message: why,
                    } => {
                        assert_eq!((got, why), (code, message.clone()), "{what}");
                    }
                    Response::Success { .. } => panic!("{what}: read as a successful answer"),
                }
            }
        }
    }

    /// The most items an answer may carry is what its request asked for: the
    /// codec that wrote the request refuses one more, on every protocol that
    /// answers in many chunks, where the protocol's own ceiling would have a
    /// peer asked for one block send 128.
    #[tokio::test]
    async fn an_answer_of_more_items_than_its_request_asked_for_is_refused() {
        use crate::req_resp::messages::BlocksByRangeRequest;

        let config = Config::mainnet();
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let (_, lean_blocks) = lean_store_with_chain(backend, &[1, 2, 3]);
        let beacon_blocks: Vec<_> = (0..3)
            .map(|offset| fulu_block(fulu_slot() + offset, 1))
            .collect();
        let sidecars: Vec<_> = (0..3)
            .map(|index| DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), index)))
            .collect();
        let by_range = Request::BlocksByRange(BlocksByRangeRequest::new(fulu_slot(), 2));
        let by_root = Request::BlocksByRoot(BlocksByRootRequest {
            roots: vec![Root::ZERO, Root::repeat_byte(1)]
                .try_into()
                .expect("two roots"),
        });
        let columns_by_range = Request::DataColumnsByRange(DataColumnsByRangeRequest {
            start_slot: fulu_slot(),
            count: 1,
            columns: vec![0, 1].try_into().expect("two columns"),
        });
        let columns_by_root = Request::DataColumnsByRoot(vec![
            DataColumnsByRootIdentifier {
                block_root: Root::ZERO,
                columns: vec![0].try_into().expect("one column"),
            },
            DataColumnsByRootIdentifier {
                block_root: Root::repeat_byte(1),
                columns: vec![1].try_into().expect("one column"),
            },
        ]);

        let envelopes: Vec<_> = (0..3)
            .map(|offset| envelope_at(gloas_slot() + offset, offset as u8 + 1))
            .collect();
        let envelopes_by_range =
            Request::ExecutionPayloadEnvelopesByRange(ExecutionPayloadEnvelopesByRangeRequest {
                start_slot: gloas_slot(),
                count: 2,
            });
        let envelopes_by_root =
            Request::ExecutionPayloadEnvelopesByRoot(vec![Root::ZERO, Root::repeat_byte(1)]);

        let blocks = |count: usize| ResponsePayload::Blocks(beacon_blocks[..count].to_vec());
        let lean = |count: usize| ResponsePayload::Blocks(lean_blocks[..count].to_vec());
        let columns =
            |count: usize| ResponsePayload::DataColumnSidecars(sidecars[..count].to_vec());
        let envelopes =
            |count: usize| ResponsePayload::ExecutionPayloadEnvelopes(envelopes[..count].to_vec());
        type Answer<'a> = &'a dyn Fn(usize) -> ResponsePayload;
        let cases: [(&str, &Request, Codec, Answer); 8] = [
            (protocols::BLOCKS_BY_RANGE_V2, &by_range, codec(), &blocks),
            (protocols::BLOCKS_BY_ROOT_V2, &by_root, codec(), &blocks),
            (
                lean_protocols::BLOCKS_BY_RANGE_V1,
                &by_range,
                Codec::lean(),
                &lean,
            ),
            (
                lean_protocols::BLOCKS_BY_ROOT_V1,
                &by_root,
                Codec::lean(),
                &lean,
            ),
            (
                protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1,
                &columns_by_range,
                codec_for(config.clone()),
                &columns,
            ),
            (
                protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1,
                &columns_by_root,
                codec_for(config.clone()),
                &columns,
            ),
            (
                protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1,
                &envelopes_by_range,
                codec_for(gloas_config()),
                &envelopes,
            ),
            (
                protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
                &envelopes_by_root,
                codec_for(gloas_config()),
                &envelopes,
            ),
        ];
        for (protocol, request, codec, answer) in cases {
            let protocol = StreamProtocol::new(protocol);
            for (count, taken) in [(2, true), (3, false)] {
                let mut wire = Cursor::new(Vec::new());
                codec
                    .clone()
                    .write_response(&protocol, &mut wire, Response::success(answer(count)))
                    .await
                    .expect("written");
                let mut wire = Cursor::new(wire.into_inner());
                let mut asking = codec.clone();
                asking
                    .write_request(&protocol, &mut Cursor::new(Vec::new()), request.clone())
                    .await
                    .expect("asked");
                let read = asking.read_response(&protocol, &mut wire).await;
                assert_eq!(read.is_ok(), taken, "{protocol}: {count} items for two");
            }
        }
    }

    /// Reading stops at a byte budget, whatever number of items the request
    /// allows: a peer sending a full range of the largest blocks has only the
    /// ones up to the budget read, and the rest of its stream left where it is.
    #[tokio::test]
    async fn a_block_answer_is_read_up_to_its_byte_budget() {
        use crate::req_resp::encoding::{BLOCKS_RESPONSE_BYTE_BUDGET, MAX_PAYLOAD_SIZE};
        use ethlambda_types::block::SignedBlock;

        let config = Config::mainnet();
        let asked = protocols::MAX_REQUEST_BLOCKS_DENEB as usize;
        let mut block = fulu_block(fulu_slot(), 1);
        let SignedBeaconBlock::Fulu(inner) = &mut block else {
            panic!("a fulu block");
        };
        inner.message.body.execution_payload.transactions = vec![
            vec![0_u8; MAX_PAYLOAD_SIZE - 4096]
                .try_into()
                .expect("within the limit"),
        ]
        .try_into()
        .expect("one transaction");
        let mut chunk = Cursor::new(Vec::new());
        beacon_encoding::write_blocks_response(
            &mut chunk,
            "test",
            &config,
            mainnet_gvr(),
            std::slice::from_ref(&block),
        )
        .await
        .expect("written");
        let chunk = chunk.into_inner();
        let taken = BLOCKS_RESPONSE_BYTE_BUDGET.div_ceil(block.encoded_len());
        assert!(taken < asked);

        let mut wire = Cursor::new(chunk.repeat(asked));
        let read = beacon_encoding::decode_blocks_response(
            &mut wire,
            "test",
            &config,
            mainnet_gvr(),
            asked,
        )
        .await
        .expect("cut, not refused");
        assert_eq!(read.error, None);
        assert_eq!(read.items.len(), taken);
        assert_eq!(wire.position() as usize, taken * chunk.len());
        drop(read);

        let asked = lean_protocols::MAX_REQUEST_BLOCKS as usize;
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let (_, mut blocks) = lean_store_with_chain(backend, &[1]);
        let Some(SignedBeaconBlock::Lean(SignedBlock { proof, .. })) = blocks.first_mut() else {
            panic!("a lean block");
        };
        proof.proof = vec![0_u8; 512 * 1024].try_into().expect("at the limit");
        let mut chunk = Cursor::new(Vec::new());
        lean_encoding::write_blocks_response(&mut chunk, "test", &blocks)
            .await
            .expect("written");
        let chunk = chunk.into_inner();
        let taken = BLOCKS_RESPONSE_BYTE_BUDGET.div_ceil(blocks[0].encoded_len());
        assert!(taken < asked);

        let mut wire = Cursor::new(chunk.repeat(asked));
        let read = lean_encoding::decode_blocks_response(&mut wire, "test", asked)
            .await
            .expect("cut, not refused");
        let Response::Success {
            payload: ResponsePayload::Blocks(read),
        } = read
        else {
            panic!("a cut answer is an answer");
        };
        assert_eq!(read.len(), taken);
        assert_eq!(wire.position() as usize, taken * chunk.len());
    }

    /// The same for a column answer, under a budget of two sidecars.
    #[tokio::test]
    async fn a_column_answer_is_read_up_to_its_byte_budget() {
        let config = Config::mainnet();
        let sidecars: Vec<_> = (0..4)
            .map(|index| DataColumnSidecar::Fulu(data_column_sidecar(fulu_slot(), index)))
            .collect();
        let size = sidecars[0].to_ssz().len();
        let mut wire = Cursor::new(Vec::new());
        beacon_encoding::write_data_column_sidecars_response(
            &mut wire,
            "test",
            &config,
            mainnet_gvr(),
            &sidecars,
        )
        .await
        .expect("written");
        let wire = wire.into_inner();
        for (budget, taken) in [(2 * size, 2), (2 * size + 1, 3), (usize::MAX, 4)] {
            let read = beacon_encoding::decode_data_column_sidecars_response_within(
                &mut Cursor::new(wire.clone()),
                "test",
                &config,
                mainnet_gvr(),
                usize::MAX,
                budget,
            )
            .await
            .expect("cut, not refused");
            assert_eq!(read.items, sidecars[..taken], "budget {budget}");
        }
    }

    /// A block answer that stops on an error chunk reads as that error, on
    /// both chains' block protocols, whether blocks came before it or none
    /// did: an answer its server cut short (a stored block it could not read,
    /// say) must fail its range batch and be asked of another peer, not pass
    /// for a range whose last slots, or every slot, were empty.
    #[tokio::test]
    async fn a_block_answer_that_stops_on_an_error_chunk_reads_as_that_error() {
        let config = Config::mainnet();
        let beacon_blocks: Vec<_> = (0..2)
            .map(|offset| fulu_block(fulu_slot() + offset, 1))
            .collect();
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let (_, lean_blocks) = lean_store_with_chain(backend, &[1, 2]);
        let message = crate::req_resp::messages::error_message("failed to read blocks");
        let expect_error = |read: Response, what: &str| match read {
            Response::Error { code, message: got } => {
                assert_eq!(code, ResponseCode::SERVER_ERROR, "{what}");
                assert_eq!(got, message, "{what}");
            }
            Response::Success { .. } => panic!("{what}: read as a successful answer"),
        };

        for prefix in [0, 2] {
            let mut wire = Cursor::new(Vec::new());
            beacon_encoding::write_blocks_response(
                &mut wire,
                "test",
                &config,
                mainnet_gvr(),
                &beacon_blocks[..prefix],
            )
            .await
            .expect("written");
            write_error_chunk(&mut wire, "test", ResponseCode::SERVER_ERROR, &message)
                .await
                .expect("written");
            for protocol in [protocols::BLOCKS_BY_RANGE_V2, protocols::BLOCKS_BY_ROOT_V2] {
                let read = codec_for(config.clone())
                    .read_response(
                        &StreamProtocol::new(protocol),
                        &mut Cursor::new(wire.get_ref().clone()),
                    )
                    .await
                    .expect("reads");
                expect_error(read, &format!("beacon {protocol}, {prefix} blocks first"));
            }

            let mut wire = Cursor::new(Vec::new());
            lean_encoding::write_blocks_response(&mut wire, "test", &lean_blocks[..prefix])
                .await
                .expect("written");
            write_error_chunk(&mut wire, "test", ResponseCode::SERVER_ERROR, &message)
                .await
                .expect("written");
            for protocol in [
                lean_protocols::BLOCKS_BY_RANGE_V1,
                lean_protocols::BLOCKS_BY_ROOT_V1,
            ] {
                let read = Codec::lean()
                    .read_response(
                        &StreamProtocol::new(protocol),
                        &mut Cursor::new(wire.get_ref().clone()),
                    )
                    .await
                    .expect("reads");
                expect_error(read, &format!("lean {protocol}, {prefix} blocks first"));
            }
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
                .canonical_data_column_sidecars(gloas_slot(), gloas_slot(), columns, usize::MAX)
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

    fn envelope_at(slot: u64, byte: u8) -> SignedExecutionPayloadEnvelope {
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

    /// A heze envelope goes out under the heze digest and comes back as
    /// heze's container; the same bytes under the gloas digest are refused,
    /// since the context no longer matches the payload's slot.
    #[tokio::test]
    async fn a_heze_envelope_round_trips_under_the_heze_digest_only() {
        let config =
            gloas_config().with_fork_epoch(ForkName::Heze, gloas_config().gloas_fork_epoch + 64);
        let heze_epoch = config.fork_epoch(ForkName::Heze);
        let slot = heze_epoch * preset::slots_per_epoch() + 1;
        let envelope = crate::beacon::encoding::test_support::heze_envelope(
            Root::repeat_byte(1),
            slot,
            Root::repeat_byte(1),
        );
        assert_eq!(envelope.fork(), ForkName::Heze);
        let stream_protocol =
            StreamProtocol::new(protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1);

        let mut buffer = Cursor::new(Vec::new());
        codec_for(config.clone())
            .write_response(
                &stream_protocol,
                &mut buffer,
                Response::success(ResponsePayload::ExecutionPayloadEnvelopes(vec![
                    envelope.clone(),
                ])),
            )
            .await
            .expect("writes");
        let bytes = buffer.into_inner();
        assert_eq!(
            bytes[1..5],
            compute_fork_digest(&config, mainnet_gvr(), heze_epoch)
        );
        let decoded = codec_for(config.clone())
            .read_response(&stream_protocol, &mut Cursor::new(bytes))
            .await
            .expect("reads");
        match decoded {
            Response::Success {
                payload: ResponsePayload::ExecutionPayloadEnvelopes(decoded),
            } => assert_eq!(decoded, vec![envelope.clone()]),
            other => panic!("decoded as {other:?}"),
        }

        let gloas_digest = compute_fork_digest(&config, mainnet_gvr(), config.gloas_fork_epoch);
        let mut buffer = Cursor::new(Vec::new());
        write_success_chunk(&mut buffer, "test", &gloas_digest, envelope.to_ssz())
            .await
            .expect("writes");
        let result = codec_for(config)
            .read_response(&stream_protocol, &mut Cursor::new(buffer.into_inner()))
            .await;
        assert!(result.is_err());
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

    /// What `protocol`'s reader makes of a request declaring `size` bytes, off
    /// a stream holding nothing but that declaration.
    async fn request_declaring(protocol: &'static str, size: usize) -> io::Error {
        codec_entering(ForkName::Deneb)
            .read_request(
                &StreamProtocol::new(protocol),
                &mut NothingMore::after(length_prefix(size)),
            )
            .await
            .expect_err("no request is that long")
    }

    /// A request whose declared length its type cannot have is refused on every
    /// protocol with none of its frame read, whichever side of the bounds it is
    /// on, and up to the payload cap that would otherwise be decompressed.
    #[tokio::test]
    async fn a_request_of_a_length_its_type_cannot_have_is_refused_unread() {
        for (protocol, smallest, largest) in REQUEST_SIZES {
            let declared = [smallest.checked_sub(1), Some(largest + 1)];
            for size in declared.into_iter().flatten().chain([MAX_PAYLOAD_SIZE]) {
                let error = request_declaring(protocol, size).await;
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidData,
                    "{protocol}, {size} bytes: {error}"
                );
            }
        }
    }

    /// A protocol id this node has no request for is refused before anything is
    /// read for it.
    #[tokio::test]
    async fn a_request_on_an_unknown_protocol_is_refused_unread() {
        let protocol = StreamProtocol::new("/eth2/beacon_chain/req/unknown/1/ssz_snappy");
        let error = codec()
            .read_request(&protocol, &mut NothingMore::after(Vec::new()))
            .await
            .expect_err("no such request");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    /// The body of a request on `protocol` that takes `size` bytes, which is
    /// one of its two bounds.
    fn request_body(protocol: &str, size: usize) -> Vec<u8> {
        let mut body = vec![0; size];
        match protocol {
            lean_protocols::BLOCKS_BY_ROOT_V1 => body[0] = 4,
            protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1 => body[16] = 20,
            protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1 if size > 0 => {
                let identifier = DataColumnsByRootIdentifier {
                    block_root: Root::ZERO,
                    columns: vec![0; preset::NUMBER_OF_COLUMNS]
                        .try_into()
                        .expect("every column"),
                };
                let identifiers = vec![identifier; protocols::MAX_REQUEST_BLOCKS_DENEB as usize];
                body = DataColumnsByRootIdentifiers::try_from(identifiers)
                    .expect("at the limit")
                    .to_ssz();
            }
            _ => {}
        }
        assert_eq!(body.len(), size, "{protocol}");
        body
    }

    /// The bounds take in the smallest and the largest request a peer may make.
    #[tokio::test]
    async fn a_request_at_either_bound_is_read() {
        for (protocol, smallest, largest) in REQUEST_SIZES {
            for size in [smallest, largest] {
                let mut wire = Cursor::new(Vec::new());
                write_payload(&mut wire, &request_body(protocol, size))
                    .await
                    .expect("written");
                wire.set_position(0);
                let read = codec_entering(ForkName::Deneb)
                    .read_request(&StreamProtocol::new(protocol), &mut wire)
                    .await;
                assert!(read.is_ok(), "{protocol}, {size} bytes: {read:?}");
            }
        }
    }

    /// The instant the request tests read at.
    const CLOCK_MS: u64 = 2_000_000_000_000;

    /// A codec whose wall clock, at [`CLOCK_MS`], has just entered `fork`'s
    /// first epoch on [`every_digest_config`]'s schedule.
    fn codec_entering(fork: ForkName) -> Codec {
        let mut config = every_digest_config();
        let epoch_ms = config.slot_duration_ms * preset::slots_per_epoch();
        let since_genesis_ms = config.fork_epoch(fork) * epoch_ms;
        assert_eq!(since_genesis_ms % 1_000, 0, "a whole second after genesis");
        config.genesis_time = (CLOCK_MS - since_genesis_ms) / 1_000;
        let codec = codec_for(config).at(|| CLOCK_MS);
        assert_eq!(codec.fork_now(), Some(fork));
        codec
    }

    /// What `codec` reads off a whole `beacon_blocks_by_root/2` request naming
    /// `roots` roots.
    async fn read_by_root_request(mut codec: Codec, roots: usize) -> io::Result<Request> {
        let protocol = StreamProtocol::new(protocols::BLOCKS_BY_ROOT_V2);
        let mut wire = Cursor::new(Vec::new());
        write_payload(&mut wire, &vec![0; roots * 32])
            .await
            .expect("written");
        wire.set_position(0);
        codec.read_request(&protocol, &mut wire).await
    }

    /// Assert that `codec` reads a by-root request of `roots` roots, every one
    /// of them decoded.
    async fn assert_reads_roots(codec: Codec, roots: usize, at: &str) {
        let read = read_by_root_request(codec, roots).await;
        let Ok(Request::BlocksByRoot(request)) = read else {
            panic!("{roots} roots at {at}: read as {read:?}");
        };
        assert_eq!(request.roots.len(), roots, "{roots} roots at {at}");
    }

    /// Assert that `codec` refuses a by-root request of `roots` roots from its
    /// length alone, with none of its frame read.
    async fn assert_refuses_roots_unread(mut codec: Codec, roots: usize, at: &str) {
        let protocol = StreamProtocol::new(protocols::BLOCKS_BY_ROOT_V2);
        let mut wire = NothingMore::after(length_prefix(roots * 32));
        let read = codec.read_request(&protocol, &mut wire).await;
        let Err(error) = read else {
            panic!("{roots} roots at {at}: read as {read:?}");
        };
        let what = format!("{roots} roots at {at}: {error}");
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{what}");
    }

    /// Deneb lowered a by-root request's limit from 1,024 roots to 128, so the
    /// same request of 129 is read in capella's last millisecond and refused
    /// unread from deneb's first on.
    #[tokio::test]
    async fn a_by_root_request_of_129_roots_is_read_until_deneb_and_refused_unread_from_it() {
        let at_deneb = codec_entering(ForkName::Deneb);
        let before = at_deneb.clone().at(|| CLOCK_MS - 1);
        assert_eq!(before.fork_now(), Some(ForkName::Capella));
        assert_reads_roots(before, 129, "capella's last millisecond").await;

        let later = at_deneb.clone().at(|| CLOCK_MS + 60_000);
        assert_eq!(later.fork_now(), Some(ForkName::Deneb));
        assert_refuses_roots_unread(at_deneb, 129, "deneb's first millisecond").await;
        assert_refuses_roots_unread(later, 129, "a minute into deneb").await;
    }

    /// Before deneb a by-root request names up to 1,024 roots, all of them
    /// read, and one of 1,025 is refused from its length.
    #[tokio::test]
    async fn before_deneb_a_by_root_request_holds_1024_roots() {
        let forks = [
            ForkName::Phase0,
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
        ];
        for fork in forks {
            let at = fork.to_string();
            assert_reads_roots(codec_entering(fork), 1_024, &at).await;
            assert_refuses_roots_unread(codec_entering(fork), 1_025, &at).await;
        }
    }

    /// From deneb on a by-root request names up to 128 roots, and one of 129
    /// is refused from its length.
    #[tokio::test]
    async fn from_deneb_a_by_root_request_holds_128_roots() {
        let forks = [
            ForkName::Deneb,
            ForkName::Electra,
            ForkName::Fulu,
            ForkName::Gloas,
        ];
        for fork in forks {
            let at = fork.to_string();
            assert_reads_roots(codec_entering(fork), 128, &at).await;
            assert_refuses_roots_unread(codec_entering(fork), 129, &at).await;
        }
    }

    /// A lean node has no beacon fork to bound a `beacon_blocks_by_root/2`
    /// request by, so it refuses one before reading a byte of it.
    #[tokio::test]
    async fn a_lean_codec_refuses_a_beacon_by_root_request_unread() {
        let protocol = StreamProtocol::new(protocols::BLOCKS_BY_ROOT_V2);
        let read = Codec::lean()
            .read_request(&protocol, &mut NothingMore::after(Vec::new()))
            .await;
        let Err(error) = read else {
            panic!("read as {read:?}");
        };
        assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{error}");
    }

    /// An answer of one chunk that is an error carries an `ErrorMessage`, not
    /// the protocol's container: one of 257 bytes is refused from its length
    /// alone, and one of 256 is read whole.
    #[tokio::test]
    async fn a_single_chunk_error_is_bounded_by_its_message_before_it_is_read() {
        let message = ErrorMessage::try_from(vec![b'x'; 256]).expect("at the limit");
        for (protocol, _) in SINGLE_CHUNK_RESPONSE_SIZES {
            for code in [1, 2, 3, 4, 139].map(ResponseCode::from) {
                let what = format!("{protocol}, {code:?}");
                for size in [257, MAX_PAYLOAD_SIZE] {
                    let mut wire = vec![code.into()];
                    wire.extend(length_prefix(size));
                    let error = codec()
                        .read_response(
                            &StreamProtocol::new(protocol),
                            &mut NothingMore::after(wire),
                        )
                        .await
                        .expect_err("no message is that long");
                    assert_eq!(error.kind(), io::ErrorKind::InvalidData, "{what}: {error}");
                }

                let mut wire = Cursor::new(Vec::new());
                write_error_chunk(&mut wire, "test", code, &message)
                    .await
                    .expect("written");
                wire.set_position(0);
                let read = codec()
                    .read_response(&StreamProtocol::new(protocol), &mut wire)
                    .await;
                let Ok(Response::Error {
                    code: got,
                    message: why,
                }) = read
                else {
                    panic!("{what}: read as {read:?}");
                };
                assert_eq!((got, why), (code, message.clone()), "{what}");
            }
        }
    }

    /// A success answer of one chunk has one length per protocol: any other is
    /// refused from its length alone.
    #[tokio::test]
    async fn a_single_chunk_answer_of_another_length_is_refused_unread() {
        for (protocol, size) in SINGLE_CHUNK_RESPONSE_SIZES {
            for declared in [0, size - 1, size + 1, MAX_PAYLOAD_SIZE] {
                let mut wire = vec![ResponseCode::SUCCESS.into()];
                wire.extend(length_prefix(declared));
                let error = codec()
                    .read_response(
                        &StreamProtocol::new(protocol),
                        &mut NothingMore::after(wire),
                    )
                    .await
                    .expect_err("no answer is that long");
                assert_eq!(
                    error.kind(),
                    io::ErrorKind::InvalidData,
                    "{protocol}, {declared} bytes: {error}"
                );
            }

            let mut wire = Cursor::new(Vec::new());
            write_success_chunk(&mut wire, "test", NO_CONTEXT, vec![0; size])
                .await
                .expect("written");
            wire.set_position(0);
            let read = codec()
                .read_response(&StreamProtocol::new(protocol), &mut wire)
                .await;
            assert!(
                matches!(read, Ok(Response::Success { .. })),
                "{protocol}: read as {read:?}"
            );
        }
    }

    /// Mainnet's schedule with gloas after its last blob-schedule entry and
    /// heze after gloas, so that every fork and every entry has a digest of
    /// its own.
    fn every_digest_config() -> Config {
        let base = Config::mainnet();
        let last_entry = base.blob_schedule.iter().map(|entry| entry.epoch).max();
        let gloas_fork_epoch = last_entry.expect("mainnet schedules blobs") + 64;
        Config {
            gloas_fork_epoch,
            heze_fork_epoch: HezeForkEpoch(gloas_fork_epoch + 64),
            ..base
        }
    }

    /// What reading an answer on `protocol` makes of a success chunk under
    /// `digest`, with `rest` after the digest and nothing after that.
    async fn chunk_holding(protocol: &'static str, digest: [u8; 4], rest: Vec<u8>) -> io::Error {
        let mut wire = vec![ResponseCode::SUCCESS.into()];
        wire.extend(digest);
        wire.extend(rest);
        codec_for(every_digest_config())
            .read_response(
                &StreamProtocol::new(protocol),
                &mut NothingMore::after(wire),
            )
            .await
            .expect_err("no such chunk")
    }

    const BLOCK_PROTOCOLS: [&str; 2] =
        [protocols::BLOCKS_BY_RANGE_V2, protocols::BLOCKS_BY_ROOT_V2];
    const COLUMN_PROTOCOLS: [&str; 2] = [
        protocols::DATA_COLUMN_SIDECARS_BY_RANGE_V1,
        protocols::DATA_COLUMN_SIDECARS_BY_ROOT_V1,
    ];
    const ENVELOPE_PROTOCOLS: [&str; 2] = [
        protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_RANGE_V1,
        protocols::EXECUTION_PAYLOAD_ENVELOPES_BY_ROOT_V1,
    ];

    /// A chunk's context bytes settle whether it can hold an item of its
    /// protocol: a digest the chain never uses, one of a fork before columns on
    /// a column protocol and one of a fork before envelopes on an envelope
    /// protocol end the answer before even the payload's length is read.
    #[tokio::test]
    async fn a_chunk_under_a_digest_its_protocol_has_no_item_at_is_refused_unread() {
        let schedule = ForkSchedule::new(&every_digest_config(), mainnet_gvr());
        let digests_before = |fork: ForkName| {
            let before = schedule.entries().iter().filter(|entry| entry.fork < fork);
            before.map(|entry| entry.digest).collect::<Vec<_>>()
        };
        let before_columns = digests_before(ForkName::Fulu);
        let before_envelopes = digests_before(ForkName::Gloas);
        assert_eq!(before_columns.len(), 6, "phase0 through electra");
        assert!(
            before_envelopes.len() > 7,
            "fulu's blob-schedule entries too"
        );

        for (protocols, refused) in [
            (BLOCK_PROTOCOLS, Vec::new()),
            (COLUMN_PROTOCOLS, before_columns),
            (ENVELOPE_PROTOCOLS, before_envelopes),
        ] {
            for protocol in protocols {
                for digest in refused.iter().copied().chain([[0xde, 0xad, 0xbe, 0xef]]) {
                    let error = chunk_holding(protocol, digest, Vec::new()).await;
                    assert_eq!(
                        error.kind(),
                        io::ErrorKind::InvalidData,
                        "{protocol}, {digest:02x?}: {error}"
                    );
                }
            }
        }
    }

    /// Under a digest the protocol does have items at, a chunk whose declared
    /// length none of that fork's items has is refused with its frame unread.
    #[tokio::test]
    async fn a_chunk_of_a_length_its_forks_items_cannot_have_is_refused_unread() {
        let config = every_digest_config();
        let fulu_bound = size_bounds::max_fulu_data_column_sidecar_size(&config);
        let gloas_bound = size_bounds::max_data_column_sidecar_size(&config);
        let smallest_envelope = envelope_at(0, 0).to_ssz().len();
        for entry in ForkSchedule::new(&config, mainnet_gvr()).entries() {
            let fork = entry.fork;
            let largest_block = match fork {
                ForkName::Phase0 | ForkName::Altair => largest_block(fork, 0).to_ssz().len(),
                _ => MAX_PAYLOAD_SIZE,
            };
            let mut cases = vec![(
                BLOCK_PROTOCOLS,
                smallest_block(fork, 0).to_ssz().len(),
                largest_block,
            )];
            if fork == ForkName::Fulu {
                let smallest = data_column_sidecar(0, 0).to_ssz().len();
                cases.push((COLUMN_PROTOCOLS, smallest, fulu_bound));
            }
            if fork == ForkName::Gloas {
                let smallest = gloas_data_column_sidecar(0, 0).to_ssz().len();
                cases.push((COLUMN_PROTOCOLS, smallest, gloas_bound));
                cases.push((ENVELOPE_PROTOCOLS, smallest_envelope, MAX_PAYLOAD_SIZE));
            }
            for (protocols, smallest, largest) in cases {
                for protocol in protocols {
                    for size in [smallest - 1, largest + 1] {
                        let error =
                            chunk_holding(protocol, entry.digest, length_prefix(size)).await;
                        assert_eq!(
                            error.kind(),
                            io::ErrorKind::InvalidData,
                            "{protocol}, {fork}, {size} bytes: {error}"
                        );
                    }
                }
            }
        }
    }

    /// Blocks of every fork, the smallest there are and phase0's and altair's
    /// largest, in the first and the last epoch of every digest the chain uses,
    /// are read back: checking the digest and the length ahead of the payload
    /// refuses no block a sync from genesis asks for.
    #[tokio::test]
    async fn a_block_under_any_digest_of_the_chain_is_read() {
        let config = every_digest_config();
        let schedule = ForkSchedule::new(&config, mainnet_gvr());
        let entries = schedule.entries();
        let mut blocks = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            let first = entry.activation_epoch * preset::slots_per_epoch();
            let last = match entries.get(index + 1) {
                Some(next) => next.activation_epoch * preset::slots_per_epoch() - 1,
                None => first + 10 * preset::slots_per_epoch(),
            };
            blocks.extend([first, last].map(|slot| smallest_block(entry.fork, slot)));
            if entry.fork <= ForkName::Altair {
                blocks.push(largest_block(entry.fork, first));
            }
        }
        let forks: HashSet<_> = entries.iter().map(|entry| entry.fork).collect();
        assert_eq!(forks.len(), ForkName::ALL.len(), "every fork has a digest");

        let mut wire = Cursor::new(Vec::new());
        beacon_encoding::write_blocks_response(&mut wire, "test", &config, mainnet_gvr(), &blocks)
            .await
            .expect("written");
        wire.set_position(0);
        let read = codec_for(config)
            .read_response(
                &StreamProtocol::new(protocols::BLOCKS_BY_RANGE_V2),
                &mut wire,
            )
            .await;
        let Ok(Response::Success {
            payload: ResponsePayload::Blocks(read),
        }) = read
        else {
            panic!("read as {read:?}");
        };
        assert_eq!(read, blocks);
    }
}
