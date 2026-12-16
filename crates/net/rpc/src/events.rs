//! `GET /lean/v0/events` — Server-Sent Events stream of chain events.
//!
//! The [`ethlambda_blockchain::BlockChainServer`] actor publishes
//! [`ethlambda_blockchain::ChainEvent`]s on the [`EventBus`]; this read-only
//! handler subscribes a new receiver per connection and forwards each event as
//! one SSE frame. The flow is strictly one-directional (actor → bus → SSE), so
//! RPC never writes into the actor.
//!
//! Framing: the topic name goes on the SSE `event:` line
//! ([`ethlambda_blockchain::ChainEvent::topic`]) and the `data:` line carries
//! the event's flat JSON payload; the topic is never repeated inside the body.
//! Each event is encoded and framed once, by the first subscriber that
//! streams it, and every subscriber writes those same bytes
//! ([`ethlambda_blockchain::SharedEvent::sse_frame_with`]).
//!
//! Filtering: `?topics=head,block` (comma-separated [`Topic`] names from
//! [`Topic::LEAN`]) selects which events to stream. `topics` is required
//! (matching the Beacon API): a missing, empty, or unknown value is a 400.
//! The stream subscribes to those topics' channels alone
//! ([`EventBus::subscribe_topics`]), so events of other topics never wake it.
//!
//! The stream itself ([`sse_response`]) is shared with the Beacon API's
//! `/eth/v1/events` (`crate::beacon::events`), which differs only in how it
//! reads `topics` and words a refusal.
//!
//! Shutdown: a stream ends when the server's [`ShutdownSignal`] fires. Without
//! that, a connected subscriber would keep graceful shutdown waiting forever,
//! since the router's own [`EventBus`] clone keeps the channel open.

use std::{
    convert::Infallible,
    future::Future as _,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Extension, Router,
    body::{Body, Bytes},
    extract::Query,
    http::{HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_blockchain::{ChainEvent, EventBus, Received, Topic, TopicSubscription};
use ethlambda_storage::Store;
use futures_util::{Stream, StreamExt as _};
use serde::Deserialize;
use tokio::{
    sync::OwnedSemaphorePermit,
    time::{Instant, Sleep},
};
use tokio_util::sync::{CancellationToken, WaitForCancellationFutureOwned};

/// What a response waits on to learn that the HTTP server it arrived on is
/// shutting down.
///
/// Every router the server serves carries it as an [`Extension`] (see
/// `crate::serve`), so a response that would otherwise never finish can end
/// itself when the server starts shutting down. It holds a child of the
/// server's token and exposes only [`ShutdownSignal::cancelled`], so a handler
/// can wait for shutdown but never trigger it.
///
/// Handlers extract it as an `Option`: a router served some other way (a
/// test, or a caller of `build_beacon_api_router` serving it with plain
/// `axum::serve`) has no signal, and its streams then end only when the
/// client leaves, rather than the request failing for a missing extension.
#[derive(Clone)]
pub(crate) struct ShutdownSignal(CancellationToken);

impl ShutdownSignal {
    /// A signal that fires when `server` is cancelled. It holds a child token,
    /// which cannot cancel `server`.
    pub(crate) fn of(server: &CancellationToken) -> Self {
        Self(server.child_token())
    }

    /// Resolves once the server starts shutting down.
    pub(crate) fn cancelled(self) -> WaitForCancellationFutureOwned {
        self.0.cancelled_owned()
    }
}

#[derive(Deserialize)]
struct EventsParams {
    topics: Option<String>,
}

async fn get_events(
    Extension(events): Extension<EventBus>,
    shutdown: Option<Extension<ShutdownSignal>>,
    Query(params): Query<EventsParams>,
) -> Response {
    // `topics` is required, matching the Beacon API: a missing or empty value
    // is a 400, as is any unknown topic name. See docs/rpc.md.
    //
    // The parsed selection lives here, in the sole consumer that filters, not
    // in the bus: a plain `Vec` since there are only a handful of topics.
    let topics: Vec<Topic> = match params.topics.as_deref() {
        None | Some("") => {
            return (
                StatusCode::BAD_REQUEST,
                "missing required query parameter: topics",
            )
                .into_response();
        }
        Some(list) => match list
            .split(',')
            .map(|name| Topic::parse_accepted(name, Topic::LEAN))
            .collect()
        {
            Ok(topics) => topics,
            Err(err) => return (StatusCode::BAD_REQUEST, err.to_string()).into_response(),
        },
    };

    sse_response(
        &events,
        topics,
        shutdown.map(|Extension(signal)| signal),
        None,
    )
}

/// An SSE response streaming every event on `events` whose topic is in
/// `topics`, from now on, until `shutdown` fires. With no signal, the stream
/// ends only when the client leaves; see [`ShutdownSignal`].
///
/// `admission` is the subscriber slot the stream occupies, if the caller took
/// one: it lives as long as the stream does and is given back when the
/// client leaves or the server shuts down.
///
/// The headers are the ones an SSE stream needs: `content-type:
/// text/event-stream`, `cache-control: no-cache`, and `X-Accel-Buffering:
/// no`, which tells an nginx reverse proxy not to buffer the stream (it would
/// otherwise hold events back until a buffer fills). The body is
/// [`EventFrames`].
pub(crate) fn sse_response(
    events: &EventBus,
    topics: Vec<Topic>,
    shutdown: Option<ShutdownSignal>,
    admission: Option<OwnedSemaphorePermit>,
) -> Response {
    let shutdown = async move {
        match shutdown {
            Some(signal) => signal.cancelled().await,
            None => std::future::pending().await,
        }
    };
    let frames = EventFrames::new(
        events.subscribe_topics(&topics),
        KEEP_ALIVE_INTERVAL,
        admission,
    );
    let mut response = Response::new(Body::from_stream(frames.take_until(shutdown)));
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/event-stream"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-cache"));
    headers.insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

/// How long a stream may stay silent before it writes a keep-alive comment,
/// so proxies and clients do not take an idle stream for a dead one: axum's
/// `KeepAlive` default.
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(15);

/// The keep-alive comment: an empty SSE comment line, which clients ignore.
const KEEP_ALIVE_FRAME: &[u8] = b":\n\n";

/// The most events one write carries: a burst already queued for a client
/// (a slot's attestations, say) goes out in a few writes rather than one per
/// event.
const MAX_COALESCE_FRAMES: usize = 16;

/// The most bytes one write gathers from several events. A single larger
/// frame still goes out, alone.
const MAX_COALESCE_BYTES: usize = 32 * 1024;

/// The body of an event stream: the subscription's events as SSE frames, in
/// the order the bus emitted them.
///
/// Each frame is the one every subscriber shares
/// ([`ethlambda_blockchain::SharedEvent::sse_frame_with`]), so nothing is
/// encoded or framed per subscriber. A write carries one event's frame as it
/// is, without a copy, when that is all that is waiting; when more are
/// already queued, as many as [`MAX_COALESCE_FRAMES`] and
/// [`MAX_COALESCE_BYTES`] allow are copied into one buffer and go out in one
/// write. A gap where the client fell behind is written in place as the
/// comment `: error - dropped N messages`, and a stream silent for
/// [`KEEP_ALIVE_INTERVAL`] writes [`KEEP_ALIVE_FRAME`].
///
/// The stream ends when the bus does (every sender dropped, which in
/// practice is shutdown, through [`ShutdownSignal`] instead).
struct EventFrames {
    subscription: TopicSubscription,
    /// A frame received but kept for the next write, which the last one had
    /// no room for.
    carried: Option<Arc<[u8]>>,
    keep_alive_interval: Duration,
    /// Created on the first poll, inside the runtime, and pushed back after
    /// every write.
    keep_alive: Option<Pin<Box<Sleep>>>,
    /// The subscriber slot the stream occupies, given back when it is
    /// dropped.
    _admission: Option<OwnedSemaphorePermit>,
}

impl EventFrames {
    fn new(
        subscription: TopicSubscription,
        keep_alive_interval: Duration,
        admission: Option<OwnedSemaphorePermit>,
    ) -> Self {
        Self {
            subscription,
            carried: None,
            keep_alive_interval,
            keep_alive: None,
            _admission: admission,
        }
    }

    /// The next write: every frame already waiting, in emission order, up to
    /// the coalescing bounds, with a gap's comment where the gap was found.
    /// `Pending` when nothing is waiting, `Ready(None)` once the subscription
    /// has ended and everything it held was written.
    fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<Option<Bytes>> {
        let mut write = Write::default();
        if let Some(frame) = self.carried.take() {
            write.push_frame(frame);
        }
        let mut ended = false;
        let mut waiting = false;
        for _ in 0..MAX_COALESCE_FRAMES {
            let received = match self.subscription.poll_recv(cx) {
                Poll::Ready(Some(received)) => received,
                Poll::Ready(None) => {
                    ended = true;
                    break;
                }
                Poll::Pending => {
                    waiting = true;
                    break;
                }
            };
            match received {
                Received::Event(event) => {
                    // A payload that fails to encode is skipped, not fatal.
                    let Some(frame) = event.sse_frame_with(encode_event) else {
                        continue;
                    };
                    if !write.fits(frame.len()) {
                        self.carried = Some(frame);
                        break;
                    }
                    write.push_frame(frame);
                }
                // A slow client falls behind and the bounded broadcast
                // channel overwrites events it never read; skip past the gap
                // rather than ending the stream. The stream is best-effort by
                // contract: clients re-sync via the blocks endpoints.
                //
                // The marker is an SSE comment frame, `: error - dropped N
                // messages`. Comment lines are invisible to browser
                // `EventSource` consumers (only raw-stream readers see them),
                // so this is a best-effort signal, not a guarantee.
                Received::Lagged(skipped) => {
                    tracing::debug!(skipped, "SSE client lagged; dropped chain events");
                    write.push_comment(skipped);
                }
            }
        }
        match write.into_bytes() {
            Some(bytes) => Poll::Ready(Some(bytes)),
            None if ended => Poll::Ready(None),
            // Every event taken failed to encode and more may be waiting:
            // come back for them after other tasks have run.
            None if !waiting => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            None => Poll::Pending,
        }
    }
}

impl Stream for EventFrames {
    type Item = Result<Bytes, Infallible>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = self.get_mut();
        let polled = this.poll_write(cx);
        let interval = this.keep_alive_interval;
        let keep_alive = this
            .keep_alive
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(interval)));
        let written = match polled {
            Poll::Ready(Some(bytes)) => bytes,
            Poll::Ready(None) => return Poll::Ready(None),
            Poll::Pending => {
                if keep_alive.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                Bytes::from_static(KEEP_ALIVE_FRAME)
            }
        };
        keep_alive.as_mut().reset(Instant::now() + interval);
        Poll::Ready(Some(Ok(written)))
    }
}

/// The bytes of one write.
#[derive(Default)]
enum Write {
    #[default]
    Empty,
    /// One event's shared frame, written as it is.
    Frame(Arc<[u8]>),
    /// Several parts copied into one buffer, so they go out in one write;
    /// `frames` of them are events, the rest gap comments.
    Joined { bytes: Vec<u8>, frames: usize },
}

impl Write {
    fn frames(&self) -> usize {
        match self {
            Write::Empty => 0,
            Write::Frame(_) => 1,
            Write::Joined { frames, .. } => *frames,
        }
    }

    fn len(&self) -> usize {
        match self {
            Write::Empty => 0,
            Write::Frame(frame) => frame.len(),
            Write::Joined { bytes, .. } => bytes.len(),
        }
    }

    /// Whether a frame of `len` bytes may join this write: always as its
    /// first event, otherwise within the coalescing bounds.
    fn fits(&self, len: usize) -> bool {
        let frames = self.frames();
        frames == 0
            || (frames < MAX_COALESCE_FRAMES
                && self.len().saturating_add(len) <= MAX_COALESCE_BYTES)
    }

    fn push_frame(&mut self, frame: Arc<[u8]>) {
        *self = match std::mem::take(self) {
            Write::Empty => Write::Frame(frame),
            joining => {
                let frames = joining.frames() + 1;
                let mut bytes = joining.into_buffer(frame.len());
                bytes.extend_from_slice(&frame);
                Write::Joined { bytes, frames }
            }
        };
    }

    fn push_comment(&mut self, skipped: u64) {
        let comment = format!(": error - dropped {skipped} messages\n\n");
        let frames = self.frames();
        let mut bytes = std::mem::take(self).into_buffer(comment.len());
        bytes.extend_from_slice(comment.as_bytes());
        *self = Write::Joined { bytes, frames };
    }

    /// The write's bytes so far as a buffer with room for `more`.
    fn into_buffer(self, more: usize) -> Vec<u8> {
        match self {
            Write::Empty => Vec::with_capacity(more),
            Write::Frame(frame) => {
                let mut bytes = Vec::with_capacity(frame.len() + more);
                bytes.extend_from_slice(&frame);
                bytes
            }
            Write::Joined { mut bytes, .. } => {
                bytes.reserve(more);
                bytes
            }
        }
    }

    /// The write, `None` when it is empty.
    fn into_bytes(self) -> Option<Bytes> {
        match self {
            Write::Empty => None,
            Write::Frame(frame) => Some(Bytes::from_owner(frame)),
            Write::Joined { bytes, .. } => Some(Bytes::from(bytes)),
        }
    }
}

/// An event's `data:` line: its flat JSON payload.
fn encode_event(event: &ChainEvent) -> Option<String> {
    serde_json::to_string(event)
        .inspect_err(|err| tracing::warn!(%err, "Failed to serialize SSE chain event"))
        .ok()
}

pub(crate) fn routes() -> Router<Store> {
    Router::new().route("/lean/v0/events", get(get_events))
}

#[cfg(test)]
mod tests {
    use axum::{
        Extension,
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_blockchain::{ChainEvent, EventBus, Topic};
    use ethlambda_storage::{Store, backend::InMemoryBackend};
    use ethlambda_types::constants::DEFAULT_MILLISECONDS_PER_SLOT;
    use futures_util::StreamExt;
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use std::time::Duration;
    use tower::ServiceExt;

    use crate::test_utils::create_test_state;

    async fn events_response(events: &EventBus, uri: &str) -> axum::response::Response {
        let store = Store::from_anchor_state(
            Arc::new(InMemoryBackend::new()),
            create_test_state(),
            DEFAULT_MILLISECONDS_PER_SLOT,
        );
        // No `ShutdownSignal` layer: a router served outside `crate::serve`
        // must still answer.
        let app = crate::test_utils::test_api_router(store).layer(Extension(events.clone()));
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn first_frame(resp: axum::response::Response) -> String {
        let mut body = resp.into_body().into_data_stream();
        let chunk = body.next().await.unwrap().unwrap();
        String::from_utf8_lossy(&chunk).into_owned()
    }

    #[tokio::test]
    async fn events_streams_head_with_flat_payload() {
        let events = EventBus::new(16);

        // Issue the request first so the handler subscribes its receiver
        // before we publish — `emit` drops events with no live receivers.
        let resp = events_response(&events, "/lean/v0/events?topics=head").await;
        assert_eq!(resp.status(), StatusCode::OK);

        events.emit(ChainEvent::Head {
            slot: 3,
            block: Default::default(),
            state: Default::default(),
        });

        let text = first_frame(resp).await;

        // Topic on the `event:` line...
        assert!(
            text.contains("event:head") || text.contains("event: head"),
            "missing head event name in frame: {text}"
        );
        // ...and a flat payload: the variant's own fields (`slot`, `block`,
        // `state`) at the top level, `slot` as a plain number, with no
        // `event`/`data` wrapper keys inside the JSON body (the #460
        // double-tag bug).
        assert!(
            text.contains("\"slot\":3"),
            "missing top-level slot in frame: {text}"
        );
        assert!(
            text.contains("\"block\":") && text.contains("\"state\":"),
            "missing beacon-aligned block/state fields in frame: {text}"
        );
        assert!(
            !text.contains("\"data\":") && !text.contains("\"event\":"),
            "payload is not flat: {text}"
        );
    }

    #[tokio::test]
    async fn events_topics_filter_skips_unmatched() {
        let events = EventBus::new(16);

        let resp = events_response(&events, "/lean/v0/events?topics=head").await;
        assert_eq!(resp.status(), StatusCode::OK);

        // The block event lands first but is filtered out server-side, so the
        // first frame on the wire must be the head event.
        events.emit(ChainEvent::Block {
            slot: 1,
            block: Default::default(),
        });
        events.emit(ChainEvent::Head {
            slot: 2,
            block: Default::default(),
            state: Default::default(),
        });

        let text = first_frame(resp).await;
        assert!(
            text.contains("event:head") || text.contains("event: head"),
            "missing head event name in frame: {text}"
        );
        // Check the SSE `event:` topic line, not the body: every event now
        // carries a `block` *field*, so a substring check for "block" would
        // false-positive on the head payload itself.
        assert!(
            !text.contains("event:block") && !text.contains("event: block"),
            "filtered block event leaked into the stream: {text}"
        );
    }

    #[tokio::test]
    async fn events_lagged_subscriber_gets_dropped_comment() {
        // Capacity 2: emitting 3 events before anything is read forces the
        // broadcast channel to overwrite the oldest one, so the subscriber's
        // next recv() reports RecvError::Lagged(1).
        let events = EventBus::new(2);

        let resp = events_response(&events, "/lean/v0/events?topics=head").await;
        assert_eq!(resp.status(), StatusCode::OK);

        // Emit before polling the body: the handler already subscribed while
        // handling the request above, so these land in the channel unread.
        for slot in 1..=3 {
            events.emit(ChainEvent::Head {
                slot,
                block: Default::default(),
                state: Default::default(),
            });
        }

        // The lag comment should appear among the first frames, ahead of (or
        // interleaved with) the surviving head events.
        let mut body = resp.into_body().into_data_stream();
        let mut frames = String::new();
        for _ in 0..4 {
            let Some(chunk) = body.next().await else {
                break;
            };
            frames.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            if frames.contains("error - dropped") {
                break;
            }
        }
        assert!(
            frames.contains(": error - dropped 1 messages"),
            "missing lagged-client comment frame: {frames}"
        );
    }

    #[tokio::test]
    async fn events_streams_attestation_with_nested_data() {
        use ethlambda_types::attestation::AttestationData;
        use ethlambda_types::checkpoint::Checkpoint;

        let events = EventBus::new(16);

        let resp = events_response(&events, "/lean/v0/events?topics=attestation").await;
        assert_eq!(resp.status(), StatusCode::OK);

        events.emit(ChainEvent::Attestation {
            validator_id: 7,
            data: AttestationData {
                slot: 12,
                head: Checkpoint::default(),
                target: Checkpoint::default(),
                source: Checkpoint::default(),
            },
        });

        let text = first_frame(resp).await;

        assert!(
            text.contains("event:attestation") || text.contains("event: attestation"),
            "missing attestation event name in frame: {text}"
        );
        // `validator_id` at top level and the vote nested under `data` (with the
        // beacon-style checkpoint fields), confirming the untagged enum keeps
        // this variant's shape flat-but-nested rather than tag-wrapped.
        assert!(
            text.contains("\"validator_id\":7"),
            "missing top-level validator_id: {text}"
        );
        assert!(
            text.contains("\"data\":")
                && text.contains("\"head\":")
                && text.contains("\"target\":")
                && text.contains("\"source\":"),
            "missing nested attestation data fields: {text}"
        );
    }

    #[tokio::test]
    async fn events_unknown_topic_returns_400() {
        let events = EventBus::new(16);

        let resp = events_response(&events, "/lean/v0/events?topics=head,bogus").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("unknown topic: 'bogus'"),
            "unhelpful 400 body: {text}"
        );
    }

    /// Beacon-only names parse as topics now, but the lean surface still
    /// refuses them exactly as it refuses a name matching nothing.
    #[tokio::test]
    async fn events_beacon_only_topic_returns_400() {
        let events = EventBus::new(16);

        let resp =
            events_response(&events, "/lean/v0/events?topics=head,data_column_sidecar").await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let text = String::from_utf8_lossy(&body);
        assert!(
            text.contains("unknown topic: 'data_column_sidecar'"),
            "unhelpful 400 body: {text}"
        );
    }

    #[tokio::test]
    async fn events_streams_chain_reorg_with_bare_integers() {
        let events = EventBus::new(16);

        let resp = events_response(&events, "/lean/v0/events?topics=chain_reorg").await;
        assert_eq!(resp.status(), StatusCode::OK);

        events.emit(ChainEvent::ChainReorg {
            slot: 9,
            depth: 2,
            old_head_block: Default::default(),
            new_head_block: Default::default(),
            old_head_state: Default::default(),
            new_head_state: Default::default(),
        });

        let text = first_frame(resp).await;
        assert!(
            text.contains("event:chain_reorg") || text.contains("event: chain_reorg"),
            "missing chain_reorg event name in frame: {text}"
        );
        assert!(
            text.contains("\"slot\":9") && text.contains("\"depth\":2"),
            "missing bare slot/depth in frame: {text}"
        );
    }

    #[tokio::test]
    async fn events_missing_or_empty_topics_returns_400() {
        let events = EventBus::new(16);

        // `topics` is required (Beacon-API-aligned): a fully absent parameter
        // and a present-but-empty one are both rejected, never defaulted.
        for uri in ["/lean/v0/events", "/lean/v0/events?topics="] {
            let resp = events_response(&events, uri).await;
            assert_eq!(resp.status(), StatusCode::BAD_REQUEST, "uri: {uri}");
        }
    }

    #[tokio::test]
    async fn events_stream_ends_when_the_server_shuts_down() {
        let events = EventBus::new(16);
        let server = tokio_util::sync::CancellationToken::new();
        let shutdown = super::ShutdownSignal::of(&server);
        let resp = super::sse_response(&events, vec![Topic::Head], Some(shutdown), None);

        server.cancel();

        // The bus stays open (`events` is still alive), so only the signal
        // can end the body; before it did, this waited forever.
        tokio::time::timeout(Duration::from_secs(5), resp.into_body().collect())
            .await
            .expect("the stream ends once shutdown fires")
            .expect("the body reads");
    }

    // --- pre-framed, coalesced, per-topic streaming ------------------------

    use super::{
        EventFrames, KEEP_ALIVE_FRAME, MAX_COALESCE_BYTES, MAX_COALESCE_FRAMES, encode_event,
    };
    use ethlambda_blockchain::Received;
    use ethlambda_types::attestation::AttestationData;

    fn head(slot: u64) -> ChainEvent {
        ChainEvent::Head {
            slot,
            block: Default::default(),
            state: Default::default(),
        }
    }

    fn lean_attestation(slot: u64) -> ChainEvent {
        ChainEvent::Attestation {
            validator_id: slot,
            data: AttestationData {
                slot,
                head: Default::default(),
                target: Default::default(),
                source: Default::default(),
            },
        }
    }

    /// The body axum's own `Sse` writes for `events`, without keep-alive.
    async fn axum_rendering(events: Vec<axum::response::sse::Event>) -> Vec<u8> {
        use axum::response::IntoResponse as _;
        let stream =
            futures_util::stream::iter(events.into_iter().map(Ok::<_, std::convert::Infallible>));
        let response = axum::response::Sse::new(stream).into_response();
        response
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes()
            .to_vec()
    }

    /// A stream of `topics` on `events`, keeping alive every `keep_alive`.
    fn frames(events: &EventBus, topics: &[Topic], keep_alive: Duration) -> EventFrames {
        EventFrames::new(events.subscribe_topics(topics), keep_alive, None)
    }

    /// The next write, failing the test if none comes within a few seconds.
    async fn next_write(frames: &mut EventFrames) -> axum::body::Bytes {
        tokio::time::timeout(Duration::from_secs(5), frames.next())
            .await
            .expect("a write")
            .expect("the stream goes on")
            .expect("infallible")
    }

    /// The frames of a write, each without its closing blank line.
    fn split_frames(write: &[u8]) -> Vec<String> {
        assert!(write.ends_with(b"\n\n"), "a write ends on a frame boundary");
        String::from_utf8(write.to_vec())
            .unwrap()
            .split_terminator("\n\n")
            .map(str::to_owned)
            .collect()
    }

    /// The shared frame is byte for byte what axum's `Event` wrote for the
    /// same event, for a real payload and for payloads with line breaks or
    /// none; the keep-alive comment is axum's default too.
    #[tokio::test]
    async fn a_frame_is_byte_for_byte_axums_event_rendering() {
        use axum::response::sse::Event;
        let events = EventBus::new(16);
        let mut subscription = events.subscribe_topics(&[Topic::Head]);
        let payloads = [
            None,
            Some("line one\nline two\r\nline three\rend"),
            Some("trailing\n"),
            Some(""),
        ];
        for (slot, payload) in payloads.into_iter().enumerate() {
            events.emit(head(slot as u64));
            let Some(Received::Event(shared)) = subscription.recv().await else {
                panic!("the head event");
            };
            let data = match payload {
                Some(payload) => payload.to_owned(),
                None => encode_event(shared.event()).unwrap(),
            };
            let frame = shared.sse_frame_with(|_| Some(data.clone())).unwrap();
            let expected = axum_rendering(vec![Event::default().event("head").data(&data)]).await;
            assert_eq!(&*frame, expected.as_slice(), "{data:?}");
        }
        let keep_alive = axum_rendering(vec![Event::DEFAULT_KEEP_ALIVE]).await;
        assert_eq!(KEEP_ALIVE_FRAME, keep_alive.as_slice());
    }

    /// The stream carries the SSE headers axum's `Sse` set, plus the one
    /// that keeps a reverse proxy from buffering it.
    #[tokio::test]
    async fn the_stream_has_the_event_stream_headers() {
        let events = EventBus::new(16);
        let resp = events_response(&events, "/lean/v0/events?topics=head").await;
        let headers = resp.headers();
        assert_eq!(headers["content-type"], "text/event-stream");
        assert_eq!(headers["cache-control"], "no-cache");
        assert_eq!(headers["x-accel-buffering"], "no");
    }

    /// A lone waiting event is written as the frame every subscriber
    /// shares: the very bytes, not a copy of them.
    #[tokio::test]
    async fn a_lone_event_is_written_as_its_shared_frame() {
        let events = EventBus::new(16);
        let mut stream = frames(&events, &[Topic::Head], Duration::from_secs(60));
        let mut witness = events.subscribe_topics(&[Topic::Head]);
        events.emit(head(1));

        let written = next_write(&mut stream).await;
        let Some(Received::Event(shared)) = witness.recv().await else {
            panic!("the head event");
        };
        let frame = shared.sse_frame_with(encode_event).unwrap();
        assert_eq!(written.as_ref(), &*frame);
        assert_eq!(written.as_ptr(), frame.as_ptr(), "not a copy");
    }

    /// A burst already queued goes out in writes of up to
    /// `MAX_COALESCE_FRAMES` frames, each write ending on a frame boundary
    /// and every frame intact and in order.
    #[tokio::test]
    async fn a_queued_burst_is_coalesced_into_few_writes() {
        let events = EventBus::new(64);
        let mut stream = frames(&events, &[Topic::Attestation], Duration::from_secs(60));
        let burst = MAX_COALESCE_FRAMES + 4;
        for slot in 0..burst {
            events.emit(lean_attestation(slot as u64));
        }

        let first = split_frames(&next_write(&mut stream).await);
        let second = split_frames(&next_write(&mut stream).await);
        assert_eq!(first.len(), MAX_COALESCE_FRAMES);
        assert_eq!(second.len(), burst - MAX_COALESCE_FRAMES);
        for (expected, frame) in first.iter().chain(&second).enumerate() {
            let (event, data) = frame.split_once('\n').unwrap();
            assert_eq!(event, "event: attestation");
            let json: serde_json::Value =
                serde_json::from_str(data.strip_prefix("data: ").unwrap()).unwrap();
            assert_eq!(json["validator_id"], expected as u64, "{frame}");
        }
        assert!(
            tokio::time::timeout(Duration::from_millis(50), stream.next())
                .await
                .is_err(),
            "nothing more is waiting"
        );
    }

    /// A write gathers frames up to `MAX_COALESCE_BYTES`, and a frame larger
    /// than that still goes out, alone, in its turn.
    #[tokio::test]
    async fn a_write_gathers_up_to_its_byte_bound_and_a_larger_frame_goes_alone() {
        let events = EventBus::new(64);
        let mut stream = frames(&events, &[Topic::Aggregate], Duration::from_secs(60));
        let aggregate = |slot: u64, participants: u64| ChainEvent::Aggregate {
            participants: (0..participants).collect(),
            data: AttestationData {
                slot,
                head: Default::default(),
                target: Default::default(),
                source: Default::default(),
            },
        };
        // About 5 KiB of JSON each, then one past the bound, then a small one.
        let sizes = [1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 1_000, 10_000, 1];
        for (slot, participants) in sizes.iter().enumerate() {
            events.emit(aggregate(slot as u64, *participants));
        }

        let mut slots = Vec::new();
        while slots.len() < sizes.len() {
            let write = next_write(&mut stream).await;
            let written = split_frames(&write);
            assert!(
                write.len() <= MAX_COALESCE_BYTES || written.len() == 1,
                "{} bytes in {} frames",
                write.len(),
                written.len()
            );
            for frame in written {
                let data = frame.split_once("\ndata: ").unwrap().1;
                let json: serde_json::Value = serde_json::from_str(data).unwrap();
                let slot = json["data"]["slot"].as_u64().unwrap();
                if sizes[slot as usize] == 10_000 {
                    assert_eq!(write.len(), frame.len() + 2, "the large frame alone");
                }
                slots.push(slot);
            }
        }
        assert_eq!(slots, (0..sizes.len() as u64).collect::<Vec<_>>());
    }

    /// A flood on a topic the client did not ask for, past its channel's
    /// capacity and lagging that topic's own subscriber, writes nothing to a
    /// `head` stream, not even a gap comment; its next head goes out alone.
    #[tokio::test]
    async fn a_head_stream_never_sees_an_attestation_flood() {
        let capacity = 4;
        let events = EventBus::new(capacity);
        let resp = events_response(&events, "/lean/v0/events?topics=head").await;
        // A real attestation subscriber, so the flood is sent, and overruns
        // its channel.
        let mut attestations = events.subscribe_topics(&[Topic::Attestation]);
        for slot in 0..(capacity as u64 * 2) {
            events.emit(lean_attestation(slot));
        }
        assert!(matches!(
            attestations.recv().await,
            Some(Received::Lagged(skipped)) if skipped == capacity as u64
        ));

        let mut body = resp.into_body().into_data_stream();
        assert!(
            tokio::time::timeout(Duration::from_millis(100), body.next())
                .await
                .is_err(),
            "nothing written for head"
        );
        events.emit(head(5));
        let chunk = body.next().await.unwrap().unwrap();
        let text = String::from_utf8_lossy(&chunk);
        assert!(text.starts_with("event: head\n"), "{text}");
        assert!(text.contains("\"slot\":5"), "{text}");
        assert!(!text.contains("dropped"), "{text}");
    }

    /// A client subscribed to `head` and `block` gets a block emitted
    /// before the head it made first, whichever topic it named first.
    #[tokio::test]
    async fn a_block_emitted_before_its_head_is_streamed_first() {
        let events = EventBus::new(16);
        let resp = events_response(&events, "/lean/v0/events?topics=head,block").await;
        events.emit(ChainEvent::Block {
            slot: 1,
            block: Default::default(),
        });
        events.emit(head(1));

        let mut body = resp.into_body().into_data_stream();
        let mut text = String::new();
        while !(text.contains("event: block") && text.contains("event: head")) {
            let chunk = tokio::time::timeout(Duration::from_secs(5), body.next())
                .await
                .expect("both events arrive")
                .unwrap()
                .unwrap();
            text.push_str(&String::from_utf8_lossy(&chunk));
        }
        let block = text.find("event: block").unwrap();
        let head = text.find("event: head").unwrap();
        assert!(block < head, "{text}");
    }

    /// A gap is written in place: its comment ahead of the events that
    /// survived it, in the same write.
    #[tokio::test]
    async fn a_gap_is_written_ahead_of_the_events_after_it() {
        let events = EventBus::new(2);
        let mut stream = frames(&events, &[Topic::Head], Duration::from_secs(60));
        for slot in 1..=3 {
            events.emit(head(slot));
        }
        let json = |slot| serde_json::to_string(&head(slot)).unwrap();
        let expected = format!(
            ": error - dropped 1 messages\n\nevent: head\ndata: {}\n\nevent: head\ndata: {}\n\n",
            json(2),
            json(3)
        );
        assert_eq!(next_write(&mut stream).await.as_ref(), expected.as_bytes());
    }

    /// A silent stream writes the keep-alive comment once its interval
    /// passes, and an event still goes out after it.
    #[tokio::test]
    async fn a_silent_stream_writes_keep_alive_comments() {
        let events = EventBus::new(16);
        let interval = Duration::from_millis(50);
        let mut stream = frames(&events, &[Topic::Head], interval);
        let started = std::time::Instant::now();
        assert_eq!(next_write(&mut stream).await.as_ref(), KEEP_ALIVE_FRAME);
        assert!(started.elapsed() >= interval);

        events.emit(head(1));
        let written = next_write(&mut stream).await;
        assert!(written.starts_with(b"event: head\n"));
    }
}
