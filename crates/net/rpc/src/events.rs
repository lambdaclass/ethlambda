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
//!
//! Filtering: `?topics=head,block` (comma-separated [`Topic`] names from
//! [`Topic::LEAN`]) selects which events to stream. `topics` is required
//! (matching the Beacon API): a missing, empty, or unknown value is a 400.
//!
//! The stream itself ([`sse_response`]) is shared with the Beacon API's
//! `/eth/v1/events` (`crate::beacon::events`), which differs only in how it
//! reads `topics` and words a refusal.
//!
//! Shutdown: a stream ends when the server's [`ShutdownSignal`] fires. Without
//! that, a connected subscriber would keep graceful shutdown waiting forever,
//! since the router's own [`EventBus`] clone keeps the channel open.

use std::convert::Infallible;

use axum::{
    Extension, Router,
    extract::Query,
    http::{HeaderValue, StatusCode},
    response::{IntoResponse, Response, Sse, sse::Event},
    routing::get,
};
use ethlambda_blockchain::{ChainEvent, EventBus, SharedEvent, Topic};
use ethlambda_storage::Store;
use futures_util::{Stream, StreamExt as _, stream::unfold};
use serde::Deserialize;
use tokio::sync::{
    OwnedSemaphorePermit,
    broadcast::{self, error::RecvError},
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
/// `X-Accel-Buffering: no` tells an nginx reverse proxy not to buffer the
/// stream, which would otherwise hold events back until a buffer fills; axum's
/// [`Sse`] already sets `content-type: text/event-stream` and
/// `cache-control: no-cache`.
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
    let stream = event_stream(events.subscribe_shared(), topics, admission).take_until(shutdown);
    let mut response = Sse::new(stream)
        .keep_alive(axum::response::sse::KeepAlive::default())
        .into_response();
    response
        .headers_mut()
        .insert("x-accel-buffering", HeaderValue::from_static("no"));
    response
}

/// Bridge the receiver's `recv` loop into a stream of SSE frames, dropping
/// events the client's `topics` filter excludes.
///
/// Each event arrives as a [`SharedEvent`], a pointer to the one copy every
/// subscriber shares. Its topic is read before anything else, so an event the
/// client did not ask for costs it nothing more, and its JSON is encoded once
/// for every subscriber that wants it ([`SharedEvent::encoded_with`]).
fn event_stream(
    rx: broadcast::Receiver<SharedEvent>,
    topics: Vec<Topic>,
    admission: Option<OwnedSemaphorePermit>,
) -> impl Stream<Item = Result<Event, Infallible>> {
    unfold(
        (rx, topics, admission),
        |(mut rx, topics, admission)| async move {
            loop {
                match rx.recv().await {
                    // Not in the client's `?topics=` set: skip without a frame.
                    Ok(shared) if !topics.contains(&shared.topic()) => continue,
                    Ok(shared) => {
                        // A payload that fails to encode is skipped, not fatal.
                        let Some(json) = shared.encoded_with(encode_event) else {
                            continue;
                        };
                        let frame = Event::default().event(shared.topic().as_str()).data(&*json);
                        return Some((Ok(frame), (rx, topics, admission)));
                    }
                    // A slow client falls behind and the bounded broadcast
                    // channel overwrites events it never read; skip past the
                    // gap rather than ending the stream. The stream is
                    // best-effort by contract: clients re-sync via the blocks
                    // endpoints.
                    //
                    // The marker is an SSE comment frame, `: error - dropped N
                    // messages`. Comment lines are invisible to browser
                    // `EventSource` consumers (only raw-stream readers see
                    // them), so this is a best-effort signal, not a guarantee.
                    Err(RecvError::Lagged(skipped)) => {
                        tracing::debug!(skipped, "SSE client lagged; dropped chain events");
                        let frame =
                            Event::default().comment(format!("error - dropped {skipped} messages"));
                        return Some((Ok(frame), (rx, topics, admission)));
                    }
                    // Every sender dropped. The router holds one, so in practice
                    // shutdown ends the stream through `ShutdownSignal` instead.
                    Err(RecvError::Closed) => return None,
                }
            }
        },
    )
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
}
