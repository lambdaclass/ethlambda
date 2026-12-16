//! `GET /eth/v1/events`: the Beacon API eventstream.
//!
//! The same stream as the lean surface's `/lean/v0/events` (one SSE frame per
//! [`ChainEvent`], topic on the `event:` line, payload on `data:`; see
//! [`crate::events::sse_response`]). What differs is the request and the
//! payloads:
//!
//! - `topics` is the specification's repeated array parameter
//!   (`?topics=head&topics=block`), and a comma-separated value
//!   (`?topics=head,block`) is split too, so either spelling a client sends
//!   subscribes to the same topics. Duplicates
//!   collapse. Every name in [`Topic::BEACON`] is accepted, though the node
//!   emits only some of them; see `docs/rpc.md`.
//! - A refusal is the Beacon API error body, `{"code": 400, "message": ...}`.
//! - The payloads are the chain actor's beacon variants, which quote every
//!   integer, so nothing here reshapes an event.
//!
//! The chain actor, p2p and the submission endpoints publish to the bus (see
//! `ethlambda_blockchain::events`); this handler only subscribes.
//!
//! [`ChainEvent`]: ethlambda_blockchain::ChainEvent

use axum::{
    Extension, Router,
    extract::Query,
    response::{IntoResponse, Response},
    routing::get,
};
use ethlambda_blockchain::{EventBus, Topic};
use ethlambda_storage::Store;

use super::{ApiError, admission::RpcAdmission};
use crate::events::ShutdownSignal;

/// Each stream holds one of the API's subscriber slots for as long as it is
/// open; with every slot taken, a new subscriber is a `503` rather than one
/// more receiver on the bus.
async fn get_events(
    Extension(events): Extension<EventBus>,
    shutdown: Option<Extension<ShutdownSignal>>,
    admission: Option<Extension<RpcAdmission>>,
    Query(params): Query<Vec<(String, String)>>,
) -> Response {
    let shutdown = shutdown.map(|Extension(signal)| signal);
    let topics = match requested_topics(&params) {
        Ok(topics) => topics,
        Err(err) => return err.into_response(),
    };
    let slot = match RpcAdmission::of(admission).event_subscribers.try_enter() {
        Ok(slot) => slot,
        Err(err) => return err.into_response(),
    };
    crate::events::sse_response(&events, topics, shutdown, Some(slot))
}

/// Every topic the query names, in first-mention order, without duplicates.
///
/// Read from the raw pairs rather than a struct: axum's `Query` cannot collect
/// a repeated key into a field. Empty names (`?topics=` or a trailing comma)
/// are skipped, so a query naming nothing else is the missing-parameter
/// error rather than an unknown topic called "".
fn requested_topics(params: &[(String, String)]) -> Result<Vec<Topic>, ApiError> {
    let mut topics = Vec::new();
    let names = params
        .iter()
        .filter(|(key, _)| key == "topics")
        .flat_map(|(_, value)| value.split(','))
        .map(str::trim)
        .filter(|name| !name.is_empty());
    for name in names {
        let topic = Topic::parse_accepted(name, Topic::BEACON)
            .map_err(|err| ApiError::BadRequestDetail(format!("Invalid topic: {}", err.name())))?;
        if !topics.contains(&topic) {
            topics.push(topic);
        }
    }
    if topics.is_empty() {
        return Err(ApiError::BadRequest(
            "missing required query parameter: topics",
        ));
    }
    Ok(topics)
}

pub(crate) fn routes() -> Router<Store> {
    Router::new().route("/eth/v1/events", get(get_events))
}

#[cfg(test)]
mod tests {
    use axum::{
        Extension,
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_blockchain::events::{
        BeaconBlockEvent, BeaconFinalizedCheckpointEvent, BeaconHeadEvent,
    };
    use ethlambda_blockchain::{ChainEvent, EventBus, Topic};
    use ethlambda_types::primitives::H256;
    use futures_util::StreamExt as _;
    use http_body_util::BodyExt as _;
    use tower::ServiceExt as _;

    use super::*;
    use crate::test_utils::beacon_fixture;

    async fn events_response(events: &EventBus, uri: &str) -> Response {
        let fixture = beacon_fixture(64);
        // No `ShutdownSignal` layer: a router served outside `crate::serve`
        // must still answer.
        let app = routes()
            .with_state(fixture.store)
            .layer(Extension(events.clone()));
        app.oneshot(Request::builder().uri(uri).body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    async fn error_json(response: Response) -> serde_json::Value {
        let body = response.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&body).unwrap()
    }

    /// Read frames until one carries an `event:` line, skipping comments.
    async fn next_event_frame(response: Response) -> String {
        let mut body = response.into_body().into_data_stream();
        let mut frames = String::new();
        while let Some(chunk) = body.next().await {
            frames.push_str(&String::from_utf8_lossy(&chunk.unwrap()));
            if frames.contains("event:") {
                break;
            }
        }
        frames
    }

    fn head_event(slot: u64) -> ChainEvent {
        ChainEvent::BeaconHead(BeaconHeadEvent {
            slot,
            block: H256::repeat_byte(1),
            state: H256::repeat_byte(2),
            epoch_transition: false,
            previous_duty_dependent_root: H256::repeat_byte(3),
            current_duty_dependent_root: H256::repeat_byte(4),
            execution_optimistic: false,
        })
    }

    fn params(query: &[(&str, &str)]) -> Vec<(String, String)> {
        query
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect()
    }

    #[test]
    fn repeated_and_comma_separated_topics_both_parse_and_duplicates_collapse() {
        let topics = requested_topics(&params(&[
            ("topics", "head"),
            ("topics", "block,chain_reorg"),
            ("topics", "head"),
            ("other", "ignored"),
        ]))
        .unwrap();
        assert_eq!(topics, vec![Topic::Head, Topic::Block, Topic::ChainReorg]);
    }

    #[test]
    fn every_beacon_topic_is_accepted() {
        for topic in Topic::BEACON {
            let parsed = requested_topics(&params(&[("topics", topic.as_str())])).unwrap();
            assert_eq!(parsed, vec![*topic]);
        }
    }

    #[test]
    fn lean_only_topics_are_refused() {
        for name in ["justified_checkpoint", "aggregate"] {
            assert!(
                requested_topics(&params(&[("topics", name)])).is_err(),
                "{name} is a lean extension, not a Beacon API topic"
            );
        }
    }

    #[tokio::test]
    async fn an_unknown_topic_is_a_400_in_the_beacon_error_shape() {
        let response = events_response(
            &EventBus::new(16),
            "/eth/v1/events?topics=head&topics=weather_forecast",
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let json = error_json(response).await;
        assert_eq!(json["code"], 400);
        assert_eq!(json["message"], "Invalid topic: weather_forecast");
    }

    #[tokio::test]
    async fn a_missing_or_empty_topics_parameter_is_a_400() {
        for uri in [
            "/eth/v1/events",
            "/eth/v1/events?topics=",
            "/eth/v1/events?topics=,",
        ] {
            let response = events_response(&EventBus::new(16), uri).await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "uri: {uri}");
            assert_eq!(error_json(response).await["code"], 400, "uri: {uri}");
        }
    }

    /// The one topic nothing here produces, `blob_sidecar` (removed from the
    /// specification's `master` by beacon-APIs#577, still in its last
    /// release), is accepted all the same: a client subscribing to it
    /// alongside others must not be turned away.
    #[tokio::test]
    async fn a_topic_the_node_never_emits_is_still_accepted() {
        let response =
            events_response(&EventBus::new(16), "/eth/v1/events?topics=blob_sidecar").await;
        assert_eq!(response.status(), StatusCode::OK);
    }

    /// A contribution the node accepted reaches `contribution_and_proof`
    /// subscribers as the bare `SignedContributionAndProof`, with no version
    /// wrapper, every integer quoted.
    #[tokio::test]
    async fn an_accepted_contribution_and_proof_is_streamed() {
        use ethlambda_types::beacon::{
            containers::altair::{
                ContributionAndProof, SignedContributionAndProof, SyncCommitteeContribution,
                SyncSubcommitteeBits, sync_subcommittee_size,
            },
            primitives::BlsSignature,
        };
        let mut aggregation_bits = SyncSubcommitteeBits::default();
        aggregation_bits.set(0, true).expect("position 0 exists");
        let events = EventBus::new(16);
        let response =
            events_response(&events, "/eth/v1/events?topics=contribution_and_proof").await;
        events.emit(ChainEvent::BeaconContributionAndProof(Box::new(
            SignedContributionAndProof {
                message: ContributionAndProof {
                    aggregator_index: 997,
                    contribution: SyncCommitteeContribution {
                        slot: 168_097,
                        beacon_block_root: H256::repeat_byte(1),
                        subcommittee_index: 2,
                        aggregation_bits,
                        signature: BlsSignature([3; 96]),
                    },
                    selection_proof: BlsSignature([4; 96]),
                },
                signature: BlsSignature([5; 96]),
            },
        )));
        let frame = next_event_frame(response).await;
        let expected = format!(
            concat!(
                "event: contribution_and_proof\n",
                r#"data: {{"message":{{"aggregator_index":"997","contribution":{{"slot":"168097","#,
                r#""beacon_block_root":"0x{root}","subcommittee_index":"2","#,
                r#""aggregation_bits":"0x{bits}","signature":"0x{contribution}"}},"#,
                r#""selection_proof":"0x{selection}"}},"signature":"0x{signature}"}}"#,
                "\n\n"
            ),
            root = "01".repeat(32),
            // Position 0 is the low bit of the first byte.
            bits = format!("01{}", "00".repeat(sync_subcommittee_size() / 8 - 1)),
            contribution = "03".repeat(96),
            selection = "04".repeat(96),
            signature = "05".repeat(96),
        );
        assert_eq!(frame, expected);
    }

    /// A voluntary exit the node accepted reaches its subscribers as it is.
    #[tokio::test]
    async fn an_accepted_voluntary_exit_is_streamed() {
        use ethlambda_types::beacon::{
            containers::shared::{SignedVoluntaryExit, VoluntaryExit},
            primitives::BlsSignature,
        };
        let events = EventBus::new(16);
        let response = events_response(&events, "/eth/v1/events?topics=voluntary_exit").await;
        events.emit(ChainEvent::VoluntaryExit(Box::new(SignedVoluntaryExit {
            message: VoluntaryExit {
                epoch: 7,
                validator_index: 42,
            },
            signature: BlsSignature([3; 96]),
        })));
        let frame = next_event_frame(response).await;
        let expected = format!(
            concat!(
                "event: voluntary_exit\n",
                r#"data: {{"message":{{"epoch":"7","validator_index":"42"}},"signature":"0x{}"}}"#,
                "\n\n"
            ),
            "03".repeat(96)
        );
        assert_eq!(frame, expected);
    }

    /// Both light client events are the bytes their update was published with,
    /// under their own topics, and neither reaches the other's subscribers.
    #[tokio::test]
    async fn light_client_updates_are_streamed_as_they_were_encoded() {
        let finality = axum::body::Bytes::from_static(
            br#"{"version":"gloas","data":{"signature_slot":"9","finality_branch":[]}}"#,
        );
        let optimistic =
            axum::body::Bytes::from_static(br#"{"version":"gloas","data":{"signature_slot":"9"}}"#);
        let events = EventBus::new(16);
        let uri = "/eth/v1/events?topics=";
        let both = format!("{uri}light_client_finality_update,light_client_optimistic_update");
        let mut both = events_response(&events, &both)
            .await
            .into_body()
            .into_data_stream();
        let only_optimistic =
            events_response(&events, &format!("{uri}light_client_optimistic_update")).await;
        events.emit(ChainEvent::LightClientFinalityUpdate(finality.clone()));
        events.emit(ChainEvent::LightClientOptimisticUpdate(optimistic.clone()));

        let frame = |topic: &str, data: &[u8]| {
            let data = std::str::from_utf8(data).unwrap();
            format!("event: {topic}\ndata: {data}\n\n")
        };
        let finality = frame("light_client_finality_update", &finality);
        let optimistic = frame("light_client_optimistic_update", &optimistic);
        assert_eq!(next_event_frame(only_optimistic).await, optimistic);
        let mut received = String::new();
        while received.len() < finality.len() + optimistic.len() {
            let chunk = both.next().await.unwrap().unwrap();
            received.push_str(std::str::from_utf8(&chunk).unwrap());
        }
        assert_eq!(received, finality + &optimistic, "in the order emitted");
    }

    #[tokio::test]
    async fn the_stream_is_unbuffered_server_sent_events() {
        let response = events_response(&EventBus::new(16), "/eth/v1/events?topics=head").await;
        let headers = response.headers();
        assert_eq!(headers["content-type"], "text/event-stream");
        assert_eq!(headers["x-accel-buffering"], "no");
    }

    #[tokio::test]
    async fn a_head_event_is_framed_with_its_topic_and_quoted_slot() {
        let events = EventBus::new(16);
        // Subscribe (by handling the request) before emitting: `emit` drops
        // events nobody is listening for.
        let response = events_response(&events, "/eth/v1/events?topics=head").await;
        events.emit(head_event(10));

        let frame = next_event_frame(response).await;
        assert!(
            frame.contains("event: head") || frame.contains("event:head"),
            "{frame}"
        );
        assert!(frame.contains("\"slot\":\"10\""), "{frame}");
        assert!(frame.contains("\"epoch_transition\":false"), "{frame}");
        assert!(frame.contains("\"execution_optimistic\":false"), "{frame}");
    }

    #[tokio::test]
    async fn only_the_requested_topics_are_streamed() {
        let events = EventBus::new(16);
        let response = events_response(&events, "/eth/v1/events?topics=finalized_checkpoint").await;
        events.emit(ChainEvent::BeaconBlock(BeaconBlockEvent {
            slot: 1,
            block: H256::ZERO,
            execution_optimistic: false,
            builder_index: None,
            block_hash: None,
        }));
        events.emit(head_event(1));
        events.emit(ChainEvent::BeaconFinalizedCheckpoint(
            BeaconFinalizedCheckpointEvent {
                block: H256::ZERO,
                state: H256::ZERO,
                epoch: 2,
                execution_optimistic: false,
            },
        ));

        let frame = next_event_frame(response).await;
        assert!(frame.contains("finalized_checkpoint"), "{frame}");
        assert!(frame.contains("\"epoch\":\"2\""), "{frame}");
        assert!(
            !frame.contains("event: head") && !frame.contains("event:head"),
            "{frame}"
        );
        assert!(
            !frame.contains("event: block") && !frame.contains("event:block"),
            "{frame}"
        );
    }

    #[tokio::test]
    async fn a_lagging_client_gets_the_dropped_messages_comment() {
        let events = EventBus::new(2);
        let response = events_response(&events, "/eth/v1/events?topics=head").await;
        for slot in 1..=3 {
            events.emit(head_event(slot));
        }

        let mut body = response.into_body().into_data_stream();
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
        assert!(frames.contains(": error - dropped 1 messages"), "{frames}");
    }

    /// Each open stream holds a subscriber slot: with every slot taken the
    /// next subscriber is a 503, and a client that leaves gives its slot back.
    #[tokio::test]
    async fn subscribers_past_the_admission_limit_are_refused_until_one_leaves() {
        use crate::beacon::admission::{AdmissionLimits, RpcAdmission};
        let events = EventBus::new(16);
        let admission = RpcAdmission::new(AdmissionLimits {
            event_subscribers: 1,
            ..AdmissionLimits::default()
        });
        let fixture = beacon_fixture(64);
        let app = routes()
            .with_state(fixture.store)
            .layer(Extension(events.clone()))
            .layer(Extension(admission.clone()));
        let request = || {
            Request::builder()
                .uri("/eth/v1/events?topics=head")
                .body(Body::empty())
                .unwrap()
        };

        let first = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        let second = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(second.status(), StatusCode::SERVICE_UNAVAILABLE);

        drop(first);
        let third = app.clone().oneshot(request()).await.unwrap();
        assert_eq!(
            third.status(),
            StatusCode::OK,
            "the first client's slot came back"
        );
    }

    /// Two subscribers to one topic get the same frame, encoded once.
    #[tokio::test]
    async fn every_subscriber_gets_the_one_encoding_of_an_event() {
        let events = EventBus::new(16);
        let mut first = events.subscribe_shared();
        let mut second = events.subscribe_shared();
        events.emit(head_event(5));
        let (a, b) = (first.recv().await.unwrap(), second.recv().await.unwrap());
        assert_eq!(a.topic(), Topic::Head);
        let encodings = std::sync::atomic::AtomicUsize::new(0);
        let encode = |event: &ChainEvent| {
            encodings.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            serde_json::to_string(event).ok()
        };
        let (json_a, json_b) = (a.encoded_with(encode), b.encoded_with(encode));
        assert_eq!(encodings.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert!(std::sync::Arc::ptr_eq(&json_a.unwrap(), &json_b.unwrap()));
    }
}
