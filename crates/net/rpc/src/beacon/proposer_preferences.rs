//! `POST /eth/v1/validator/proposer_preferences`: signed proposer preferences
//! from a validator client, validated with the gossip rules, cached in the
//! shared `BuilderMarket` and gossiped on `proposer_preferences`.
//!
//! `GET /eth/v1/beacon/proposer_preferences` lists what that market holds, from
//! gossip and this route alike, for a builder that subscribed to the
//! `proposer_preferences` event after the preferences were broadcast.
//!
//! Not gated on the sync status: the specification lists no 503, and a node
//! that lacks the dependent block simply answers `ignore: unknown_block` per
//! entry.

use std::{
    collections::HashSet,
    sync::{Arc, Condvar, Mutex, PoisonError},
    time::Duration,
};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Query, Request, State},
    handler::Handler as _,
    http::{HeaderMap, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::EventBus;
use ethlambda_network_api::{GossipEvent, GossipEventKind, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    builder_market::SharedBuilderMarket,
    gossip::{IgnoreReason, Outcome, proposer_preferences::validate},
    preset,
};
use ethlambda_storage::Store;
use ethlambda_types::{
    beacon::{
        containers::gloas::{ProposerPreferences, SignedProposerPreferences},
        fork::ForkName,
        primitives::{BlsSignature, ExecutionAddress, Slot, ValidatorIndex},
    },
    primitives::H256,
};
use libssz::SszEncode as _;
use serde::{Deserialize, Serialize};
use tracing::{debug, warn};

use crate::beacon::{
    ApiError, BodyEncoding,
    admission::RpcAdmission,
    bids::{describe, require_consensus_version, unix_ms},
    copy_if_listened, emit_accepted,
    gloas_proposal::parse_root,
    query_scalar, query_u64,
    validator::{JsonObject, decode_strict_list, strict_hex, strict_quoted},
};
use crate::shared::content::{Encoding, ssz_response, with_consensus_version};

/// The most entries one request may carry: the SSZ list's bound,
/// `(MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`.
fn max_entries() -> usize {
    preset::proposer_lookahead_length()
}

/// A `SignedProposerPreferences` as a JSON body must write it (beacon-APIs
/// `Gloas.SignedProposerPreferences`), read by [`decode_strict_list`]: an
/// object whose `message` is an object too ([`JsonObject`]), every number a
/// quoted unsigned decimal ([`strict_quoted`]), the root, the fee recipient
/// and the signature `0x` and the hex digits of their exact width
/// ([`strict_hex`]).
#[derive(Deserialize)]
struct SignedProposerPreferencesJson {
    message: JsonObject<ProposerPreferencesJson>,
    #[serde(deserialize_with = "strict_hex::signature")]
    signature: BlsSignature,
}

/// The `message` of a [`SignedProposerPreferencesJson`].
#[derive(Deserialize)]
struct ProposerPreferencesJson {
    #[serde(deserialize_with = "strict_hex::root")]
    dependent_root: H256,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    proposal_slot: Slot,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    validator_index: ValidatorIndex,
    #[serde(deserialize_with = "strict_hex::address")]
    fee_recipient: ExecutionAddress,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    target_gas_limit: u64,
}

impl From<SignedProposerPreferencesJson> for SignedProposerPreferences {
    fn from(json: SignedProposerPreferencesJson) -> Self {
        let JsonObject(message) = json.message;
        Self {
            message: ProposerPreferences {
                dependent_root: message.dependent_root,
                proposal_slot: message.proposal_slot,
                validator_index: message.validator_index,
                fee_recipient: message.fee_recipient,
                target_gas_limit: message.target_gas_limit,
            },
            signature: json.signature,
        }
    }
}

/// The forks a submission may name. The preferences are a gloas container,
/// signed at the proposal slot's fork, so a client names gloas even during the
/// epoch before it (this one's validator client takes the fork of the
/// preference's slot), and heze at a heze slot, since heze keeps the
/// container. Fulu is still accepted, as leniency towards a client that names
/// the fork of its wall clock instead.
const SUBMISSION_FORKS: &[ForkName] = &[ForkName::Fulu, ForkName::Gloas, ForkName::Heze];

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        // The headers are judged before the body is read, by a layer of the
        // POST alone, so another method is still a `405`.
        .route(
            "/eth/v1/validator/proposer_preferences",
            post(post_proposer_preferences.layer(middleware::from_fn(submission_headers))),
        )
        .route(
            "/eth/v1/beacon/proposer_preferences",
            get(get_proposer_preferences),
        )
}

/// `GET /eth/v1/beacon/proposer_preferences`.
///
/// Every signed preference the market holds for an upcoming proposal slot,
/// narrowed by `?slot` and `?dependent_root`, in `(proposal_slot,
/// dependent_root)` order. "Upcoming" is the wall clock's slot or later: the
/// market prunes past slots only when it records new preferences, so it can
/// still hold some. Versioned `gloas`, or `heze` from that fork on, which
/// keeps the container. The SSZ form is
/// `ProgressiveList[SignedProposerPreferences]`, whose bytes are the
/// fixed-size entries in order. Each filter is named at most once: `slot` an
/// unsigned decimal ([`query_u64`]), `dependent_root` a `0x`-prefixed root,
/// anything else a `400`.
async fn get_proposer_preferences(
    Query(pairs): Query<Vec<(String, String)>>,
    State(store): State<Store>,
    Extension(market): Extension<SharedBuilderMarket>,
    headers: HeaderMap,
) -> Response {
    let encoding = match crate::beacon::accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let slot = match query_u64(&pairs, "slot") {
        Ok(slot) => slot,
        Err(err) => return err.into_response(),
    };
    let dependent_root =
        match query_scalar(&pairs, "dependent_root").map(|root| root.map(parse_root)) {
            Ok(None) => None,
            Ok(Some(Some(root))) => Some(root),
            Ok(Some(None)) => {
                return ApiError::BadRequest("Invalid dependent_root parameter").into_response();
            }
            Err(err) => return err.into_response(),
        };
    let mut held = market.preferences_matching(slot, dependent_root);
    let wall_slot = crate::beacon::node::wall_slot(&store);
    held.retain(|signed| signed.message.proposal_slot >= wall_slot);
    // Tagged with the fork of the slot asked for, or of the wall clock's:
    // gloas, or heze, which keeps the container.
    let fork = super::envelope_era_fork(&store.config(), slot.unwrap_or(wall_slot));
    let response = match encoding {
        Encoding::Ssz => ssz_response(held.iter().flat_map(|signed| signed.to_ssz()).collect()),
        Encoding::Json => crate::json_response(serde_json::json!({
            "version": fork.as_str(),
            "data": held,
        })),
    };
    with_consensus_version(response, fork)
}

/// The headers of `POST /eth/v1/validator/proposer_preferences`, judged
/// before any of the body is read: `Eth-Consensus-Version` first (missing, or
/// naming a fork the route does not take, a `400`), then `Content-Type`
/// ([`BodyEncoding::from_headers`], a `415`). A body past the size limit is
/// therefore answered for its headers, never with a `413` that would hide
/// them.
async fn submission_headers(request: Request, next: Next) -> Response {
    let headers = request.headers();
    let judged = require_consensus_version(headers, SUBMISSION_FORKS)
        .and_then(|_| BodyEncoding::from_headers(headers));
    match judged {
        Ok(_) => next.run(request).await,
        Err(err) => err.into_response(),
    }
}

/// The longest a request waits for another's turn at the same proposal slot
/// and dependent root to end. A turn spans one entry's record in the market
/// and its handoff to the network actor's mailbox, never its validation (which
/// can advance a checkpoint state), so it ends in microseconds; the bound only
/// keeps a wedged one from holding the waiter, whose entry then fails with a
/// message to retry, never a success.
const TURN_WAIT: Duration = Duration::from_secs(2);

/// The `(proposal_slot, dependent_root)` keys whose preferences a request is
/// recording and handing to the network actor right now, one request per key
/// at a time ([`Self::turn`]).
///
/// Preferences are recorded in the market before their publish is handed to
/// the network actor, which reads them there (to tell the chain actor, and
/// to mark them still owed a publish when no peer took them). A request for
/// the identical preferences arriving during that handoff would find them
/// held and answer `200` for a publish that could still fail and be taken
/// back. So every check of whether a request's own preferences are already
/// held waits until no turn holds their key ([`Self::settled_holds`]): the
/// other request's are then published, or taken back. The unresolved or failed
/// handoff never justifies a cached `200`; the identical message held since, by
/// a later successful handoff or gossip, does. Validation's already-seen rule
/// does not wait, so a request racing a handoff that then fails can be refused
/// as already seen once that turn ends, or told to retry if the wait runs out.
///
/// One per router: `build_beacon_api_router` layers it, and the route
/// requires it, so a router without one answers `500` rather than letting
/// requests race.
#[derive(Clone, Default)]
pub(crate) struct PreferencesInFlight(Arc<InFlightKeys>);

struct InFlightKeys {
    keys: Mutex<HashSet<(Slot, H256)>>,
    ended: Condvar,
    /// How long a request waits for another's turn at its key to end:
    /// [`TURN_WAIT`], or a shorter bound in a test that waits one out.
    turn_wait: Duration,
    /// How many requests are parked in [`PreferencesInFlight::turn`], for a
    /// test that acts only once one is.
    #[cfg(test)]
    waiting: std::sync::atomic::AtomicUsize,
}

impl Default for InFlightKeys {
    fn default() -> Self {
        Self {
            keys: Mutex::default(),
            ended: Condvar::default(),
            turn_wait: TURN_WAIT,
            #[cfg(test)]
            waiting: std::sync::atomic::AtomicUsize::default(),
        }
    }
}

impl PreferencesInFlight {
    /// A table whose requests wait at most `turn_wait` for another's turn,
    /// for a test that waits one out.
    #[cfg(test)]
    fn with_turn_wait(turn_wait: Duration) -> Self {
        Self(Arc::new(InFlightKeys {
            turn_wait,
            ..InFlightKeys::default()
        }))
    }

    /// `keys` once no turn holds `key`, or `None` when one held it past
    /// [`TURN_WAIT`]. Blocks, so it is called on the blocking pool, by a
    /// request holding no turn: two requests can then never wait on each
    /// other. A lock poisoned by a panic is taken over, since no panic leaves
    /// the set of keys half-changed.
    fn free<'a>(
        &'a self,
        key: (Slot, H256),
    ) -> Option<std::sync::MutexGuard<'a, HashSet<(Slot, H256)>>> {
        let shared = &*self.0;
        let keys = shared.keys.lock().unwrap_or_else(PoisonError::into_inner);
        if !keys.contains(&key) {
            return Some(keys);
        }
        #[cfg(test)]
        shared
            .waiting
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let (keys, wait) = shared
            .ended
            .wait_timeout_while(keys, shared.turn_wait, |keys| keys.contains(&key))
            .unwrap_or_else(PoisonError::into_inner);
        #[cfg(test)]
        shared
            .waiting
            .fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
        (!wait.timed_out()).then_some(keys)
    }

    /// Whether `market` holds `signed` itself ([`holds`]), read once no turn
    /// holds its key and before another can take it, or `None` when a turn
    /// held the key past [`TURN_WAIT`].
    fn settled_holds(
        &self,
        market: &SharedBuilderMarket,
        signed: &SignedProposerPreferences,
    ) -> Option<bool> {
        let key = (signed.message.proposal_slot, signed.message.dependent_root);
        let keys = self.free(key)?;
        let held = holds(market, signed);
        drop(keys);
        Some(held)
    }

    /// This request's turn at `key`, taken once no other turn holds it, or
    /// `None` when one held it past [`TURN_WAIT`].
    fn turn<'a>(&'a self, market: &'a SharedBuilderMarket, key: (Slot, H256)) -> Option<Turn<'a>> {
        self.free(key)?.insert(key);
        Some(Turn {
            shared: &self.0,
            market,
            key,
            unpublished: None,
        })
    }

    #[cfg(test)]
    fn waiting(&self) -> usize {
        self.0.waiting.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// A request's turn at one key ([`PreferencesInFlight::turn`]). When it
/// ends, preferences it recorded whose publish was not handed to the network
/// actor (the handoff failed, or a panic cut the turn short) are taken back
/// out of the market, and only then is the key given back and every request
/// waiting on it woken, so none of them finds those preferences held.
struct Turn<'a> {
    shared: &'a InFlightKeys,
    market: &'a SharedBuilderMarket,
    key: (Slot, H256),
    /// Recorded in this turn and not yet handed to the network actor.
    unpublished: Option<SignedProposerPreferences>,
}

impl Turn<'_> {
    /// Record `signed` in the market (the first valid preferences per key
    /// win; `false` if some are held), to be taken back when the turn ends
    /// unless [`Self::published`] is called first.
    fn record(&mut self, signed: &SignedProposerPreferences, wall_slot: Slot) -> bool {
        let recorded = self.market.record_preferences(signed.clone(), wall_slot);
        if recorded {
            self.unpublished = Some(signed.clone());
            // Before the handoff, whose end has the chain actor re-check.
            self.market.note_preferences_submitted(signed);
        }
        recorded
    }

    /// The recorded preferences were handed to the network actor: they stay.
    fn published(&mut self) {
        self.unpublished = None;
    }
}

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        if let Some(signed) = self.unpublished.take() {
            // Only if the market still holds this very message under its
            // key: other preferences recorded there are left alone.
            self.market.remove_preferences(&signed);
        }
        self.shared
            .keys
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        self.shared.ended.notify_all();
    }
}

/// One refused entry, in the Beacon API's `IndexedErrorMessage` shape.
#[derive(Debug, Serialize)]
struct Failure {
    index: usize,
    message: String,
}

/// `POST /eth/v1/validator/proposer_preferences`.
///
/// Each entry goes through the topic's rules (current slot window, a known
/// dependent block, the proposer the lookahead names, the signature), since a
/// message that fails them is one every peer would score this node down for
/// relaying. Valid ones are cached for block production and for the bids judged
/// against them, then gossiped; the others are reported by position and the
/// rest still go out. An entry already cached, identical, is a success that is
/// not republished. One whose publish the network actor did not take is
/// taken back out of the cache and reported, so a retry is published.
///
/// `Eth-Consensus-Version` is required, as the Beacon API specifies. It and
/// `Content-Type` are judged before the body is read
/// ([`submission_headers`]).
///
/// The decode and the checks, a signature per entry among them, run under a
/// `submission_jobs` permit, as every other submission's do.
///
/// Requests submitting preferences under the same proposal slot and
/// dependent root take turns at recording and handing them over
/// ([`PreferencesInFlight`]), so one never finds another's preferences held
/// while their publish is being handed over.
// An axum handler takes each extractor as an argument.
#[allow(clippy::too_many_arguments)]
async fn post_proposer_preferences(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    Extension(market): Extension<SharedBuilderMarket>,
    Extension(in_flight): Extension<PreferencesInFlight>,
    events: Option<Extension<EventBus>>,
    admission: Option<Extension<RpcAdmission>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let events = events.map(|Extension(events)| events);
    let work = move || {
        let preferences = decode_strict_list::<
            SignedProposerPreferences,
            SignedProposerPreferencesJson,
        >(&headers, &body)?;
        drop(body);
        if preferences.len() > max_entries() {
            return Err(ApiError::BadRequest("too many signed proposer preferences"));
        }
        Ok(submit(
            &store,
            &p2p,
            &market,
            &in_flight,
            events.as_ref(),
            preferences,
        ))
    };
    let submitted = RpcAdmission::of(admission)
        .submission_jobs
        .run_blocking(work)
        .await;
    let failures = match submitted {
        Ok(Ok(failures)) => failures,
        Ok(Err(err)) | Err(err) => return err.into_response(),
    };
    if failures.is_empty() {
        return StatusCode::OK.into_response();
    }
    let body = serde_json::json!({
        "code": 400,
        "message": "some signed proposer preferences failed validation and were not published",
        "failures": failures,
    });
    let mut response = crate::json_response(body);
    *response.status_mut() = StatusCode::BAD_REQUEST;
    response
}

/// Whether `market` holds the submitted `signed` itself for its slot and
/// dependent root, rather than another message: an identical entry is a
/// success. Held ones are marked as submitted here, which has the node prepare
/// payloads for their proposer, whether gossip or a request recorded them.
fn holds(market: &SharedBuilderMarket, signed: &SignedProposerPreferences) -> bool {
    market.note_preferences_submitted(signed)
}

/// Validate, record and publish each entry, in order. Every check of whether
/// the entry is already held waits for any turn at its proposal slot and
/// dependent root to end, and the record and handoff are made in this
/// request's own turn ([`PreferencesInFlight`]); validation runs outside any
/// turn.
fn submit(
    store: &Store,
    p2p: &RpcToP2PRef,
    market: &SharedBuilderMarket,
    in_flight: &PreferencesInFlight,
    events: Option<&EventBus>,
    preferences: Vec<SignedProposerPreferences>,
) -> Vec<Failure> {
    let now_ms = unix_ms();
    let wall_slot = crate::beacon::node::wall_slot(store);
    let mut failures = Vec::new();
    for (index, signed) in preferences.into_iter().enumerate() {
        let slot = signed.message.proposal_slot;
        let validator = signed.message.validator_index;
        // An entry identical to the one held is a success, checked before
        // `validate` so no rule of it (a started slot, say) can refuse a
        // resubmission, and at no signature check's cost. Asked again after a
        // refusal and after `record_preferences` too: gossip can record the
        // same message (relayed by another node this client posted it to)
        // while this copy is being validated. Each time, once no other
        // request is between recording these preferences and handing them
        // over.
        match in_flight.settled_holds(market, &signed) {
            Some(true) => {
                debug!(%slot, validator, "Proposer preferences already cached; not republishing");
                continue;
            }
            Some(false) => {}
            None => {
                failures.push(still_handed_over(index, &signed));
                continue;
            }
        }
        let verdict = validate(market, store, &signed, now_ms);
        if verdict != Outcome::Accept {
            failures.extend(refusal_failure(in_flight, market, &signed, &verdict, index));
            continue;
        }
        let Some(mut turn) = in_flight.turn(market, (slot, signed.message.dependent_root)) else {
            failures.push(still_handed_over(index, &signed));
            continue;
        };
        if !turn.record(&signed, wall_slot) {
            if holds(market, &signed) {
                debug!(%slot, validator, "Proposer preferences cached meanwhile; not republishing");
                continue;
            }
            failures.push(Failure {
                index,
                message: describe(&Outcome::Ignore(IgnoreReason::AlreadySeen)),
            });
            continue;
        }
        let for_event = copy_if_listened(events, GossipEventKind::ProposerPreferences, &signed);
        match p2p.publish_proposer_preferences(signed.clone()) {
            Ok(()) => {
                turn.published();
                if let Some(signed) = for_event {
                    emit_accepted(events, GossipEventKind::ProposerPreferences, || {
                        GossipEvent::ProposerPreferences(Box::new(signed))
                    });
                }
                debug!(%slot, validator, "Accepted proposer preferences for gossip")
            }
            Err(_) => {
                // Never handed to the network, so not left in the market
                // (the turn takes it back as it ends): a retry of the same
                // entry would find it held and answer it published without
                // publishing it.
                failures.push(Failure {
                    index,
                    message: "the network actor is not running".to_string(),
                });
            }
        }
    }
    failures
}

/// The failure to report for an entry `validate` refused, read once no turn
/// holds its proposal slot and dependent root: none when the market holds the
/// entry itself (gossip may have recorded this very message since it was
/// first checked, and `validate` then calls it already seen), else the
/// refusal. A turn that holds the key past [`TURN_WAIT`] may be handing over
/// these very preferences, and takes them back if that handoff fails, so
/// neither a success nor the refusal (`already_seen`, say) can be answered:
/// the entry fails with the message to retry.
fn refusal_failure(
    in_flight: &PreferencesInFlight,
    market: &SharedBuilderMarket,
    signed: &SignedProposerPreferences,
    verdict: &Outcome,
    index: usize,
) -> Option<Failure> {
    let (slot, validator) = (signed.message.proposal_slot, signed.message.validator_index);
    match in_flight.settled_holds(market, signed) {
        Some(true) => {
            debug!(%slot, validator, "Proposer preferences cached meanwhile; not republishing");
            None
        }
        Some(false) => {
            let (outcome, reason) = verdict.labels();
            warn!(%slot, validator, outcome, reason, "Refused submitted proposer preferences");
            Some(Failure {
                index,
                message: describe(verdict),
            })
        }
        None => Some(still_handed_over(index, signed)),
    }
}

/// The failure of an entry whose proposal slot and dependent root another
/// request's turn held past [`TURN_WAIT`]: a message to retry, never a
/// success.
fn still_handed_over(index: usize, signed: &SignedProposerPreferences) -> Failure {
    let (slot, validator) = (signed.message.proposal_slot, signed.message.validator_index);
    warn!(%slot, validator, "Proposer preferences under the same key still being handed over");
    Failure {
        index,
        message:
            "other preferences for this proposal slot and dependent root are being submitted; retry"
                .to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::beacon::gloas_proposal::builder_market_tests::World;
    use axum::body::Body;
    use axum::http::Request;
    use ethlambda_state_transition::beacon::helpers::test_state::with_signing_validators_at;
    use http_body_util::BodyExt as _;
    use std::sync::Arc;
    use tower::ServiceExt as _;

    /// `serde_json` reading bytes skips a member an entry does not define
    /// without checking that it is UTF-8 (RFC 8259, section 8.1). A JSON body
    /// is read as text first: an entry beside such a member is a JSON `400`
    /// that does not quote it, answered before any entry is judged, and
    /// nothing is cached or published. With text in its place the same entry
    /// is read and judged, and refused at its own position.
    #[tokio::test]
    async fn a_body_that_is_not_utf8_is_refused_before_any_entry_is_judged() {
        let state = with_signing_validators_at(ForkName::Gloas, 64);
        let (store, _) = crate::test_utils::beacon_store_at(state);
        let market = SharedBuilderMarket::default();
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(market.clone()))
            .layer(Extension(PreferencesInFlight::default()))
            .layer(Extension(p2p));
        let entry = serde_json::to_string(&SignedProposerPreferences::default()).unwrap();
        let open = entry
            .strip_suffix('}')
            .expect("signed preferences are a JSON object");
        let submit = |payload: &[u8]| {
            let mut body = format!(r#"[{open},"note":""#).into_bytes();
            body.extend_from_slice(payload);
            body.extend_from_slice(br#""}]"#);
            Request::post("/eth/v1/validator/proposer_preferences")
                .header("content-type", "application/json")
                .header("eth-consensus-version", "gloas")
                .body(Body::from(body))
                .unwrap()
        };
        let answer = |response: Response| async move {
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, body)
        };

        let (status, body) = answer(app.clone().oneshot(submit(b"\xff")).await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(!body.contains(&0xff));
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["code"], 400);
        assert_eq!(json["message"], "invalid request body");
        assert!(json.get("failures").is_none(), "{json}");

        let (status, body) = answer(app.oneshot(submit(b"text")).await.unwrap()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["failures"][0]["index"], 0, "{json}");

        assert!(market.preferences_matching(None, None).is_empty());
        assert!(network.proposer_preferences.lock().unwrap().is_empty());
    }

    /// The submission route over `world`'s store, market and network.
    fn world_app(world: &World) -> Router {
        world_app_with(world, PreferencesInFlight::default())
    }

    /// [`world_app`] with the given turn table.
    fn world_app_with(world: &World, in_flight: PreferencesInFlight) -> Router {
        let p2p: RpcToP2PRef = world.network.clone();
        routes()
            .with_state(world.store.clone())
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(world.market.clone()))
            .layer(Extension(in_flight))
            .layer(Extension(p2p))
    }

    /// `body` posted as JSON, with `Eth-Consensus-Version: version` when
    /// given: the answer's status and JSON body.
    async fn post_preferences(
        app: &Router,
        version: Option<&str>,
        body: impl Into<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let mut request = Request::post("/eth/v1/validator/proposer_preferences")
            .header("content-type", "application/json");
        if let Some(version) = version {
            request = request.header("eth-consensus-version", version);
        }
        let response = app
            .clone()
            .oneshot(request.body(body.into()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// Whether `world` cached or published anything.
    fn untouched(world: &World) -> bool {
        world.market.preferences_matching(None, None).is_empty()
            && world
                .network
                .proposer_preferences
                .lock()
                .unwrap()
                .is_empty()
    }

    /// `Eth-Consensus-Version` is required (beacon-APIs
    /// `proposer_preferences.yaml`): valid preferences without it, or naming
    /// a fork the route does not take, are a `400` before the body is read,
    /// and nothing is cached or published. The same preferences under gloas
    /// go out.
    #[tokio::test]
    async fn the_consensus_version_is_required() {
        let world = World::new();
        let app = world_app(&world);
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let body = serde_json::to_string(&[&signed]).unwrap();

        let (status, json) = post_preferences(&app, None, body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "Eth-Consensus-Version is required");
        assert!(untouched(&world));
        for version in ["electra", "nonsense", ""] {
            let (status, json) = post_preferences(&app, Some(version), body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{version}: {json}");
            assert!(json.get("failures").is_none(), "{version}: {json}");
            assert!(untouched(&world), "{version}");
        }

        let (status, json) = post_preferences(&app, Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed]
        );
    }

    /// A JSON body is read as beacon-APIs writes `SignedProposerPreferences`:
    /// the entry and its `message` objects, every number a quoted unsigned
    /// decimal, the root, the fee recipient and the signature `0x` and their
    /// exact number of hex digits, and no member named twice at either
    /// level. Valid preferences written any other way are a JSON `400` before
    /// any entry is judged (no `failures`), and nothing is cached or
    /// published; written strictly, they go out.
    #[tokio::test]
    async fn preferences_are_read_from_strict_json_only() {
        let world = World::new();
        let app = world_app(&world);
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let strict = serde_json::to_value(&signed).unwrap();
        let message = &strict["message"];
        let text = |value: &serde_json::Value| value.as_str().unwrap().to_owned();
        let (root, slot, validator, fee_recipient, gas, signature) = (
            text(&message["dependent_root"]),
            text(&message["proposal_slot"]),
            text(&message["validator_index"]),
            text(&message["fee_recipient"]),
            text(&message["target_gas_limit"]),
            text(&strict["signature"]),
        );
        let with_message = |field: &str, value: serde_json::Value| {
            let mut entry = strict.clone();
            entry["message"][field] = value;
            serde_json::json!([entry]).to_string()
        };
        let with_signature = |value: &str| {
            let mut entry = strict.clone();
            entry["signature"] = value.into();
            serde_json::json!([entry]).to_string()
        };
        let unprefixed = |hex: &str| hex.strip_prefix("0x").unwrap().to_owned();
        let mut loose = vec![
            serde_json::json!([[message, signature]]).to_string(),
            serde_json::json!([{
                "message": [root, slot, validator, fee_recipient, gas],
                "signature": signature,
            }])
            .to_string(),
            with_message("proposal_slot", format!("+{slot}").into()),
            with_message("proposal_slot", format!(" {slot} ").into()),
            with_message("proposal_slot", slot.parse::<u64>().unwrap().into()),
            with_message("validator_index", format!("+{validator}").into()),
            with_message("target_gas_limit", format!(" {gas}").into()),
            with_message("dependent_root", unprefixed(&root).into()),
            with_message("dependent_root", format!("0X{}", unprefixed(&root)).into()),
            with_message("dependent_root", format!(" {root}").into()),
            with_message("dependent_root", root[..root.len() - 2].into()),
            with_message("fee_recipient", unprefixed(&fee_recipient).into()),
            with_message("fee_recipient", format!("{fee_recipient} ").into()),
            with_message("fee_recipient", format!("{fee_recipient}00").into()),
            with_signature(&unprefixed(&signature)),
            with_signature(&signature[..signature.len() - 2]),
        ];
        // Members named twice, which a JSON value cannot hold, so written
        // out: a known one and an unknown one, in the entry and its message.
        let entry = strict.to_string();
        let message_text = message.to_string();
        let open_entry = entry.strip_suffix('}').unwrap();
        let open_message = message_text.strip_suffix('}').unwrap();
        loose.extend([
            format!(r#"[{open_entry},"signature":"{signature}"}}]"#),
            format!(r#"[{open_entry},"note":"a","note":"b"}}]"#),
            format!(
                r#"[{{"message":{open_message},"proposal_slot":"{slot}"}},"signature":"{signature}"}}]"#
            ),
            format!(
                r#"[{{"message":{open_message},"note":1,"note":2}},"signature":"{signature}"}}]"#
            ),
        ]);
        for body in loose {
            let (status, json) = post_preferences(&app, Some("gloas"), body.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{body}: {json}");
            assert_eq!(json["message"], "invalid request body", "{body}: {json}");
            assert!(json.get("failures").is_none(), "{body}: {json}");
            assert!(untouched(&world), "{body}");
        }

        let (status, json) = post_preferences(&app, Some("gloas"), format!("[{entry}]")).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            world
                .market
                .preferences(signed.message.proposal_slot, signed.message.dependent_root),
            Some(signed.clone())
        );
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed]
        );
    }

    /// Preferences whose publish the network actor did not take are taken
    /// back out of the market: the request reports them at their position,
    /// nothing is held, and the same preferences sent again are published,
    /// not answered as already cached.
    #[tokio::test]
    async fn a_failed_publish_is_not_cached_and_the_retry_goes_out() {
        let world = World::new();
        let app = world_app(&world);
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let body = serde_json::to_string(&[&signed]).unwrap();
        world
            .network
            .fail_next_publishes
            .store(1, std::sync::atomic::Ordering::Relaxed);

        let (status, json) = post_preferences(&app, Some("gloas"), body.clone()).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["failures"][0]["index"], 0, "{json}");
        assert_eq!(
            json["failures"][0]["message"], "the network actor is not running",
            "{json}"
        );
        assert!(untouched(&world));

        let (status, json) = post_preferences(&app, Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed.clone()]
        );
        assert!(
            world
                .market
                .preferences_submitted(signed.message.proposal_slot, signed.message.dependent_root)
        );
        assert_eq!(
            world
                .market
                .preferences(signed.message.proposal_slot, signed.message.dependent_root),
            Some(signed)
        );
    }

    /// A validator client posts to several nodes, so gossip can bring its
    /// preferences here before its own request does. The request still tells
    /// this node to prepare for the proposer, which gossip alone does not.
    #[tokio::test]
    async fn submitting_preferences_gossip_already_brought_marks_them() {
        let world = World::new();
        let app = world_app(&world);
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let slot = signed.message.proposal_slot;
        assert!(world.market.record_preferences(signed.clone(), slot));
        assert!(!world.market.any_preferences_submitted(slot));

        let body = serde_json::to_string(&[&signed]).unwrap();
        let (status, json) = post_preferences(&app, Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert!(
            world
                .market
                .preferences_submitted(slot, signed.message.dependent_root)
        );
        assert!(
            world
                .network
                .proposer_preferences
                .lock()
                .unwrap()
                .is_empty(),
            "peers already have them"
        );
    }

    /// Preferences are decoded and checked under a submission permit: with that
    /// gate full they are a `503`, nothing cached or published, and with it
    /// free the same body goes through while another gate is full.
    #[tokio::test]
    async fn preferences_are_admitted_through_the_submission_gate() {
        use crate::beacon::admission::Gate;
        let world = World::new();
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let body = serde_json::to_string(&[&signed]).unwrap();
        let full = || Gate::new("full", 1, 0, std::time::Duration::ZERO);
        let submissions_full = RpcAdmission {
            submission_jobs: full(),
            ..RpcAdmission::default()
        };
        let jobs_full = RpcAdmission {
            jobs: full(),
            ..RpcAdmission::default()
        };
        let _submission = submissions_full.submission_jobs.try_enter().unwrap();
        let _job = jobs_full.jobs.try_enter().unwrap();
        let app = |admission: &RpcAdmission| {
            let p2p: RpcToP2PRef = world.network.clone();
            routes()
                .with_state(world.store.clone())
                .layer(Extension(admission.clone()))
                .layer(Extension(world.market.clone()))
                .layer(Extension(PreferencesInFlight::default()))
                .layer(Extension(p2p))
        };

        let (status, json) =
            post_preferences(&app(&submissions_full), Some("gloas"), body.clone()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
        assert!(world.market.preferences_matching(None, None).is_empty());
        assert!(
            world
                .network
                .proposer_preferences
                .lock()
                .unwrap()
                .is_empty()
        );

        let (status, json) = post_preferences(&app(&jobs_full), Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(world.network.proposer_preferences.lock().unwrap().len(), 1);
    }

    /// Polls `reached` until it holds, failing the test after 30 seconds.
    async fn wait_until(what: &str, mut reached: impl FnMut() -> bool) {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
        while !reached() {
            assert!(
                tokio::time::Instant::now() < deadline,
                "timed out waiting until {what}"
            );
            tokio::time::sleep(std::time::Duration::from_millis(1)).await;
        }
    }

    /// A request carrying the preferences another request has recorded and
    /// is handing to the network actor waits for that turn to end, rather
    /// than answering `200` for preferences it finds held whose publish can
    /// still fail. While the actor takes nothing, both requests fail and
    /// nothing is left in the market or on the network; once it takes
    /// publishes again, the same preferences go out.
    #[tokio::test]
    async fn a_request_racing_a_failing_publish_of_the_same_preferences_fails_too() {
        let world = World::new();
        let in_flight = PreferencesInFlight::default();
        let app = world_app_with(&world, in_flight.clone());
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let body = serde_json::to_string(&[&signed]).unwrap();
        let (slot, root) = (signed.message.proposal_slot, signed.message.dependent_root);
        let fail_publishes = |fail: bool| {
            world
                .network
                .fail_publishes
                .store(fail, std::sync::atomic::Ordering::Relaxed);
        };
        let spawn_request = || {
            let (app, body) = (app.clone(), body.clone());
            tokio::spawn(async move { post_preferences(&app, Some("gloas"), body).await })
        };

        fail_publishes(true);
        let gate = world.network.close_preferences_gate();
        let first = spawn_request();
        wait_until("the first request recorded the preferences", || {
            world.market.preferences(slot, root).is_some()
        })
        .await;
        // The first request is held handing them over. The second either
        // waits for that turn to end or, reading the market now, answers at
        // once.
        let second = spawn_request();
        wait_until("the second request waits or answers", || {
            in_flight.waiting() == 1 || second.is_finished()
        })
        .await;
        drop(gate);

        for (request, answer) in [("first", first), ("second", second)] {
            let (status, json) = answer.await.unwrap();
            assert_eq!(status, StatusCode::BAD_REQUEST, "{request}: {json}");
            assert_eq!(
                json["failures"][0]["message"], "the network actor is not running",
                "{request}: {json}"
            );
        }
        assert!(untouched(&world));

        fail_publishes(false);
        let (status, json) = post_preferences(&app, Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed.clone()]
        );
        assert_eq!(world.market.preferences(slot, root), Some(signed));
    }

    /// The router the node serves carries the turn table the route
    /// requires: valid preferences posted through it are cached and
    /// published, where a router without one would answer `500`.
    #[tokio::test]
    async fn the_beacon_api_router_carries_the_turn_table() {
        let world = World::new();
        let p2p: RpcToP2PRef = world.network.clone();
        let app =
            crate::build_beacon_api_router(world.store.clone(), "ethlambda/test", "peer".into())
                .layer(Extension(world.market.clone()))
                .layer(Extension(p2p));
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let body = serde_json::to_string(&[&signed]).unwrap();

        let (status, json) = post_preferences(&app, Some("gloas"), body).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed.clone()]
        );
        assert_eq!(
            world
                .market
                .preferences(signed.message.proposal_slot, signed.message.dependent_root),
            Some(signed)
        );
    }

    /// A turn a panic cuts short after recording preferences, before they
    /// were handed over, takes them back out of the market and gives its key
    /// back: the next request neither finds them held nor waits.
    #[test]
    fn a_turn_cut_short_by_a_panic_takes_its_preferences_back() {
        let market = SharedBuilderMarket::default();
        let in_flight = PreferencesInFlight::default();
        let signed = SignedProposerPreferences::default();
        let (slot, root) = (signed.message.proposal_slot, signed.message.dependent_root);

        let cut_short = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut turn = in_flight
                .turn(&market, (slot, root))
                .expect("no other turn holds the key");
            assert!(turn.record(&signed, slot));
            assert_eq!(market.preferences(slot, root), Some(signed.clone()));
            panic!("the handoff panicked");
        }));

        assert!(cut_short.is_err());
        assert_eq!(market.preferences(slot, root), None);
        assert!(in_flight.turn(&market, (slot, root)).is_some());
    }

    /// An entry `validate` refused as already seen because another request's
    /// turn has recorded the identical preferences, and is still handing them
    /// over, waits for that turn to end. A turn that outlasts the wait leaves
    /// the handoff unresolved, so the entry fails with the message to retry:
    /// it is neither answered as cached nor refused as already seen. Once the
    /// turn ends without a publish and takes the preferences back, the same
    /// entry sent again goes out.
    #[test]
    fn a_refused_entry_whose_key_a_turn_holds_past_the_wait_is_told_to_retry() {
        let world = World::new();
        let in_flight = PreferencesInFlight::with_turn_wait(Duration::from_millis(50));
        let signed = world.preferences(ExecutionAddress::repeat_byte(0xaa), 30_000_000);
        let (slot, root) = (signed.message.proposal_slot, signed.message.dependent_root);

        let mut turn = in_flight
            .turn(&world.market, (slot, root))
            .expect("no other turn holds the key");
        assert!(turn.record(&signed, crate::beacon::node::wall_slot(&world.store)));
        let verdict = validate(&world.market, &world.store, &signed, unix_ms());
        assert_eq!(verdict, Outcome::Ignore(IgnoreReason::AlreadySeen));

        let failure = refusal_failure(&in_flight, &world.market, &signed, &verdict, 3)
            .expect("preferences still being handed over are not answered as cached");
        assert_eq!(failure.index, 3);
        assert_eq!(
            failure.message,
            "other preferences for this proposal slot and dependent root are being submitted; retry"
        );

        drop(turn);
        assert_eq!(world.market.preferences(slot, root), None);
        let p2p: RpcToP2PRef = world.network.clone();
        let failures = submit(
            &world.store,
            &p2p,
            &world.market,
            &in_flight,
            None,
            vec![signed.clone()],
        );
        assert!(failures.is_empty(), "{failures:?}");
        assert_eq!(
            *world.network.proposer_preferences.lock().unwrap(),
            vec![signed.clone()]
        );
        assert_eq!(world.market.preferences(slot, root), Some(signed));
    }

    /// The headers are judged before any of the body is read, so a body past
    /// the size limit is answered for them: `Content-Type` named on two lines
    /// is a `415`, and a missing `Eth-Consensus-Version` a `400` (judged
    /// first), never the `413` the same body gets with sound headers. Nothing
    /// is cached or published. A method the path does not serve is a `405`,
    /// whatever the headers say.
    #[tokio::test]
    async fn the_headers_are_judged_before_an_oversized_body() {
        use axum::http::{Method, header};

        let world = World::new();
        let app = world_app(&world);
        let oversized = vec![b' '; 2 * 1024 * 1024 + 1];
        let send = |method: Method, content_types: &[&str], version: Option<&str>| {
            let mut request = Request::builder()
                .method(method)
                .uri("/eth/v1/validator/proposer_preferences");
            for content_type in content_types {
                request = request.header(header::CONTENT_TYPE, *content_type);
            }
            if let Some(version) = version {
                request = request.header("eth-consensus-version", version);
            }
            let request = request.body(Body::from(oversized.clone())).unwrap();
            let app = app.clone();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                (
                    status,
                    serde_json::from_slice::<serde_json::Value>(&body).unwrap_or_default(),
                )
            }
        };
        let two_types = ["application/json", crate::SSZ_CONTENT_TYPE];

        let (status, json) = send(Method::POST, &two_types, Some("gloas")).await;
        assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{json}");
        assert_eq!(json["code"], 415, "{json}");
        let (status, json) = send(Method::POST, &["application/json"], None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        assert_eq!(json["message"], "Eth-Consensus-Version is required");
        let (status, json) = send(Method::POST, &two_types, None).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{json}");
        let (status, _) = send(Method::POST, &["application/json"], Some("gloas")).await;
        assert_eq!(status, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(untouched(&world));

        for method in [Method::GET, Method::PUT, Method::DELETE] {
            let (status, _) = send(method.clone(), &two_types, None).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
        }
    }

    /// `slot` and `dependent_root` are each named at most once, `slot` as an
    /// unsigned decimal: anything else is a `400` in the Beacon API's error
    /// shape, where the same filters named plainly are answered.
    #[tokio::test]
    async fn each_filter_is_named_once_and_slot_is_unsigned() {
        let state = with_signing_validators_at(ForkName::Gloas, 64);
        let (store, _) = crate::test_utils::beacon_store_at(state);
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SharedBuilderMarket::default()));
        let root = format!("0x{}", "ab".repeat(32));
        let get = |query: String| {
            Request::get(format!("/eth/v1/beacon/proposer_preferences{query}"))
                .body(Body::empty())
                .unwrap()
        };
        for query in [
            "?slot=+5".to_string(),
            "?slot=%2B5".to_string(),
            "?slot=5&slot=5".to_string(),
            "?slot=".to_string(),
            "?slot=five".to_string(),
            format!("?dependent_root={root}&dependent_root={root}"),
            "?dependent_root=".to_string(),
            "?dependent_root=0xab".to_string(),
        ] {
            let response = app.clone().oneshot(get(query.clone())).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{query}");
        }
        for query in [
            String::new(),
            "?slot=5".to_string(),
            format!("?slot=5&dependent_root={root}"),
        ] {
            let response = app.clone().oneshot(get(query.clone())).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{query}");
        }
    }
}
