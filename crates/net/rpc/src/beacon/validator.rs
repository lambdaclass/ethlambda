//! The validator-facing endpoints under `/eth/v1/validator/`: what a validator
//! client asks a beacon node for in order to do its duties.
//!
//! Every answer is computed from the fork-choice head's post-state, read off
//! the shared `Store` the chain actor writes: the head row is refreshed on each
//! import and tick, so no message to the actor is needed.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex, PoisonError};

use axum::{
    Extension, Router,
    body::Bytes,
    extract::{Path, Query, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::{get, post},
};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_engine::EngineClient;
use ethlambda_storage::{AttesterAssignment, AttesterDutyIndex, CacheKey, Store};
use ethlambda_types::{
    beacon::{
        committees::EpochCommittees,
        containers::{
            BeaconState,
            shared::{AttestationData, Checkpoint},
        },
        fork::ForkName,
        fork_choice::PayloadStatus,
        preset,
        primitives::{
            BlsPubkey, CommitteeIndex, Epoch, ExecutionAddress, Slot, ValidatorIndex, XmssPubkey,
        },
        signing::{compute_epoch_at_slot, compute_start_slot_at_epoch},
    },
    primitives::H256,
};
use libssz::SszEncode as _;
use serde::{Deserialize, Deserializer, Serialize, de::DeserializeOwned};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

use ethlambda_network_api::{AttachedValidators, RpcToP2PRef};
use ethlambda_state_transition::beacon::{
    fork_choice::{
        checkpoint_state, get_current_store_epoch, get_head_node, shuffling_dependent_slot,
    },
    gossip::attestation::compute_subnet_for_attestation,
    helpers::accessors::{CommitteeCacheExt as _, get_block_root_at_slot},
    helpers::altair::compute_sync_committee_period,
    helpers::pq::validator_xmss_pubkey,
};

use crate::{
    beacon::{
        ApiError, BodyEncoding, accepted_encoding, admission::RpcAdmission, body_response,
        decode_list, parse_strict_u64, query_u64, to_json_bytes,
    },
    shared::content::{Encoding, ssz_response, with_consensus_version},
};

pub(crate) fn routes() -> Router<Store> {
    // Every `POST` reading a JSON body has its `Content-Type` checked on the
    // headers before the body is read, so a body of another type is a `415`
    // however long it is, never the `413` reading it would answer first.
    let json_body = || axum::middleware::from_fn(super::json_body_only);
    // The routes whose answer is a JSON body: an `Accept` refusing JSON is a
    // `406`. Layered after the body check, so it runs first: a request
    // refused on both is a `406`.
    let json_answer = || axum::middleware::from_fn(super::json_only);
    // Both are layers of a method's route, never of a router: a router's
    // layer also wraps each path's answer to a method it does not serve, which
    // then comes back a `406` or `415` instead of the `405` it is.
    Router::new()
        .route(
            "/eth/v1/validator/duties/proposer/{epoch}",
            get(get_proposer_duties).route_layer(json_answer()),
        )
        .route(
            "/eth/v2/validator/duties/proposer/{epoch}",
            get(get_proposer_duties_v2).route_layer(json_answer()),
        )
        .route(
            "/eth/v1/validator/duties/attester/{epoch}",
            post(post_attester_duties)
                .route_layer(json_body())
                .route_layer(json_answer()),
        )
        .route(
            "/eth/v1/validator/duties/sync/{epoch}",
            post(post_sync_duties)
                .route_layer(json_body())
                .route_layer(json_answer()),
        )
        .route(
            "/eth/v1/validator/liveness/{epoch}",
            post(post_liveness)
                .route_layer(json_body())
                .route_layer(json_answer()),
        )
        .route(
            "/eth/v1/validator/beacon_committee_selections",
            post(post_beacon_committee_selections).route_layer(json_answer()),
        )
        .route(
            "/eth/v1/validator/sync_committee_selections",
            post(post_sync_committee_selections).route_layer(json_answer()),
        )
        // A `200` with no body: there is no answer an `Accept` could refuse.
        .route(
            "/eth/v1/validator/beacon_committee_subscriptions",
            post(post_committee_subscriptions).route_layer(json_body()),
        )
        .route(
            "/eth/v1/validator/prepare_beacon_proposer",
            post(post_prepare_beacon_proposer).route_layer(json_body()),
        )
        // JSON or SSZ, negotiated by the handler itself.
        .route(
            "/eth/v1/validator/attestation_data",
            get(get_attestation_data),
        )
        .layer(Extension(AttestationDataFlight::default()))
}

/// A request body read as JSON (on these routes, after their
/// [`super::json_body_only`] layer has checked its `Content-Type`): a `400`
/// in the Beacon API's error shape when it is not `T`, malformed or of the
/// wrong schema alike, never a bare-text `422`.
///
/// Read as text first: `serde_json` reading bytes skips a member `T` does
/// not define without checking that it is UTF-8 (RFC 8259, section 8.1), so
/// a body whose ignored member is not would be read as the text around it.
/// Such a body is the same `400`, which does not quote it.
pub(crate) fn json_body<T: DeserializeOwned>(body: &[u8]) -> Result<T, ApiError> {
    const INVALID: ApiError = ApiError::BadRequest("invalid request body");
    let text = std::str::from_utf8(body).map_err(|_| INVALID)?;
    serde_json::from_str(text).map_err(|_| INVALID)
}

/// The array a submission route takes, by its `Content-Type`: the SSZ list
/// as [`decode_list`] reads it, or a JSON array whose entries are read as
/// `J`, the entry's JSON form, through [`json_objects`]. The container's own
/// `Deserialize` is not held to the Beacon API's JSON: it also takes an
/// object (the entry or one nested in it) as a positional array, a number
/// signed, padded or bare, and a byte string without its `0x`. `J` reads
/// every object of the entry as a [`JsonObject`], every number with
/// [`strict_quoted`] and every byte string with [`strict_hex`], so a body is
/// one shape however a client writes it. Read as UTF-8 text first
/// ([`json_body`]): one that is not is a `400` wherever its bytes sit.
pub(crate) fn decode_strict_list<T, J>(headers: &HeaderMap, body: &[u8]) -> Result<Vec<T>, ApiError>
where
    T: DeserializeOwned + libssz::SszDecode + From<J>,
    J: DeserializeOwned,
{
    match BodyEncoding::from_headers(headers)? {
        BodyEncoding::Json => Ok(json_objects::<J>(body)?.into_iter().map(T::from).collect()),
        BodyEncoding::Ssz => decode_list(headers, body),
    }
}

/// An object of a request body these routes read, read from a JSON object
/// only: serde's derived `Deserialize` for a struct also takes its fields by
/// position from an array, which is no shape the Beacon API defines. The
/// object's members go to `T`'s own map visitor, and members `T` does not
/// define are ignored. A member named twice is a refusal, whether `T` defines
/// it or not (RFC 8259, section 4, leaves which one counts to the reader):
/// `T`'s visitor alone refuses a repeat only of a member it defines, and
/// skips a repeated one it does not. The check covers the object's own
/// members; an object nested in it is checked where `T` reads it as a
/// `JsonObject` too, and the value of a member `T` skips is not looked into.
pub(crate) struct JsonObject<T>(pub(crate) T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for JsonObject<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ObjectVisitor<T>(std::marker::PhantomData<T>);

        impl<'de, T: Deserialize<'de>> serde::de::Visitor<'de> for ObjectVisitor<T> {
            type Value = T;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a JSON object")
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, members: A) -> Result<T, A::Error> {
                T::deserialize(serde::de::value::MapAccessDeserializer::new(
                    UniqueMembers {
                        members,
                        seen: HashSet::new(),
                    },
                ))
            }
        }

        deserializer
            .deserialize_map(ObjectVisitor(std::marker::PhantomData))
            .map(JsonObject)
    }
}

/// A JSON object's members, as [`JsonObject`] hands them on: each name read
/// as text and refused when the object has named it before, then given to
/// the reader as that text.
struct UniqueMembers<A> {
    members: A,
    seen: HashSet<String>,
}

impl<'de, A: serde::de::MapAccess<'de>> serde::de::MapAccess<'de> for UniqueMembers<A> {
    type Error = A::Error;

    fn next_key_seed<K: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, A::Error> {
        use serde::de::{Error as _, IntoDeserializer as _};
        let Some(name) = self.members.next_key::<String>()? else {
            return Ok(None);
        };
        if !self.seen.insert(name.clone()) {
            return Err(A::Error::custom("an object names a member twice"));
        }
        let name: serde::de::value::StringDeserializer<A::Error> = name.into_deserializer();
        seed.deserialize(name).map(Some)
    }

    fn next_value_seed<V: serde::de::DeserializeSeed<'de>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, A::Error> {
        self.members.next_value_seed(seed)
    }
}

/// [`json_body`] for an array of [`JsonObject`] entries.
fn json_objects<T: DeserializeOwned>(body: &[u8]) -> Result<Vec<T>, ApiError> {
    let entries: Vec<JsonObject<T>> = json_body(body)?;
    Ok(entries.into_iter().map(|JsonObject(entry)| entry).collect())
}

/// A quoted unsigned decimal of a request body, read with
/// [`parse_strict_u64`]: no sign, no padding or other whitespace, nothing
/// past `u64::MAX`. The Beacon API writes every `uint64` as such a string;
/// `quoted_or_bare`, which a `config.yaml` is read with, also trims it and
/// takes a leading `+`.
pub(crate) mod strict_quoted {
    use serde::{Deserialize, Deserializer, de::Error as _};

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        let text = String::deserialize(deserializer)?;
        super::parse_strict_u64(&text)
            .ok_or_else(|| D::Error::custom(format!("not an unsigned decimal: {text:?}")))
    }
}

/// A fixed-width byte string of a request body as the Beacon API writes one
/// (`Root`, `Signature`, `ExecutionAddress`): `0x`, then exactly two hex
/// digits per byte, in either case, and nothing else. The types' own
/// `Deserialize` also takes the digits without their `0x`.
pub(crate) mod strict_hex {
    use ethlambda_types::{
        beacon::primitives::{BlsSignature, ExecutionAddress, H160, XmssSignature},
        primitives::H256,
    };
    use serde::{Deserialize, Deserializer, de::Error as _};

    /// The `WIDTH` bytes a `0x`-prefixed string of `2 * WIDTH` hex digits
    /// writes.
    fn bytes<'de, D: Deserializer<'de>, const WIDTH: usize>(
        deserializer: D,
    ) -> Result<[u8; WIDTH], D::Error> {
        let text = String::deserialize(deserializer)?;
        text.strip_prefix("0x")
            .and_then(|digits| hex::decode(digits).ok())
            .and_then(|bytes| <[u8; WIDTH]>::try_from(bytes).ok())
            .ok_or_else(|| D::Error::custom(format!("not 0x and {} hex digits", 2 * WIDTH)))
    }

    /// A `Root`: `0x` and 64 hex digits.
    pub(crate) fn root<'de, D: Deserializer<'de>>(deserializer: D) -> Result<H256, D::Error> {
        bytes(deserializer).map(H256)
    }

    /// A signature scheme's fixed-width signature.
    pub(crate) trait Signature: Sized {
        fn read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>;
    }

    /// `0x` and 192 hex digits.
    impl Signature for BlsSignature {
        fn read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            bytes(deserializer).map(Self)
        }
    }

    /// PQ's leanXMSS signature: `0x` and 4,528 hex digits.
    impl Signature for XmssSignature {
        fn read<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            bytes(deserializer).map(Self)
        }
    }

    /// A `Signature` of the scheme the field is read as.
    pub(crate) fn signature<'de, D: Deserializer<'de>, S: Signature>(
        deserializer: D,
    ) -> Result<S, D::Error> {
        S::read(deserializer)
    }

    /// An `ExecutionAddress`: `0x` and 40 hex digits.
    pub(crate) fn address<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<ExecutionAddress, D::Error> {
        bytes(deserializer).map(H160)
    }
}

/// `POST /eth/v1/validator/beacon_committee_selections`: a distributed
/// validator middleware's combined selection proofs. The Beacon API lets a
/// consensus client leave it unimplemented ("Consensus clients need not
/// support this endpoint and may return a 501"), and this node does: the
/// middleware sits between the validator client and the beacon node, and
/// answers this call itself.
///
/// Deliberately takes no body extractor, so nothing a caller sends is read or
/// buffered just to be refused.
async fn post_beacon_committee_selections() -> Response {
    ApiError::NotImplemented(
        "beacon_committee_selections is served by distributed validator middleware, not by \
         this beacon node",
    )
    .into_response()
}

/// `POST /eth/v1/validator/sync_committee_selections`: the sync committee
/// counterpart of [`post_beacon_committee_selections`], left unimplemented
/// for the same reason and refused the same way, without reading the body.
async fn post_sync_committee_selections() -> Response {
    ApiError::NotImplemented(
        "sync_committee_selections is served by distributed validator middleware, not by \
         this beacon node",
    )
    .into_response()
}

#[derive(Debug, Serialize)]
struct SyncDuty {
    pubkey: BlsPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    /// Every position the validator holds in the committee, quoted. A
    /// validator can hold more than one, since the committee is drawn with
    /// replacement.
    validator_sync_committee_indices: Vec<String>,
}

/// `POST /eth/v1/validator/duties/sync/{epoch}`'s answer.
#[derive(Debug, Serialize)]
struct SyncDutiesResponse {
    execution_optimistic: bool,
    data: Vec<SyncDuty>,
}

/// `POST /eth/v1/validator/duties/sync/{epoch}`.
///
/// Answered from the head state: its `current_sync_committee` for an epoch in
/// the head's own sync committee period, its `next_sync_committee` for the
/// period after. The upper bound is the wall clock's, as the Beacon API
/// defines it: the period after the current one. When the head lags the clock
/// across a period boundary, the later period is read from a copy of the head
/// advanced (through fork choice's checkpoint-state cache, on a blocking
/// thread) to the first epoch of the period before it. An earlier period than
/// the head's is refused rather than answered from a historical state, since
/// a validator client only ever asks about the current and next period.
///
/// A requested validator that holds no seat is left out of `data`. The
/// answer is `503` while the node is syncing: the head state's committees are
/// not yet the chain's.
///
/// Computed and encoded under the API's duty gate (see [`duties_response`]).
async fn post_sync_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Extension(sync_status): Extension<SyncStatusController>,
    body: Bytes,
) -> Response {
    let indices: Vec<String> = match json_body(&body) {
        Ok(indices) => indices,
        Err(err) => return err.into_response(),
    };
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    duties_response(admission, move || sync_duties(&store, &epoch, &indices)).await
}

fn sync_duties(store: &Store, epoch: &str, indices: &[String]) -> Result<Vec<u8>, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let indices: Vec<ValidatorIndex> = parse_validator_indices(indices)?;
    let (head_root, head_state) = head(store)?;
    let head_slot = head_state.slot();

    // PQ has no sync committee: no validator holds a seat, so every request
    // is answered with no duties rather than an error, as before altair.
    if store.config().fork_at_epoch(epoch) == ForkName::Pq {
        return to_json_bytes(&SyncDutiesResponse {
            execution_optimistic: crate::shared::optimistic::block_is_optimistic(store, head_root),
            data: Vec::new(),
        });
    }

    // Bounded by the wall clock, as the Beacon API defines it: up to the
    // period after the current one. The head lags the clock at a period
    // boundary whose block is late or missing, so the head's own period only
    // sets the bound when it is ahead of the clock.
    let head_period = compute_sync_committee_period(compute_epoch_at_slot(head_state.slot()));
    let clock_period =
        compute_sync_committee_period(compute_epoch_at_slot(crate::beacon::node::wall_slot(store)));
    let requested_period = compute_sync_committee_period(epoch);
    let latest_period = head_period.max(clock_period).saturating_add(1);
    if requested_period < head_period || requested_period > latest_period {
        return Err(ApiError::BadRequest(
            "epoch is outside the sync committee periods the node serves duties for",
        ));
    }

    // The head state answers its own period and the next. A later one (the
    // head is behind the clock) is read from a copy of the head advanced to
    // the first epoch of the period before it, whose `next_sync_committee` is
    // the requested one.
    let state = if requested_period <= head_period.saturating_add(1) {
        head_state
    } else {
        // Past the branch above `requested_period >= head_period + 2`, so the
        // subtraction cannot underflow; the product is bounded by the wall
        // clock's period, checked above, but is checked all the same.
        let first_epoch = requested_period
            .saturating_sub(1)
            .checked_mul(preset::epochs_per_sync_committee_period())
            .ok_or(ApiError::BadRequest("epoch is out of range"))?;
        state_for_epoch(store, head_root, first_epoch)?
    };
    let state_period = compute_sync_committee_period(compute_epoch_at_slot(state.slot()));
    let (current, next) = state
        .sync_committees()
        .map_err(|_| ApiError::BadRequest("sync committees start at altair"))?;
    let committee = if requested_period == state_period {
        current
    } else {
        next
    };

    // One pass over the committee rather than one per requested validator:
    // the committee stores pubkeys, so that is what a validator is matched by.
    let mut positions: HashMap<BlsPubkey, Vec<String>> = HashMap::new();
    for (position, pubkey) in committee.pubkeys.iter().enumerate() {
        positions
            .entry(*pubkey)
            .or_default()
            .push(position.to_string());
    }

    let mut duties = Vec::new();
    for validator_index in indices {
        let validator = state
            .validator(validator_index)
            .map_err(|_| ApiError::BadRequest("unknown validator index"))?;
        if let Some(held) = positions.get(&validator.pubkey) {
            duties.push(SyncDuty {
                pubkey: validator.pubkey,
                validator_index,
                validator_sync_committee_indices: held.clone(),
            });
        }
    }

    to_json_bytes(&SyncDutiesResponse {
        execution_optimistic: crate::shared::optimistic::head_at_is_optimistic(
            store, head_slot, head_root,
        ),
        data: duties,
    })
}

#[derive(Debug, Serialize)]
struct Liveness {
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    index: ValidatorIndex,
    is_live: bool,
}

/// `POST /eth/v1/validator/liveness/{epoch}`: whether this node saw each
/// validator act in `epoch`, which is what a validator client's doppelganger
/// protection asks before it signs anything.
///
/// The Beacon API leaves the source to the node's own view. A validator is
/// live if either:
/// - the head state credits it for `epoch` (a non-zero participation byte),
///   which covers everything already included on chain; or
/// - the node observed it act in `epoch`: an accepted gossip aggregate or
///   subnet attestation, an imported block's proposer, or a submission
///   through this API. That covers what no block has included yet, most of
///   the current epoch. See [`ethlambda_storage::ObservedLiveness`].
///
/// Answered for the store clock's previous, current and next epoch; the next
/// one is always `false`, and is accepted because a doppelganger check made
/// at an epoch boundary can land on it. Anything else, and an index outside
/// the head state's registry, is a `400`; the node syncing is a `503`.
///
/// The request's shape and its epoch are checked on the async worker; the
/// registry and participation reads run on the blocking pool under the duty
/// gate (`RpcAdmission::duty_jobs`), a `503` when that gate and its queue are
/// full, and the observed set is read under one lock for every index.
async fn post_liveness(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    Extension(sync_status): Extension<SyncStatusController>,
    admission: Option<Extension<RpcAdmission>>,
    body: Bytes,
) -> Response {
    let indices: Vec<String> = match json_body(&body) {
        Ok(indices) => indices,
        Err(err) => return err.into_response(),
    };
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let (epoch, indices) = match liveness_request(&store, &epoch, &indices) {
        Ok(request) => request,
        Err(err) => return err.into_response(),
    };
    let answered = RpcAdmission::of(admission)
        .duty_jobs
        .run_blocking(move || liveness(&store, epoch, &indices))
        .await;
    match answered {
        Ok(Ok(body)) => body_response(body.into(), crate::JSON_CONTENT_TYPE),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// [`post_liveness`]'s epoch and indices, parsed, with the epoch checked
/// against the store clock's window: everything that is a `400` before any
/// state is read.
fn liveness_request(
    store: &Store,
    epoch: &str,
    indices: &[String],
) -> Result<(Epoch, Vec<ValidatorIndex>), ApiError> {
    let epoch = parse_epoch(epoch)?;
    let indices: Vec<ValidatorIndex> = parse_validator_indices(indices)?;

    let current = get_current_store_epoch(store, &store.config());
    if epoch.saturating_add(1) < current || epoch > current.saturating_add(1) {
        return Err(ApiError::BadRequest(
            "epoch is not the previous, current or next epoch",
        ));
    }
    Ok((epoch, indices))
}

/// `POST /eth/v1/validator/liveness/{epoch}`'s body.
#[derive(Serialize)]
struct LivenessResponse {
    data: Vec<Liveness>,
}

/// [`post_liveness`]'s body for a request [`liveness_request`] accepted.
/// Blocking: one registry descent per index.
fn liveness(store: &Store, epoch: Epoch, indices: &[ValidatorIndex]) -> Result<Vec<u8>, ApiError> {
    let (_head_root, state) = head(store)?;
    let state_epoch = compute_epoch_at_slot(state.slot());
    // The head state's flags for `epoch`, if it keeps them: its own epoch's
    // and the one before. `None` before altair, which keeps no flags.
    let participation = state
        .altair_validator_lists()
        .ok()
        .and_then(|(previous, current, _)| {
            if epoch == state_epoch {
                Some(current)
            } else if epoch.saturating_add(1) == state_epoch {
                Some(previous)
            } else {
                None
            }
        });

    for &index in indices {
        state
            .validator(index)
            .map_err(|_| ApiError::BadRequest("unknown validator index"))?;
    }
    // One lock for the whole request, not one per index.
    let observed = store.observed_liveness().are_live(epoch, indices);
    let data = indices
        .iter()
        .zip(observed)
        .map(|(&index, observed)| {
            let credited = participation
                .and_then(|flags| flags.get(index as usize))
                .is_some_and(|flags| *flags != 0);
            Liveness {
                index,
                is_live: credited || observed,
            }
        })
        .collect();
    to_json_bytes(&LivenessResponse { data })
}

/// One entry of `beacon_committee_subscriptions`, read from a JSON object
/// only ([`JsonObject`]), every number a quoted unsigned decimal
/// ([`strict_quoted`]).
#[derive(Debug, Deserialize)]
struct CommitteeSubscription {
    /// Recorded as attached to this node, for validator custody.
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    validator_index: ValidatorIndex,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    committee_index: CommitteeIndex,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    committees_at_slot: u64,
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    slot: Slot,
    is_aggregator: bool,
}

impl CommitteeSubscription {
    /// Whether the committee this entry names can exist at all: a slot has
    /// between one and `MAX_COMMITTEES_PER_SLOT` committees, numbered from
    /// zero.
    fn names_a_possible_committee(&self) -> bool {
        let max = preset::max_committees_per_slot() as u64;
        (1..=max).contains(&self.committees_at_slot)
            && self.committee_index < self.committees_at_slot
    }
}

/// The last slot of `epoch`, saturating rather than overflowing for an epoch
/// whose slots do not fit in a `u64`.
fn last_slot_of_epoch(epoch: Epoch) -> Slot {
    epoch
        .saturating_add(1)
        .saturating_mul(preset::slots_per_epoch())
        .saturating_sub(1)
}

/// `POST /eth/v1/validator/beacon_committee_subscriptions`.
///
/// Each aggregator's entry has the node join its committee's attestation
/// subnet until the end of that slot, so the committee's votes reach the pool
/// the aggregate endpoint answers from (phase0 `validator.md`, "Attestation
/// subnet subscription"). Non-aggregators' entries need nothing: publishing
/// reaches a subnet through gossipsub fanout without joining it.
///
/// Every entry's validator, aggregator or not, is recorded as attached to
/// this node: a validator client subscribes for each of its validators' duties
/// every epoch, which is what fulu validator custody counts.
///
/// Every entry must name a committee that can exist at its slot
/// (`0 < committees_at_slot <= MAX_COMMITTEES_PER_SLOT`, `committee_index <
/// committees_at_slot`), and a validator the head state's registry holds, or
/// the whole request is a `400` and nothing is recorded or joined. Unlike
/// `prepare_beacon_proposer`, the endpoint has no rule accepting an unknown
/// validator, and a subscription is for an attestation duty, which only a
/// registered validator has: an aggregator's entry naming any other index
/// would have the node join a subnet for no duty, and every entry is
/// judged before anything is recorded or joined.
///
/// The subnet is the one the entry's own slot names. How long the node stays
/// on it is bounded: an aggregator's entry whose slot is already past joins
/// nothing, and the slot handed to the network as the subscription's end is
/// at most the last slot of the latest epoch the node serves duties for
/// ([`epoch_upper_bound`]), so a request naming a slot far in the future
/// cannot keep the node on a subnet for longer than a duty could need.
async fn post_committee_subscriptions(
    State(store): State<Store>,
    Extension(p2p): Extension<RpcToP2PRef>,
    attached: Option<Extension<AttachedValidators>>,
    body: Bytes,
) -> Response {
    let subscriptions: Vec<CommitteeSubscription> = match json_objects(&body) {
        Ok(subscriptions) => subscriptions,
        Err(err) => return err.into_response(),
    };
    if let Some(index) = subscriptions
        .iter()
        .position(|entry| !entry.names_a_possible_committee())
    {
        return ApiError::BadRequestDetail(format!(
            "subscription {index} names a committee that cannot exist at its slot: \
             committees_at_slot must be between 1 and {}, committee_index below it",
            preset::max_committees_per_slot()
        ))
        .into_response();
    }
    let (_head_root, state) = match head(&store) {
        Ok(found) => found,
        Err(err) => return err.into_response(),
    };
    let known = state.validator_count();
    if let Some(index) = subscriptions
        .iter()
        .position(|entry| !is_registered(entry.validator_index, known))
    {
        return ApiError::BadRequestDetail(format!(
            "subscription {index} names a validator the head state's registry does not hold"
        ))
        .into_response();
    }
    record_attached(
        &store,
        attached,
        subscriptions.iter().map(|entry| entry.validator_index),
        known,
    );
    let config = store.config();
    let head_epoch = compute_epoch_at_slot(state.slot());
    let last_slot = last_slot_of_epoch(epoch_upper_bound(&store, head_epoch));
    let now = crate::beacon::node::wall_slot(&store);
    let subnets: Vec<(u64, Slot)> = subscriptions
        .iter()
        .filter(|entry| entry.is_aggregator && entry.slot >= now)
        .map(|entry| {
            let subnet_id = compute_subnet_for_attestation(
                entry.committees_at_slot,
                entry.slot,
                entry.committee_index,
                &config,
            );
            (subnet_id, entry.slot.min(last_slot))
        })
        .collect();
    if !subnets.is_empty() && p2p.subscribe_attestation_subnets(subnets).is_err() {
        return ApiError::Internal("the network actor is not running").into_response();
    }
    axum::http::StatusCode::OK.into_response()
}

pub(crate) use ethlambda_blockchain::FeeRecipients;

/// One entry of `prepare_beacon_proposer`, read from a JSON object only
/// ([`JsonObject`]), its index a quoted unsigned decimal ([`strict_quoted`])
/// and its fee recipient `0x` and 40 hex digits ([`strict_hex`]).
#[derive(Debug, Deserialize)]
struct ProposerPreparation {
    #[serde(deserialize_with = "strict_quoted::deserialize")]
    validator_index: ValidatorIndex,
    #[serde(deserialize_with = "strict_hex::address")]
    fee_recipient: ExecutionAddress,
}

/// `POST /eth/v1/validator/prepare_beacon_proposer`: record where each
/// validator's block rewards should be paid, and that each validator is
/// attached to this node (for validator custody).
///
/// An index the head state's registry does not hold is skipped without an
/// error, as the Beacon API requires ("the beacon node MUST NOT return an
/// error if a validator is unknown"). Skipped rather than stored, so neither
/// record grows past the registry with indices a caller made up; a validator
/// client sends its preparations again every epoch, so one whose deposit the
/// head has not processed yet is recorded once it has.
async fn post_prepare_beacon_proposer(
    State(store): State<Store>,
    Extension(fee_recipients): Extension<FeeRecipients>,
    attached: Option<Extension<AttachedValidators>>,
    body: Bytes,
) -> Response {
    let preparations: Vec<ProposerPreparation> = match json_objects(&body) {
        Ok(preparations) => preparations,
        Err(err) => return err.into_response(),
    };
    let known = match head(&store) {
        Ok((_head_root, state)) => state.validator_count(),
        Err(err) => return err.into_response(),
    };
    let preparations: Vec<ProposerPreparation> = preparations
        .into_iter()
        .filter(|preparation| is_registered(preparation.validator_index, known))
        .collect();
    record_attached(
        &store,
        attached,
        preparations
            .iter()
            .map(|preparation| preparation.validator_index),
        known,
    );
    for preparation in preparations {
        fee_recipients.insert(preparation.validator_index, preparation.fee_recipient);
    }
    axum::http::StatusCode::OK.into_response()
}

/// Whether `index` names a validator in a registry of `known` validators.
fn is_registered(index: ValidatorIndex, known: usize) -> bool {
    usize::try_from(index).is_ok_and(|index| index < known)
}

/// Record those of `indices` a registry of `known` validators holds as
/// attached to this node at the wall clock's epoch. The rest are dropped, so
/// the set stays bounded by the registry.
///
/// The set is optional so a router built without it (a test's, say) still
/// answers both endpoints: without the p2p layer that reads it, nothing would.
fn record_attached(
    store: &Store,
    attached: Option<Extension<AttachedValidators>>,
    indices: impl IntoIterator<Item = ValidatorIndex>,
    known: usize,
) {
    // The wall clock's epoch, the one validator custody expires the set by:
    // the store's clock trails it while the chain actor's mailbox is backed
    // up, and a mention stamped with it would be dropped as already old.
    if let Some(Extension(attached)) = attached {
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(store));
        let registered = indices
            .into_iter()
            .filter(|index| is_registered(*index, known));
        attached.record(registered, epoch);
    }
}

/// The epoch of a duty route's path, as an unsigned decimal
/// ([`parse_strict_u64`]): no sign, no padding, nothing past `u64::MAX`.
fn parse_epoch(epoch: &str) -> Result<Epoch, ApiError> {
    parse_strict_u64(epoch).ok_or(ApiError::BadRequest("invalid epoch"))
}

/// The validator indices of a body the Beacon API types as an array of at
/// least one: an empty one is a `400`, not an answer about no validator. Each
/// is an unsigned decimal ([`parse_strict_u64`]), so `+1` is refused.
fn parse_validator_indices<C>(indices: &[String]) -> Result<C, ApiError>
where
    C: FromIterator<ValidatorIndex>,
{
    if indices.is_empty() {
        return Err(ApiError::BadRequest("no validator indices"));
    }
    indices
        .iter()
        .map(|index| parse_strict_u64(index))
        .collect::<Option<_>>()
        .ok_or(ApiError::BadRequest("invalid validator index"))
}

/// The fork-choice head's block root and post-state.
pub(crate) fn head(store: &Store) -> Result<(H256, Arc<BeaconState>), ApiError> {
    let (_slot, root) = store
        .try_beacon_head()
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::Internal("no head block"))?;
    let state = store
        .get_state(&root)
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::Internal("head state not found"))?;
    Ok((root, state))
}

/// Refuses with a `503` while `root`'s execution payload is still unvalidated.
///
/// For the endpoints whose answer a validator signs over a block root:
/// `optimistic-sync.md` forbids an optimistic validator to attest, and the
/// Beacon API makes it the node's job to refuse ("A 503 error must be returned
/// if the block identified by the response `beacon_block_root` is
/// optimistic"). The validator client cannot tell on its own, since execution
/// status never reaches it, and a `503` is also what sends it to its next
/// beacon node.
///
/// Not a lasting refusal: a `VALID` from the execution client clears the root,
/// and the actor asks through `forkchoiceUpdated` at least once a slot.
pub(crate) fn require_validated(store: &Store, root: H256) -> Result<(), ApiError> {
    if crate::shared::optimistic::block_is_optimistic(store, root) {
        return Err(ApiError::ServiceUnavailable(
            "the block's execution payload has not been validated yet",
        ));
    }
    Ok(())
}

/// Refuses with a `503` on a node run without an execution client.
///
/// [`require_validated`]'s companion, for the same endpoints. Nothing
/// validates a payload on such a node: blocks import as
/// `PayloadValidity::NotRequired` and never join the optimistic set, so
/// [`require_validated`] alone would pass a block that nobody checked.
pub(crate) fn require_execution_client(engine: &Option<EngineClient>) -> Result<(), ApiError> {
    if engine.is_none() {
        return Err(ApiError::ServiceUnavailable(
            "no execution client configured to validate payloads with",
        ));
    }
    Ok(())
}

/// The newest epoch a duties request may name: one past the later of the wall
/// clock's epoch and the head's.
///
/// The Beacon API bounds duties by the current epoch, not the head's: at the
/// first slot of an epoch the head is still in the previous one until that
/// slot's block arrives, and a validator client asks for the next epoch's
/// duties right then. The head's epoch only matters when it is ahead of a
/// lagging clock, where refusing it would be a regression.
pub(crate) fn epoch_upper_bound(store: &Store, head_epoch: Epoch) -> Epoch {
    let clock_epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(store));
    head_epoch.max(clock_epoch).saturating_add(1)
}

/// The head's post-state advanced through empty slots to the first slot of
/// `epoch`, from fork choice's checkpoint-state cache (the one
/// `attestation_data` reads) so a repeated request, or one for the epoch whose
/// start `attestation_data` already advanced to, does no epoch processing.
///
/// Runs `process_slots` on a miss, which is seconds on a mainnet registry, so
/// callers run on a blocking thread. The miss goes through the store's
/// checkpoint single flight (`Store::advance_checkpoint_state_shared`):
/// duty and attestation data requests for one `(epoch, head_root)`, the
/// chain actor's epoch precompute and gossip checks that need the same state
/// share one advancement rather than each running its own epoch transition.
/// Admitted requests are never refused by the gossip checks' cap; their own
/// gates bound them.
pub(crate) fn state_for_epoch(
    store: &Store,
    head_root: H256,
    epoch: Epoch,
) -> Result<Arc<BeaconState>, ApiError> {
    let target = Checkpoint {
        epoch,
        root: head_root,
    };
    let key = CacheKey::CheckpointState {
        epoch,
        root: head_root,
    };
    store
        .advance_checkpoint_state_shared(key, || {
            checkpoint_state(store, &target, &store.config()).ok()
        })
        .ok_or(ApiError::Internal("advancing the head state failed"))
}

/// Runs `compute`, which computes duties and encodes them as JSON, on the
/// blocking pool under the API's duty gate (`RpcAdmission::duty_jobs`), and
/// answers with its body.
///
/// The duty gate rather than `jobs`, so registry reads saturating `jobs`
/// never hold back or refuse a validator client's duties; bounded all the
/// same, so a flood of duty requests is a `503` rather than an unbounded pile
/// of blocking tasks, each of which may advance a state. The encoding happens
/// inside `compute` too, off the async runtime.
pub(crate) async fn duties_response<F>(
    admission: Option<Extension<RpcAdmission>>,
    compute: F,
) -> Response
where
    F: FnOnce() -> Result<Vec<u8>, ApiError> + Send + 'static,
{
    match RpcAdmission::of(admission)
        .duty_jobs
        .run_blocking(compute)
        .await
    {
        Ok(Ok(body)) => body_response(body.into(), crate::JSON_CONTENT_TYPE),
        Ok(Err(err)) | Err(err) => err.into_response(),
    }
}

/// The root of the latest block at or before `slot`, on the chain ending in
/// `head_root`, whose post-state is `head_state`.
///
/// The Beacon API defines each duty's `dependent_root` as
/// `get_block_root_at_slot(state, slot)`, which only answers for a slot before
/// the state's own. A slot at or past the head's is one no block has filled
/// since the head, so the head itself is the latest block at or before it.
///
/// A slot older than the state's retained root window is an error rather than
/// a guess: a wrong `dependent_root` would let a validator client keep duties
/// a reorg has invalidated. A duty's dependent slot is at most two epochs back,
/// far inside the window, so this should never fire.
fn block_root_at_or_before(
    head_state: &BeaconState,
    head_root: H256,
    slot: Slot,
) -> Result<H256, ApiError> {
    if slot >= head_state.slot() {
        return Ok(head_root);
    }
    get_block_root_at_slot(head_state, slot)
        .map_err(|_| ApiError::Internal("dependent slot is outside the state's root window"))
}

/// A duty's `pubkey`: the validator's BLS key up to heze, its 40-byte
/// leanXMSS key at PQ (the registry holds that key in its 48-byte request
/// form, which is not the key a PQ validator client signs with).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum DutyPubkey {
    Bls(BlsPubkey),
    Xmss(XmssPubkey),
}

/// The key a duty names validator `index` by, read from `state`.
pub(crate) fn duty_pubkey(
    state: &BeaconState,
    index: ValidatorIndex,
) -> Result<DutyPubkey, ApiError> {
    if state.fork_name() == ForkName::Pq {
        return validator_xmss_pubkey(state, index)
            .map(DutyPubkey::Xmss)
            .map_err(|_| ApiError::Internal("a duty names an unknown validator"));
    }
    state
        .validator(index)
        .map(|validator| DutyPubkey::Bls(validator.pubkey))
        .map_err(|_| ApiError::Internal("a duty names an unknown validator"))
}

/// Whether `epoch`'s committees, proposers and PTC are PQ's while `state` is
/// not a PQ state: the upgrade redraws all three for its own epoch and the
/// next, so a pre-PQ state's answer for them is not the chain's.
pub(crate) fn crosses_pq_upgrade(store: &Store, state: &BeaconState, epoch: Epoch) -> bool {
    state.fork_name() != ForkName::Pq && store.config().fork_at_epoch(epoch) == ForkName::Pq
}

#[derive(Debug, Serialize)]
struct ProposerDuty {
    pubkey: DutyPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
}

/// Both proposer duties endpoints' answer.
#[derive(Debug, Serialize)]
struct ProposerDutiesResponse {
    dependent_root: H256,
    execution_optimistic: bool,
    data: Vec<ProposerDuty>,
}

/// `GET /eth/v1/validator/duties/proposer/{epoch}`.
///
/// `dependent_root` is v1's definition, the block root at
/// `compute_start_slot_at_epoch(epoch) - 1` (the genesis block's at epoch 0).
/// It is what `ethlambda validator` compares across fetches to notice a reorg.
/// `503` while syncing, as the Beacon API lists and v2 answers.
async fn get_proposer_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Extension(sync_status): Extension<SyncStatusController>,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    duties_response(admission, move || {
        proposer_duties(&store, &epoch, DependentRoot::V1)
    })
    .await
}

/// `GET /eth/v2/validator/duties/proposer/{epoch}`: the same duties as v1,
/// with v2's `dependent_root`.
///
/// Fulu fixes an epoch's proposers one epoch ahead (EIP-7917's lookahead), so
/// they depend on the chain as of the end of epoch `epoch - 2`, not
/// `epoch - 1` as v1 has it. A validator client that compares v1's root
/// across fetches sees a spurious reorg every epoch, which is why v2 exists.
/// `503` while syncing, as the Beacon API lists.
async fn get_proposer_duties_v2(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Extension(sync_status): Extension<SyncStatusController>,
) -> Response {
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    duties_response(admission, move || {
        proposer_duties(&store, &epoch, DependentRoot::V2)
    })
    .await
}

/// Which definition of a proposer duty's `dependent_root` to answer with.
#[derive(Debug, Clone, Copy)]
enum DependentRoot {
    /// `get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch) - 1)`.
    V1,
    /// `get_block_root_at_slot(state, compute_start_slot_at_epoch(epoch - 1) - 1)`.
    V2,
}

impl DependentRoot {
    /// The slot whose block root this definition names for `epoch`. Either
    /// definition names the genesis block where its subtraction would
    /// underflow, which is slot 0.
    ///
    /// The PQ upgrade draws its own epoch's proposers from the state the last
    /// pre-PQ block leaves, so v2 names that block for the upgrade epoch.
    fn slot(self, epoch: Epoch, config: &ethlambda_types::beacon::config::Config) -> Slot {
        match self {
            Self::V1 => compute_start_slot_at_epoch(epoch).saturating_sub(1),
            // The state transition's own definition, so the two cannot drift.
            Self::V2 => shuffling_dependent_slot(epoch, config),
        }
    }
}

/// Proposer duties for `epoch`, with `dependent_root` the block at the slot
/// `dependent` names for it, which is all that differs between versions.
///
/// Read from the `proposer_lookahead` fulu introduced and gloas keeps, which
/// the state keeps for its own epoch and the next `MIN_SEED_LOOKAHEAD` epochs,
/// so any epoch in that window is answered without advancing a state. A later
/// epoch, up to one past the wall clock's, is read from a copy of the head
/// advanced to the first epoch whose lookahead covers it; an epoch before the
/// head's or past that bound is a 400. Runs on a blocking thread, since the
/// advance can be seconds.
fn proposer_duties(
    store: &Store,
    epoch: &str,
    dependent: DependentRoot,
) -> Result<Vec<u8>, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let (head_root, head_state) = head(store)?;
    let head_epoch = compute_epoch_at_slot(head_state.slot());
    if epoch < head_epoch || epoch > epoch_upper_bound(store, head_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is outside the range the node serves duties for",
        ));
    }

    // The lookahead holds the state's own epoch and the next `MIN_SEED_LOOKAHEAD`.
    // A later epoch the wall clock already allows (the head is behind it) is
    // read from the head advanced to the first epoch whose lookahead covers it.
    // A PQ epoch is read from a PQ state: the upgrade redraws the lookahead,
    // so a pre-PQ head's entries for it are stale.
    let pq_fork_epoch = store.config().fork_epoch(ForkName::Pq);
    let state = if crosses_pq_upgrade(store, &head_state, epoch) {
        let from = epoch
            .saturating_sub(preset::MIN_SEED_LOOKAHEAD)
            .max(pq_fork_epoch);
        state_for_epoch(store, head_root, from)?
    } else if epoch > head_epoch.saturating_add(preset::MIN_SEED_LOOKAHEAD) {
        state_for_epoch(store, head_root, epoch - preset::MIN_SEED_LOOKAHEAD)?
    } else {
        head_state.clone()
    };
    let state_epoch = compute_epoch_at_slot(state.slot());

    // Gloas keeps fulu's lookahead as it is, and `upgrade_to_gloas` carries it
    // over, so a fulu head already holds the first gloas epoch's proposers.
    // Heze keeps it too; PQ redraws it at the upgrade (see above).
    let proposer_lookahead = match state.as_ref() {
        BeaconState::Fulu(fulu) => &fulu.proposer_lookahead,
        BeaconState::Gloas(gloas) => &gloas.proposer_lookahead,
        BeaconState::Heze(heze) => &heze.proposer_lookahead,
        BeaconState::Pq(pq) => &pq.proposer_lookahead,
        _ => {
            return Err(ApiError::BadRequest(
                "proposer duties are served from the proposer lookahead of fulu and later only",
            ));
        }
    };
    let offset = epoch
        .checked_sub(state_epoch)
        .filter(|offset| *offset <= preset::MIN_SEED_LOOKAHEAD)
        .ok_or(ApiError::Internal("epoch is outside the state's lookahead"))?;

    let first_slot = compute_start_slot_at_epoch(epoch);
    let window_start = (offset * preset::slots_per_epoch()) as usize;
    let proposers = &proposer_lookahead[window_start..][..preset::slots_per_epoch() as usize];
    let duties = proposers
        .iter()
        .zip(first_slot..)
        .map(|(&validator_index, slot)| {
            Ok(ProposerDuty {
                pubkey: duty_pubkey(&state, validator_index)?,
                validator_index,
                slot,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    let dependent_slot = dependent.slot(epoch, &store.config());
    let dependent_root = block_root_at_or_before(&head_state, head_root, dependent_slot)?;
    to_json_bytes(&ProposerDutiesResponse {
        dependent_root,
        execution_optimistic: crate::shared::optimistic::head_at_is_optimistic(
            store,
            head_state.slot(),
            head_root,
        ),
        data: duties,
    })
}

#[derive(Debug, Serialize)]
struct AttesterDuty {
    pubkey: DutyPubkey,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_index: ValidatorIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committee_index: CommitteeIndex,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committee_length: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    committees_at_slot: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    validator_committee_index: u64,
    #[serde(with = "ethlambda_types::beacon::serde_helpers::quoted_or_bare")]
    slot: Slot,
}

/// `POST /eth/v1/validator/duties/attester/{epoch}`'s answer.
#[derive(Debug, Serialize)]
struct AttesterDutiesResponse {
    dependent_root: H256,
    execution_optimistic: bool,
    data: Vec<AttesterDuty>,
}

/// `POST /eth/v1/validator/duties/attester/{epoch}`, with the validator
/// indices to report on as a JSON array of decimal strings. An index the
/// head state's registry does not hold is a `400`, as for sync duties and
/// liveness, rather than an index answered with no duty.
///
/// The head state answers for its previous, current and next epoch as it is:
/// an epoch's committees depend only on its seed, whose RANDAO mix is fixed a
/// full epoch earlier, and on which validators are active in it, which the
/// registry records `MAX_SEED_LOOKAHEAD` epochs ahead. A later epoch is
/// computed from a copy of the head advanced with `process_slots` to the start
/// of the epoch before it (cached as fork choice's checkpoint state, run on a
/// blocking thread). The upper bound is the wall clock's, as the Beacon API
/// defines it: one past the current epoch (or the head's, if that is later),
/// since the head lags the clock until the boundary slot's block arrives and a
/// validator client asks for the next epoch's duties then. An epoch more than
/// one before the head's, or past that bound, is a 400.
///
/// `dependent_root` is the block root at
/// `compute_start_slot_at_epoch(epoch - 1) - 1` (the genesis block's on
/// underflow), per the endpoint's definition: the last block that could still
/// change this epoch's shuffling.
///
/// At PQ the committees are drawn from the attesting set (core and orbit),
/// which `get_active_validator_indices` means there, and each duty's pubkey
/// is the 40-byte leanXMSS key. The upgrade redraws the committees of its own
/// epoch and the next, so a PQ epoch is computed from a PQ state (the head
/// advanced across the upgrade when it is still before it), and the upgrade
/// epoch's `dependent_root` is the last block before the upgrade. The epochs
/// before the upgrade are not answered from a PQ head, whose committees are
/// PQ's.
///
/// The epoch's shuffling comes from the shared committee cache, and each
/// requested validator is looked up in its attester index (built once per
/// shuffling, on the first such request), so a request costs what it names
/// rather than a walk over every committee. Where no index can be had (an
/// unkeyable state, an evicted shuffling, one too large to pack) the
/// committees are scanned, which answers the same.
///
/// `503` while the node is syncing, as the Beacon API lists: the head state's
/// committees are not yet the chain's.
async fn post_attester_duties(
    Path(epoch): Path<String>,
    State(store): State<Store>,
    admission: Option<Extension<RpcAdmission>>,
    Extension(sync_status): Extension<SyncStatusController>,
    body: Bytes,
) -> Response {
    let indices: Vec<String> = match json_body(&body) {
        Ok(indices) => indices,
        Err(err) => return err.into_response(),
    };
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    duties_response(admission, move || attester_duties(&store, &epoch, &indices)).await
}

fn attester_duties(store: &Store, epoch: &str, indices: &[String]) -> Result<Vec<u8>, ApiError> {
    let epoch = parse_epoch(epoch)?;
    let wanted: HashSet<ValidatorIndex> = parse_validator_indices(indices)?;
    let (head_root, head_state) = head(store)?;

    let head_epoch = compute_epoch_at_slot(head_state.slot());
    if epoch.saturating_add(1) < head_epoch || epoch > epoch_upper_bound(store, head_epoch) {
        return Err(ApiError::BadRequest(
            "epoch is outside the range the node serves duties for",
        ));
    }
    // Every index must name a validator of the head's registry, which a state
    // advanced from it (below) holds as well: an unknown one is a `400`, as
    // for sync duties and liveness, not an index quietly left without a duty.
    let known = head_state.validator_count();
    if wanted.iter().any(|&index| !is_registered(index, known)) {
        return Err(ApiError::BadRequest("unknown validator index"));
    }

    let config = store.config();
    let pq_fork_epoch = config.fork_epoch(ForkName::Pq);
    if head_state.fork_name() == ForkName::Pq && epoch < pq_fork_epoch {
        return Err(ApiError::BadRequest(
            "duties for an epoch before the PQ upgrade are not served from a PQ head",
        ));
    }
    // The head answers as it is up to its next epoch (see the endpoint's doc);
    // beyond that it is advanced to the start of the epoch before `epoch`. A
    // PQ epoch from a pre-PQ head is read past the upgrade.
    let state = if crosses_pq_upgrade(store, &head_state, epoch) {
        state_for_epoch(store, head_root, epoch.saturating_sub(1).max(pq_fork_epoch))?
    } else if epoch > head_epoch.saturating_add(1) {
        state_for_epoch(store, head_root, epoch - 1)?
    } else {
        head_state.clone()
    };

    let cache = store.committee_cache();
    let committees = cache.committees(&state, epoch);
    let committees_at_slot = committees.committees_per_slot();
    let assignments = match cache.attester_index(&state, epoch) {
        Some(index) => indexed_assignments(&index, &wanted),
        None => scanned_assignments(&committees, epoch, &wanted)?,
    };
    let duties = assignments
        .into_iter()
        .map(|(validator_index, assignment)| {
            Ok(AttesterDuty {
                pubkey: duty_pubkey(&state, validator_index)?,
                validator_index,
                committee_index: assignment.committee_index,
                committee_length: assignment.committee_length,
                committees_at_slot,
                validator_committee_index: assignment.validator_committee_index,
                slot: assignment.slot,
            })
        })
        .collect::<Result<Vec<_>, ApiError>>()?;

    let dependent_slot = shuffling_dependent_slot(epoch, &config);
    let dependent_root = block_root_at_or_before(&head_state, head_root, dependent_slot)?;
    to_json_bytes(&AttesterDutiesResponse {
        dependent_root,
        execution_optimistic: crate::shared::optimistic::head_at_is_optimistic(
            store,
            head_state.slot(),
            head_root,
        ),
        data: duties,
    })
}

/// The assignments of the `wanted` validators that sit on a committee, read
/// from the epoch's attester index: one lookup per validator asked for.
///
/// In the order [`scanned_assignments`] finds them (slot, then committee,
/// then position), which is the order the duties have always been listed
/// in, rather than the request's or the set's own.
fn indexed_assignments(
    index: &AttesterDutyIndex,
    wanted: &HashSet<ValidatorIndex>,
) -> Vec<(ValidatorIndex, AttesterAssignment)> {
    let mut found: Vec<(ValidatorIndex, AttesterAssignment)> = wanted
        .iter()
        .filter_map(|&validator| Some((validator, index.assignment(validator)?)))
        .collect();
    found.sort_unstable_by_key(|(_, assignment)| {
        (
            assignment.slot,
            assignment.committee_index,
            assignment.validator_committee_index,
        )
    });
    found
}

/// The assignments of the `wanted` validators that sit on a committee, by
/// walking every committee of `epoch`: the fallback for a shuffling with no
/// attester index.
fn scanned_assignments(
    committees: &EpochCommittees,
    epoch: Epoch,
    wanted: &HashSet<ValidatorIndex>,
) -> Result<Vec<(ValidatorIndex, AttesterAssignment)>, ApiError> {
    let first_slot = compute_start_slot_at_epoch(epoch);
    let mut found = Vec::new();
    for slot in first_slot..first_slot + preset::slots_per_epoch() {
        for committee_index in 0..committees.committees_per_slot() {
            let committee = committees
                .committee(slot, committee_index)
                .map_err(|_| ApiError::Internal("committee computation failed"))?;
            for (position, &validator) in committee.iter().enumerate() {
                if wanted.contains(&validator) {
                    found.push((
                        validator,
                        AttesterAssignment {
                            slot,
                            committee_index,
                            committee_length: committee.len() as u64,
                            validator_committee_index: position as u64,
                        },
                    ));
                }
            }
        }
    }
    Ok(found)
}

/// `GET /eth/v1/validator/attestation_data?slot&committee_index`.
///
/// Built as phase0's `validator.md` ("Attestation data") describes, with the
/// fork-choice head as `head_block` and `head_state` its post-state advanced
/// through empty slots to `slot`:
///
/// - `beacon_block_root` is the head block's root.
/// - `source` is that advanced state's `current_justified_checkpoint`. It can
///   only change at an epoch boundary, so the state is advanced no further
///   than the start of `slot`'s epoch, through fork choice's cached
///   `checkpoint_state`, and only when the head sits in an earlier epoch.
/// - `target` is `slot`'s epoch and its boundary block: the head itself when
///   no block has filled the boundary slot since, else the root the state
///   recorded there.
/// - `index` is zero, as electra requires. At a gloas slot it is the
///   payload-present flag instead; see [`payload_present_index`].
///
/// A slot before the head's, or more than one slot past the wall clock, is
/// refused: neither is a slot a validator is asked to attest to. So is an
/// optimistic head, with a `503`: from gloas on the head node fork choice
/// picked, so a FULL head whose own payload is not yet `VALID` (see
/// [`attestable_head`]); because of the first refusal, the head is always the
/// `beacon_block_root` answered. So is a node with no head block yet, with a
/// `503`.
///
/// So is every request, with a `503`, on a node run without an execution
/// client (see [`require_execution_client`]), or while the node is syncing,
/// as the Beacon API lists. Block production refuses the same way, for its
/// own reason. A query without a `slot`, or naming `slot` or
/// `committee_index` twice, empty or as anything but an unsigned decimal
/// ([`query_u64`]), is a `400` in the Beacon API's error shape.
/// `committee_index` is otherwise ignored, and optional since gloas's
/// beacon-APIs dropped it: from electra on the committee travels outside
/// `AttestationData`, whose `index` no longer names it, so every committee of
/// a slot attests to the same data.
///
/// The answer is `{data}` as JSON, or the SSZ `AttestationData` on `Accept:
/// application/octet-stream`, tagged `Eth-Consensus-Version` with `slot`'s
/// fork; an `Accept` refusing both is a `406`, before anything else.
///
/// Those checks need no state, so they run first, on the request's own task.
/// The answer itself is computed on a blocking thread: an attestation for a
/// slot in an epoch the head has not reached advances the head state across
/// the boundary, epoch processing included, which on a mainnet registry is
/// seconds of work on a cache miss. Every validator client asks for the same
/// `(head root, slot)` at once, the next epoch's first slot included, so the
/// computation is shared and bounded ([`AttestationDataFlight`]): requests
/// for a pair being computed wait for that computation, and one that would
/// start a computation past [`MAX_CONCURRENT_ATTESTATION_DATA`] is a `503`.
async fn get_attestation_data(
    Query(pairs): Query<Vec<(String, String)>>,
    State(store): State<Store>,
    Extension(engine): Extension<Option<EngineClient>>,
    Extension(flight): Extension<AttestationDataFlight>,
    Extension(sync_status): Extension<SyncStatusController>,
    headers: HeaderMap,
) -> Response {
    let encoding = match accepted_encoding(&headers) {
        Ok(encoding) => encoding,
        Err(err) => return err.into_response(),
    };
    let slot = match query_u64(&pairs, "slot") {
        Ok(Some(slot)) => slot,
        Ok(None) => return ApiError::BadRequest("slot is required").into_response(),
        Err(err) => return err.into_response(),
    };
    if let Err(err) = query_u64(&pairs, "committee_index") {
        return err.into_response();
    }
    if let Err(err) = require_execution_client(&engine) {
        return err.into_response();
    }
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    let head_root = match attestable_head(&store, slot) {
        Ok(head_root) => head_root,
        Err(err) => return err.into_response(),
    };
    // The SSZ answer's `Eth-Consensus-Version`, read before the store moves
    // into the computation.
    let fork = store.config().fork_at_epoch(compute_epoch_at_slot(slot));
    // The head root keyed by is the one computed for, so every request that
    // joins the computation gets the data for the head it was checked against.
    let compute = move || {
        attestation_data_for_head(&store, head_root, slot).map_err(AttestationFlightError::from)
    };
    let data = match flight.answer((head_root, slot), compute).await {
        Ok(data) => data,
        Err(err) => return err.into_response(),
    };
    match encoding {
        Encoding::Json => crate::json_response(serde_json::json!({ "data": data })),
        Encoding::Ssz => with_consensus_version(ssz_response(data.to_ssz()), fork),
    }
}

/// The head block a request for attestation data at `slot` votes for, after
/// the checks that need no state: there is a head (`503`), `slot` is neither
/// before it nor more than one slot past the wall clock (`400`), and the head
/// is not optimistic (`503`).
///
/// The head node fork choice picked, not the block alone
/// ([`crate::shared::optimistic::head_at_is_optimistic`]): a gloas FULL head
/// is optimistic while its own payload is, though the payload it builds on is
/// `VALID`, and is not once its own is `VALID`, though the verdict on the one
/// it builds on lags. Refused for the vote in the head block's own slot too,
/// which votes for the block and not its payload: the head is what an
/// optimistic node must not attest to (`optimistic-sync.md`).
fn attestable_head(store: &Store, slot: Slot) -> Result<H256, ApiError> {
    let (head_slot, head_root) = store
        .try_beacon_head()
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::ServiceUnavailable(
            "the node has no head block yet",
        ))?;
    if slot < head_slot {
        return Err(ApiError::BadRequest("slot is before the head block"));
    }
    if slot > crate::beacon::node::wall_slot(store).saturating_add(1) {
        return Err(ApiError::BadRequest("slot is in the future"));
    }
    if crate::shared::optimistic::head_at_is_optimistic(store, head_slot, head_root) {
        return Err(ApiError::ServiceUnavailable(
            "the head's execution payload has not been validated yet",
        ));
    }
    Ok(head_root)
}

/// The attestation data for `slot` voting for `head_root`, which
/// [`attestable_head`] has checked `slot` against. Advances the head state
/// to the epoch's start on a miss when `slot` is in a later epoch than the
/// head ([`state_for_epoch`]), so it runs on a blocking thread.
fn attestation_data_for_head(
    store: &Store,
    head_root: H256,
    slot: Slot,
) -> Result<AttestationData, ApiError> {
    let state = store
        .get_state(&head_root)
        .map_err(|_| ApiError::Internal("store read failed"))?
        .ok_or(ApiError::Internal("head state not found"))?;

    let epoch = compute_epoch_at_slot(slot);
    let epoch_start = compute_start_slot_at_epoch(epoch);
    let source = if compute_epoch_at_slot(state.slot()) == epoch {
        state.current_justified_checkpoint()
    } else {
        state_for_epoch(store, head_root, epoch)?.current_justified_checkpoint()
    };
    let target = Checkpoint {
        epoch,
        root: block_root_at_or_before(&state, head_root, epoch_start)?,
    };

    // From gloas on (heze keeps the rule) the index says whether the head's
    // payload is present.
    let index = if store.config().fork_at_epoch(epoch).has_payload_envelopes() {
        payload_present_index(store, head_root, &state, slot)?
    } else {
        0
    };

    Ok(AttestationData {
        slot,
        index,
        beacon_block_root: head_root,
        source,
        target,
    })
}

/// The most attestation data computations [`AttestationDataFlight`] runs at
/// once, each for a pair of head root and slot of its own. A validator client
/// asks for the current slot, so the pairs live at once are few; this leaves
/// room for a head that changes mid-slot and for slots asked a little early,
/// while keeping a burst of distinct pairs from occupying the blocking pool
/// with state advances, each a copy of the state and an epoch transition.
const MAX_CONCURRENT_ATTESTATION_DATA: usize = 4;

/// One computation's answer, published once to every request waiting on it:
/// `None` until the computation ends.
type SharedAnswer = Option<Result<AttestationData, AttestationFlightError>>;

/// The computations in flight, by head root and slot, each with the channel
/// its answer is published on.
type InFlight = HashMap<(H256, Slot), watch::Receiver<SharedAnswer>>;

/// Why a shared attestation data computation answered no data.
///
/// Every refusal of a request (a bad slot, an optimistic head, no execution
/// client, no permit) is decided before it joins or starts a computation,
/// except a vote for a head payload that is not yet `VALID`, which only the
/// computation can name (see [`payload_present_index`]), a `503`. What is
/// left is the node's own failure, a `500`. Not [`ApiError`], which is not
/// `Clone`: every request that joined the computation answers with a copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttestationFlightError {
    /// The computation failed: a store read, the state advance, fork choice.
    Failed(&'static str),
    /// The data would vote for a payload the execution client has not
    /// validated.
    Unavailable(&'static str),
    /// The computation ended without an answer: it panicked, or never ran
    /// because the runtime was shutting down.
    Abandoned,
}

impl From<ApiError> for AttestationFlightError {
    fn from(err: ApiError) -> Self {
        match err {
            ApiError::Internal(message) => Self::Failed(message),
            ApiError::ServiceUnavailable(message) => Self::Unavailable(message),
            // The other checks that refuse a request run before the
            // computation, so none of their errors comes from it; should one,
            // the node still failed to answer.
            _ => Self::Failed("computing the attestation data failed"),
        }
    }
}

impl From<AttestationFlightError> for ApiError {
    fn from(err: AttestationFlightError) -> Self {
        match err {
            AttestationFlightError::Failed(message) => ApiError::Internal(message),
            AttestationFlightError::Unavailable(message) => ApiError::ServiceUnavailable(message),
            AttestationFlightError::Abandoned => {
                ApiError::Internal("computing the attestation data failed")
            }
        }
    }
}

/// What `GET /eth/v1/validator/attestation_data` requests share, so a burst
/// of them neither repeats a state advance nor piles them up.
///
/// A request whose head root and slot are being computed already waits for
/// that computation's answer: no new task, no permit, no second state
/// advance. Otherwise it takes one of [`MAX_CONCURRENT_ATTESTATION_DATA`]
/// permits, or is a `503` at once when none is free, and starts the
/// computation on a blocking thread. That thread holds the permit until the
/// computation ends, not the request, so callers that give up cannot free it
/// early and let computations pile up in the blocking pool. However the
/// computation ends, its entry is removed then, before its answer is
/// published, so nothing is kept for a later request, which computes afresh
/// (from fork choice's checkpoint-state cache when it can).
#[derive(Clone)]
pub(crate) struct AttestationDataFlight(Arc<FlightState>);

struct FlightState {
    in_flight: Mutex<InFlight>,
    permits: Arc<Semaphore>,
}

impl Default for AttestationDataFlight {
    fn default() -> Self {
        Self(Arc::new(FlightState {
            in_flight: Mutex::default(),
            permits: Arc::new(Semaphore::new(MAX_CONCURRENT_ATTESTATION_DATA)),
        }))
    }
}

impl AttestationDataFlight {
    /// The answer for `key`: the one the computation in flight for it gives,
    /// `compute` then being dropped unrun, or else `compute`'s own, run on a
    /// blocking thread under a permit, or a `503` when no permit is free.
    async fn answer<F>(&self, key: (H256, Slot), compute: F) -> Result<AttestationData, ApiError>
    where
        F: FnOnce() -> Result<AttestationData, AttestationFlightError> + Send + 'static,
    {
        // Looked up, admitted and inserted under one hold of the lock, so two
        // requests for one pair cannot both start a computation.
        let (mut answer, started) = {
            let mut in_flight = self
                .0
                .in_flight
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            match in_flight.get(&key) {
                Some(answer) => (answer.clone(), None),
                None => {
                    let Ok(permit) = self.0.permits.clone().try_acquire_owned() else {
                        return Err(ApiError::ServiceUnavailable(
                            "too many attestation data computations are in flight; retry shortly",
                        ));
                    };
                    let (sender, answer) = watch::channel(None);
                    in_flight.insert(key, answer.clone());
                    (answer, Some((sender, permit)))
                }
            }
        };
        if let Some((sender, permit)) = started {
            // Built before the task is spawned, so a closure dropped unrun
            // still answers and clears its entry.
            let flight = Flight {
                state: self.0.clone(),
                key,
                sender,
                removed: false,
                _permit: permit,
            };
            tokio::task::spawn_blocking(move || flight.publish(compute()));
        }
        // Copied out at once: the borrow holds the channel's read lock.
        let shared = answer.wait_for(Option::is_some).await.map(|shared| *shared);
        match shared {
            Ok(Some(computed)) => computed.map_err(ApiError::from),
            // The flight answers before its sender is dropped, so a wait that
            // ends without an answer means it never got to.
            Ok(None) | Err(_) => Err(AttestationFlightError::Abandoned.into()),
        }
    }
}

/// A started computation's hold on its entry and its permit.
///
/// Its entry is removed before any answer is published, so a request made
/// after some request got this computation's answer can never join it: it
/// starts a computation of its own, which sees whatever changed since. A
/// request that joined earlier holds the channel already and still gets the
/// answer. However the computation ends (an answer, a panic, or never
/// running), the drop answers whoever waits with
/// [`AttestationFlightError::Abandoned`] if nothing was published, and only
/// then is the permit freed, as the last field dropped.
struct Flight {
    state: Arc<FlightState>,
    key: (H256, Slot),
    sender: watch::Sender<SharedAnswer>,
    /// Whether this flight's entry is out of `in_flight` already. Once it
    /// is, a later request may have inserted a flight of its own under the
    /// same key, which this one must leave in place.
    removed: bool,
    _permit: OwnedSemaphorePermit,
}

impl Flight {
    fn publish(mut self, computed: Result<AttestationData, AttestationFlightError>) {
        self.answer_with(computed);
    }

    /// Removes the entry, then publishes `computed` to whoever joined.
    fn answer_with(&mut self, computed: Result<AttestationData, AttestationFlightError>) {
        self.remove_entry();
        self.sender.send_replace(Some(computed));
    }

    /// Takes this flight's own entry out of `in_flight`, at most once.
    fn remove_entry(&mut self) {
        if self.removed {
            return;
        }
        self.state
            .in_flight
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.key);
        self.removed = true;
    }
}

impl Drop for Flight {
    fn drop(&mut self) {
        // Removed before the answer, as in `answer_with`: whoever joined did
        // so while the entry was there and holds the channel, so still gets
        // this answer rather than waiting on nothing.
        self.remove_entry();
        self.sender.send_if_modified(|shared| {
            if shared.is_some() {
                return false;
            }
            *shared = Some(Err(AttestationFlightError::Abandoned));
            true
        });
    }
}

/// `data.index` of a gloas attestation for `slot` voting for the head block
/// whose post-state is `head_state` (`specs/gloas/validator.md`, "Attestation
/// data"): `0` when the head block is from `slot` itself, since its payload
/// cannot have been revealed yet, else `1` iff this node's fork choice holds
/// the head block's payload as FULL.
///
/// The status read is the one fork choice recorded for `head_root`, the head
/// the caller captured along with `head_state`
/// ([`Store::payload_status_of_head`]), never a status recorded since for a
/// head that moved on. With none recorded for it (this process has computed
/// no head yet, or the head moved between the capture and this read), the
/// walk is run once, and its status counts only if it still picks
/// `head_root`; otherwise the payload is not known to be present, which
/// votes `0`. A pre-gloas head counts as FULL, the boundary rule this node's
/// fork choice applies too (`docs/spec_deviations.md`), so the first gloas
/// slots vote for the last fulu block's payload.
///
/// A vote of `1` for a gloas head whose own payload is not yet `VALID` is a
/// `503` instead: it is a vote for that payload. [`attestable_head`] refuses
/// such a head before the computation when fork choice recorded it FULL; the
/// walk above, and a status recorded after that check, name a FULL head it
/// read as not FULL. A pre-gloas head's payload is the block's own, which
/// that check read.
fn payload_present_index(
    store: &Store,
    head_root: H256,
    head_state: &BeaconState,
    slot: Slot,
) -> Result<u64, ApiError> {
    if head_state.slot() == slot {
        return Ok(0);
    }
    // A head before gloas carried its payload in the block.
    if head_state.gloas_family().is_none() {
        return Ok(1);
    }
    let status = match store.payload_status_of_head(head_root) {
        Some(status) => Some(status),
        None => {
            let walked = get_head_node(store, &store.config())
                .map_err(|_| ApiError::Internal("fork choice head lookup failed"))?;
            (walked.root == head_root).then_some(walked.payload_status)
        }
    };
    let full = status == Some(PayloadStatus::Full);
    if full && crate::shared::optimistic::envelope_is_optimistic(store, head_root) {
        return Err(ApiError::ServiceUnavailable(
            "the head's execution payload has not been validated yet",
        ));
    }
    Ok(u64::from(full))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_utils::{beacon_store_at, idle_engine, slot_root};
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use ethlambda_state_transition::beacon::helpers::{
        fulu::{get_beacon_proposer_indices, initialize_proposer_lookahead},
        test_state::with_signing_validators_at,
    };
    use ethlambda_types::beacon::config::Config;
    use ethlambda_types::beacon::fork::ForkName;
    use ethlambda_types::beacon::fork_choice::PayloadStatusEnum;
    use futures_util::{FutureExt as _, future::join_all};
    use http_body_util::BodyExt as _;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;
    use tower::ServiceExt as _;

    const COUNT: usize = 64;

    /// Each definition's slot where its subtraction saturates and past it. V2
    /// is beacon-APIs' `compute_start_slot_at_epoch(epoch - 1) - 1`, which the
    /// state transition's helper computes; an off-by-one there would still
    /// pass this node's own preference check and fail every other client's.
    #[test]
    fn each_dependent_root_names_the_slot_beacon_apis_defines() {
        let slots = preset::slots_per_epoch();
        let config = ethlambda_types::beacon::config::Config::mainnet();
        assert_eq!(DependentRoot::V1.slot(0, &config), 0);
        assert_eq!(DependentRoot::V1.slot(1, &config), slots - 1);
        assert_eq!(DependentRoot::V1.slot(100, &config), 100 * slots - 1);
        assert_eq!(DependentRoot::V2.slot(0, &config), 0);
        assert_eq!(DependentRoot::V2.slot(1, &config), 0);
        assert_eq!(DependentRoot::V2.slot(2, &config), slots - 1);
        assert_eq!(DependentRoot::V2.slot(100, &config), 99 * slots - 1);
    }

    /// A fulu state one epoch past genesis with its lookahead filled in, as
    /// every real fulu state has it, and distinct block roots per slot so a
    /// `dependent_root` taken from the wrong slot shows up.
    fn fulu_state() -> BeaconState {
        let mut state = with_signing_validators_at(ForkName::Fulu, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.proposer_lookahead = lookahead.try_into().unwrap();
        for slot in 0..fulu.block_roots.len() {
            fulu.block_roots[slot] = slot_root(slot as u64);
        }
        state
    }

    async fn get(state: BeaconState, uri: &str) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn proposers_match_the_spec_computation_for_both_lookahead_epochs() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        for epoch in [state_epoch, state_epoch + 1] {
            let expected = get_beacon_proposer_indices(&state, epoch).unwrap();
            let (status, json) = get(
                state.clone(),
                &format!("/eth/v1/validator/duties/proposer/{epoch}"),
            )
            .await;
            assert_eq!(status, StatusCode::OK);

            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), preset::slots_per_epoch() as usize);
            for (offset, duty) in duties.iter().enumerate() {
                let index = expected[offset];
                let slot = compute_start_slot_at_epoch(epoch) + offset as u64;
                assert_eq!(duty["validator_index"], index.to_string());
                assert_eq!(duty["slot"], slot.to_string());
                let pubkey = state.validator(index).unwrap().pubkey;
                assert_eq!(duty["pubkey"], format!("0x{}", hex::encode(pubkey.0)));
            }
        }
    }

    #[tokio::test]
    async fn the_dependent_root_is_the_block_before_the_epoch() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        let (_, json) = get(
            state.clone(),
            &format!("/eth/v1/validator/duties/proposer/{state_epoch}"),
        )
        .await;
        // The state sits at the first slot of its epoch, so the slot before it
        // is still in its root window.
        let before = compute_start_slot_at_epoch(state_epoch) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    async fn get_v2(
        state: BeaconState,
        epoch: u64,
        sync_status: SyncStatusController,
    ) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        let request = Request::get(format!("/eth/v2/validator/duties/proposer/{epoch}"))
            .body(Body::empty())
            .unwrap();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(sync_status));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    /// v2 changes only the dependent root: the duties are the same ones.
    #[tokio::test]
    async fn v2_proposer_duties_are_v1_s() {
        let state = fulu_state();
        let state_epoch = compute_epoch_at_slot(state.slot());
        for epoch in [state_epoch, state_epoch + 1] {
            let (_, v1) = get(
                state.clone(),
                &format!("/eth/v1/validator/duties/proposer/{epoch}"),
            )
            .await;
            let (status, v2) = get_v2(state.clone(), epoch, Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(v2["data"], v1["data"], "epoch {epoch}");
        }
    }

    /// v2's root is the block before the *previous* epoch: for the head's next
    /// epoch that is the block before the head's own epoch, v1's root for the
    /// head's epoch.
    #[tokio::test]
    async fn the_v2_dependent_root_is_the_block_before_the_previous_epoch() {
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (_, json) = get_v2(state.clone(), next, Default::default()).await;
        let before = compute_start_slot_at_epoch(next - 1) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    /// `compute_start_slot_at_epoch(epoch - 1) - 1` underflows for epochs 0
    /// and 1, where the spec names the genesis block instead.
    #[tokio::test]
    async fn the_v2_dependent_root_is_genesis_where_it_would_underflow() {
        let state = fulu_state();
        assert_eq!(
            compute_epoch_at_slot(state.slot()),
            1,
            "the fixture's epoch"
        );
        let (_, json) = get_v2(state.clone(), 1, Default::default()).await;
        let genesis = get_block_root_at_slot(&state, 0).unwrap();
        assert_eq!(json["dependent_root"], format!("{genesis}"));
    }

    #[tokio::test]
    async fn v2_proposer_duties_answer_503_while_syncing() {
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let syncing = SyncStatusController::new(SyncStatus::Syncing);
        let (status, _) = get_v2(state, epoch, syncing).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn the_next_epochs_dependent_block_is_the_head_itself() {
        // The last slot of the head's epoch has not happened yet, so the latest
        // block at or before it is the head.
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (store, head_root) = beacon_store_at(state);
        let request = Request::get(format!("/eth/v1/validator/duties/proposer/{next}"))
            .body(Body::empty())
            .unwrap();
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .oneshot(request)
            .await
            .unwrap();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(json["dependent_root"], format!("{head_root}"));
    }

    async fn post(
        state: BeaconState,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let (store, _root) = beacon_store_at(state);
        post_to(store, uri, body).await
    }

    async fn post_to(
        store: Store,
        uri: &str,
        body: serde_json::Value,
    ) -> (StatusCode, serde_json::Value) {
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn attester_duties_match_get_beacon_committee() {
        use ethlambda_state_transition::beacon::helpers::accessors::get_beacon_committee;

        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (status, json) = post(
            state.clone(),
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["3", "17"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let duties = json["data"].as_array().unwrap();
        // Every active validator attests exactly once per epoch.
        assert_eq!(duties.len(), 2);
        for duty in duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            let index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
            let position: usize = duty["validator_committee_index"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            let committee = get_beacon_committee(&state, slot, index).unwrap();
            assert_eq!(
                committee[position].to_string(),
                duty["validator_index"].as_str().unwrap()
            );
            assert_eq!(duty["committee_length"], committee.len().to_string());
            assert_eq!(compute_epoch_at_slot(slot), epoch);
        }
    }

    /// The fixture with validator 3 exited and validator 5 not active yet in
    /// its own epoch, so the shuffling leaves both out.
    fn fulu_state_with_inactive_validators() -> BeaconState {
        let mut state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        state.validator_mut(3).unwrap().exit_epoch = epoch;
        state.validator_mut(5).unwrap().activation_epoch = epoch + 5;
        state.apply_pending_mutations();
        state
    }

    /// The attester index answers exactly what the committee scan finds, in
    /// the same order, for active, inactive, out-of-range and repeated
    /// validators, in the state's own epoch and the next. The fixture's
    /// epochs are keyable, so the index really is built: the comparison is
    /// never the scan against itself.
    #[test]
    fn the_attester_index_answers_what_the_committee_scan_finds() {
        use ethlambda_storage::CommitteeCache;

        let state = fulu_state_with_inactive_validators();
        let count = state.validator_count() as u64;
        let all: Vec<u64> = (0..count + 3).collect();
        let requests: [&[u64]; 8] = [
            &[],
            &[0],
            &[3],
            &[5],
            &[count, count + 100, u64::MAX],
            &[17, 3, 17, 0, 5, count, 0, 63],
            &[63, 62, 61, 1, 2],
            &all,
        ];
        let current = compute_epoch_at_slot(state.slot());
        for epoch in [current, current + 1] {
            let cache = CommitteeCache::default();
            let committees = cache.committees(&state, epoch);
            let index = cache
                .attester_index(&state, epoch)
                .expect("the fixture's epochs are keyable");
            for ids in requests {
                let wanted: HashSet<u64> = ids.iter().copied().collect();
                let indexed = indexed_assignments(&index, &wanted);
                let scanned = scanned_assignments(&committees, epoch, &wanted).unwrap();
                assert_eq!(indexed, scanned, "epoch {epoch}, {ids:?}");
            }
            let every = indexed_assignments(&index, &all.iter().copied().collect());
            assert_eq!(every.len() as u64, count - 2, "all but the two inactive");
            for absent in [3, 5, count, u64::MAX] {
                assert!(index.assignment(absent).is_none(), "{absent}");
            }
        }
    }

    /// Through the endpoint: one duty per validator named however often,
    /// none for an inactive one, listed by slot, then committee, then
    /// position, whatever order the request names them in. (An index the
    /// registry does not hold is a `400`; see
    /// `an_unknown_validator_index_is_a_400`.)
    #[tokio::test]
    async fn attester_duties_list_each_active_validator_once_in_committee_order() {
        use ethlambda_storage::CommitteeCache;

        let state = fulu_state_with_inactive_validators();
        let epoch = compute_epoch_at_slot(state.slot());
        let ids = ["17", "3", "17", "63", "5", "0", "63", "1"];
        let (status, json) = post(
            state.clone(),
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(ids),
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let wanted: HashSet<u64> = ids.iter().map(|id| id.parse().unwrap()).collect();
        let committees = CommitteeCache::default().committees(&state, epoch);
        let expected: Vec<serde_json::Value> = scanned_assignments(&committees, epoch, &wanted)
            .unwrap()
            .into_iter()
            .map(|(validator_index, assignment)| {
                serde_json::json!({
                    "pubkey": state.validator(validator_index).unwrap().pubkey,
                    "validator_index": validator_index.to_string(),
                    "committee_index": assignment.committee_index.to_string(),
                    "committee_length": assignment.committee_length.to_string(),
                    "committees_at_slot": committees.committees_per_slot().to_string(),
                    "validator_committee_index": assignment.validator_committee_index.to_string(),
                    "slot": assignment.slot.to_string(),
                })
            })
            .collect();
        assert_eq!(expected.len(), 4, "17, 63, 0 and 1");
        assert_eq!(json["data"], serde_json::json!(expected));
    }

    /// An index past the head state's registry is a `400` in the Beacon
    /// API's error shape, alone or beside known ones; the registry's last
    /// validator is answered.
    #[tokio::test]
    async fn an_unknown_validator_index_is_a_400() {
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let count = state.validator_count() as u64;
        let uri = format!("/eth/v1/validator/duties/attester/{epoch}");
        for indices in [
            serde_json::json!(["100000"]),
            serde_json::json!([count.to_string()]),
            serde_json::json!(["3", u64::MAX.to_string()]),
        ] {
            let (status, json) = post(state.clone(), &uri, indices.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{indices}: {json}");
            assert_eq!(json["code"], 400, "{json}");
            assert_eq!(json["message"], "unknown validator index", "{json}");
        }
        let last = (count - 1).to_string();
        let (status, json) = post(state, &uri, serde_json::json!([last])).await;
        assert_eq!(status, StatusCode::OK, "{json}");
    }

    /// The duty routes' answers, for a request built in full.
    async fn send_to_duty_routes(request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let (store, _) = beacon_store_at(fulu_state());
        let network: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(network))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(idle_engine()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json = serde_json::from_slice(&body).unwrap_or(serde_json::Value::Null);
        (status, json)
    }

    /// The `POST`s of [`duty_posts`] answered with a `200` and no body, which
    /// no `Accept` can refuse.
    const NO_BODY_ANSWER: [&str; 2] = [
        "/eth/v1/validator/beacon_committee_subscriptions",
        "/eth/v1/validator/prepare_beacon_proposer",
    ];

    /// Every `POST` of these routes with a body it would accept, so a test
    /// can vary one header or the body alone.
    fn duty_posts(epoch: Epoch) -> Vec<(String, serde_json::Value)> {
        vec![
            (
                format!("/eth/v1/validator/duties/attester/{epoch}"),
                serde_json::json!(["3"]),
            ),
            (
                format!("/eth/v1/validator/duties/sync/{epoch}"),
                serde_json::json!(["3"]),
            ),
            (
                format!("/eth/v1/validator/liveness/{epoch}"),
                serde_json::json!(["3"]),
            ),
            (
                "/eth/v1/validator/beacon_committee_subscriptions".to_string(),
                serde_json::json!([{
                    "validator_index": "1", "committee_index": "0",
                    "committees_at_slot": "1", "slot": "33", "is_aggregator": false
                }]),
            ),
            (
                "/eth/v1/validator/prepare_beacon_proposer".to_string(),
                serde_json::json!([{
                    "validator_index": "1",
                    "fee_recipient": "0x000000000000000000000000000000000000dead"
                }]),
            ),
        ]
    }

    /// The two selection routes, which answer every `POST` with a JSON `501`.
    const SELECTIONS: [&str; 2] = [
        "/eth/v1/validator/beacon_committee_selections",
        "/eth/v1/validator/sync_committee_selections",
    ];

    /// Each route answering a JSON body answers JSON only, so an `Accept`
    /// refusing JSON is a `406`, before anything else about the request is
    /// looked at, the selection routes' `501` included; attestation data,
    /// which also answers SSZ, is a `406` for an `Accept` refusing both.
    #[tokio::test]
    async fn an_accept_refusing_json_is_a_406() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        let mut requests: Vec<Request<Body>> = duty_posts(epoch)
            .into_iter()
            .filter(|(uri, _)| !NO_BODY_ANSWER.contains(&uri.as_str()))
            .map(|(uri, body)| {
                Request::post(uri)
                    .header("content-type", "application/json")
                    .header("accept", "text/html")
                    .body(Body::from(body.to_string()))
                    .unwrap()
            })
            .collect();
        for uri in [
            format!("/eth/v1/validator/duties/proposer/{epoch}"),
            format!("/eth/v2/validator/duties/proposer/{epoch}"),
        ] {
            requests.push(
                Request::get(uri)
                    .header("accept", "application/octet-stream")
                    .body(Body::empty())
                    .unwrap(),
            );
        }
        for uri in SELECTIONS {
            requests.push(
                Request::post(uri)
                    .header("content-type", "application/json")
                    .header("accept", "application/octet-stream")
                    .body(Body::from("[]"))
                    .unwrap(),
            );
        }
        requests.push(
            Request::get("/eth/v1/validator/attestation_data?slot=33&committee_index=0")
                .header("accept", "text/html")
                .body(Body::empty())
                .unwrap(),
        );
        for request in requests {
            let uri = request.uri().clone();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::NOT_ACCEPTABLE, "{uri}: {json}");
            assert_eq!(json["code"], 406, "{uri}: {json}");
        }
    }

    /// A method a route does not serve is a `405`, whatever the request's
    /// `Accept` and `Content-Type` say: the media-type checks guard each
    /// method's own route, never a path's answer to another method.
    #[tokio::test]
    async fn a_method_a_route_does_not_serve_is_a_405_whatever_the_media_types() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        let mut requests: Vec<Request<Body>> = Vec::new();
        let post_only = duty_posts(epoch)
            .into_iter()
            .map(|(uri, _)| uri)
            .chain(SELECTIONS.map(str::to_owned));
        for uri in post_only {
            requests.push(Request::get(uri).body(Body::empty()).unwrap());
        }
        for uri in [
            format!("/eth/v1/validator/duties/proposer/{epoch}"),
            format!("/eth/v2/validator/duties/proposer/{epoch}"),
            "/eth/v1/validator/attestation_data?slot=33&committee_index=0".to_string(),
        ] {
            requests.push(Request::post(uri).body(Body::from("[]")).unwrap());
        }
        for mut request in requests {
            let headers = request.headers_mut();
            headers.insert("accept", "text/plain".parse().unwrap());
            headers.insert("content-type", "text/plain".parse().unwrap());
            let case = format!("{} {}", request.method(), request.uri());
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{case}: {json}");
        }
    }

    /// A request naming `Content-Type` more than once is a `415` on every
    /// route reading a JSON body, whichever line comes first and even when
    /// the lines agree: a body is in one media type, and the handler never
    /// runs.
    #[tokio::test]
    async fn a_content_type_named_twice_is_a_415() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        for (uri, body) in duty_posts(epoch) {
            for lines in [
                ["application/json", "text/plain"],
                ["text/plain", "application/json"],
                ["application/json", "application/json"],
            ] {
                let mut request = Request::post(uri.as_str())
                    .header("content-type", lines[0])
                    .body(Body::from(body.to_string()))
                    .unwrap();
                request
                    .headers_mut()
                    .append("content-type", lines[1].parse().unwrap());
                let (status, json) = send_to_duty_routes(request).await;
                assert_eq!(
                    status,
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "{uri} {lines:?}: {json}"
                );
                assert_eq!(json["code"], 415, "{uri} {lines:?}: {json}");
            }
        }
    }

    /// A route answering a `200` with no body has no answer an `Accept` could
    /// refuse, so whatever it names, the request is served.
    #[tokio::test]
    async fn a_route_answering_no_body_ignores_accept() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        for (uri, body) in duty_posts(epoch) {
            if !NO_BODY_ANSWER.contains(&uri.as_str()) {
                continue;
            }
            for accept in ["text/html", "application/octet-stream"] {
                let request = Request::post(uri.as_str())
                    .header("content-type", "application/json")
                    .header("accept", accept)
                    .body(Body::from(body.to_string()))
                    .unwrap();
                let (status, json) = send_to_duty_routes(request).await;
                assert_eq!(status, StatusCode::OK, "{uri} {accept}: {json}");
            }
        }
    }

    /// A body these routes read as JSON is a `415` under any other
    /// `Content-Type`, in the Beacon API's error shape. Judged on the headers
    /// before the body is read, so a body past the size limit is a `415` too,
    /// not the `413` reading it would answer.
    #[tokio::test]
    async fn a_body_that_is_not_json_is_a_415() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        let oversized = "[".repeat(3 * 1024 * 1024);
        for (uri, body) in duty_posts(epoch) {
            for body in [body.to_string(), oversized.clone()] {
                let length = body.len();
                let request = Request::post(uri.as_str())
                    .header("content-type", "text/plain")
                    .body(Body::from(body))
                    .unwrap();
                let (status, json) = send_to_duty_routes(request).await;
                let case = format!("{uri} ({length} bytes): {json}");
                assert_eq!(status, StatusCode::UNSUPPORTED_MEDIA_TYPE, "{case}");
                assert_eq!(json["code"], 415, "{case}");
            }
        }
    }

    /// A committee subscription's and a proposer preparation's numbers are
    /// quoted unsigned decimals, and each entry is a JSON object: a sign, a
    /// padded or bare number, or an entry written as an array of its members
    /// is a `400` in the Beacon API's error shape.
    #[tokio::test]
    async fn subscription_and_preparation_entries_are_objects_of_unsigned_decimals() {
        let subscription = |validator: serde_json::Value, slot: serde_json::Value| {
            serde_json::json!([{
                "validator_index": validator, "committee_index": "0",
                "committees_at_slot": "1", "slot": slot, "is_aggregator": false
            }])
        };
        let preparation = |validator: serde_json::Value| {
            serde_json::json!([{
                "validator_index": validator,
                "fee_recipient": "0x000000000000000000000000000000000000dead"
            }])
        };
        const SUBSCRIPTIONS: &str = "/eth/v1/validator/beacon_committee_subscriptions";
        const PREPARATIONS: &str = "/eth/v1/validator/prepare_beacon_proposer";
        let refused = [
            (SUBSCRIPTIONS, subscription("+1".into(), "33".into())),
            (SUBSCRIPTIONS, subscription(" 1 ".into(), "33".into())),
            (SUBSCRIPTIONS, subscription("1".into(), "+33".into())),
            (SUBSCRIPTIONS, subscription("1".into(), " 33".into())),
            (SUBSCRIPTIONS, subscription(1.into(), "33".into())),
            (
                SUBSCRIPTIONS,
                serde_json::json!([["1", "0", "1", "33", false]]),
            ),
            (PREPARATIONS, preparation("+0".into())),
            (PREPARATIONS, preparation(" 1 ".into())),
            (PREPARATIONS, preparation("1 ".into())),
            (PREPARATIONS, preparation(1.into())),
            (
                PREPARATIONS,
                serde_json::json!([["1", "0x000000000000000000000000000000000000dead"]]),
            ),
        ];
        // A member named twice, which a JSON value cannot hold, so written out.
        let repeated = [
            (
                SUBSCRIPTIONS,
                r#"[{"validator_index": "1", "validator_index": "2", "committee_index": "0",
                    "committees_at_slot": "1", "slot": "33", "is_aggregator": false}]"#,
            ),
            (
                PREPARATIONS,
                r#"[{"validator_index": "1", "validator_index": "2",
                    "fee_recipient": "0x000000000000000000000000000000000000dead"}]"#,
            ),
        ];
        let refused = refused
            .into_iter()
            .map(|(uri, body)| (uri, body.to_string()))
            .chain(repeated.map(|(uri, body)| (uri, body.to_string())));
        for (uri, body) in refused {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {body}: {json}");
            assert_eq!(json["code"], 400, "{uri} {body}: {json}");
        }
        for (uri, body) in [
            (SUBSCRIPTIONS, subscription("1".into(), "33".into())),
            (PREPARATIONS, preparation("1".into())),
        ] {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::OK, "{uri} {body}: {json}");
        }
    }

    /// A body that is not JSON, or JSON of another shape, is a `400` in the
    /// Beacon API's error shape, never a bare-text `422`; the bodies
    /// [`duty_posts`] lists are accepted.
    #[tokio::test]
    async fn a_body_of_the_wrong_shape_is_a_json_400() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        for (uri, body) in duty_posts(epoch) {
            for wrong in [
                "not json".to_string(),
                serde_json::json!({ "indices": ["3"] }).to_string(),
                serde_json::json!([3]).to_string(),
                serde_json::json!([{ "validator_index": true }]).to_string(),
            ] {
                let request = Request::post(uri.as_str())
                    .header("content-type", "application/json")
                    .body(Body::from(wrong.clone()))
                    .unwrap();
                let (status, json) = send_to_duty_routes(request).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "{uri} {wrong}: {json}");
                assert_eq!(json["code"], 400, "{uri} {wrong}: {json}");
            }
            let request = Request::post(uri.as_str())
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::OK, "{uri}: {json}");
        }
    }

    /// An epoch or an index is an unsigned decimal: the leading `+` Rust's
    /// own parser takes is a `400`.
    #[tokio::test]
    async fn a_signed_epoch_or_index_is_a_400() {
        let epoch = compute_epoch_at_slot(fulu_state().slot());
        let mut requests = Vec::new();
        for route in ["duties/attester", "duties/sync", "liveness"] {
            for (path_epoch, index) in [(format!("+{epoch}"), "3"), (epoch.to_string(), "+3")] {
                requests.push(
                    Request::post(format!("/eth/v1/validator/{route}/{path_epoch}"))
                        .header("content-type", "application/json")
                        .body(Body::from(serde_json::json!([index]).to_string()))
                        .unwrap(),
                );
            }
        }
        for version in ["v1", "v2"] {
            requests.push(
                Request::get(format!("/eth/{version}/validator/duties/proposer/+{epoch}"))
                    .body(Body::empty())
                    .unwrap(),
            );
        }
        for request in requests {
            let uri = request.uri().clone();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{uri}: {json}");
            assert_eq!(json["code"], 400, "{uri}: {json}");
        }
    }

    #[tokio::test]
    async fn the_attester_dependent_root_is_the_block_before_the_previous_epoch() {
        // For the next epoch, the dependent slot is the one before the head's
        // own epoch, which is inside the state's root window.
        let state = fulu_state();
        let next = compute_epoch_at_slot(state.slot()) + 1;
        let (_, json) = post(
            state.clone(),
            &format!("/eth/v1/validator/duties/attester/{next}"),
            serde_json::json!(["0"]),
        )
        .await;
        let before = compute_start_slot_at_epoch(next - 1) - 1;
        let expected = get_block_root_at_slot(&state, before).unwrap();
        assert_eq!(json["dependent_root"], format!("{expected}"));
    }

    /// The state's own epoch, with the wall clock at the first slot of the
    /// epoch after it: the head is a slot behind the clock at an epoch
    /// boundary, which is when validator clients ask for the next epoch.
    fn boundary_store() -> (Store, BeaconState, Epoch) {
        let state = fulu_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_slot = compute_start_slot_at_epoch(head_epoch + 1);
        let (store, _root) = crate::test_utils::beacon_store_at_clock(state.clone(), clock_slot);
        (store, state, head_epoch)
    }

    #[tokio::test]
    async fn attester_duties_past_the_clocks_next_epoch_are_a_400() {
        // The old head-relative bound is gone: with the clock in the head's
        // epoch, two epochs ahead is exactly one past the clock and so is
        // refused, while the clock itself decides how far a request may reach.
        let state = fulu_state();
        let head_epoch = compute_epoch_at_slot(state.slot());
        let clock_slot = compute_start_slot_at_epoch(head_epoch);
        let (store, _root) = crate::test_utils::beacon_store_at_clock(state, clock_slot);
        let (status, _) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{}", head_epoch + 2),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn attester_duties_two_epochs_past_the_clock_are_a_400() {
        let (store, _state, head_epoch) = boundary_store();
        let clock_epoch = head_epoch + 1;
        let (status, _) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{}", clock_epoch + 2),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn the_next_epoch_past_a_lagging_head_is_served_from_an_advanced_state() {
        use ethlambda_state_transition::beacon::{
            helpers::accessors::get_beacon_committee, stf::process_slots,
        };

        let (store, state, head_epoch) = boundary_store();
        let epoch = head_epoch + 2;
        let (status, json) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["3", "17"]),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{json}");

        // What the spec derives from the head advanced to the first epoch
        // that can derive `epoch`.
        let mut advanced = state.clone();
        let start = compute_start_slot_at_epoch(epoch - 1);
        process_slots(&mut advanced, start, &Config::mainnet()).unwrap();

        let duties = json["data"].as_array().unwrap();
        assert_eq!(duties.len(), 2);
        for duty in duties {
            let slot: u64 = duty["slot"].as_str().unwrap().parse().unwrap();
            let index: u64 = duty["committee_index"].as_str().unwrap().parse().unwrap();
            let position: usize = duty["validator_committee_index"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert_eq!(compute_epoch_at_slot(slot), epoch);
            let committee = get_beacon_committee(&advanced, slot, index).unwrap();
            assert_eq!(
                committee[position].to_string(),
                duty["validator_index"].as_str().unwrap()
            );
            assert_eq!(duty["committee_length"], committee.len().to_string());
        }
    }

    #[tokio::test]
    async fn the_dependent_root_two_epochs_ahead_is_the_head_when_no_block_followed_it() {
        let (store, state, head_epoch) = boundary_store();
        let head_root = store.beacon_head().unwrap().1;
        let epoch = head_epoch + 2;
        assert!(compute_start_slot_at_epoch(epoch - 1) > state.slot());
        let (_, json) = post_to(
            store,
            &format!("/eth/v1/validator/duties/attester/{epoch}"),
            serde_json::json!(["0"]),
        )
        .await;
        assert_eq!(json["dependent_root"], format!("{head_root}"));
    }

    #[tokio::test]
    async fn proposer_duties_for_the_epoch_after_a_lagging_heads_next_are_served() {
        use ethlambda_state_transition::beacon::stf::process_slots;

        let (store, state, head_epoch) = boundary_store();
        let epoch = head_epoch + 2;
        let uri = format!("/eth/v1/validator/duties/proposer/{epoch}");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();

        let mut advanced = state.clone();
        process_slots(
            &mut advanced,
            compute_start_slot_at_epoch(head_epoch + 1),
            &Config::mainnet(),
        )
        .unwrap();
        let expected = get_beacon_proposer_indices(&advanced, epoch).unwrap();
        let data = json["data"].as_array().unwrap();
        assert_eq!(data.len() as u64, preset::slots_per_epoch());
        for (duty, (slot, proposer)) in data
            .iter()
            .zip((compute_start_slot_at_epoch(epoch)..).zip(expected))
        {
            assert_eq!(duty["slot"], slot.to_string());
            assert_eq!(duty["validator_index"], proposer.to_string());
        }
    }

    /// `fulu_state` moved `slots_past_boundary` slots into its epoch, with a
    /// current justified checkpoint distinct from the default so a source read
    /// from anywhere else shows up.
    fn fulu_state_at(slots_past_boundary: u64) -> BeaconState {
        let mut state = fulu_state();
        let BeaconState::Fulu(fulu) = &mut state else {
            unreachable!("built as fulu")
        };
        fulu.slot += slots_past_boundary;
        fulu.current_justified_checkpoint = Checkpoint {
            epoch: 1,
            root: H256::repeat_byte(0xaa),
        };
        state
    }

    /// `attestation_data` for `slot`, from a node whose execution client is
    /// `engine`.
    async fn fetch_attestation_data(
        store: Store,
        slot: Slot,
        engine: Option<EngineClient>,
    ) -> (StatusCode, serde_json::Value) {
        let uri = format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=0");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(engine));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    async fn attestation_data_for(
        state: BeaconState,
        slot: Slot,
    ) -> (StatusCode, serde_json::Value, H256) {
        let (store, head_root) = beacon_store_at(state);
        let (status, json) = fetch_attestation_data(store, slot, idle_engine()).await;
        (status, json, head_root)
    }

    #[tokio::test]
    async fn at_the_boundary_the_head_is_the_target() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK);
        let data = &json["data"];
        assert_eq!(data["slot"], slot.to_string());
        assert_eq!(data["index"], "0");
        assert_eq!(data["beacon_block_root"], format!("{head_root}"));
        assert_eq!(
            data["target"]["epoch"],
            compute_epoch_at_slot(slot).to_string()
        );
        assert_eq!(data["target"]["root"], format!("{head_root}"));
        assert_eq!(data["source"]["epoch"], "1");
        assert_eq!(
            data["source"]["root"],
            format!("{}", H256::repeat_byte(0xaa))
        );
    }

    #[tokio::test]
    async fn past_the_boundary_the_target_is_the_recorded_boundary_block() {
        let state = fulu_state_at(3);
        let slot = state.slot() + 1;
        let boundary = compute_start_slot_at_epoch(compute_epoch_at_slot(slot));
        let expected = get_block_root_at_slot(&state, boundary).unwrap();
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["target"]["root"], format!("{expected}"));
        assert_eq!(json["data"]["beacon_block_root"], format!("{head_root}"));
    }

    #[tokio::test]
    async fn a_head_in_the_previous_epoch_is_advanced_for_the_source() {
        // The head sits late in its epoch and the attestation is for the next
        // epoch's first slot, whose boundary no block has filled: the target is
        // the head, and the source comes from the head state advanced across
        // the boundary (unchanged here, since epoch processing leaves the
        // current justified checkpoint alone without votes).
        let state = fulu_state_at(preset::slots_per_epoch() - 1);
        let slot = state.slot() + 1;
        let (status, json, head_root) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(
            json["data"]["target"]["epoch"],
            compute_epoch_at_slot(slot).to_string()
        );
        assert_eq!(json["data"]["target"]["root"], format!("{head_root}"));
        assert_eq!(
            json["data"]["source"]["root"],
            format!("{}", H256::repeat_byte(0xaa))
        );
    }

    /// No vote for a head the execution client has not validated, and an
    /// answer again once it has. The refusal is a 503, the status the Beacon
    /// API names and the one a validator client fails over on.
    #[tokio::test]
    async fn an_optimistic_head_is_a_503_until_it_is_validated() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (mut store, head_root) = beacon_store_at(state);

        store.insert_beacon_optimistic_root(head_root, slot);
        let (status, json) = fetch_attestation_data(store.clone(), slot, idle_engine()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);

        store.remove_beacon_optimistic_root(head_root);
        let (status, _) = fetch_attestation_data(store, slot, idle_engine()).await;
        assert_eq!(status, StatusCode::OK);
    }

    /// An optimistic root is safety-critical restart state: losing it makes
    /// the validator API hand out a vote for a payload the execution client
    /// has not validated.
    #[tokio::test]
    async fn an_optimistic_head_must_remain_a_503_after_a_restart() {
        let mut state = fulu_state_at(0);
        let slot = state.slot();
        let parent_root = H256::repeat_byte(0xcc);
        state.latest_block_header_mut().parent_root = parent_root;
        state.latest_block_header_mut().slot = slot;
        let block = crate::test_utils::phase0_beacon_block(slot, parent_root);
        let head_root = block.message_hash_tree_root();
        let backend: std::sync::Arc<dyn ethlambda_storage::StorageBackend> =
            std::sync::Arc::new(ethlambda_storage::backend::InMemoryBackend::new());
        let mut store = ethlambda_storage::Store::init_beacon(
            std::sync::Arc::clone(&backend),
            1_606_824_023,
            Config::mainnet(),
            head_root,
            ethlambda_types::checkpoint::Checkpoint {
                root: head_root,
                slot,
            },
            slot,
        );
        store
            .insert_signed_block(head_root, block)
            .expect("insert head block");
        store
            .insert_state(head_root, state)
            .expect("insert head state");
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(head_root))
            .expect("make the anchor the head");
        store.insert_beacon_optimistic_root(head_root, slot);

        let (status, json) = fetch_attestation_data(store.clone(), slot, idle_engine()).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
        drop(store);

        let resumed = ethlambda_storage::Store::from_db_state(backend)
            .expect("load store")
            .expect("initialized store");
        let optimistic_after_restart = resumed.is_beacon_optimistic(head_root);
        let (status, json) = fetch_attestation_data(resumed, slot, idle_engine()).await;
        assert!(
            optimistic_after_restart,
            "the NOT_VALIDATED verdict must survive the restart"
        );
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
    }

    /// Without an execution client no head is ever optimistic, since nothing
    /// was asked, so the optimistic check alone would answer. The node refuses
    /// outright instead.
    #[tokio::test]
    async fn a_node_without_an_execution_client_is_a_503() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (store, head_root) = beacon_store_at(state);
        assert!(!store.is_beacon_optimistic(head_root));

        let (status, json) = fetch_attestation_data(store, slot, None).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(json["code"], 503);
    }

    /// Attestation data is served as SSZ on `Accept: application/octet-stream`:
    /// the `AttestationData` the JSON answer carries, tagged with the slot's
    /// fork.
    #[tokio::test]
    async fn attestation_data_is_served_as_ssz_when_asked() {
        use libssz::SszDecode as _;

        let state = fulu_state_at(0);
        let slot = state.slot();
        // Fulu from genesis, so the slot's fork is the state's own.
        let config = [
            ForkName::Altair,
            ForkName::Bellatrix,
            ForkName::Capella,
            ForkName::Deneb,
            ForkName::Electra,
            ForkName::Fulu,
        ]
        .into_iter()
        .fold(
            ethlambda_types::beacon::config::Config::mainnet(),
            |config, fork| config.with_fork_epoch(fork, 0),
        );
        let (store, _root) = crate::test_utils::beacon_store_with_config(state, config);
        let fetch = |accept: &str| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(idle_engine()));
            let request = Request::get(format!("/eth/v1/validator/attestation_data?slot={slot}"))
                .header("accept", accept)
                .body(Body::empty())
                .unwrap();
            app.oneshot(request)
        };

        let response = fetch("application/octet-stream").await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let header = |name: &str| response.headers()[name].to_str().unwrap().to_string();
        assert_eq!(header("content-type"), crate::SSZ_CONTENT_TYPE);
        assert_eq!(header("eth-consensus-version"), "fulu");
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let from_ssz = AttestationData::from_ssz_bytes(&bytes).expect("an AttestationData");

        let response = fetch("application/json").await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert!(
            response.headers()["content-type"]
                .to_str()
                .unwrap()
                .starts_with("application/json")
        );
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(json["data"], serde_json::to_value(from_ssz).unwrap());
    }

    /// The attestation data query is read as the other duty queries are: a
    /// `slot` or `committee_index` that is signed (`%2B` is `+`), empty or
    /// named twice, or a missing `slot`, is a `400` in the Beacon API's error
    /// shape.
    #[tokio::test]
    async fn the_attestation_data_query_is_strict() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        for query in [
            format!("slot=%2B{slot}"),
            format!("slot=+{slot}"),
            format!("slot={slot}&slot={slot}"),
            "slot=".to_string(),
            "committee_index=0".to_string(),
            String::new(),
            format!("slot={slot}&committee_index=%2B0"),
            format!("slot={slot}&committee_index=0&committee_index=0"),
            format!("slot={slot}&committee_index="),
        ] {
            let request = Request::get(format!("/eth/v1/validator/attestation_data?{query}"))
                .body(Body::empty())
                .unwrap();
            let (status, json) = send_to_duty_routes(request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{query}: {json}");
            assert_eq!(json["code"], 400, "{query}: {json}");
        }
    }

    /// `committee_index` is deprecated and optional, and gloas clients are
    /// told to omit it, so a request without one is answered. A malformed one
    /// is still refused.
    #[tokio::test]
    async fn committee_index_may_be_omitted() {
        let state = fulu_state_at(0);
        let slot = state.slot();
        let (store, _root) = beacon_store_at(state);
        let fetch = |uri: String| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(idle_engine()));
            app.oneshot(Request::get(uri).body(Body::empty()).unwrap())
        };

        let response = fetch(format!("/eth/v1/validator/attestation_data?slot={slot}"));
        assert_eq!(response.await.unwrap().status(), StatusCode::OK);
        let malformed = format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=x");
        let response = fetch(malformed);
        assert_eq!(response.await.unwrap().status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_slot_before_the_head_is_a_400() {
        let state = fulu_state_at(3);
        let slot = state.slot() - 1;
        let (status, _, _) = attestation_data_for(state, slot).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
    }

    // ----- attestation data: one computation per pair, a bounded number ----

    /// A gate blocking threads wait on until it opens. The wait is bounded,
    /// so a test that never opens it fails rather than hangs.
    #[derive(Clone, Default)]
    struct Gate(Arc<(Mutex<bool>, std::sync::Condvar)>);

    impl Gate {
        fn open(&self) {
            let (open, opened) = &*self.0;
            *open.lock().unwrap() = true;
            opened.notify_all();
        }

        fn wait(&self) {
            let (open, opened) = &*self.0;
            let open = open.lock().unwrap();
            let (_open, waited) = opened
                .wait_timeout_while(open, Duration::from_secs(30), |open| !*open)
                .unwrap();
            assert!(!waited.timed_out(), "the gate never opened");
        }
    }

    /// Waits, within a bound, until `holds` does.
    async fn until(holds: impl Fn() -> bool) {
        let waited = tokio::time::timeout(Duration::from_secs(30), async {
            while !holds() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        waited.await.expect("the condition held in time");
    }

    /// The pairs being computed.
    fn in_flight(flight: &AttestationDataFlight) -> Vec<(H256, Slot)> {
        flight.0.in_flight.lock().unwrap().keys().copied().collect()
    }

    fn free_permits(flight: &AttestationDataFlight) -> usize {
        flight.0.permits.available_permits()
    }

    /// Waits until every computation `flight` started has ended, which is when
    /// all its permits are free (a computation frees its own last, after its
    /// entry is removed), and checks that nothing is left in flight.
    async fn settle(flight: &AttestationDataFlight) {
        let every = u32::try_from(MAX_CONCURRENT_ATTESTATION_DATA).unwrap();
        let permits = flight.0.permits.acquire_many(every);
        let permits = tokio::time::timeout(Duration::from_secs(30), permits).await;
        drop(permits.expect("every computation ended").unwrap());
        assert!(in_flight(flight).is_empty());
    }

    /// Attestation data telling `slot` apart.
    fn data_at(slot: Slot) -> AttestationData {
        AttestationData {
            slot,
            ..Default::default()
        }
    }

    /// A computation counting its runs in `runs`, which waits for `gate`
    /// and answers [`data_at`] `slot`.
    fn gated(
        runs: &Arc<AtomicUsize>,
        gate: &Gate,
        slot: Slot,
    ) -> impl FnOnce() -> Result<AttestationData, AttestationFlightError> + Send + 'static {
        let (runs, gate) = (runs.clone(), gate.clone());
        move || {
            runs.fetch_add(1, Ordering::SeqCst);
            gate.wait();
            Ok(data_at(slot))
        }
    }

    /// A computation a test expects never to run: run, it panics, which
    /// answers its waiters with a `500` the test then sees.
    fn never_run() -> Result<AttestationData, AttestationFlightError> {
        panic!("a request that joins a computation or is refused runs none")
    }

    /// Sixteen requests for one head root and slot, every one made while its
    /// computation runs, are one computation holding one permit, and all get
    /// its answer. Once it ends nothing is left in flight, and a later
    /// request computes afresh.
    #[tokio::test]
    async fn a_burst_for_one_pair_runs_one_computation_and_shares_its_answer() {
        let flight = AttestationDataFlight::default();
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Gate::default();
        let key = (H256::repeat_byte(1), 64);
        // Each request looks its pair up when first polled, all of them in
        // `join_all`'s first poll: before the computation they start or join
        // has run, let alone ended.
        let burst = join_all((0..16).map(|_| flight.answer(key, gated(&runs, &gate, 64))));
        let (answers, ()) = tokio::join!(burst, async {
            until(|| runs.load(Ordering::SeqCst) == 1).await;
            assert_eq!(in_flight(&flight), vec![key]);
            assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 1);
            gate.open();
        });
        assert_eq!(answers.len(), 16);
        for answer in answers {
            assert_eq!(answer.unwrap(), data_at(64));
        }
        assert_eq!(runs.load(Ordering::SeqCst), 1, "computed once");
        settle(&flight).await;

        let again = flight.answer(key, gated(&runs, &gate, 64)).await;
        assert_eq!(again.unwrap(), data_at(64));
        assert_eq!(runs.load(Ordering::SeqCst), 2, "nothing was kept");
        settle(&flight).await;
    }

    /// With [`MAX_CONCURRENT_ATTESTATION_DATA`] pairs being computed, a
    /// request for another pair is a `503` at once and starts nothing, while
    /// one for a pair in flight joins it as before. Once they end, a new pair
    /// is admitted again.
    #[tokio::test]
    async fn past_the_permits_a_new_pair_is_refused_at_once_but_one_in_flight_is_joined() {
        let flight = AttestationDataFlight::default();
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Gate::default();
        let root = H256::repeat_byte(1);
        let slots: Vec<Slot> = (0..MAX_CONCURRENT_ATTESTATION_DATA as Slot).collect();
        let computing = join_all(
            slots
                .iter()
                .map(|slot| flight.answer((root, *slot), gated(&runs, &gate, *slot))),
        );
        let (answers, joined) = tokio::join!(computing, async {
            until(|| runs.load(Ordering::SeqCst) == MAX_CONCURRENT_ATTESTATION_DATA).await;
            assert_eq!(free_permits(&flight), 0);

            let refused = flight.answer((root, 100), never_run).now_or_never();
            let refused = refused.expect("refused without waiting");
            assert!(
                matches!(refused, Err(ApiError::ServiceUnavailable(_))),
                "{refused:?}"
            );
            assert_eq!(in_flight(&flight).len(), MAX_CONCURRENT_ATTESTATION_DATA);
            assert_eq!(
                runs.load(Ordering::SeqCst),
                MAX_CONCURRENT_ATTESTATION_DATA,
                "nothing started"
            );

            let mut joined = Box::pin(flight.answer((root, 0), never_run));
            assert!((&mut joined).now_or_never().is_none(), "it waits");
            gate.open();
            joined.await
        });
        for (slot, answer) in slots.iter().zip(answers) {
            assert_eq!(answer.unwrap(), data_at(*slot));
        }
        assert_eq!(joined.unwrap(), data_at(0), "the shared answer");
        settle(&flight).await;

        let admitted = flight.answer((root, 100), gated(&runs, &gate, 100)).await;
        assert_eq!(admitted.unwrap(), data_at(100));
        settle(&flight).await;
    }

    /// A request given up on (its caller disconnected) leaves its computation
    /// running under its permit: the permit is freed when the computation
    /// ends, not when the request is dropped, so abandoned requests cannot
    /// pile computations up in the blocking pool. A request for the same pair
    /// still joins the computation meanwhile.
    #[tokio::test]
    async fn a_request_given_up_on_keeps_its_permit_until_its_computation_ends() {
        let flight = AttestationDataFlight::default();
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Gate::default();
        let key = (H256::repeat_byte(1), 64);

        let mut given_up = Box::pin(flight.answer(key, gated(&runs, &gate, 64)));
        assert!((&mut given_up).now_or_never().is_none());
        drop(given_up);
        until(|| runs.load(Ordering::SeqCst) == 1).await;
        assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 1);
        assert_eq!(in_flight(&flight), vec![key]);

        let mut joined = Box::pin(flight.answer(key, never_run));
        assert!((&mut joined).now_or_never().is_none(), "it waits");
        gate.open();
        assert_eq!(joined.await.unwrap(), data_at(64));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        settle(&flight).await;
    }

    /// A computation that fails answers every request joined to it with its
    /// `500`, and one that panics answers them with a `500` too rather than
    /// leaving them waiting. Either way its entry and permit are released,
    /// and the next request for the pair computes afresh.
    #[tokio::test]
    async fn a_failed_or_panicked_computation_answers_everyone_and_leaves_nothing_behind() {
        let flight = AttestationDataFlight::default();
        let key = (H256::repeat_byte(1), 64);
        let outcomes = [
            (
                Err(AttestationFlightError::Failed("the state advance failed")),
                "the state advance failed",
            ),
            (
                Err(AttestationFlightError::Abandoned),
                "computing the attestation data failed",
            ),
        ];
        for (outcome, message) in outcomes {
            let runs = Arc::new(AtomicUsize::new(0));
            let gate = Gate::default();
            let leader = {
                let (runs, gate) = (runs.clone(), gate.clone());
                move || {
                    runs.fetch_add(1, Ordering::SeqCst);
                    gate.wait();
                    match outcome {
                        Err(AttestationFlightError::Abandoned) => {
                            panic!("the computation panicked")
                        }
                        outcome => outcome,
                    }
                }
            };
            // `join_all` polls in order: the first starts the computation,
            // the second joins it.
            let requests = vec![
                flight.answer(key, leader).boxed_local(),
                flight.answer(key, never_run).boxed_local(),
            ];
            let (answers, ()) = tokio::join!(join_all(requests), async {
                until(|| runs.load(Ordering::SeqCst) == 1).await;
                gate.open();
            });
            for answer in answers {
                assert!(
                    matches!(answer, Err(ApiError::Internal(got)) if got == message),
                    "{answer:?}"
                );
            }
            settle(&flight).await;
        }

        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Gate::default();
        gate.open();
        let afresh = flight.answer(key, gated(&runs, &gate, 64)).await;
        assert_eq!(afresh.unwrap(), data_at(64));
        assert_eq!(runs.load(Ordering::SeqCst), 1);
    }

    /// A flight for `key` started by hand, as `answer` starts one, with the
    /// channel a request joining it holds.
    fn start_by_hand(
        flight: &AttestationDataFlight,
        key: (H256, Slot),
    ) -> (Flight, watch::Receiver<SharedAnswer>) {
        let permit = flight.0.permits.clone().try_acquire_owned().unwrap();
        let (sender, answer) = watch::channel(None);
        flight
            .0
            .in_flight
            .lock()
            .unwrap()
            .insert(key, answer.clone());
        let started = Flight {
            state: flight.0.clone(),
            key,
            sender,
            removed: false,
            _permit: permit,
        };
        (started, answer)
    }

    /// Once a computation has published its answer, its entry is gone even
    /// while its thread still holds the permit: a request for the same pair
    /// made after that answer starts a computation of its own, which sees
    /// what changed meanwhile, rather than joining the ended one and getting
    /// its stale answer. The ended flight's drop then leaves the new entry in
    /// place.
    #[tokio::test]
    async fn a_request_after_an_answer_never_joins_the_computation_that_gave_it() {
        let flight = AttestationDataFlight::default();
        let key = (H256::repeat_byte(1), 64);
        let (mut ended, mut joined) = start_by_hand(&flight, key);
        ended.answer_with(Ok(data_at(64)));
        let shared = joined.wait_for(Option::is_some).await.map(|shared| *shared);
        assert_eq!(
            shared.unwrap(),
            Some(Ok(data_at(64))),
            "who joined is answered"
        );
        assert!(
            in_flight(&flight).is_empty(),
            "the ended flight is not joinable"
        );
        assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 1);

        // The state changed after that answer, as a head whose payload became
        // FULL changes the gloas payload signal.
        let updated = AttestationData {
            index: 1,
            ..data_at(64)
        };
        let runs = Arc::new(AtomicUsize::new(0));
        let gate = Gate::default();
        let fresh = {
            let (runs, gate) = (runs.clone(), gate.clone());
            move || {
                runs.fetch_add(1, Ordering::SeqCst);
                gate.wait();
                Ok(updated)
            }
        };
        let mut afresh = Box::pin(flight.answer(key, fresh));
        assert!((&mut afresh).now_or_never().is_none(), "it computes afresh");
        assert_eq!(in_flight(&flight), vec![key]);
        assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 2);

        drop(ended);
        assert_eq!(
            in_flight(&flight),
            vec![key],
            "the ended flight's drop leaves the new entry in place"
        );
        assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 1);

        until(|| runs.load(Ordering::SeqCst) == 1).await;
        gate.open();
        assert_eq!(afresh.await.unwrap(), updated);
        assert_eq!(runs.load(Ordering::SeqCst), 1);
        settle(&flight).await;
    }

    /// A runtime whose only blocking thread is parked until the returned gate
    /// opens, so a computation `get_attestation_data` starts waits in the
    /// blocking pool's queue: a test sees what is in flight before any of it
    /// runs, whatever it computes.
    fn parked_runtime() -> (tokio::runtime::Runtime, Gate) {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        let gate = Gate::default();
        let parked = gate.clone();
        runtime.spawn_blocking(move || parked.wait());
        (runtime, gate)
    }

    /// `get_attestation_data` alone, sharing `flight`, which the test can read
    /// (`routes()` layers one of its own).
    fn attestation_data_app(store: Store, flight: &AttestationDataFlight) -> Router {
        Router::new()
            .route(
                "/eth/v1/validator/attestation_data",
                axum::routing::get(get_attestation_data),
            )
            .layer(Extension(flight.clone()))
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(idle_engine()))
            .layer(Extension(SyncStatusController::default()))
    }

    /// `GET /eth/v1/validator/attestation_data` for `slot`. The request
    /// reaches the flight on its first poll.
    async fn ask(app: &Router, slot: Slot) -> (StatusCode, serde_json::Value) {
        let uri = format!("/eth/v1/validator/attestation_data?slot={slot}&committee_index=0");
        let request = Request::get(uri).body(Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    /// Over HTTP, sixteen requests at once for the head and the first slot of
    /// the next epoch, which advances the head state across the boundary,
    /// are one computation: one entry in flight and one permit taken while
    /// they wait, then the same `200` for every one.
    #[test]
    fn a_burst_for_the_next_epochs_first_slot_is_one_state_advance() {
        let (runtime, gate) = parked_runtime();
        runtime.block_on(async {
            let state = fulu_state_at(preset::slots_per_epoch() - 1);
            let slot = state.slot() + 1;
            assert_eq!(
                slot,
                compute_start_slot_at_epoch(compute_epoch_at_slot(slot))
            );
            let (store, head_root) = beacon_store_at(state);
            let flight = AttestationDataFlight::default();
            let app = attestation_data_app(store, &flight);

            let burst = join_all((0..16).map(|_| ask(&app, slot)));
            let (answers, ()) = tokio::join!(burst, async {
                // One turn of the runtime: every request has made its first
                // poll, while the computation still waits for a thread.
                tokio::task::yield_now().await;
                assert_eq!(in_flight(&flight), vec![(head_root, slot)]);
                assert_eq!(free_permits(&flight), MAX_CONCURRENT_ATTESTATION_DATA - 1);
                gate.open();
            });

            let (_, first) = &answers[0];
            assert_eq!(first["data"]["slot"], slot.to_string(), "{first}");
            assert_eq!(first["data"]["beacon_block_root"], format!("{head_root}"));
            assert_eq!(first["data"]["target"]["root"], format!("{head_root}"));
            for (status, answer) in &answers {
                assert_eq!(*status, StatusCode::OK, "{answer}");
                assert_eq!(answer, first);
            }
            settle(&flight).await;
        });
    }

    /// Over HTTP, with [`MAX_CONCURRENT_ATTESTATION_DATA`] slots being
    /// computed, a request for another slot is a `503` at once and starts
    /// nothing, one the checks refuse is still their `400`, and one for a
    /// slot in flight joins it. Once they end, the other slot is answered.
    #[test]
    fn past_the_permits_another_slot_is_a_503_at_once() {
        let (runtime, gate) = parked_runtime();
        runtime.block_on(async {
            let state = fulu_state_at(1);
            let head_slot = state.slot();
            let (store, _head_root) = beacon_store_at(state);
            let flight = AttestationDataFlight::default();
            let app = attestation_data_app(store, &flight);
            let max = MAX_CONCURRENT_ATTESTATION_DATA as Slot;
            let other = head_slot + max;

            let computing = join_all((head_slot..other).map(|slot| ask(&app, slot)));
            let (answers, joined) = tokio::join!(computing, async {
                tokio::task::yield_now().await;
                assert_eq!(in_flight(&flight).len(), MAX_CONCURRENT_ATTESTATION_DATA);
                assert_eq!(free_permits(&flight), 0);

                let refused = ask(&app, other).now_or_never();
                let (status, json) = refused.expect("refused without waiting");
                assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{json}");
                assert_eq!(json["code"], 503);
                let before_head = ask(&app, head_slot - 1).now_or_never();
                let (status, _) = before_head.expect("refused without waiting");
                assert_eq!(status, StatusCode::BAD_REQUEST);
                assert_eq!(
                    in_flight(&flight).len(),
                    MAX_CONCURRENT_ATTESTATION_DATA,
                    "nothing started"
                );

                let mut joined = Box::pin(ask(&app, head_slot));
                assert!((&mut joined).now_or_never().is_none(), "it waits");
                gate.open();
                joined.await
            });

            for (status, answer) in &answers {
                assert_eq!(*status, StatusCode::OK, "{answer}");
            }
            assert_eq!(joined, answers[0], "the shared answer");
            settle(&flight).await;

            let (status, answer) = ask(&app, other).await;
            assert_eq!(status, StatusCode::OK, "{answer}");
            assert_eq!(answer["data"]["slot"], other.to_string());
            settle(&flight).await;
        });
    }

    #[tokio::test]
    async fn subscriptions_and_preparations_are_acknowledged() {
        let subscription = serde_json::json!([{
            "validator_index": "1", "committee_index": "0", "committees_at_slot": "1",
            "slot": "33", "is_aggregator": false
        }]);
        let (status, _) = post_raw(
            "/eth/v1/validator/beacon_committee_subscriptions",
            subscription,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let preparation = serde_json::json!([{
            "validator_index": "1",
            "fee_recipient": "0x000000000000000000000000000000000000dead"
        }]);
        let (status, _) = post_raw("/eth/v1/validator/prepare_beacon_proposer", preparation).await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn a_preparation_records_the_validators_fee_recipient() {
        let (store, _) = beacon_store_at(fulu_state());
        let fee_recipients = FeeRecipients::default();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(fee_recipients.clone()));
        let body = serde_json::json!([
            { "validator_index": "7", "fee_recipient": format!("0x{}", "ab".repeat(20)) }
        ]);
        let request = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        assert_eq!(app.oneshot(request).await.unwrap().status(), StatusCode::OK);
        assert_eq!(
            fee_recipients.prepared(7),
            Some(ExecutionAddress::from_slice(&[0xab; 20]))
        );
    }

    /// Both calls a validator client repeats every epoch record the validators
    /// they name as attached, at the wall clock's epoch: every subscription
    /// (an aggregator's or not) and every preparation.
    #[tokio::test]
    async fn subscriptions_and_preparations_record_the_attached_validators() {
        let (store, _) = beacon_store_at(fulu_state());
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
        let attached = AttachedValidators::default();
        let p2p: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p))
            .layer(Extension(FeeRecipients::default()))
            .layer(Extension(attached.clone()));

        let subscriptions = serde_json::json!([
            { "validator_index": "4", "committee_index": "0", "committees_at_slot": "1",
              "slot": "33", "is_aggregator": false },
            { "validator_index": "2", "committee_index": "0", "committees_at_slot": "1",
              "slot": "33", "is_aggregator": true },
        ]);
        let preparations = serde_json::json!([
            { "validator_index": "9", "fee_recipient": format!("0x{}", "ab".repeat(20)) }
        ]);
        for (uri, body) in [
            (
                "/eth/v1/validator/beacon_committee_subscriptions",
                subscriptions,
            ),
            ("/eth/v1/validator/prepare_beacon_proposer", preparations),
        ] {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }

        assert_eq!(attached.at(epoch), vec![2, 4, 9]);
    }

    /// `serde_json` reading bytes skips a member an entry does not define
    /// without checking that it is UTF-8 (RFC 8259, section 8.1). Both entry
    /// bodies are read as text first: one whose ignored member is not UTF-8,
    /// at the entry's top level or nested deeper, is a JSON `400` that does
    /// not quote it, and nothing is recorded, prepared or joined. The same
    /// bodies with text in its place record all of it.
    #[tokio::test]
    async fn an_entry_body_that_is_not_utf8_is_refused_and_changes_nothing() {
        // The wall clock a slot before the subscription's slot, so the
        // aggregator's entry joins its subnet once it is read.
        let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 33);
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let fee_recipients = FeeRecipients::default();
        let attached = AttachedValidators::default();
        let app = routes()
            .with_state(store)
            .layer(Extension(p2p))
            .layer(Extension(fee_recipients.clone()))
            .layer(Extension(attached.clone()))
            .layer(Extension(RpcAdmission::default()));
        let subscription = r#"[{"validator_index":"1","committee_index":"3","committees_at_slot":"4","slot":"34","is_aggregator":true"#;
        let preparation = format!(
            r#"[{{"validator_index":"7","fee_recipient":"0x{}""#,
            "ab".repeat(20)
        );
        // Each body with `payload` inside a member neither entry defines.
        let bodies = |payload: &[u8]| {
            let with = |entry: &str, end: &str| {
                let mut body = entry.as_bytes().to_vec();
                body.extend_from_slice(payload);
                body.extend_from_slice(end.as_bytes());
                body
            };
            [
                (
                    "/eth/v1/validator/beacon_committee_subscriptions",
                    with(&format!(r#"{subscription},"note":""#), r#""}]"#),
                ),
                (
                    "/eth/v1/validator/beacon_committee_subscriptions",
                    with(&format!(r#"{subscription},"note":{{"deep":[""#), r#""]}}]"#),
                ),
                (
                    "/eth/v1/validator/prepare_beacon_proposer",
                    with(&format!(r#"{preparation},"note":""#), r#""}]"#),
                ),
            ]
        };
        let post = |uri: &str, body: Vec<u8>| {
            Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };

        for (uri, body) in bodies(b"\xff") {
            let response = app.clone().oneshot(post(uri, body)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let answer = response.into_body().collect().await.unwrap().to_bytes();
            assert!(!answer.contains(&0xff), "{uri}");
            let json: serde_json::Value = serde_json::from_slice(&answer).unwrap();
            assert_eq!(json["code"], 400, "{uri}");
            assert_eq!(json["message"], "invalid request body", "{uri}");
        }
        assert!(network.subscriptions.lock().unwrap().is_empty());
        assert_eq!(fee_recipients.prepared(7), None);
        assert!(attached.at(epoch).is_empty());

        for (uri, body) in bodies(b"text") {
            let response = app.clone().oneshot(post(uri, body)).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
        }
        // Slot 34 is offset 2 in its epoch: committee 3 of 4 per slot is the
        // epoch's committee 11, joined once per subscription body.
        assert_eq!(
            *network.subscriptions.lock().unwrap(),
            vec![(11, 34), (11, 34)]
        );
        assert_eq!(
            fee_recipients.prepared(7),
            Some(ExecutionAddress::from_slice(&[0xab; 20]))
        );
        assert_eq!(attached.at(epoch), vec![1, 7]);
    }

    async fn post_raw(uri: &str, body: serde_json::Value) -> (StatusCode, axum::body::Bytes) {
        let (store, _) = beacon_store_at(fulu_state());
        let request = Request::post(uri)
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let network: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(network))
            .layer(Extension(FeeRecipients::default()));
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        (
            status,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }

    /// An aggregator's entry joins its committee's subnet until its slot; a
    /// plain attester's joins nothing.
    #[tokio::test]
    async fn only_aggregators_join_their_committee_subnet() {
        // The wall clock a slot before the subscriptions' slot: one whose slot
        // has passed joins nothing (see the bounded-in-time test below).
        let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 33);
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p));
        let body = serde_json::json!([
            { "validator_index": "1", "committee_index": "3", "committees_at_slot": "4",
              "slot": "34", "is_aggregator": true },
            { "validator_index": "2", "committee_index": "0", "committees_at_slot": "4",
              "slot": "34", "is_aggregator": false },
        ]);
        let request = Request::post("/eth/v1/validator/beacon_committee_subscriptions")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Slot 34 is offset 2 in its epoch: committee 3 of 4 per slot is the
        // epoch's committee 11.
        assert_eq!(*network.subscriptions.lock().unwrap(), vec![(11, 34)]);
    }

    /// Sends the request `request` builds to a store holding a fulu head under
    /// a schedule that puts gloas one epoch past the head's: the head's epoch
    /// is the last fulu one, and the next is the first gloas one. `request`
    /// gets the head's epoch and slot.
    async fn with_gloas_next_epoch(
        request: impl Fn(Epoch, Slot) -> Request<Body>,
    ) -> (StatusCode, serde_json::Value) {
        let state = fulu_state();
        let head_slot = state.slot();
        let head_epoch = compute_epoch_at_slot(head_slot);
        let config = ethlambda_types::beacon::config::Config::mainnet()
            .with_fork_epoch(ForkName::Gloas, head_epoch + 1);
        let (store, _root) = crate::test_utils::beacon_store_with_config(state, config);
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(crate::test_utils::idle_engine()))
            .oneshot(request(head_epoch, head_slot))
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    fn get_request(uri: String) -> Request<Body> {
        Request::get(uri).body(Body::empty()).unwrap()
    }

    fn attestation_data_request(slot: Slot) -> Request<Body> {
        get_request(format!(
            "/eth/v1/validator/attestation_data?slot={slot}&committee_index=0"
        ))
    }

    #[tokio::test]
    async fn a_fulu_head_answers_the_first_gloas_epoch_for_every_duty() {
        let (status, _) = with_gloas_next_epoch(|head_epoch, _| {
            get_request(format!(
                "/eth/v1/validator/duties/proposer/{}",
                head_epoch + 1
            ))
        })
        .await;
        assert_eq!(status, StatusCode::OK);

        let (status, _) = with_gloas_next_epoch(|head_epoch, _| {
            Request::post(format!(
                "/eth/v1/validator/duties/attester/{}",
                head_epoch + 1
            ))
            .header("content-type", "application/json")
            .body(Body::from("[\"0\"]"))
            .unwrap()
        })
        .await;
        assert_eq!(status, StatusCode::OK);

        // The head is a fulu block, which counts as FULL at the boundary.
        let (status, json) = with_gloas_next_epoch(|head_epoch, _| {
            attestation_data_request(compute_start_slot_at_epoch(head_epoch + 1))
        })
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(json["data"]["index"], "1");
    }

    #[tokio::test]
    async fn the_gloas_proposer_duties_match_the_lookahead_of_a_gloas_state() {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.proposer_lookahead = lookahead.clone().try_into().unwrap();
        let epoch = compute_epoch_at_slot(state.slot());
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let (store, _) = crate::test_utils::beacon_store_with_config(state, config);
        let request = get_request(format!("/eth/v1/validator/duties/proposer/{epoch}"));
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .oneshot(request)
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        let proposers: Vec<u64> = json["data"]
            .as_array()
            .unwrap()
            .iter()
            .map(|duty| duty["validator_index"].as_str().unwrap().parse().unwrap())
            .collect();
        assert_eq!(proposers, lookahead[..preset::slots_per_epoch() as usize]);
    }

    /// A store whose head is a gloas state `slots_past_boundary` into its
    /// epoch, under a schedule with gloas from epoch 0, and the payload status
    /// fork choice recorded for that head. The head's own payload is `VALID`,
    /// as a payload fork choice holds FULL is once its envelope verified and
    /// the execution client agreed, so the head is attestable either way.
    fn gloas_head(
        slots_past_boundary: u64,
        recorded: Option<PayloadStatus>,
    ) -> (Store, BeaconState) {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.slot += slots_past_boundary;
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let (mut store, head_root) =
            crate::test_utils::beacon_store_with_config(state.clone(), config);
        store.insert_beacon_block_payload_status(
            head_root,
            state.slot(),
            ethlambda_types::beacon::fork_choice::PayloadStatusEnum::Valid,
        );
        if let Some(status) = recorded {
            store.set_head_payload_status(head_root, status);
        }
        (store, state)
    }

    async fn gloas_index(store: Store, slot: Slot) -> (StatusCode, serde_json::Value) {
        // No `committee_index`: gloas's request omits it.
        let request = get_request(format!("/eth/v1/validator/attestation_data?slot={slot}"));
        let response = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(idle_engine()))
            .oneshot(request)
            .await
            .unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap())
    }

    #[tokio::test]
    async fn a_gloas_vote_in_the_head_blocks_own_slot_has_index_zero() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Full));
        let (status, json) = gloas_index(store, state.slot()).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "0");
    }

    #[tokio::test]
    async fn a_gloas_vote_for_an_earlier_full_head_has_index_one() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Full));
        let (status, json) = gloas_index(store, state.slot() + 1).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "1");
    }

    #[tokio::test]
    async fn a_gloas_vote_for_an_earlier_empty_head_has_index_zero() {
        let (store, state) = gloas_head(1, Some(PayloadStatus::Empty));
        let (status, json) = gloas_index(store, state.slot() + 1).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"]["index"], "0");
    }

    /// The status read is the one recorded for the head the caller captured:
    /// a FULL status recorded since for another head (the head moved between
    /// the capture and the read) is not the captured head's, so its vote does
    /// not claim a payload it was never told of.
    #[test]
    fn a_status_recorded_for_a_later_head_is_not_the_captured_heads() {
        // This bare store has no fork choice for the fallback walk to run on,
        // so where nothing is recorded for the captured root the answer is an
        // error; what matters is that it is never the other head's FULL.
        let (store, state) = gloas_head(1, None);
        let captured = store.head().unwrap();
        let moved_to = H256::repeat_byte(0x77);
        store.set_head_payload_status(moved_to, PayloadStatus::Full);
        let answer = payload_present_index(&store, captured, &state, state.slot() + 1);
        assert!(!matches!(answer, Ok(1)), "{answer:?}");
        store.set_head_payload_status(captured, PayloadStatus::Full);
        assert_eq!(
            payload_present_index(&store, captured, &state, state.slot() + 1).ok(),
            Some(1)
        );
        let answer = payload_present_index(&store, moved_to, &state, state.slot() + 1);
        assert!(
            !matches!(answer, Ok(1)),
            "not the status recorded for another head: {answer:?}"
        );
    }

    #[tokio::test]
    async fn an_epoch_past_the_clocks_next_is_a_400() {
        // Adapted from a head-relative bound: the clock now decides, and the
        // request is two past it.
        let (store, _state, head_epoch) = boundary_store();
        for version in ["v1", "v2"] {
            let request = get_request(format!(
                "/eth/{version}/validator/duties/proposer/{}",
                head_epoch + 3
            ));
            let response = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{version}");
        }
    }

    #[tokio::test]
    async fn an_epoch_before_the_head_is_a_400() {
        let state = fulu_state();
        let before = compute_epoch_at_slot(state.slot()) - 1;
        for version in ["v1", "v2"] {
            let uri = format!("/eth/{version}/validator/duties/proposer/{before}");
            let (status, _) = get(state.clone(), &uri).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{version}");
        }
    }

    // --- distributed-validator selections ---------------------------------

    /// Both selection endpoints are a 501 in the Beacon API's shape, answered
    /// without reading the body: a body that never ends still gets its answer.
    #[tokio::test]
    async fn the_selection_endpoints_are_a_501_without_reading_the_body() {
        let (store, _) = beacon_store_at(fulu_state());
        for path in [
            "/eth/v1/validator/beacon_committee_selections",
            "/eth/v1/validator/sync_committee_selections",
        ] {
            let endless = Body::from_stream(futures_util::stream::pending::<
                Result<axum::body::Bytes, std::io::Error>,
            >());
            let request = Request::post(path)
                .header("content-type", "application/json")
                .body(endless)
                .unwrap();
            let response = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                routes()
                    .with_state(store.clone())
                    .layer(Extension(RpcAdmission::default()))
                    .oneshot(request),
            )
            .await
            .expect("answered without reading the body")
            .unwrap();
            assert_eq!(response.status(), StatusCode::NOT_IMPLEMENTED, "{path}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 501, "{path}");
            assert!(json["message"].is_string(), "{path}");
        }
    }

    // --- what the two per-epoch calls record ---------------------------------

    /// Preparations for indices past the head's registry, `u64::MAX` among
    /// them, are skipped without an error (`prepare_beacon_proposer` accepts
    /// unknown validators, which may become active later) and stored nowhere,
    /// so neither record grows with indices a caller made up. The known one
    /// beside them is recorded as before.
    #[tokio::test]
    async fn unknown_validator_indices_are_accepted_and_stored_nowhere() {
        let (store, _) = beacon_store_at(fulu_state());
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
        let fee_recipients = FeeRecipients::default();
        let attached = AttachedValidators::default();
        let p2p: RpcToP2PRef = Arc::new(crate::test_utils::RecordingNetwork::default());
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p))
            .layer(Extension(fee_recipients.clone()))
            .layer(Extension(attached.clone()));
        let address = format!("0x{}", "ab".repeat(20));
        let past_registry = COUNT.to_string();
        let max = u64::MAX.to_string();
        let preparations = serde_json::json!([
            { "validator_index": max, "fee_recipient": address },
            { "validator_index": "7", "fee_recipient": address },
            { "validator_index": past_registry, "fee_recipient": address },
        ]);
        let request = Request::post("/eth/v1/validator/prepare_beacon_proposer")
            .header("content-type", "application/json")
            .body(Body::from(preparations.to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let paid = ExecutionAddress::from_slice(&[0xab; 20]);
        assert_eq!(fee_recipients.prepared(7), Some(paid));
        assert_eq!(fee_recipients.prepared(COUNT as u64), None);
        assert_eq!(fee_recipients.prepared(u64::MAX), None);
        assert_eq!(attached.at(epoch), vec![7]);
    }

    /// A subscription naming a validator the head state's registry does not
    /// hold (the first index past it, or `u64::MAX`) refuses the whole
    /// request with a `400` before anything is recorded or joined: the
    /// unknown aggregator's entry joins no subnet, and the known aggregator's
    /// and attester's entries beside it are neither recorded nor joined
    /// either. The same request without it is recorded and joined.
    #[tokio::test]
    async fn an_unknown_subscription_index_refuses_the_whole_request() {
        let entry = |validator: &str, committee: &str, is_aggregator: bool| {
            serde_json::json!({ "validator_index": validator, "committee_index": committee,
                "committees_at_slot": "4", "slot": "34", "is_aggregator": is_aggregator })
        };
        let known = [entry("1", "3", true), entry("2", "0", false)];
        let past_registry = COUNT.to_string();
        let max = u64::MAX.to_string();
        let post = |entries: Vec<serde_json::Value>| {
            Request::post("/eth/v1/validator/beacon_committee_subscriptions")
                .header("content-type", "application/json")
                .body(Body::from(serde_json::Value::Array(entries).to_string()))
                .unwrap()
        };
        let app_at_clock = || {
            // The wall clock a slot before the entries' slot, so each
            // aggregator's entry joins its subnet once it is read.
            let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 33);
            let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
            let network = Arc::new(crate::test_utils::RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let attached = AttachedValidators::default();
            let app = routes()
                .with_state(store)
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(p2p))
                .layer(Extension(attached.clone()));
            (app, network, attached, epoch)
        };

        for unknown in [past_registry.as_str(), max.as_str()] {
            let (app, network, attached, epoch) = app_at_clock();
            let mut entries = known.to_vec();
            entries.push(entry(unknown, "2", true));
            let response = app.oneshot(post(entries)).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{unknown}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{unknown}: {json}");
            assert!(
                json["message"]
                    .as_str()
                    .unwrap()
                    .starts_with("subscription 2 "),
                "{unknown}: {json}"
            );
            assert!(
                network.subscriptions.lock().unwrap().is_empty(),
                "{unknown}"
            );
            assert!(attached.at(epoch).is_empty(), "{unknown}");
        }

        let (app, network, attached, epoch) = app_at_clock();
        let response = app.oneshot(post(known.to_vec())).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        // Slot 34 is offset 2 in its epoch: committee 3 of 4 per slot is the
        // epoch's committee 11.
        assert_eq!(*network.subscriptions.lock().unwrap(), vec![(11, 34)]);
        assert_eq!(attached.at(epoch), vec![1, 2]);
    }

    /// Every member of an entry is named once, whether the entry defines it
    /// or not, and a fee recipient is `0x` and exactly 40 hex digits: a
    /// member named twice, or a fee recipient without its prefix, padded, cut
    /// short or too long, is a `400` in the Beacon API's error shape, and
    /// nothing is recorded, prepared or joined. The same entries written
    /// strictly take effect.
    #[tokio::test]
    async fn a_repeated_member_or_a_loose_fee_recipient_changes_nothing() {
        const SUBSCRIPTIONS: &str = "/eth/v1/validator/beacon_committee_subscriptions";
        const PREPARATIONS: &str = "/eth/v1/validator/prepare_beacon_proposer";
        // The wall clock a slot before the subscription's slot, so the
        // aggregator's entry joins its subnet once it is read.
        let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 33);
        let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let fee_recipients = FeeRecipients::default();
        let attached = AttachedValidators::default();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p))
            .layer(Extension(fee_recipients.clone()))
            .layer(Extension(attached.clone()));
        let digits = "ab".repeat(20);
        let address = format!("0x{digits}");
        let subscription = r#"{"validator_index":"1","committee_index":"3","committees_at_slot":"4","slot":"34","is_aggregator":true"#;
        let preparation = |fee_recipient: &str| {
            format!(r#"{{"validator_index":"7","fee_recipient":"{fee_recipient}""#)
        };
        let refused = [
            (
                SUBSCRIPTIONS,
                format!(r#"[{subscription},"note":1,"note":2}}]"#),
            ),
            (
                SUBSCRIPTIONS,
                format!(r#"[{subscription},"note":{{}},"other":0,"note":{{}}}}]"#),
            ),
            (
                PREPARATIONS,
                format!(r#"[{},"note":"a","note":"a"}}]"#, preparation(&address)),
            ),
            (PREPARATIONS, format!("[{}}}]", preparation(&digits))),
            (
                PREPARATIONS,
                format!("[{}}}]", preparation(&format!("0X{digits}"))),
            ),
            (
                PREPARATIONS,
                format!("[{}}}]", preparation(&format!(" {address}"))),
            ),
            (
                PREPARATIONS,
                format!("[{}}}]", preparation(&format!("{address} "))),
            ),
            (PREPARATIONS, format!("[{}}}]", preparation(&address[..40]))),
            (
                PREPARATIONS,
                format!("[{}}}]", preparation(&format!("{address}ab"))),
            ),
            (PREPARATIONS, format!("[{}}}]", preparation("0x"))),
        ];
        for (uri, body) in refused {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri} {body}");
            let answer = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&answer).unwrap();
            assert_eq!(json["code"], 400, "{uri} {body}");
            assert_eq!(json["message"], "invalid request body", "{uri} {body}");
        }
        assert!(network.subscriptions.lock().unwrap().is_empty());
        assert_eq!(fee_recipients.prepared(7), None);
        assert!(attached.at(epoch).is_empty());

        for (uri, body) in [
            (
                SUBSCRIPTIONS,
                format!(r#"[{subscription},"note":1,"other":2}}]"#),
            ),
            (
                PREPARATIONS,
                format!("[{}}}]", preparation(&format!("0x{}", "AB".repeat(20)))),
            ),
        ] {
            let request = Request::post(uri)
                .header("content-type", "application/json")
                .body(Body::from(body.clone()))
                .unwrap();
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri} {body}");
        }
        // Slot 34 is offset 2 in its epoch: committee 3 of 4 per slot is the
        // epoch's committee 11.
        assert_eq!(*network.subscriptions.lock().unwrap(), vec![(11, 34)]);
        assert_eq!(
            fee_recipients.prepared(7),
            Some(ExecutionAddress::from_slice(&[0xab; 20]))
        );
        assert_eq!(attached.at(epoch), vec![1, 7]);
    }

    /// A subscription naming a committee that cannot exist at its slot (none
    /// at all, more than `MAX_COMMITTEES_PER_SLOT`, or an index past the
    /// count) refuses the whole request, and nothing is recorded or joined,
    /// the well-formed entry beside it included.
    #[tokio::test]
    async fn an_impossible_committee_refuses_the_whole_request() {
        let max_committees = preset::max_committees_per_slot() as u64;
        let too_many = (max_committees + 1).to_string();
        let max = u64::MAX.to_string();
        for (committee_index, committees_at_slot) in [
            ("0", "0"),
            ("0", too_many.as_str()),
            ("4", "4"),
            (max.as_str(), "1"),
            ("0", max.as_str()),
        ] {
            let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 33);
            let epoch = compute_epoch_at_slot(crate::beacon::node::wall_slot(&store));
            let network = Arc::new(crate::test_utils::RecordingNetwork::default());
            let p2p: RpcToP2PRef = network.clone();
            let attached = AttachedValidators::default();
            let app = routes()
                .with_state(store)
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(p2p))
                .layer(Extension(attached.clone()));
            let body = serde_json::json!([
                { "validator_index": "1", "committee_index": "0", "committees_at_slot": "1",
                  "slot": "40", "is_aggregator": true },
                { "validator_index": "2", "committee_index": committee_index,
                  "committees_at_slot": committees_at_slot, "slot": "40", "is_aggregator": true },
            ]);
            let request = Request::post("/eth/v1/validator/beacon_committee_subscriptions")
                .header("content-type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap();
            let response = app.oneshot(request).await.unwrap();
            let case = format!("{committee_index} of {committees_at_slot}");
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{case}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{case}");
            assert!(network.subscriptions.lock().unwrap().is_empty(), "{case}");
            assert!(attached.at(epoch).is_empty(), "{case}");
        }
    }

    /// How long an aggregator's subscription keeps the node on its subnet is
    /// bounded (issue #814): a slot past the latest epoch duties are served
    /// for ends at that epoch's last slot, `u64::MAX` included, while the
    /// subnet is still the one the entry's own slot names; a slot that has
    /// passed joins nothing.
    #[tokio::test]
    async fn an_aggregators_subscription_is_bounded_in_time() {
        // Head at the first slot of epoch 1, the wall clock at slot 40 (also
        // epoch 1): duties are served up to epoch 2, whose last slot is 95.
        let (store, _) = crate::test_utils::beacon_store_at_clock(fulu_state(), 40);
        let last_slot = compute_start_slot_at_epoch(3) - 1;
        let config = store.config();
        let network = Arc::new(crate::test_utils::RecordingNetwork::default());
        let p2p: RpcToP2PRef = network.clone();
        let app = routes()
            .with_state(store)
            .layer(Extension(RpcAdmission::default()))
            .layer(Extension(p2p));
        let entry = |committee: u64, slot: u64| {
            serde_json::json!({ "validator_index": "1", "committee_index": committee.to_string(),
                "committees_at_slot": "4", "slot": slot.to_string(), "is_aggregator": true })
        };
        let far = 1_000_000;
        let body = serde_json::json!([
            entry(3, u64::MAX),
            entry(2, far),
            entry(1, 10),
            entry(0, 60),
        ]);
        let request = Request::post("/eth/v1/validator/beacon_committee_subscriptions")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let response = app.oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let subnet =
            |committee: u64, slot: u64| compute_subnet_for_attestation(4, slot, committee, &config);
        assert_eq!(
            *network.subscriptions.lock().unwrap(),
            vec![
                (subnet(3, u64::MAX), last_slot),
                (subnet(2, far), last_slot),
                (subnet(0, 60), 60),
            ]
        );
    }

    #[test]
    fn the_last_slot_of_an_epoch_saturates() {
        let slots = preset::slots_per_epoch();
        assert_eq!(last_slot_of_epoch(0), slots - 1);
        assert_eq!(last_slot_of_epoch(2), 3 * slots - 1);
        assert_eq!(last_slot_of_epoch(u64::MAX), u64::MAX - 1);
    }

    // --- gloas execution_optimistic ------------------------------------------

    /// A gloas head built on a payload with no verdict is reported optimistic
    /// by every duties answer, though it never joined the optimistic set:
    /// the flag follows the Beacon API's rule for the head block, as every
    /// other endpoint's does, not the set alone.
    #[tokio::test]
    async fn gloas_duties_report_a_head_on_an_unverified_payload_as_optimistic() {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.proposer_lookahead = lookahead.try_into().unwrap();
        let epoch = compute_epoch_at_slot(state.slot());
        let (store, _root) = crate::test_utils::optimistic_gloas_head(state);

        let requests = [
            get_request(format!("/eth/v1/validator/duties/proposer/{epoch}")),
            get_request(format!("/eth/v2/validator/duties/proposer/{epoch}")),
            Request::post(format!("/eth/v1/validator/duties/attester/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"["0"]"#))
                .unwrap(),
        ];
        for request in requests {
            let uri = request.uri().to_string();
            let response = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::OK, "{uri}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["execution_optimistic"], true, "{uri}");
        }
    }

    // --- the gloas head node ---------------------------------------------------

    /// A gloas head `h` at a gloas state's slot, on a parent `p` one slot
    /// before it whose FULL payload `h` builds on, over a gloas anchor: `p`'s
    /// and `h`'s payloads have the verdicts given, and fork choice recorded
    /// `recorded` for the head. The state carries its proposer lookahead, so
    /// every duty can be read off it; gloas runs from epoch 0 on mainnet's
    /// clock, so every slot of the state's epoch has started. Returns the
    /// store, `h`'s post-state and its root.
    ///
    /// ```text
    /// anchor - p - h
    /// ```
    fn gloas_head_on_parent(
        parent_verdict: PayloadStatusEnum,
        head_verdict: PayloadStatusEnum,
        recorded: PayloadStatus,
    ) -> (Store, BeaconState, H256) {
        let mut state = with_signing_validators_at(ForkName::Gloas, COUNT);
        let lookahead = initialize_proposer_lookahead(&state).unwrap();
        let BeaconState::Gloas(gloas) = &mut state else {
            unreachable!("built as gloas")
        };
        gloas.slot += 2;
        gloas.proposer_lookahead = lookahead.try_into().unwrap();
        let slot = state.slot();
        let config = Config::mainnet().with_fork_epoch(ForkName::Gloas, 0);
        let hash = |n: u8| H256::repeat_byte(n);
        let block = crate::test_utils::gloas_beacon_block;

        let anchor = block(slot - 2, H256::ZERO, hash(0), hash(1));
        let anchor_root = anchor.message_hash_tree_root();
        let mut store = Store::init_beacon(
            Arc::new(ethlambda_storage::backend::InMemoryBackend::default()),
            1_606_824_023,
            config,
            anchor_root,
            ethlambda_types::checkpoint::Checkpoint {
                root: anchor_root,
                slot: slot - 2,
            },
            slot - 2,
        );
        store
            .insert_signed_block(anchor_root, anchor)
            .expect("insert anchor");
        let parent = block(slot - 1, anchor_root, hash(1), hash(2));
        let parent_root = parent.message_hash_tree_root();
        store
            .insert_signed_block(parent_root, parent)
            .expect("insert parent");
        let head = block(slot, parent_root, hash(2), hash(3));
        let head_root = head.message_hash_tree_root();
        store
            .insert_signed_block(head_root, head)
            .expect("insert head");
        store
            .insert_state(head_root, state.clone())
            .expect("insert head state");
        store.insert_beacon_block_payload_status(parent_root, slot - 1, parent_verdict);
        store.insert_beacon_block_payload_status(head_root, slot, head_verdict);
        store
            .update_checkpoints(ethlambda_storage::ForkCheckpoints::head_only(head_root))
            .expect("set head");
        store.set_head_payload_status(head_root, recorded);
        (store, state, head_root)
    }

    /// Attestation data is refused while the head node fork choice picked is
    /// optimistic (gloas `optimistic-sync.md`): a FULL head reads its own
    /// payload alone, an EMPTY one the payload its block builds on. So a FULL
    /// head whose own payload is `SYNCING` is a `503` though its parent's is
    /// `VALID`, in its own slot too, and one whose own payload is `VALID` is
    /// answered, with the payload vote, though the verdict on its parent's
    /// lags.
    #[tokio::test]
    async fn attestation_data_reads_the_gloas_head_node() {
        use PayloadStatusEnum::{Syncing, Valid};
        let unavailable = StatusCode::SERVICE_UNAVAILABLE;
        let cases = [
            (Valid, Syncing, PayloadStatus::Full, None),
            (Syncing, Valid, PayloadStatus::Full, Some("1")),
            (Valid, Syncing, PayloadStatus::Empty, Some("0")),
            (Syncing, Valid, PayloadStatus::Empty, None),
        ];
        for (parent, head, recorded, index) in cases {
            let case = format!("parent {parent:?}, head {head:?}, {recorded:?}");
            let (store, state, head_root) = gloas_head_on_parent(parent, head, recorded);
            let (status, json) = gloas_index(store.clone(), state.slot() + 1).await;
            let (own_slot, own_json) = gloas_index(store, state.slot()).await;
            match index {
                None => {
                    assert_eq!(status, unavailable, "{case}: {json}");
                    assert_eq!(json["code"], 503, "{case}");
                    assert_eq!(own_slot, unavailable, "{case}: {own_json}");
                }
                Some(index) => {
                    assert_eq!(status, StatusCode::OK, "{case}: {json}");
                    assert_eq!(json["data"]["index"], index, "{case}");
                    assert_eq!(
                        json["data"]["beacon_block_root"],
                        serde_json::json!(head_root),
                        "{case}"
                    );
                    assert_eq!(own_slot, StatusCode::OK, "{case}: {own_json}");
                    assert_eq!(own_json["data"]["index"], "0", "{case}");
                }
            }
        }
    }

    /// The computation refuses a vote for a gloas head payload that is not
    /// `VALID` on its own, whatever the check before it read: that check
    /// reads the status fork choice recorded, which can be recorded after it
    /// ran, and with none recorded the computation's walk may still name the
    /// head FULL.
    #[test]
    fn a_vote_for_a_head_payload_that_is_not_valid_is_refused_by_the_computation() {
        let (store, state, head_root) = gloas_head_on_parent(
            PayloadStatusEnum::Valid,
            PayloadStatusEnum::Syncing,
            PayloadStatus::Full,
        );
        assert_eq!(
            attestation_data_for_head(&store, head_root, state.slot() + 1)
                .map_err(AttestationFlightError::from)
                .err(),
            Some(AttestationFlightError::Unavailable(
                "the head's execution payload has not been validated yet"
            ))
        );
        // Shared through the flight, the refusal stays a `503`.
        assert!(matches!(
            ApiError::from(AttestationFlightError::Unavailable("x")),
            ApiError::ServiceUnavailable("x")
        ));
        // A vote for the block alone does not read the payload.
        assert_eq!(
            attestation_data_for_head(&store, head_root, state.slot())
                .map(|data| data.index)
                .ok(),
            Some(0)
        );
    }

    /// Every duties answer flags the head node fork choice picked: a FULL
    /// gloas head reads its own payload alone, whichever verdict its parent's
    /// has.
    #[tokio::test]
    async fn every_duties_answer_flags_the_gloas_head_node() {
        use PayloadStatusEnum::{Syncing, Valid};
        for (parent, head, optimistic) in [(Valid, Syncing, true), (Syncing, Valid, false)] {
            let (store, state, _) = gloas_head_on_parent(parent, head, PayloadStatus::Full);
            let epoch = compute_epoch_at_slot(state.slot());
            let post = |uri: String| {
                Request::post(uri)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"["0"]"#))
                    .unwrap()
            };
            let requests = [
                post(format!("/eth/v1/validator/duties/sync/{epoch}")),
                get_request(format!("/eth/v1/validator/duties/proposer/{epoch}")),
                get_request(format!("/eth/v2/validator/duties/proposer/{epoch}")),
                post(format!("/eth/v1/validator/duties/attester/{epoch}")),
                post(format!("/eth/v1/validator/duties/ptc/{epoch}")),
            ];
            for request in requests {
                let uri = request.uri().to_string();
                let response = routes()
                    .merge(crate::beacon::ptc::routes())
                    .with_state(store.clone())
                    .layer(Extension(RpcAdmission::default()))
                    .layer(Extension(SyncStatusController::default()))
                    .oneshot(request)
                    .await
                    .unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                assert_eq!(status, StatusCode::OK, "{uri}: {json}");
                assert_eq!(
                    json["execution_optimistic"], optimistic,
                    "{uri}, parent {parent:?}, head {head:?}"
                );
            }
        }
    }

    /// The duty and data routes the Beacon API lists `503` for while the node
    /// is syncing refuse then, and answer once it is synced.
    #[tokio::test]
    async fn the_validator_duty_routes_are_a_503_while_syncing() {
        let (store, state, _) = gloas_head_on_parent(
            PayloadStatusEnum::Valid,
            PayloadStatusEnum::Valid,
            PayloadStatus::Full,
        );
        let epoch = compute_epoch_at_slot(state.slot());
        let slot = state.slot() + 1;
        let request = |method: &str, uri: String| {
            let body = if method == "POST" { r#"["0"]"# } else { "" };
            Request::builder()
                .method(method)
                .uri(uri)
                .header("content-type", "application/json")
                .body(Body::from(body))
                .unwrap()
        };
        let routes_and_requests = || {
            [
                request(
                    "GET",
                    format!("/eth/v1/validator/attestation_data?slot={slot}"),
                ),
                request("GET", format!("/eth/v1/validator/duties/proposer/{epoch}")),
                request("POST", format!("/eth/v1/validator/duties/attester/{epoch}")),
                request("POST", format!("/eth/v1/validator/duties/ptc/{epoch}")),
            ]
        };
        for (sync, expected) in [
            (SyncStatus::Syncing, StatusCode::SERVICE_UNAVAILABLE),
            (SyncStatus::Synced, StatusCode::OK),
        ] {
            for request in routes_and_requests() {
                let uri = request.uri().to_string();
                let response = routes()
                    .merge(crate::beacon::ptc::routes())
                    .with_state(store.clone())
                    .layer(Extension(RpcAdmission::default()))
                    .layer(Extension(idle_engine()))
                    .layer(Extension(SyncStatusController::new(sync)))
                    .oneshot(request)
                    .await
                    .unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                assert_eq!(
                    status,
                    expected,
                    "{uri} while {sync:?}: {}",
                    String::from_utf8_lossy(&body)
                );
            }
        }
    }

    /// The Beacon API types these bodies as an array of at least one validator
    /// index, and the payload committee's as one of distinct indices: a body
    /// that breaks that is a `400`, never a `200` about nobody or about fewer
    /// validators than it named, and so is an index the registry does not
    /// hold. One that keeps to it is answered even when no validator in it has
    /// a duty, and a syncing node is a `503` whatever the body holds.
    #[tokio::test]
    async fn the_index_list_routes_hold_their_bodies_to_the_schema() {
        const ATTESTER: &str = "duties/attester";
        const SYNC: &str = "duties/sync";
        const LIVENESS: &str = "liveness";
        const PTC: &str = "duties/ptc";
        let (mut store, state, _) = gloas_head_on_parent(
            PayloadStatusEnum::Valid,
            PayloadStatusEnum::Valid,
            PayloadStatus::Full,
        );
        // Liveness is bounded by the store's clock, not the head.
        let config = store.config();
        store
            .set_time_ms(config.genesis_time_ms() + state.slot() * config.slot_duration_ms)
            .unwrap();
        let epoch = compute_epoch_at_slot(state.slot());
        let send = |route: &str, body: &str, sync: SyncStatus| {
            let request = Request::post(format!("/eth/v1/validator/{route}/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(body.to_owned()))
                .unwrap();
            let app = routes()
                .merge(crate::beacon::ptc::routes())
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::new(sync)));
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
                (status, json)
            }
        };

        const EMPTY: &str = "no validator indices";
        const REPEATED: &str = "repeated validator index";
        const MALFORMED: &str = "invalid validator index";
        const UNKNOWN: &str = "unknown validator index";
        let refused = [
            (ATTESTER, "[]", EMPTY),
            (SYNC, "[]", EMPTY),
            (LIVENESS, "[]", EMPTY),
            (PTC, "[]", EMPTY),
            (PTC, r#"["0","0"]"#, REPEATED),
            (PTC, r#"["1","0","1"]"#, REPEATED),
            (ATTESTER, r#"["x"]"#, MALFORMED),
            (SYNC, r#"["0","-1"]"#, MALFORMED),
            (LIVENESS, r#"["18446744073709551616"]"#, MALFORMED),
            (PTC, r#"["0",""]"#, MALFORMED),
            (ATTESTER, r#"["+0"]"#, MALFORMED),
            (PTC, r#"["+1"]"#, MALFORMED),
            (ATTESTER, r#"["999999"]"#, UNKNOWN),
            (SYNC, r#"["0","999999"]"#, UNKNOWN),
            (LIVENESS, r#"["999999"]"#, UNKNOWN),
            (PTC, r#"["999999"]"#, UNKNOWN),
        ];
        // Every row is judged before the test fails, so a failure names each
        // route that takes a body it must not.
        let mut taken = Vec::new();
        for (route, body, reason) in refused {
            let (status, json) = send(route, body, SyncStatus::Synced).await;
            let message = json["message"].as_str().unwrap_or_default();
            if status != StatusCode::BAD_REQUEST || !message.contains(reason) {
                taken.push(format!("{route} {body}: {status} {json}"));
            }
        }
        assert!(taken.is_empty(), "{taken:#?}");

        for route in [ATTESTER, SYNC, LIVENESS, PTC] {
            for body in [r#"["0"]"#, r#"["0","1"]"#] {
                let (status, json) = send(route, body, SyncStatus::Synced).await;
                assert_eq!(status, StatusCode::OK, "{route} {body}: {json}");
                assert!(json["data"].is_array(), "{route} {body}: {json}");
            }
            for body in ["[]", r#"["0"]"#, r#"["0","0"]"#] {
                let (status, json) = send(route, body, SyncStatus::Syncing).await;
                assert_eq!(
                    status,
                    StatusCode::SERVICE_UNAVAILABLE,
                    "{route} {body}: {json}"
                );
            }
        }

        // No duty is an empty answer, not a refusal: a validator of the
        // registry outside the sync committee has none there.
        let (status, json) = send(SYNC, r#"["0"]"#, SyncStatus::Synced).await;
        assert_eq!(status, StatusCode::OK, "{json}");
        assert_eq!(json["data"], serde_json::json!([]));
    }

    // --- the largest values --------------------------------------------------

    /// `u64::MAX` as an epoch or a slot is out of range wherever one is taken:
    /// a 400, never arithmetic that wraps back into range.
    #[tokio::test]
    async fn the_largest_epoch_or_slot_is_a_400_everywhere() {
        let max = u64::MAX;
        let (store, _) = beacon_store_at(fulu_state());
        let requests = [
            get_request(format!("/eth/v1/validator/duties/proposer/{max}")),
            get_request(format!("/eth/v2/validator/duties/proposer/{max}")),
            Request::post(format!("/eth/v1/validator/duties/attester/{max}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"["0"]"#))
                .unwrap(),
            Request::post(format!("/eth/v1/validator/duties/sync/{max}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"["0"]"#))
                .unwrap(),
            Request::post(format!("/eth/v1/validator/liveness/{max}"))
                .header("content-type", "application/json")
                .body(Body::from(r#"["0"]"#))
                .unwrap(),
            get_request(format!("/eth/v1/validator/attestation_data?slot={max}")),
        ];
        for request in requests {
            let uri = request.uri().to_string();
            let response = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(idle_engine()))
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{uri}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{uri}");
        }
    }

    /// A query `attestation_data` cannot read is a 400 in the Beacon API's
    /// `{code, message}` shape, not axum's plain-text rejection.
    #[tokio::test]
    async fn a_malformed_attestation_data_query_is_a_400_in_the_beacon_shape() {
        let (store, _) = beacon_store_at(fulu_state_at(0));
        for query in ["", "?slot=x", "?slot=-1", "?slot=1&committee_index=x"] {
            let request = get_request(format!("/eth/v1/validator/attestation_data{query}"));
            let response = routes()
                .with_state(store.clone())
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(idle_engine()))
                .oneshot(request)
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{query}");
            let body = response.into_body().collect().await.unwrap().to_bytes();
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(json["code"], 400, "{query}");
        }
    }

    // --- duties/sync -----------------------------------------------------

    mod sync_duties {
        use super::*;
        use ethlambda_types::beacon::containers::altair::SyncCommittee;

        /// A committee whose seat `i` belongs to validator `first + i % 8`, so
        /// each of those eight holds `SYNC_COMMITTEE_SIZE / 8` seats and every
        /// other validator holds none.
        fn committee_of(state: &BeaconState, first: u64) -> SyncCommittee {
            let pubkeys: Vec<BlsPubkey> = (0..preset::sync_committee_size() as u64)
                .map(|seat| state.validator(first + seat % 8).unwrap().pubkey)
                .collect();
            SyncCommittee {
                aggregate_pubkey: pubkeys[0],
                pubkeys: pubkeys.try_into().unwrap(),
            }
        }

        /// A fulu state whose current committee is validators 0-7 and whose
        /// next committee is validators 8-15, so an answer drawn from the
        /// wrong one shows up.
        fn state_with_committees() -> BeaconState {
            let mut state = fulu_state();
            let current = committee_of(&state, 0);
            let next = committee_of(&state, 8);
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.current_sync_committee = current;
            fulu.next_sync_committee = next;
            state
        }

        async fn post_sync(
            state: BeaconState,
            epoch: u64,
            indices: &[&str],
            sync_status: SyncStatusController,
        ) -> (StatusCode, serde_json::Value) {
            let (store, _root) = beacon_store_at(state);
            let request = Request::post(format!("/eth/v1/validator/duties/sync/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes()
                .with_state(store)
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(sync_status));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// The seats `validator` holds in [`committee_of`]`(_, first)`.
        fn seats(validator: u64, first: u64) -> Vec<String> {
            (0..preset::sync_committee_size() as u64)
                .filter(|seat| first + seat % 8 == validator)
                .map(|seat| seat.to_string())
                .collect()
        }

        #[tokio::test]
        async fn the_current_period_reads_the_current_committee() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let (status, json) =
                post_sync(state.clone(), epoch, &["3", "9", "20"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);

            // Validator 3 sits in the current committee; 9 only in the next;
            // 20 in neither, so only 3 is listed.
            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), 1);
            assert_eq!(duties[0]["validator_index"], "3");
            let pubkey = state.validator(3).unwrap().pubkey;
            assert_eq!(duties[0]["pubkey"], format!("0x{}", hex::encode(pubkey.0)));
            assert_eq!(
                duties[0]["validator_sync_committee_indices"],
                serde_json::json!(seats(3, 0))
            );
            assert!(json["execution_optimistic"].is_boolean());
        }

        #[tokio::test]
        async fn the_next_period_reads_the_next_committee() {
            let state = state_with_committees();
            let next_period_epoch = preset::epochs_per_sync_committee_period()
                * (compute_sync_committee_period(compute_epoch_at_slot(state.slot())) + 1);
            let (status, json) =
                post_sync(state, next_period_epoch, &["3", "9"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);

            let duties = json["data"].as_array().unwrap();
            assert_eq!(duties.len(), 1);
            assert_eq!(duties[0]["validator_index"], "9");
            assert_eq!(
                duties[0]["validator_sync_committee_indices"],
                serde_json::json!(seats(9, 8))
            );
        }

        /// `post_sync` on a store whose wall clock is at `clock_slot`.
        async fn post_sync_at_clock(
            state: BeaconState,
            clock_slot: u64,
            epoch: u64,
            indices: &[&str],
        ) -> (StatusCode, serde_json::Value) {
            let (store, _root) = crate::test_utils::beacon_store_at_clock(state, clock_slot);
            let request = Request::post(format!("/eth/v1/validator/duties/sync/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes()
                .with_state(store)
                .layer(Extension(RpcAdmission::default()))
                .layer(Extension(SyncStatusController::default()));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// Adapted from a head-relative bound: the wall clock now decides how
        /// far a request may reach, so the clock is pinned to the head's
        /// period, where the period after next is past it.
        #[tokio::test]
        async fn the_period_after_next_is_a_400() {
            let state = state_with_committees();
            let period = compute_sync_committee_period(compute_epoch_at_slot(state.slot()));
            let epoch = preset::epochs_per_sync_committee_period() * (period + 2);
            let clock_slot = state.slot();
            let (status, _) = post_sync_at_clock(state, clock_slot, epoch, &["3"]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        /// The head in the last epoch of period 0, the wall clock at the first
        /// slot of period 1: a validator client asks for period 2, which only
        /// a state advanced across the boundary knows.
        fn lagging_head() -> (BeaconState, u64) {
            let mut state = state_with_committees();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot =
                (preset::epochs_per_sync_committee_period() - 1) * preset::slots_per_epoch();
            let boundary_slot =
                compute_start_slot_at_epoch(preset::epochs_per_sync_committee_period());
            (state, boundary_slot)
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_serves_the_period_after_from_an_advanced_state() {
            let (state, boundary_slot) = lagging_head();
            let mut advanced = state.clone();
            ethlambda_state_transition::beacon::stf::process_slots(
                &mut advanced,
                boundary_slot,
                &ethlambda_types::beacon::config::Config::mainnet(),
            )
            .unwrap();
            let (_, expected) = advanced.sync_committees().unwrap();
            let (_, head_next) = state.sync_committees().unwrap();
            assert_ne!(
                expected.pubkeys, head_next.pubkeys,
                "the boundary must rotate the committee, or the test proves nothing"
            );

            let period_after = preset::epochs_per_sync_committee_period() * 2;
            let indices: Vec<String> = (0..COUNT as u64).map(|i| i.to_string()).collect();
            let refs: Vec<&str> = indices.iter().map(String::as_str).collect();
            let (status, json) =
                post_sync_at_clock(state.clone(), boundary_slot, period_after, &refs).await;
            assert_eq!(status, StatusCode::OK);

            let mut want = Vec::new();
            for index in 0..COUNT as u64 {
                let pubkey = advanced.validator(index).unwrap().pubkey;
                let held: Vec<String> = expected
                    .pubkeys
                    .iter()
                    .enumerate()
                    .filter(|(_, key)| **key == pubkey)
                    .map(|(seat, _)| seat.to_string())
                    .collect();
                if !held.is_empty() {
                    want.push((index.to_string(), held));
                }
            }
            assert!(!want.is_empty());
            let got: Vec<(String, Vec<String>)> = json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|duty| {
                    let seats = duty["validator_sync_committee_indices"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|seat| seat.as_str().unwrap().to_string())
                        .collect();
                    (duty["validator_index"].as_str().unwrap().to_string(), seats)
                })
                .collect();
            assert_eq!(got, want);
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_still_refuses_two_periods_past_the_clock() {
            let (state, boundary_slot) = lagging_head();
            let epoch = preset::epochs_per_sync_committee_period() * 3;
            let (status, _) = post_sync_at_clock(state, boundary_slot, epoch, &["3"]).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_head_lagging_a_period_boundary_serves_the_clocks_own_period_from_the_head() {
            let (state, boundary_slot) = lagging_head();
            let epoch = preset::epochs_per_sync_committee_period();
            let (status, json) = post_sync_at_clock(state, boundary_slot, epoch, &["9"]).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(json["data"][0]["validator_index"], "9");
        }

        /// An earlier period would need a historical state, which a validator
        /// client never asks for; refused rather than answered wrongly.
        #[tokio::test]
        async fn an_earlier_period_is_a_400() {
            let mut state = state_with_committees();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot = preset::epochs_per_sync_committee_period() * preset::slots_per_epoch();
            let (status, _) = post_sync(state, 0, &["3"], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn an_unknown_validator_is_a_400() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let unknown = (COUNT as u64).to_string();
            let (status, _) = post_sync(state, epoch, &[&unknown], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_syncing_node_answers_503() {
            let state = state_with_committees();
            let epoch = compute_epoch_at_slot(state.slot());
            let syncing = SyncStatusController::new(SyncStatus::Syncing);
            let (status, _) = post_sync(state, epoch, &["3"], syncing).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }
    }

    // --- duty admission --------------------------------------------------

    /// Every duty route runs under the duty gate and nothing else: with
    /// `duty_jobs` full each is a `503`, and with `jobs` full instead (what
    /// registry reads saturate) each still answers, with exactly the
    /// top-level fields its endpoint defines.
    #[tokio::test]
    async fn duties_are_admitted_through_their_own_gate() {
        use crate::beacon::admission::Gate;
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot());
        let (store, _root) = beacon_store_at(state);
        let routes_and_fields: [(&str, &str, &[&str]); 4] = [
            (
                "GET",
                "/eth/v1/validator/duties/proposer",
                &["data", "dependent_root", "execution_optimistic"],
            ),
            (
                "GET",
                "/eth/v2/validator/duties/proposer",
                &["data", "dependent_root", "execution_optimistic"],
            ),
            (
                "POST",
                "/eth/v1/validator/duties/attester",
                &["data", "dependent_root", "execution_optimistic"],
            ),
            (
                "POST",
                "/eth/v1/validator/duties/sync",
                &["data", "execution_optimistic"],
            ),
        ];
        let full = || Gate::new("full", 1, 0, Duration::ZERO);
        let duties_full = RpcAdmission {
            duty_jobs: full(),
            ..RpcAdmission::default()
        };
        let jobs_full = RpcAdmission {
            jobs: full(),
            ..RpcAdmission::default()
        };
        let _duty = duties_full.duty_jobs.try_enter().unwrap();
        let _job = jobs_full.jobs.try_enter().unwrap();

        let send = |admission: RpcAdmission, method: &str, path: &str| {
            let app = routes()
                .with_state(store.clone())
                .layer(Extension(SyncStatusController::default()))
                .layer(Extension(admission));
            let request = Request::builder()
                .method(method)
                .uri(format!("{path}/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(if method == "POST" { "[\"0\"]" } else { "" }))
                .unwrap();
            async move {
                let response = app.oneshot(request).await.unwrap();
                let status = response.status();
                let content_type = response.headers().get("content-type").cloned();
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
                (status, content_type, json)
            }
        };
        for (method, path, fields) in routes_and_fields {
            let (status, _, _) = send(duties_full.clone(), method, path).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{path}");

            let (status, content_type, json) = send(jobs_full.clone(), method, path).await;
            assert_eq!(status, StatusCode::OK, "{path}: {json}");
            assert_eq!(content_type.unwrap(), crate::JSON_CONTENT_TYPE, "{path}");
            let mut keys: Vec<&str> = json
                .as_object()
                .unwrap()
                .keys()
                .map(String::as_str)
                .collect();
            keys.sort_unstable();
            assert_eq!(keys, fields, "{path}");
            assert!(json["execution_optimistic"].is_boolean(), "{path}");
        }
        assert_eq!(jobs_full.jobs.available(), 0, "jobs stayed full throughout");
    }

    /// A duty request's state advance goes through the store's checkpoint
    /// single flight: with the advancement of `(epoch, head_root)` under way
    /// (a gossip check's here, held open), [`state_for_epoch`] joins it,
    /// waits for it and answers with its state rather than running
    /// `process_slots` beside it. The advancement is held until the store
    /// counts the request inside it, or the request has answered, so the
    /// outcome does not depend on timing: one that advanced on its own
    /// answers before the advancement it should share ends, with a state of
    /// its own.
    #[test]
    fn a_duty_state_advance_joins_the_stores_single_flight() {
        use std::sync::atomic::AtomicBool;
        let state = fulu_state();
        let epoch = compute_epoch_at_slot(state.slot()) + 1;
        let (store, head_root) = beacon_store_at(state);
        let key = CacheKey::CheckpointState {
            epoch,
            root: head_root,
        };
        // A state of its own behind its own `Arc`, told apart by pointer.
        let shared = Arc::new(BeaconState::Lean(
            ethlambda_types::state::State::from_genesis(0, vec![]),
        ));
        let entered = AtomicBool::new(false);
        let released = AtomicBool::new(false);
        // Released on every way out of the scope, a failed assertion
        // included, so the held advancement never keeps the scope waiting.
        struct ReleaseOnDrop<'a>(&'a AtomicBool);
        impl Drop for ReleaseOnDrop<'_> {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
            }
        }
        let wait_until = |what: &str, done: &dyn Fn() -> bool| {
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !done() {
                assert!(std::time::Instant::now() < deadline, "{what}");
                std::thread::sleep(Duration::from_millis(1));
            }
        };

        let (led, answered) = std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(&released);
            let leader = scope.spawn(|| {
                store.advance_checkpoint_state(key, || {
                    entered.store(true, Ordering::SeqCst);
                    while !released.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Some(Arc::clone(&shared))
                })
            });
            wait_until("the advancement never started", &|| {
                entered.load(Ordering::SeqCst)
            });
            let duty = scope.spawn(|| state_for_epoch(&store, head_root, epoch));
            wait_until("the request neither joined nor answered", &|| {
                store.checkpoint_advance_callers(key) >= 2 || duty.is_finished()
            });
            assert!(
                !duty.is_finished(),
                "the request waits for the advancement under way"
            );
            released.store(true, Ordering::SeqCst);
            (leader.join().unwrap(), duty.join().unwrap())
        });

        let led = led.expect("the held advancement gives its state");
        let answered = answered.expect("the request is answered");
        assert!(Arc::ptr_eq(&led, &shared));
        assert!(
            Arc::ptr_eq(&answered, &shared),
            "with the shared advancement's state"
        );
    }

    // --- liveness --------------------------------------------------------

    mod liveness {
        use super::*;

        /// The epoch every test's state and store clock sit in: far enough
        /// from genesis that the epoch two before it exists.
        const EPOCH: u64 = 5;

        /// A fulu state at [`EPOCH`]'s first slot in which validator 2 is
        /// credited for this epoch and validator 3 for the previous one.
        fn credited_state() -> BeaconState {
            let mut state = fulu_state();
            let BeaconState::Fulu(fulu) = &mut state else {
                unreachable!("built as fulu")
            };
            fulu.slot = compute_start_slot_at_epoch(EPOCH);
            fulu.current_epoch_participation[2] = 0b001;
            fulu.previous_epoch_participation[3] = 0b111;
            state
        }

        /// `state`'s store, its clock moved to `state`'s slot, as the chain
        /// actor's tick keeps it.
        fn store_for(state: BeaconState) -> Store {
            let slot = state.slot();
            let (mut store, _root) = beacon_store_at(state);
            let config = store.config();
            let now = config.genesis_time_ms() + slot * config.slot_duration_ms;
            store.set_time_ms(now).unwrap();
            store
        }

        async fn post_liveness(
            store: Store,
            epoch: u64,
            indices: &[&str],
            sync_status: SyncStatusController,
        ) -> (StatusCode, serde_json::Value) {
            let (status, body) = post_liveness_raw(store, epoch, indices, sync_status, None).await;
            (status, serde_json::from_slice(&body).unwrap_or_default())
        }

        /// [`post_liveness`]'s status and raw body, through a router layered
        /// with `admission` when given.
        async fn post_liveness_raw(
            store: Store,
            epoch: u64,
            indices: &[&str],
            sync_status: SyncStatusController,
            admission: Option<RpcAdmission>,
        ) -> (StatusCode, axum::body::Bytes) {
            let request = Request::post(format!("/eth/v1/validator/liveness/{epoch}"))
                .header("content-type", "application/json")
                .body(Body::from(serde_json::json!(indices).to_string()))
                .unwrap();
            let app = routes()
                .with_state(store)
                .layer(Extension(admission.unwrap_or_default()))
                .layer(Extension(sync_status));
            let response = app.oneshot(request).await.unwrap();
            let status = response.status();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            (status, body)
        }

        /// `(index, is_live)` pairs, in the order answered.
        fn answers(json: &serde_json::Value) -> Vec<(String, bool)> {
            json["data"]
                .as_array()
                .unwrap()
                .iter()
                .map(|entry| {
                    (
                        entry["index"].as_str().unwrap().to_owned(),
                        entry["is_live"].as_bool().unwrap(),
                    )
                })
                .collect()
        }

        #[tokio::test]
        async fn a_participation_flag_makes_a_validator_live() {
            let store = store_for(credited_state());
            let (status, json) =
                post_liveness(store.clone(), EPOCH, &["2", "3"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(
                answers(&json),
                [("2".into(), true), ("3".into(), false)],
                "2 is credited for this epoch, 3 only for the previous one"
            );

            let (_, json) = post_liveness(store, EPOCH - 1, &["2", "3"], Default::default()).await;
            assert_eq!(answers(&json), [("2".into(), false), ("3".into(), true)]);
        }

        /// What no block has included yet: a validator the node saw act is
        /// live without any flag.
        #[tokio::test]
        async fn an_observed_validator_is_live_without_a_flag() {
            let store = store_for(credited_state());
            store.observed_liveness().record(EPOCH, 9);
            let (status, json) =
                post_liveness(store, EPOCH, &["9", "10"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answers(&json), [("9".into(), true), ("10".into(), false)]);
        }

        #[tokio::test]
        async fn the_next_epoch_is_answered_and_nobody_is_live_in_it() {
            let store = store_for(credited_state());
            let (status, json) = post_liveness(store, EPOCH + 1, &["2"], Default::default()).await;
            assert_eq!(status, StatusCode::OK);
            assert_eq!(answers(&json), [("2".into(), false)]);
        }

        #[tokio::test]
        async fn epochs_outside_the_window_are_a_400() {
            for epoch in [EPOCH - 2, EPOCH + 2] {
                let store = store_for(credited_state());
                let (status, _) = post_liveness(store, epoch, &["2"], Default::default()).await;
                assert_eq!(status, StatusCode::BAD_REQUEST, "epoch {epoch}");
            }
        }

        #[tokio::test]
        async fn an_unknown_validator_is_a_400() {
            let store = store_for(credited_state());
            let unknown = (COUNT as u64).to_string();
            let (status, _) = post_liveness(store, EPOCH, &[&unknown], Default::default()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
        }

        #[tokio::test]
        async fn a_syncing_node_answers_503() {
            let store = store_for(credited_state());
            let syncing = SyncStatusController::new(SyncStatus::Syncing);
            let (status, _) = post_liveness(store, EPOCH, &["2"], syncing).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        }

        /// The registry reads run under the duty gate and nothing else: with
        /// `duty_jobs` full a valid request is a `503`, with `jobs` full it
        /// still answers. An epoch outside the window and a malformed index
        /// are `400`s before the gate, whatever it holds.
        #[tokio::test]
        async fn liveness_is_admitted_through_the_duty_gate() {
            use crate::beacon::admission::Gate;
            let full = || Gate::new("full", 1, 0, std::time::Duration::ZERO);
            let duties_full = RpcAdmission {
                duty_jobs: full(),
                ..RpcAdmission::default()
            };
            let jobs_full = RpcAdmission {
                jobs: full(),
                ..RpcAdmission::default()
            };
            let _duty = duties_full.duty_jobs.try_enter().unwrap();
            let _job = jobs_full.jobs.try_enter().unwrap();
            let store = store_for(credited_state());
            let ask = |epoch, indices: &'static [&'static str], admission| {
                post_liveness_raw(
                    store.clone(),
                    epoch,
                    indices,
                    Default::default(),
                    Some(admission),
                )
            };

            let (status, _) = ask(EPOCH, &["2"], duties_full.clone()).await;
            assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
            let (status, _) = ask(EPOCH + 2, &["2"], duties_full.clone()).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);
            let (status, _) = ask(EPOCH, &["two"], duties_full).await;
            assert_eq!(status, StatusCode::BAD_REQUEST);

            let (status, body) = ask(EPOCH, &["2", "3"], jobs_full).await;
            assert_eq!(status, StatusCode::OK);
            let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
            assert_eq!(answers(&json), [("2".into(), true), ("3".into(), false)]);
        }

        /// The typed body is byte for byte what the `json!` it replaced
        /// wrote: one `data` key, and per entry the quoted index then
        /// `is_live`, the order `json!`'s sorted keys gave too.
        #[tokio::test]
        async fn the_typed_body_matches_the_json_value_it_replaced() {
            let store = store_for(credited_state());
            store.observed_liveness().record(EPOCH, 9);
            let (status, body) = post_liveness_raw(
                store,
                EPOCH,
                &["9", "2", "3", "9"],
                Default::default(),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let expected = serde_json::to_vec(&serde_json::json!({
                "data": [
                    { "index": "9", "is_live": true },
                    { "index": "2", "is_live": true },
                    { "index": "3", "is_live": false },
                    { "index": "9", "is_live": true },
                ]
            }))
            .unwrap();
            assert_eq!(body.as_ref(), expected.as_slice());
        }
    }
}
