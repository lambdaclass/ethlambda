//! The gloas builder API client: asking the builders a `produceBlockV4`
//! request names for bids (builder-specs `getExecutionPayloadBid`), and
//! handing the signed block back to the one whose bid won
//! (`submitSignedBeaconBlock`).
//!
//! Unlike fulu's client (`builder_client`), which talks to the one URL
//! `--builder` names, every URL here comes from a request: a `BuilderConfig`
//! entry's, or the `Eth-Builder-Url` a validator client echoes when it
//! publishes. So every call goes through `builder_preferences`' egress policy
//! (public addresses only unless `--allow-private-builder-urls`, no
//! credentials, no redirects, no proxy, connections pinned to the addresses
//! checked), and neither a URL nor auth data is logged.
//!
//! A builder is asked at the start of the slot, when a DNS lookup and a TLS
//! handshake can cost it the bid. So the calls share one client per builder
//! ([`KeptClients`]), and `builder_warmup` opens the connection before the slot
//! when the proposer's preferences told this node which builders to expect.
//!
//! No failure here costs the proposer its block. An entry that cannot be
//! asked, or whose builder does not answer in time, yields no bid; a signed
//! block that cannot be handed over still reaches its builder over gossip.
//!
//! What a bid must satisfy to be built on is `gloas_proposal`'s to judge; this
//! module only fetches and decodes it.

use std::borrow::Cow;
use std::time::{Duration, Instant};

use axum::http::HeaderValue;
use ethlambda_types::beacon::{
    builder::{BuilderConfig, BuilderEntry, MAX_BUILDER_URL_SIZE},
    constants::BUILDER_INDEX_SELF_BUILD,
    containers::{
        SignedBeaconBlock,
        gloas::{self, SignedExecutionPayloadBid},
    },
    fork::ForkName,
    primitives::{BlsPubkey, ExecutionBlockHash, Slot},
};
use ethlambda_types::primitives::H256;
use futures_util::future::{BoxFuture, join_all};
use libssz::SszDecode as _;
use reqwest::{StatusCode, header};
use tokio::sync::Semaphore;
use tracing::{debug, info, warn};

use super::builder_client::{ACCEPT_SSZ_FIRST, JSON_CONTENT_TYPE, is_ssz, unix_millis};
use super::builder_config::usable_entries;
use super::builder_flow::breaker::FallbackThresholds;
use super::builder_preferences::{
    BuilderEgress, KeptClients, builder_endpoint, refusal, transport_failure,
};
use super::builder_warmup::WarmUps;
use crate::metrics::observe_builder_request;

/// builder-specs' `BUILDER_PROPOSAL_DELAY_TOLERANCE`, the default of
/// `--builder-bid-timeout`.
pub const DEFAULT_BID_TIMEOUT: Duration = Duration::from_millis(500);

/// How much longer than the `X-Timeout-Ms` it was given a builder is waited
/// for. A builder told 500 ms may use all of it, and its answer still has to
/// travel; Lodestar measured 3.4% of Hoodi's bids arriving after the 500 ms.
const BID_GRACE: Duration = Duration::from_millis(150);

/// How far into its slot a block may still wait for bids, in basis points: 2 s
/// of a 12 s slot, Lighthouse's `BUILDER_BID_DEADLINE_BPS`. The block needs the
/// rest of the time to the attestation deadline (a quarter of the slot) to be
/// signed and to reach the attesters, whatever `--builder-bid-timeout` says.
pub(crate) const BID_CUTOFF_BPS: u64 = 1667;

/// How long handing a signed block to its builder may take, lookup included.
/// Nothing waits on it.
const SUBMIT_TIMEOUT: Duration = Duration::from_secs(5);

/// The most a bid answer may hold. A bid at its list limits is under 200 KB in
/// SSZ and about twice that in JSON.
const MAX_BID_BYTES: usize = 512 * 1024;

/// Bid requests in flight across every production: four at the most entries
/// one carries. Productions are not limited in number, and each can name 64
/// hosts, so without a bound a caller could have the node open any number of
/// connections. An entry past it yields no bid.
static BID_REQUESTS: Semaphore = Semaphore::const_new(256);

/// Signed blocks being handed over at once. One past it is left to gossip.
static BLOCK_SUBMISSIONS: Semaphore = Semaphore::const_new(16);

/// How this node talks to the builders a request names.
///
/// Layered by `start_beacon_rpc_server`. A router built without one (a
/// test's) gets the default, which refuses private addresses.
#[derive(Debug, Clone)]
pub(crate) struct GloasBuilders {
    pub(crate) egress: BuilderEgress,
    /// How long a builder is given to answer a bid request, sent as
    /// `X-Timeout-Ms`; the request waits [`BID_GRACE`] longer. Resolving the
    /// builder's name has the same bound, on its own.
    pub(crate) bid_timeout: Duration,
    /// [`BID_CUTOFF_BPS`], but for tests.
    pub(crate) cutoff_bps: u64,
    /// The circuit breaker's thresholds, shared with fulu's builder flow.
    pub(crate) fallback: FallbackThresholds,
    pub(crate) clients: KeptClients,
    pub(crate) warm_ups: WarmUps,
}

impl Default for GloasBuilders {
    fn default() -> Self {
        Self {
            egress: BuilderEgress::default(),
            bid_timeout: DEFAULT_BID_TIMEOUT,
            cutoff_bps: BID_CUTOFF_BPS,
            fallback: FallbackThresholds::DEFAULT,
            clients: KeptClients::default(),
            warm_ups: WarmUps::default(),
        }
    }
}

/// What a bid is requested for.
pub(crate) struct BidQuery {
    pub(crate) slot: Slot,
    pub(crate) parent_hash: ExecutionBlockHash,
    pub(crate) parent_root: H256,
    pub(crate) proposer: BlsPubkey,
    /// When the block stops waiting for bids ([`BID_CUTOFF_BPS`]).
    pub(crate) cutoff: tokio::time::Instant,
}

/// A bid a builder answered with, not yet checked.
#[derive(Debug, Clone)]
pub(crate) struct RequestedBid {
    /// The position in `BuilderConfig::builders` of the entry it answers, whose
    /// terms govern it.
    pub(crate) entry: usize,
    pub(crate) signed: SignedExecutionPayloadBid,
    /// The entry's URL, as `Eth-Builder-Url` returns it.
    pub(crate) url: HeaderValue,
}

/// A call that got no usable answer: the metric's outcome, and the reason as
/// logged.
#[derive(Debug)]
struct CallError {
    outcome: &'static str,
    reason: Cow<'static, str>,
}

impl CallError {
    fn new(outcome: &'static str, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            outcome,
            reason: reason.into(),
        }
    }

    /// The egress policy, or the node's own bounds, kept the request in.
    fn not_sent(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new("not_sent", reason)
    }

    fn transport(err: reqwest::Error) -> Self {
        let outcome = if err.is_timeout() {
            "timeout"
        } else {
            "unreachable"
        };
        Self::new(outcome, transport_failure(&err))
    }

    async fn refused(response: reqwest::Response) -> Self {
        let outcome = match response.status() {
            StatusCode::BAD_REQUEST => "bad_request",
            status if status.is_redirection() => "redirected",
            _ => "unexpected_status",
        };
        Self::new(outcome, refusal(response).await)
    }

    fn invalid(reason: impl Into<Cow<'static, str>>) -> Self {
        Self::new("invalid_response", reason)
    }
}

impl GloasBuilders {
    /// A bid from every usable entry of `config`, all asked at once. Entries
    /// that yield none are logged and left out.
    pub(crate) async fn request_bids(
        &self,
        config: &BuilderConfig,
        query: &BidQuery,
    ) -> Vec<RequestedBid> {
        if self.time_for_bid(query).is_none() {
            info!(slot = %query.slot, "Too late in the slot to wait for bids; asking no builder");
            return Vec::new();
        }
        let requests = usable_entries(config, query.slot).map(|(index, entry)| async move {
            let started = Instant::now();
            let answer = self.request_bid(entry, query).await;
            let outcome = match &answer {
                Ok(Some(_)) => "ok",
                Ok(None) => "no_bid",
                Err(err) => err.outcome,
            };
            observe_builder_request("get_execution_payload_bid", outcome, started.elapsed());
            let slot = query.slot;
            match answer {
                Ok(Some((signed, url))) => Some(RequestedBid {
                    entry: index,
                    signed,
                    url,
                }),
                Ok(None) => {
                    debug!(%slot, entry = index, "The builder has no bid");
                    None
                }
                Err(err) => {
                    warn!(%slot, entry = index, reason = %err.reason, "A builder gave no bid");
                    None
                }
            }
        });
        join_all(requests).await.into_iter().flatten().collect()
    }

    /// How long a builder asked now is told it has: `--builder-bid-timeout`, or
    /// what is left before the cutoff once [`BID_GRACE`] is kept back. `None`
    /// when that is nothing.
    fn time_for_bid(&self, query: &BidQuery) -> Option<Duration> {
        let left = query
            .cutoff
            .saturating_duration_since(tokio::time::Instant::now())
            .saturating_sub(BID_GRACE);
        let given = left.min(self.bid_timeout);
        (given.as_millis() > 0).then_some(given)
    }

    async fn request_bid(
        &self,
        entry: &BuilderEntry,
        query: &BidQuery,
    ) -> Result<Option<(SignedExecutionPayloadBid, HeaderValue)>, CallError> {
        // The winner's URL goes back in a header, so one that cannot be there
        // is refused before its builder is asked for anything.
        let url = echoed_url(&entry.url).map_err(CallError::not_sent)?;
        let target = builder_endpoint(
            &entry.url,
            &[
                "execution_payload_bid",
                &query.slot.to_string(),
                &format!("0x{}", hex::encode(query.parent_hash.0)),
                &format!("0x{}", hex::encode(query.parent_root.0)),
                &format!("0x{}", hex::encode(query.proposer.0)),
            ],
        )
        .map_err(CallError::not_sent)?;
        let _permit = BID_REQUESTS
            .try_acquire()
            .map_err(|_| CallError::not_sent("too many bid requests are in flight"))?;
        let lookup_deadline = query
            .cutoff
            .min(tokio::time::Instant::now() + self.bid_timeout);
        let client = tokio::time::timeout_at(
            lookup_deadline,
            self.clients.of(&self.egress, &target.authority),
        )
        .await
        .map_err(|_| CallError::not_sent("the builder's host name did not resolve in time"))?
        .map_err(CallError::not_sent)?;
        // The auth goes out exactly as the validator client signed it.
        let body = serde_json::to_vec(&entry.auth)
            .map_err(|_| CallError::not_sent("could not encode the request"))?;
        let given = self
            .time_for_bid(query)
            .ok_or_else(|| CallError::not_sent("it is too late in the slot to wait for a bid"))?;
        let response = client
            .post(target.endpoint)
            .timeout(given + BID_GRACE)
            .header("eth-consensus-version", ForkName::Gloas.as_str())
            .header(header::CONTENT_TYPE, JSON_CONTENT_TYPE)
            .header(header::ACCEPT, ACCEPT_SSZ_FIRST)
            .header("x-timeout-ms", given.as_millis().to_string())
            .header("date-milliseconds", unix_millis().to_string())
            .body(body)
            .send()
            .await
            .map_err(CallError::transport)?;
        match response.status() {
            StatusCode::OK => Ok(Some((decode_bid(response).await?, url))),
            StatusCode::NO_CONTENT => Ok(None),
            _ => Err(CallError::refused(response).await),
        }
    }

    /// The task that hands `block`, once published, to the builder at `url`
    /// (the request's `Eth-Builder-Url`), so it learns its bid won without
    /// waiting for gossip. `None` for a block that commits to no builder's bid
    /// or a URL no request may go to.
    ///
    /// The caller runs it only after the block has passed every check and gone
    /// out, and never waits for it: the block is signed, so whatever the
    /// builder answers changes nothing.
    pub(crate) fn handover(
        &self,
        url: &HeaderValue,
        block: &SignedBeaconBlock,
    ) -> Option<BoxFuture<'static, ()>> {
        let SignedBeaconBlock::Gloas(signed) = block else {
            return None;
        };
        let slot = signed.message.slot;
        let builder_index = signed
            .message
            .body
            .signed_execution_payload_bid
            .message
            .builder_index;
        if builder_index == BUILDER_INDEX_SELF_BUILD {
            debug!(%slot, "Ignoring Eth-Builder-Url on a self-built block");
            return None;
        }
        // Encoded in the task, so it does not hold up the broadcast.
        let signed = signed.clone();
        let builders = self.clone();
        let url = url.clone();
        Some(Box::pin(async move {
            let started = Instant::now();
            let submitted =
                tokio::time::timeout(SUBMIT_TIMEOUT, builders.submit_block(&url, &signed))
                    .await
                    .unwrap_or_else(|_| {
                        Err(CallError::new(
                            "timeout",
                            "the builder did not answer in time",
                        ))
                    });
            let outcome = submitted.as_ref().map_or_else(|err| err.outcome, |()| "ok");
            observe_builder_request("submit_beacon_block", outcome, started.elapsed());
            match submitted {
                Ok(()) => info!(%slot, builder_index, "Handed the signed block to its builder"),
                Err(err) => warn!(
                    %slot,
                    builder_index,
                    reason = %err.reason,
                    "The builder did not take the signed block; it is left to gossip"
                ),
            }
        }))
    }

    async fn submit_block(
        &self,
        url: &HeaderValue,
        block: &gloas::SignedBeaconBlock,
    ) -> Result<(), CallError> {
        if url.len() > MAX_BUILDER_URL_SIZE {
            return Err(CallError::not_sent("Eth-Builder-Url is too long"));
        }
        let target =
            builder_endpoint(url.as_bytes(), &["beacon_blocks"]).map_err(CallError::not_sent)?;
        let _permit = BLOCK_SUBMISSIONS
            .try_acquire()
            .map_err(|_| CallError::not_sent("too many blocks are being handed over"))?;
        let client = self
            .clients
            .of(&self.egress, &target.authority)
            .await
            .map_err(CallError::not_sent)?;
        // JSON, which every builder reads: a gloas block carries no payload
        // and no blobs, so SSZ would save little.
        let body = serde_json::to_vec(block)
            .map_err(|_| CallError::not_sent("could not encode the block"))?;
        let response = client
            .post(target.endpoint)
            .timeout(SUBMIT_TIMEOUT)
            .header("eth-consensus-version", ForkName::Gloas.as_str())
            .header(header::CONTENT_TYPE, JSON_CONTENT_TYPE)
            .body(body)
            .send()
            .await
            .map_err(CallError::transport)?;
        match response.status() {
            StatusCode::ACCEPTED => Ok(()),
            _ => Err(CallError::refused(response).await),
        }
    }
}

/// `url` as `Eth-Builder-Url` carries it, byte for byte. A URL is ASCII; one
/// that is not has no form both ends of a header read alike.
fn echoed_url(url: &[u8]) -> Result<HeaderValue, &'static str> {
    std::str::from_utf8(url)
        .ok()
        .and_then(|text| HeaderValue::from_str(text).ok())
        .ok_or("url is not printable ASCII")
}

/// A `200`'s bid, decoded by the response's own `Content-Type`.
async fn decode_bid(
    mut response: reqwest::Response,
) -> Result<SignedExecutionPayloadBid, CallError> {
    let ssz = is_ssz(response.headers());
    let named_fork = response
        .headers()
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(fork_named);
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await.map_err(CallError::transport)? {
        if body.len() + chunk.len() > MAX_BID_BYTES {
            return Err(CallError::invalid("the builder's answer is too long"));
        }
        body.extend_from_slice(&chunk);
    }
    if ssz {
        // Nothing in SSZ names its fork, so the header must.
        if named_fork != Some(ForkName::Gloas) {
            return Err(CallError::invalid(
                "the builder's SSZ bid does not name gloas as its Eth-Consensus-Version",
            ));
        }
        return SignedExecutionPayloadBid::from_ssz_bytes(&body)
            .map_err(|_| CallError::invalid("the builder's answer is not an SSZ bid"));
    }
    #[derive(serde::Deserialize)]
    struct Answer {
        version: String,
        data: SignedExecutionPayloadBid,
    }
    let Answer { version, data } = serde_json::from_slice(&body)
        .map_err(|_| CallError::invalid("the builder's answer is not a JSON bid"))?;
    if fork_named(&version) != Some(ForkName::Gloas) {
        return Err(CallError::invalid("the builder's bid is not a gloas one"));
    }
    Ok(data)
}

/// Any letter case: the schema's names are lowercase, but nothing says a
/// builder must write them so.
fn fork_named(version: &str) -> Option<ForkName> {
    ForkName::parse(&version.to_ascii_lowercase())
}

/// A stand-in builder, for the tests of the routes that reach one.
#[cfg(test)]
pub(crate) mod fake_builder {
    use std::sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    };

    use axum::{
        Router,
        body::Bytes,
        http::{HeaderMap, Uri},
        response::Response,
        serve::ListenerExt as _,
    };

    use super::*;

    /// One request the builder received.
    #[derive(Debug, Clone)]
    pub(crate) struct Seen {
        pub(crate) path: String,
        pub(crate) headers: HeaderMap,
        pub(crate) body: serde_json::Value,
    }

    /// A builder on a local port that answers every request as told, after
    /// `delay`, and records what it received.
    pub(crate) struct FakeBuilder {
        pub(crate) url: String,
        seen: Arc<Mutex<Vec<Seen>>>,
        connections: Arc<AtomicUsize>,
    }

    impl FakeBuilder {
        pub(crate) async fn start(
            delay: Duration,
            answer: impl Fn() -> Response + Clone + Send + Sync + 'static,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
            let recorded = seen.clone();
            let app = Router::new().fallback(move |uri: Uri, headers: HeaderMap, body: Bytes| {
                let recorded = recorded.clone();
                let answer = answer.clone();
                async move {
                    recorded.lock().unwrap().push(Seen {
                        path: uri.path().to_owned(),
                        headers,
                        body: serde_json::from_slice(&body).unwrap_or_default(),
                    });
                    tokio::time::sleep(delay).await;
                    answer()
                }
            });
            let connections: Arc<AtomicUsize> = Arc::default();
            let opened = connections.clone();
            let listener = listener.tap_io(move |_| {
                opened.fetch_add(1, Ordering::SeqCst);
            });
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self {
                url,
                seen,
                connections,
            }
        }

        /// How many connections were opened to it.
        pub(crate) fn connections(&self) -> usize {
            self.connections.load(Ordering::SeqCst)
        }

        pub(crate) fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// Builders on private addresses allowed, which every fake one is, a breaker
    /// that never trips, and a cutoff no loaded test machine reaches.
    pub(crate) fn reaching_private_builders() -> GloasBuilders {
        GloasBuilders {
            egress: BuilderEgress::new(true),
            // Long enough for a loaded test machine.
            bid_timeout: Duration::from_secs(10),
            cutoff_bps: 1_000_000,
            fallback: FallbackThresholds {
                skips: u64::MAX,
                skips_per_epoch: u64::MAX,
                epochs_since_finalization: u64::MAX,
            },
            ..GloasBuilders::default()
        }
    }
}
