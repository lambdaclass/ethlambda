//! `POST /eth/v1/validator/builder_preferences` (gloas): a validator client's
//! builder preferences, forwarded to the builders they name.
//!
//! Each entry names a proposer, a builder `url`, the proposer's signed
//! `BuilderRequestAuth` and the `max_execution_payment` it allows that
//! builder. The node submits each one to its builder as builder-specs'
//! `submitBuilderPreferences` (`POST {url}/eth/v1/builder/builder_preferences/{proposer_pubkey}`),
//! with `auth` exactly as it came, and answers `200` only when every builder
//! accepted (`202`). Otherwise it is a `400` whose `failures` name each entry
//! that did not go through, by position; the others were still submitted.
//!
//! # Outbound requests to addresses a caller chooses
//!
//! The URLs come from the request, so this endpoint has the node open
//! connections to hosts a caller picks. It is bounded on every side:
//!
//! - **Where**: a URL must be `http` or `https` with a host, and carry no
//!   credentials, query or fragment. Unless the node runs with
//!   `--allow-private-builder-urls` (a devnet, whose builders sit on private
//!   addresses), every address the host stands for must be publicly routable
//!   ([`is_globally_routable`]): loopback, private, link-local (cloud metadata
//!   included), shared, documentation, benchmarking, multicast and reserved
//!   ranges are refused, and so are IPv6 forms that embed one of them. A host
//!   name is resolved once, here, and the connection is pinned to the
//!   addresses that passed (`resolve_to_addrs`), so a second answer from DNS
//!   (rebinding) cannot send it elsewhere. Redirects are not followed and no
//!   proxy is used, so neither can move it either.
//! - **How much**: at most [`MAX_CONCURRENT_BATCHES`] requests are forwarded
//!   at once (another is a `503` before its body is read, so block production
//!   and duties are never queued behind them), each submits at most
//!   [`MAX_CONCURRENT_REQUESTS`] entries at a time, and a whole batch gets
//!   [`BATCH_DEADLINE`]: an entry not done by then fails as timed out.
//!   A builder's host name is resolved once per batch, when its first entry
//!   is submitted, and one client is built for it from the checked
//!   addresses, shared by every entry for that builder and kept for the batch
//!   alone. The client keeps no idle connection, so at most
//!   [`MAX_CONCURRENT_REQUESTS`] connections exist per batch and none
//!   outlives its request.
//!   A slow name holds up only its own builder's entries. System DNS lookups
//!   run on blocking threads, at most [`MAX_CONCURRENT_DNS_LOOKUPS`] at once
//!   process-wide, each counted until its thread is done, so lookups that
//!   outlive their timeout cannot pile up threads.
//! - **What comes back**: a builder's error body is read up to
//!   [`MAX_ERROR_BODY_BYTES`] and reported on one line of at most
//!   [`MAX_DIAGNOSTIC_BYTES`] bytes. Neither the auth data nor the URL
//!   is logged or echoed.
//!
//! A builder that accepted an entry is also noted for the entry's slot, so the
//! node can open its connection shortly before asking it for a bid
//! (`builder_warmup`).
//!
//! The "where" half ([`builder_endpoint`], [`BuilderEgress`]) also guards the
//! other calls a request's builder URL triggers: bid requests, signed blocks
//! (`gloas_builder`) and warm-ups. Those go through [`KeptClients`], whose
//! connections do outlive a request.

use std::borrow::Cow;
use std::cell::Cell;
use std::collections::{HashMap, HashSet};
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::{
    Extension, Router,
    body::Body,
    extract::{DefaultBodyLimit, State},
    http::HeaderMap,
    response::{IntoResponse, Response},
    routing::post,
};
use ethlambda_blockchain::{SyncStatusController, metrics::SyncStatus};
use ethlambda_storage::Store;
use ethlambda_types::beacon::{
    builder::{
        BuilderPreferences, BuilderPreferencesEntry, BuilderPreferencesRequest, MAX_BUILDER_ENTRIES,
    },
    fork::ForkName,
    preset,
};
use ethlambda_types::ip::is_globally_routable;
use ethlambda_types::text::one_line;
use futures_util::{
    future::BoxFuture,
    stream::{self, StreamExt as _},
};
use reqwest::Url;
use serde::{
    Deserialize,
    de::{self, DeserializeSeed, IgnoredAny, SeqAccess, Visitor},
};
use tokio::sync::{OnceCell, Semaphore};
use tracing::debug;

use crate::beacon::{
    ApiError, BodyEncoding, MAX_PUBLISH_BODY_BYTES,
    builder_warmup::{WarmUps, current_slot},
    pool::{Failure, batch_response},
};

const PATH: &str = "/eth/v1/validator/builder_preferences";

/// How many submissions this node forwards at once. One more is a `503`,
/// answered before its body is read.
const MAX_CONCURRENT_BATCHES: usize = 4;
/// How many of one submission's entries are in flight at once.
const MAX_CONCURRENT_REQUESTS: usize = 16;
/// How long one submission may take, from its first lookup to its last
/// answer.
const BATCH_DEADLINE: Duration = Duration::from_secs(15);
/// How long connecting to one builder may take.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
/// How long one request to a builder may take, its answer's body included.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// How long [`KeptClients`] uses a builder's client before it resolves and
/// checks the builder's name again. Long enough to reach from a warm-up
/// through the slot's bid request to handing the signed block back.
const KEPT_CLIENT_LIFETIME: Duration = Duration::from_secs(60);
/// The same for a name that did not resolve or was refused: long enough that
/// one production's entries for the builder share the answer, short enough
/// that a passing DNS failure at the warm-up does not cost the slot its bid.
const FAILED_CLIENT_LIFETIME: Duration = Duration::from_secs(1);
/// How long a kept client holds an unused connection open.
const KEPT_CONNECTION_IDLE: Duration = Duration::from_secs(30);
/// The most builders [`KeptClients`] keeps a client for: four productions'
/// worth of distinct ones. One past it gets a client used once.
const MAX_KEPT_CLIENTS: usize = 256;
/// How long resolving one builder's host name may take, waiting for a lookup
/// slot included.
const DNS_TIMEOUT: Duration = Duration::from_secs(2);
/// How many system DNS lookups run at once, across every submission.
///
/// The system resolver blocks, so each lookup runs on a blocking thread, and
/// one that outlives [`DNS_TIMEOUT`] keeps that thread until the lookup
/// returns: dropping the future does not stop it. A slot is held until the
/// thread is done, so at most this many threads are ever busy resolving,
/// however slow the names are and however many batches ask.
const MAX_CONCURRENT_DNS_LOOKUPS: usize = 16;
/// How long an admitted submission's body may take to arrive. The body is
/// read while holding one of the [`MAX_CONCURRENT_BATCHES`] permits, so a
/// caller that sends its headers and then stalls would otherwise hold that
/// permit for as long as it kept the connection open, and four of them would
/// keep the endpoint at `503` for everyone. Generous for a body of at most
/// [`MAX_PUBLISH_BODY_BYTES`] from a validator client on the node's network.
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// The most of a builder's error body that is read.
const MAX_ERROR_BODY_BYTES: usize = 8 * 1024;
/// The most bytes of a builder's error reported back.
const MAX_DIAGNOSTIC_BYTES: usize = 256;

/// The most entries one submission carries: the SSZ list limit,
/// `MAX_BUILDER_ENTRIES * (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`, which
/// on the mainnet preset is the 4096 the JSON schema names too. Every
/// builder, for every slot a validator client can know it proposes.
pub(crate) fn max_builder_preferences() -> usize {
    MAX_BUILDER_ENTRIES
        * (preset::MIN_SEED_LOOKAHEAD as usize + 1)
        * preset::slots_per_epoch() as usize
}

/// The permits for [`MAX_CONCURRENT_BATCHES`] submissions, one per
/// submission being forwarded.
#[derive(Clone)]
pub(crate) struct Admission(Arc<Semaphore>);

impl Default for Admission {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(MAX_CONCURRENT_BATCHES)))
    }
}

/// Resolves a host name and port to the addresses it stands for.
pub(crate) type Resolver =
    Arc<dyn Fn(String, u16) -> BoxFuture<'static, std::io::Result<Vec<SocketAddr>>> + Send + Sync>;

/// The lookup slots every system DNS lookup takes one of; see
/// [`MAX_CONCURRENT_DNS_LOOKUPS`].
static DNS_LOOKUPS: LazyLock<Arc<Semaphore>> =
    LazyLock::new(|| Arc::new(Semaphore::new(MAX_CONCURRENT_DNS_LOOKUPS)));

/// The system resolver, bounded by [`DNS_TIMEOUT`] and by the process-wide
/// [`DNS_LOOKUPS`] slots.
fn system_resolver() -> Resolver {
    Arc::new(|host: String, port: u16| {
        Box::pin(bounded_lookup(
            DNS_LOOKUPS.clone(),
            DNS_TIMEOUT,
            move || Ok((host.as_str(), port).to_socket_addrs()?.collect()),
        ))
    })
}

/// Run the blocking `lookup` on a blocking thread once one of `slots` is
/// free, answering within `timeout` (the wait for a slot included).
///
/// The slot moves into the blocking closure, so it is released when the
/// lookup itself returns, not when this future gives up on it: a lookup that
/// outlives `timeout` keeps its slot, and no other starts in its place. A
/// lookup that could not get a slot in time never starts at all.
async fn bounded_lookup<F>(
    slots: Arc<Semaphore>,
    timeout: Duration,
    lookup: F,
) -> std::io::Result<Vec<SocketAddr>>
where
    F: FnOnce() -> std::io::Result<Vec<SocketAddr>> + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let timed_out = || std::io::Error::new(std::io::ErrorKind::TimedOut, "the lookup timed out");
    let slot = tokio::time::timeout_at(deadline, slots.acquire_owned())
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| std::io::Error::other("the lookup slots are closed"))?;
    let lookup = tokio::task::spawn_blocking(move || {
        let _slot = slot;
        lookup()
    });
    tokio::time::timeout_at(deadline, lookup)
        .await
        .map_err(|_| timed_out())?
        .map_err(|_| std::io::Error::other("the lookup did not run to its end"))?
}

/// Where and how requests to a caller's builder URLs may connect: whether
/// private addresses are allowed (`--allow-private-builder-urls`), how host
/// names are resolved, and the time limits.
///
/// Layered by `start_beacon_rpc_server`. A router built without one (a
/// test's) gets [`BuilderEgress::default`], which refuses private addresses.
#[derive(Clone)]
pub(crate) struct BuilderEgress {
    allow_private: bool,
    resolver: Resolver,
    batch_deadline: Duration,
    connect_timeout: Duration,
    request_timeout: Duration,
    body_read_timeout: Duration,
}

impl BuilderEgress {
    /// The node's policy: the system resolver and the module's limits, with
    /// private addresses allowed only when `allow_private` is.
    pub(crate) fn new(allow_private: bool) -> Self {
        Self {
            allow_private,
            resolver: system_resolver(),
            batch_deadline: BATCH_DEADLINE,
            connect_timeout: CONNECT_TIMEOUT,
            request_timeout: REQUEST_TIMEOUT,
            body_read_timeout: BODY_READ_TIMEOUT,
        }
    }
}

impl Default for BuilderEgress {
    fn default() -> Self {
        Self::new(false)
    }
}

impl std::fmt::Debug for BuilderEgress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("BuilderEgress")
            .field("allow_private", &self.allow_private)
            .field("batch_deadline", &self.batch_deadline)
            .finish_non_exhaustive()
    }
}

pub(crate) fn routes() -> Router<Store> {
    Router::new()
        .route(
            PATH,
            // Kept for the documented cap: valid batches outgrow axum's 2 MiB
            // default. The handler reads the body itself, under the same
            // limit, once the submission is admitted.
            post(post_builder_preferences).layer(DefaultBodyLimit::max(MAX_PUBLISH_BODY_BYTES)),
        )
        .layer(Extension(Admission::default()))
}

/// `POST /eth/v1/validator/builder_preferences`, JSON or SSZ by
/// `Content-Type`, with `Eth-Consensus-Version: gloas` required.
///
/// Checked in order, everything before the body is read: the version (`400`),
/// the media type (`415`), the node syncing (`503`) and a free submission
/// slot (`503`). Then the body: at most [`MAX_PUBLISH_BODY_BYTES`], arriving
/// within [`BODY_READ_TIMEOUT`], a list of one to [`max_builder_preferences`]
/// entries (`400` otherwise), a longer one refused before any entry past the
/// limit is decoded ([`decode_bounded_entries`]). Each entry is then judged
/// and submitted on its own; see the module doc.
async fn post_builder_preferences(
    Extension(sync_status): Extension<SyncStatusController>,
    Extension(admission): Extension<Admission>,
    egress: Option<Extension<BuilderEgress>>,
    warm_ups: Option<Extension<WarmUps>>,
    State(store): State<Store>,
    headers: HeaderMap,
    body: Body,
) -> Response {
    if let Err(err) = require_gloas(&headers) {
        return err.into_response();
    }
    if let Err(err) = BodyEncoding::from_headers(&headers) {
        return err.into_response();
    }
    if sync_status.get() == SyncStatus::Syncing {
        return ApiError::ServiceUnavailable("the node is syncing").into_response();
    }
    // Held until the batch is answered.
    let Ok(_permit) = admission.0.clone().try_acquire_owned() else {
        return ApiError::ServiceUnavailable(
            "too many builder preferences submissions are being forwarded; retry shortly",
        )
        .into_response();
    };
    let egress = egress.map(|Extension(egress)| egress).unwrap_or_default();
    let read = axum::body::to_bytes(body, MAX_PUBLISH_BODY_BYTES);
    let Ok(read) = tokio::time::timeout(egress.body_read_timeout, read).await else {
        return ApiError::BadRequest("the request body did not arrive in time").into_response();
    };
    let Ok(bytes) = read else {
        return ApiError::BadRequest(
            "the request body could not be read, or is larger than the endpoint takes",
        )
        .into_response();
    };
    let entries = match decode_bounded_entries(&headers, &bytes, max_builder_preferences()) {
        Ok(entries) => entries,
        Err(err) => return err.into_response(),
    };
    drop(bytes);
    if entries.is_empty() {
        return ApiError::BadRequest("no builder preferences given").into_response();
    }

    let failures = forward(&entries, &egress).await;
    if let Some(Extension(warm_ups)) = warm_ups {
        let current = current_slot(&store.config());
        let failed: HashSet<usize> = failures.iter().map(|failure| failure.index).collect();
        for (index, entry) in entries.iter().enumerate() {
            if !failed.contains(&index) {
                warm_ups.note(&entry.url, entry.auth.message.slot, current);
            }
        }
    }
    debug!(
        entries = entries.len(),
        failed = failures.len(),
        "Forwarded builder preferences"
    );
    batch_response(
        failures,
        "some builder preferences were not accepted by their builder",
    )
}

/// Decode a submission's entries, refusing a list of more than `limit` before
/// any entry past the limit is decoded. A body may be up to
/// [`MAX_PUBLISH_BODY_BYTES`], far more than `limit` entries take, so decoding
/// the whole list first and counting it after would let one request cost
/// that much memory and work before it is refused.
///
/// SSZ: a list of variable-size entries opens with one 4-byte offset per
/// entry, the first pointing just past them, so the first offset alone gives
/// the count, checked before anything else is read. JSON: entries are
/// decoded one at a time ([`BoundedSeq`]), and at the limit one more is only
/// skipped over, never decoded as an entry, before the list is refused.
///
/// Too many entries is a `400` naming the limit; a body that is not a list of
/// entries is a `400` too, as an invalid body.
fn decode_bounded_entries(
    headers: &HeaderMap,
    bytes: &[u8],
    limit: usize,
) -> Result<Vec<BuilderPreferencesEntry>, ApiError> {
    let invalid = || ApiError::BadRequest("invalid request body");
    let too_many = || {
        ApiError::BadRequestDetail(format!(
            "more than {limit} builder preferences given, at most {limit} are taken"
        ))
    };
    match BodyEncoding::from_headers(headers)? {
        BodyEncoding::Json => {
            let past_limit = Cell::new(false);
            let seed = BoundedSeq::<BuilderPreferencesEntry> {
                limit,
                past_limit: &past_limit,
                element: PhantomData,
            };
            let mut deserializer = serde_json::Deserializer::from_slice(bytes);
            seed.deserialize(&mut deserializer)
                .and_then(|entries| deserializer.end().map(|()| entries))
                .map_err(|_| {
                    if past_limit.get() {
                        too_many()
                    } else {
                        invalid()
                    }
                })
        }
        BodyEncoding::Ssz => {
            let count = ssz_list_len::<BuilderPreferencesEntry>(bytes).ok_or_else(invalid)?;
            if count > limit {
                return Err(too_many());
            }
            <Vec<BuilderPreferencesEntry> as libssz::SszDecode>::from_ssz_bytes(bytes)
                .map_err(|_| invalid())
        }
    }
}

/// How many elements the SSZ list of `T` in `bytes` holds, read without
/// decoding any of them, or `None` when even that much is malformed.
///
/// A list of fixed-size elements is its elements back to back, so its length
/// gives the count. A list of variable-size ones opens with one 4-byte offset
/// per element, the first pointing just past them, so the first offset gives
/// it; the rest of the list is not looked at, which is the decoder's job.
fn ssz_list_len<T: libssz::SszDecode>(bytes: &[u8]) -> Option<usize> {
    const OFFSET_BYTES: usize = 4;
    if bytes.is_empty() {
        return Some(0);
    }
    if T::is_fixed_size() {
        let size = T::fixed_size();
        if size == 0 {
            return None;
        }
        return Some(bytes.len() / size);
    }
    let first_offset: [u8; OFFSET_BYTES] = bytes.get(..OFFSET_BYTES)?.try_into().ok()?;
    let first_offset = usize::try_from(u32::from_le_bytes(first_offset)).ok()?;
    if first_offset < OFFSET_BYTES
        || !first_offset.is_multiple_of(OFFSET_BYTES)
        || first_offset > bytes.len()
    {
        return None;
    }
    Some(first_offset / OFFSET_BYTES)
}

/// A JSON list of at most `limit` elements of `T`, decoded one at a time.
///
/// Holding `limit` of them, it only skips over a next element
/// ([`IgnoredAny`]) to learn whether there is one, so one past the limit is
/// never decoded as a `T` nor allocated for, and refuses the list if there is,
/// setting `past_limit` so the caller can tell that refusal from a malformed
/// body. The first allocation is capped by `limit` too, whatever size the
/// format hints at.
struct BoundedSeq<'a, T> {
    limit: usize,
    past_limit: &'a Cell<bool>,
    element: PhantomData<T>,
}

impl<'de, T: Deserialize<'de>> DeserializeSeed<'de> for BoundedSeq<'_, T> {
    type Value = Vec<T>;

    fn deserialize<D: serde::Deserializer<'de>>(self, deserializer: D) -> Result<Vec<T>, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de, T: Deserialize<'de>> Visitor<'de> for BoundedSeq<'_, T> {
    type Value = Vec<T>;

    fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "a list of at most {} entries", self.limit)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Vec<T>, A::Error> {
        let mut items = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(self.limit));
        loop {
            if items.len() == self.limit {
                if seq.next_element::<IgnoredAny>()?.is_some() {
                    self.past_limit.set(true);
                    return Err(de::Error::custom(format_args!(
                        "more than {} entries",
                        self.limit
                    )));
                }
                return Ok(items);
            }
            match seq.next_element::<T>()? {
                Some(item) => items.push(item),
                None => return Ok(items),
            }
        }
    }
}

/// `Eth-Consensus-Version` is required here and must name gloas, the only
/// fork the endpoint exists in.
fn require_gloas(headers: &HeaderMap) -> Result<(), ApiError> {
    let fork = headers
        .get("eth-consensus-version")
        .and_then(|value| value.to_str().ok())
        .and_then(ForkName::parse);
    match fork {
        Some(ForkName::Gloas) => Ok(()),
        Some(
            ForkName::Phase0
            | ForkName::Altair
            | ForkName::Bellatrix
            | ForkName::Capella
            | ForkName::Deneb
            | ForkName::Electra
            | ForkName::Fulu
            | ForkName::Lean,
        )
        | None => Err(ApiError::BadRequest(
            "Eth-Consensus-Version is required and must name gloas",
        )),
    }
}

/// Submit every entry to its builder under `egress`, and return the ones that
/// did not go through, by position.
///
/// An entry whose URL or auth fails the checks fails on its own; the rest are
/// still submitted. The whole batch is bounded by the policy's deadline, and
/// an entry not done by then is reported as timed out.
pub(crate) async fn forward(
    entries: &[BuilderPreferencesEntry],
    egress: &BuilderEgress,
) -> Vec<Failure> {
    let mut outcomes: Vec<Option<Result<(), Cow<'static, str>>>> = vec![None; entries.len()];
    let mut pending = Vec::new();
    for (index, entry) in entries.iter().enumerate() {
        match target_of(entry) {
            Ok(target) => pending.push((index, target)),
            Err(why) => outcomes[index] = Some(Err(why)),
        }
    }

    let deadline = tokio::time::Instant::now() + egress.batch_deadline;
    // Each builder's client, built from its checked addresses when its first
    // entry is submitted and shared by the rest; dropped with the batch.
    let clients = BuilderClients::default();
    let run = async {
        // Consumed by value: a closure over borrowed items makes the handler's
        // future fail to be `Send` (a higher-ranked lifetime axum cannot name).
        let mut submissions = stream::iter(pending)
            .map(|(index, target)| {
                let entry = &entries[index];
                let clients = &clients;
                async move {
                    let outcome = async {
                        let client = clients.of(egress, &target.authority).await?;
                        submit(client, target.endpoint, entry).await
                    }
                    .await;
                    (index, outcome)
                }
            })
            .buffer_unordered(MAX_CONCURRENT_REQUESTS);
        while let Some((index, outcome)) = submissions.next().await {
            outcomes[index] = Some(outcome);
        }
    };
    // Past the deadline the batch is dropped, with every request still in
    // flight; what had not finished is reported below.
    let _ = tokio::time::timeout_at(deadline, run).await;

    outcomes
        .into_iter()
        .enumerate()
        .filter_map(|(index, outcome)| {
            let message = match outcome {
                Some(Ok(())) => return None,
                Some(Err(message)) => message,
                None => "timed out: the submission's deadline passed before this builder answered"
                    .into(),
            };
            Some(Failure { index, message })
        })
        .collect()
}

/// The host part of a builder's address.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum AuthorityHost {
    Domain(String),
    Ip(IpAddr),
}

/// Which builder an entry goes to: what one HTTP client serves.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(super) struct Authority {
    scheme: String,
    host: AuthorityHost,
    port: u16,
}

/// Where one request goes, once the builder's URL passed every check.
#[derive(Debug)]
pub(super) struct Target {
    pub(super) endpoint: Url,
    pub(super) authority: Authority,
}

/// The `submitBuilderPreferences` URL of `entry`'s builder, or why the entry
/// cannot be submitted. Neither the URL nor the auth data appear in the
/// reason.
fn target_of(entry: &BuilderPreferencesEntry) -> Result<Target, Cow<'static, str>> {
    if entry.auth.message.data.is_empty() {
        return Err("auth.message.data is empty, which no builder accepts".into());
    }
    let pubkey = format!("0x{}", hex::encode(entry.proposer_pubkey.0));
    builder_endpoint(&entry.url, &["builder_preferences", &pubkey])
}

/// `url`'s builder API endpoint `/eth/v1/builder/{path}`, or why no request
/// may go there. The URL does not appear in the reason.
pub(super) fn builder_endpoint(url: &[u8], path: &[&str]) -> Result<Target, Cow<'static, str>> {
    if url.is_empty() {
        return Err("url is empty".into());
    }
    let text = std::str::from_utf8(url).map_err(|_| "url is not UTF-8")?;
    let url = Url::parse(text).map_err(|_| "url is not a valid absolute URL")?;
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return Err("url must be http or https".into());
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("url must not carry credentials".into());
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err("url must not carry a query or a fragment".into());
    }
    let host = match url.host_str() {
        Some(host) if !host.is_empty() => host_of(host),
        _ => return Err("url has no host".into()),
    };
    let port = url.port_or_known_default().ok_or("url has no port")?;

    let mut endpoint = url.clone();
    endpoint
        .path_segments_mut()
        .map_err(|_| "url cannot carry a path")?
        .pop_if_empty()
        .extend(["eth", "v1", "builder"])
        .extend(path);
    Ok(Target {
        endpoint,
        authority: Authority {
            scheme: scheme.to_owned(),
            host,
            port,
        },
    })
}

/// A URL's host as `Url::host_str` writes it: an IPv6 literal in brackets, an
/// IPv4 one in dotted decimal (the parser normalizes every other IPv4 form),
/// or a domain.
fn host_of(host: &str) -> AuthorityHost {
    let literal = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .and_then(|inner| inner.parse::<Ipv6Addr>().ok())
        .map(IpAddr::V6)
        .or_else(|| host.parse::<Ipv4Addr>().ok().map(IpAddr::V4));
    match literal {
        Some(ip) => AuthorityHost::Ip(ip),
        None => AuthorityHost::Domain(host.to_owned()),
    }
}

/// One batch's HTTP client per builder, each built once, on first use: its
/// host resolved and checked by [`check_addresses`], then the client pinned to
/// the addresses that passed ([`client_for`]). Every other entry for the same
/// builder shares it, rather than building a client of its own. A failure is
/// kept too, so a builder whose name does not resolve is not asked about again
/// for every entry.
///
/// Lives no longer than its batch: at most one entry per distinct builder in
/// it, and its clients, which keep no idle connection, are dropped with it.
#[derive(Default)]
struct BuilderClients(Mutex<HashMap<Authority, Arc<OnceCell<ClientOf>>>>);

/// The addresses a builder may be connected to (empty for an IP literal,
/// which is connected to as it is), or why it may not be.
type CheckedAddressesOf = Result<Vec<SocketAddr>, Cow<'static, str>>;

/// A builder's client for one batch, or why its entries cannot be submitted.
type ClientOf = Result<reqwest::Client, Cow<'static, str>>;

impl BuilderClients {
    /// `authority`'s client. The first entry for a builder does the lookup
    /// and builds the client, and the others for it wait on that one;
    /// entries for other builders do not.
    async fn of(&self, egress: &BuilderEgress, authority: &Authority) -> ClientOf {
        let cell = {
            let mut cells = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            cells.entry(authority.clone()).or_default().clone()
        };
        cell.get_or_init(|| async {
            let addresses = check_addresses(egress, authority).await?;
            client_for(egress, authority, &addresses, 0)
        })
        .await
        .clone()
    }
}

/// The HTTP clients bid requests, warm-ups and signed blocks share, one per
/// builder, each keeping one idle connection: the connection a warm-up opened
/// before the slot carries the bid request, and then the signed block.
///
/// Built and pinned as [`BuilderClients`]' are, so a kept client still
/// connects to checked addresses alone. It is dropped, and the name resolved
/// and checked again, after [`KEPT_CLIENT_LIFETIME`].
#[derive(Clone, Default)]
pub(crate) struct KeptClients(Arc<Mutex<HashMap<Authority, KeptClient>>>);

struct KeptClient {
    since: Instant,
    client: Arc<OnceCell<ClientOf>>,
}

impl KeptClient {
    fn is_fresh(&self) -> bool {
        let lifetime = match self.client.get() {
            Some(Err(_)) => FAILED_CLIENT_LIFETIME,
            Some(Ok(_)) | None => KEPT_CLIENT_LIFETIME,
        };
        self.since.elapsed() < lifetime
    }
}

impl std::fmt::Debug for KeptClients {
    /// Names no builder: a URL's host may be private to its proposer.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeptClients").finish_non_exhaustive()
    }
}

impl KeptClients {
    /// `authority`'s client, built if none is held. Callers for one builder
    /// wait on a single lookup; one that gives up leaves it to the next.
    pub(super) async fn of(&self, egress: &BuilderEgress, authority: &Authority) -> ClientOf {
        let cell = {
            let mut kept = self.0.lock().unwrap_or_else(PoisonError::into_inner);
            kept.retain(|_, client| client.is_fresh());
            if kept.len() >= MAX_KEPT_CLIENTS && !kept.contains_key(authority) {
                Arc::default()
            } else {
                kept.entry(authority.clone())
                    .or_insert_with(|| KeptClient {
                        since: Instant::now(),
                        client: Arc::default(),
                    })
                    .client
                    .clone()
            }
        };
        cell.get_or_init(|| async {
            let addresses = check_addresses(egress, authority).await?;
            client_for(egress, authority, &addresses, 1)
        })
        .await
        .clone()
    }
}

/// The addresses `authority`'s host stands for, every one checked under
/// `egress`, or why it may not be connected to.
///
/// An IP literal is checked as it is and answers no address: there is
/// nothing to resolve, and the client connects to the literal.
async fn check_addresses(egress: &BuilderEgress, authority: &Authority) -> CheckedAddressesOf {
    match &authority.host {
        AuthorityHost::Ip(ip) => {
            if !egress.allow_private && !is_globally_routable(*ip) {
                return Err("the builder's address is not publicly routable".into());
            }
            Ok(Vec::new())
        }
        AuthorityHost::Domain(domain) => {
            let addresses = (egress.resolver)(domain.clone(), authority.port)
                .await
                .map_err(|_| "the builder's host name did not resolve")?;
            if addresses.is_empty() {
                return Err("the builder's host name resolved to no address".into());
            }
            let all_public = addresses
                .iter()
                .all(|address| is_globally_routable(address.ip()));
            if !egress.allow_private && !all_public {
                return Err(
                    "the builder's host name resolves to an address that is not publicly routable"
                        .into(),
                );
            }
            Ok(addresses)
        }
    }
}

/// The TLS configuration every builder client is built with: the system's CA
/// store plus the webpki roots compiled in, the roots every other client
/// trusts (#947), read once for the process. Left to reqwest, each client
/// reads the system store again when it is built, and a batch builds one per
/// builder ([`client_for`]); on macOS each read is a keychain query of about
/// a tenth of a second, so a full batch would spend its deadline building
/// clients.
/// Like the other clients, it honors `SSL_CERT_FILE` and `SSL_CERT_DIR`, and a
/// CA added to the store later takes a restart.
///
/// It offers HTTP/1.1 alone in ALPN: a builder's endpoints are small JSON
/// requests, and reqwest leaves a configuration it is handed as it is.
static BUILDER_TLS: LazyLock<rustls::ClientConfig> = LazyLock::new(|| {
    let mut roots = rustls::RootCertStore::empty();
    roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let system = rustls_native_certs::load_native_certs();
    let errors = system.errors.len();
    let (added, ignored) = roots.add_parsable_certificates(system.certs);
    debug!(added, ignored, errors, "Builder TLS roots loaded");
    let provider = rustls::crypto::CryptoProvider::get_default()
        .cloned()
        .unwrap_or_else(|| Arc::new(rustls::crypto::ring::default_provider()));
    let mut config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("ring supports TLS 1.2 and 1.3")
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
});

/// An HTTP client for requests to `authority`, pinned to `addresses`, the ones
/// [`check_addresses`] passed for its host.
///
/// Keeps at most `idle` connections open once their answers are read, each for
/// [`KEPT_CONNECTION_IDLE`]. A batch's client keeps none ([`BuilderClients`]).
fn client_for(
    egress: &BuilderEgress,
    authority: &Authority,
    addresses: &[SocketAddr],
    idle: usize,
) -> Result<reqwest::Client, Cow<'static, str>> {
    let builder = reqwest::Client::builder()
        // rustls, not whatever backend reqwest's unified features pick
        // (#944), with the roots read once ([`BUILDER_TLS`]).
        .use_preconfigured_tls(BUILDER_TLS.clone())
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .pool_max_idle_per_host(idle)
        .pool_idle_timeout(KEPT_CONNECTION_IDLE)
        .connect_timeout(egress.connect_timeout)
        .timeout(egress.request_timeout);
    let builder = match &authority.host {
        // A literal is connected to as it is; there is nothing to resolve.
        AuthorityHost::Ip(_) => builder,
        // The connection goes to these addresses and no others: a later DNS
        // answer (rebinding) is never asked for.
        AuthorityHost::Domain(domain) => builder.resolve_to_addrs(domain, addresses),
    };
    builder
        .build()
        .map_err(|_| "could not build an HTTP client for the builder".into())
}

/// Submit `entry` to `endpoint` as builder-specs' `submitBuilderPreferences`:
/// `202` is success, anything else a failure carrying what the builder said.
async fn submit(
    client: reqwest::Client,
    endpoint: Url,
    entry: &BuilderPreferencesEntry,
) -> Result<(), Cow<'static, str>> {
    // The auth goes out as it came in: the same bytes and signature, written
    // in the same JSON form.
    let request = BuilderPreferencesRequest {
        preferences: BuilderPreferences {
            max_execution_payment: entry.max_execution_payment,
        },
        auth: entry.auth.clone(),
    };
    let body = serde_json::to_vec(&request).map_err(|_| "could not encode the request")?;
    let response = client
        .post(endpoint)
        .header("eth-consensus-version", ForkName::Gloas.as_str())
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body)
        .send()
        .await
        .map_err(|err| transport_failure(&err))?;
    let status = response.status();
    if status == reqwest::StatusCode::ACCEPTED {
        return Ok(());
    }
    Err(refusal(response).await)
}

/// What a builder's answer other than success says, with its status.
pub(super) async fn refusal(response: reqwest::Response) -> Cow<'static, str> {
    let status = response.status().as_u16();
    let detail = diagnostic(response).await;
    if detail.is_empty() {
        format!("the builder answered {status}").into()
    } else {
        format!("the builder answered {status}: {detail}").into()
    }
}

/// A failed request's reason, without the URL `reqwest` would print.
pub(super) fn transport_failure(err: &reqwest::Error) -> Cow<'static, str> {
    if err.is_timeout() {
        "the builder did not answer in time".into()
    } else if err.is_connect() {
        "could not connect to the builder".into()
    } else {
        "the request to the builder failed".into()
    }
}

/// What a builder's error answer says: the `message` of a Beacon-API-style
/// error body, else the body as text, read up to [`MAX_ERROR_BODY_BYTES`] and
/// written as [`one_line`] writes it, in at most [`MAX_DIAGNOSTIC_BYTES`]
/// bytes, so a builder can neither forge nor restyle a line of a response or a
/// log.
async fn diagnostic(mut response: reqwest::Response) -> String {
    let mut body = Vec::new();
    while body.len() < MAX_ERROR_BODY_BYTES {
        match response.chunk().await {
            Ok(Some(chunk)) => {
                let room = MAX_ERROR_BODY_BYTES - body.len();
                body.extend_from_slice(&chunk[..chunk.len().min(room)]);
            }
            Ok(None) | Err(_) => break,
        }
    }
    let message = serde_json::from_slice::<serde_json::Value>(&body)
        .ok()
        .and_then(|json| json.get("message")?.as_str().map(str::to_owned))
        .unwrap_or_else(|| String::from_utf8_lossy(&body).into_owned());
    one_line(message.trim(), MAX_DIAGNOSTIC_BYTES)
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Bytes,
        http::{Request, StatusCode, Uri, header},
    };
    use ethlambda_types::beacon::builder::{BuilderRequestAuth, SignedBuilderRequestAuth};
    use ethlambda_types::beacon::primitives::{BlsPubkey, BlsSignature};
    use http_body_util::BodyExt as _;
    use libssz::SszEncode as _;
    use libssz_types::SszList;
    use tower::ServiceExt as _;

    use super::*;

    // ----- URL checks ------------------------------------------------------

    fn entry(url: &str, data: &[u8]) -> BuilderPreferencesEntry {
        BuilderPreferencesEntry {
            proposer_pubkey: BlsPubkey([0xab; 48]),
            url: SszList::try_from(url.as_bytes().to_vec()).unwrap(),
            auth: SignedBuilderRequestAuth {
                message: BuilderRequestAuth {
                    data: SszList::try_from(data.to_vec()).unwrap(),
                    slot: 42,
                },
                signature: BlsSignature([0x5a; 96]),
            },
            max_execution_payment: 1_000_000_000,
        }
    }

    fn pubkey_hex() -> String {
        format!("0x{}", "ab".repeat(48))
    }

    #[test]
    fn the_endpoint_is_the_url_with_the_builder_path_appended() {
        for (base, path) in [
            ("https://b.example", "/eth/v1/builder/builder_preferences/"),
            ("https://b.example/", "/eth/v1/builder/builder_preferences/"),
            (
                "https://b.example/relay/",
                "/relay/eth/v1/builder/builder_preferences/",
            ),
            (
                "http://b.example:18550/relay",
                "/relay/eth/v1/builder/builder_preferences/",
            ),
        ] {
            let target = target_of(&entry(base, b"b.example")).unwrap();
            assert_eq!(
                target.endpoint.path(),
                format!("{path}{}", pubkey_hex()),
                "{base}"
            );
            assert!(target.endpoint.query().is_none());
        }
        let target = target_of(&entry("HTTPS://B.Example:8443/", b"x")).unwrap();
        assert_eq!(
            target.authority,
            Authority {
                scheme: "https".into(),
                host: AuthorityHost::Domain("b.example".into()),
                port: 8443,
            }
        );
        let target = target_of(&entry("http://[::1]/", b"x")).unwrap();
        assert_eq!(
            target.authority.host,
            AuthorityHost::Ip("::1".parse().unwrap())
        );
        assert_eq!(target.authority.port, 80);
    }

    #[test]
    fn an_unusable_url_or_auth_is_refused_without_naming_either() {
        for (url, data) in [
            ("", &b"x"[..]),
            ("https://b.example", b""),
            ("b.example", b"x"),
            ("ftp://b.example", b"x"),
            ("file:///etc/passwd", b"x"),
            ("https://user:secret@b.example", b"x"),
            ("https://user@b.example", b"x"),
            ("https://b.example/?token=secret", b"x"),
            ("https://b.example/#secret", b"x"),
            ("https://", b"x"),
            ("unix:/var/run/x.sock", b"x"),
        ] {
            let refused = target_of(&entry(url, data)).expect_err(url);
            assert!(!refused.contains("secret"), "{refused}");
            assert!(!refused.contains("b.example"), "{refused}");
        }
        let mut not_utf8 = entry("https://b.example", b"x");
        not_utf8.url = SszList::try_from(vec![0xff, 0xfe]).unwrap();
        assert!(target_of(&not_utf8).is_err());
    }

    // ----- forwarding to fake builders -------------------------------------

    /// One request a fake builder received.
    #[derive(Debug, Clone)]
    struct Seen {
        path: String,
        version: Option<String>,
        content_type: Option<String>,
        body: serde_json::Value,
    }

    /// A builder on a local port answering every request with `status`,
    /// `body` and `headers` after `delay`, recording what it received.
    struct FakeBuilder {
        address: SocketAddr,
        seen: Arc<Mutex<Vec<Seen>>>,
    }

    impl FakeBuilder {
        async fn start(
            status: StatusCode,
            body: &'static str,
            headers: Vec<(&'static str, String)>,
            delay: Duration,
        ) -> Self {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
            let recorded = seen.clone();
            let app = Router::new().fallback(
                move |uri: Uri, request_headers: HeaderMap, bytes: Bytes| {
                    let recorded = recorded.clone();
                    let headers = headers.clone();
                    async move {
                        let text = |name: &str| {
                            request_headers
                                .get(name)
                                .and_then(|value| value.to_str().ok())
                                .map(str::to_owned)
                        };
                        recorded.lock().unwrap().push(Seen {
                            path: uri.path().to_owned(),
                            version: text("eth-consensus-version"),
                            content_type: text("content-type"),
                            body: serde_json::from_slice(&bytes).unwrap_or_default(),
                        });
                        tokio::time::sleep(delay).await;
                        let mut response = (status, body).into_response();
                        for (name, value) in headers {
                            response.headers_mut().insert(name, value.parse().unwrap());
                        }
                        response
                    }
                },
            );
            tokio::spawn(async move { axum::serve(listener, app).await });
            Self { address, seen }
        }

        async fn accepting() -> Self {
            Self::start(StatusCode::ACCEPTED, "", Vec::new(), Duration::ZERO).await
        }

        fn url(&self) -> String {
            format!("http://{}", self.address)
        }

        /// This builder's URL under a host name, which the test resolver
        /// maps to its port on loopback.
        fn named_url(&self, name: &str) -> String {
            format!("http://{name}:{}", self.address.port())
        }

        fn seen(&self) -> Vec<Seen> {
            self.seen.lock().unwrap().clone()
        }
    }

    /// A resolver answering each name in `names` with its addresses, and
    /// failing every other.
    fn resolver(names: Vec<(&'static str, Vec<IpAddr>)>) -> Resolver {
        let names: HashMap<&'static str, Vec<IpAddr>> = names.into_iter().collect();
        Arc::new(move |host: String, port: u16| {
            let found = names.get(host.as_str()).map(|ips| {
                ips.iter()
                    .map(|ip| SocketAddr::new(*ip, port))
                    .collect::<Vec<_>>()
            });
            Box::pin(async move {
                found.ok_or_else(|| std::io::Error::new(std::io::ErrorKind::NotFound, "unknown"))
            })
        })
    }

    fn loopback() -> IpAddr {
        IpAddr::V4(Ipv4Addr::LOCALHOST)
    }

    fn egress(allow_private: bool, names: Vec<(&'static str, Vec<IpAddr>)>) -> BuilderEgress {
        BuilderEgress {
            resolver: resolver(names),
            ..BuilderEgress::new(allow_private)
        }
    }

    #[tokio::test]
    async fn a_private_builder_is_refused_by_default_and_never_contacted() {
        let builder = FakeBuilder::accepting().await;
        let entries = [
            entry(&builder.url(), b"x"),
            entry(&builder.named_url("builder.test"), b"x"),
            entry(
                &format!("http://[::ffff:127.0.0.1]:{}", builder.address.port()),
                b"x",
            ),
        ];
        let policy = egress(false, vec![("builder.test", vec![loopback()])]);

        let failures = forward(&entries, &policy).await;

        let indices: Vec<usize> = failures.iter().map(|failure| failure.index).collect();
        assert_eq!(indices, [0, 1, 2]);
        for failure in &failures {
            assert!(
                failure.message.contains("not publicly routable"),
                "{}",
                failure.message
            );
        }
        assert!(builder.seen().is_empty());
    }

    /// DNS rebinding's setup: a name that also answers with a private
    /// address is refused as a whole, whatever else it answers with, and
    /// before anything is connected to.
    #[tokio::test]
    async fn a_name_resolving_to_any_private_address_is_refused() {
        let mixed = vec!["8.8.8.8".parse().unwrap(), "10.0.0.1".parse().unwrap()];
        let policy = egress(
            false,
            vec![("mixed.test", mixed), ("nowhere.test", Vec::new())],
        );
        let entries = [
            entry("https://mixed.test", b"x"),
            entry("https://nowhere.test", b"x"),
            entry("https://unknown.test", b"x"),
        ];
        let failures = forward(&entries, &policy).await;
        assert_eq!(failures.len(), 3);
        assert!(failures[0].message.contains("not publicly routable"));
        assert!(failures[1].message.contains("no address"));
        assert!(failures[2].message.contains("did not resolve"));
    }

    /// With private addresses allowed, a builder on loopback receives the
    /// specification's request: the path naming the proposer, the gloas
    /// version, a JSON body whose auth is the entry's own, byte for byte.
    #[tokio::test]
    async fn an_allowed_builder_receives_the_preferences_and_the_auth_unchanged() {
        let builder = FakeBuilder::accepting().await;
        let named = entry(
            &format!("{}/", builder.named_url("builder.test")),
            b"auth-bytes",
        );
        let literal = entry(&builder.url(), b"other");
        let policy = egress(true, vec![("builder.test", vec![loopback()])]);

        let failures = forward(&[named.clone(), literal], &policy).await;

        assert!(failures.is_empty(), "{failures:?}");
        let seen = builder.seen();
        assert_eq!(seen.len(), 2);
        let first = seen
            .iter()
            .find(|seen| seen.body["auth"]["message"]["data"] == "0x617574682d6279746573")
            .expect("the named entry arrived");
        assert_eq!(
            first.path,
            format!("/eth/v1/builder/builder_preferences/{}", pubkey_hex())
        );
        assert_eq!(first.version.as_deref(), Some("gloas"));
        assert_eq!(first.content_type.as_deref(), Some("application/json"));
        assert_eq!(
            first.body["preferences"]["max_execution_payment"],
            "1000000000"
        );
        assert_eq!(
            first.body["auth"],
            serde_json::to_value(&named.auth).unwrap()
        );
        let decoded: SignedBuilderRequestAuth =
            serde_json::from_value(first.body["auth"].clone()).unwrap();
        assert_eq!(decoded, named.auth);
    }

    /// One batch, every way an entry can fail beside one that succeeds: the
    /// failures are reported by position with the builder's own words, and
    /// the good entry is still delivered. A redirect is a failure, and its
    /// target is never contacted.
    #[tokio::test]
    async fn every_entry_is_judged_on_its_own() {
        let good = FakeBuilder::accepting().await;
        let refusing = FakeBuilder::start(
            StatusCode::BAD_REQUEST,
            r#"{"code":400,"message":"Invalid SignedBuilderRequestAuth: slot has passed\nforged"}"#,
            Vec::new(),
            Duration::ZERO,
        )
        .await;
        let unauthorized = FakeBuilder::start(
            StatusCode::UNAUTHORIZED,
            "bad signature",
            Vec::new(),
            Duration::ZERO,
        )
        .await;
        let broken = FakeBuilder::start(
            StatusCode::INTERNAL_SERVER_ERROR,
            "",
            Vec::new(),
            Duration::ZERO,
        )
        .await;
        let ok_not_accepted =
            FakeBuilder::start(StatusCode::OK, "", Vec::new(), Duration::ZERO).await;
        let target = FakeBuilder::accepting().await;
        let redirecting = FakeBuilder::start(
            StatusCode::TEMPORARY_REDIRECT,
            "",
            vec![("location", format!("{}/elsewhere", target.url()))],
            Duration::ZERO,
        )
        .await;
        let entries = [
            entry(&good.url(), b"x"),
            entry("ftp://b.example", b"x"),
            entry(&refusing.url(), b"x"),
            entry(&unauthorized.url(), b"x"),
            entry(&broken.url(), b"x"),
            entry(&ok_not_accepted.url(), b"x"),
            entry(&redirecting.url(), b"x"),
            entry(&good.url(), b""),
        ];

        let failures = forward(&entries, &egress(true, Vec::new())).await;

        let by_index: HashMap<usize, String> = failures
            .iter()
            .map(|failure| (failure.index, failure.message.to_string()))
            .collect();
        assert_eq!(by_index.len(), 7, "{by_index:?}");
        assert!(!by_index.contains_key(&0));
        assert!(by_index[&1].contains("http or https"));
        assert_eq!(
            by_index[&2],
            r"the builder answered 400: Invalid SignedBuilderRequestAuth: slot has passed\nforged"
        );
        assert_eq!(by_index[&3], "the builder answered 401: bad signature");
        assert_eq!(by_index[&4], "the builder answered 500");
        assert_eq!(by_index[&5], "the builder answered 200");
        assert_eq!(by_index[&6], "the builder answered 307");
        assert!(by_index[&7].contains("auth.message.data"));
        assert_eq!(good.seen().len(), 1);
        assert!(target.seen().is_empty(), "the redirect was not followed");
    }

    /// A builder that answers after the batch's deadline fails as timed out,
    /// and the batch answers by its deadline.
    #[tokio::test]
    async fn a_builder_that_does_not_answer_in_time_fails_as_timed_out() {
        let slow = FakeBuilder::start(
            StatusCode::ACCEPTED,
            "",
            Vec::new(),
            Duration::from_secs(30),
        )
        .await;
        let good = FakeBuilder::accepting().await;
        let policy = BuilderEgress {
            batch_deadline: Duration::from_millis(500),
            ..egress(true, Vec::new())
        };
        let started = std::time::Instant::now();

        let failures = forward(
            &[entry(&slow.url(), b"x"), entry(&good.url(), b"x")],
            &policy,
        )
        .await;

        assert!(started.elapsed() < Duration::from_secs(5));
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 0);
        assert!(
            failures[0].message.contains("timed out"),
            "{}",
            failures[0].message
        );
        assert_eq!(good.seen().len(), 1);
    }

    /// A full batch, every entry for a builder under a host name of its own,
    /// is forwarded well inside the batch deadline: one HTTP client per
    /// builder, built and dropped within the batch, is not what bounds it.
    #[tokio::test]
    async fn a_full_batch_of_distinct_builders_is_forwarded_within_the_deadline() {
        let builder = FakeBuilder::accepting().await;
        let count = max_builder_preferences();
        // Every `b<n>.test` is the fake builder on loopback.
        let resolver: Resolver = Arc::new(|host: String, port: u16| {
            Box::pin(async move {
                if host.starts_with('b') && host.ends_with(".test") {
                    Ok(vec![SocketAddr::new(loopback(), port)])
                } else {
                    Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unknown"))
                }
            })
        });
        let policy = BuilderEgress {
            resolver,
            ..BuilderEgress::new(true)
        };
        let entries: Vec<_> = (0..count)
            .map(|i| entry(&builder.named_url(&format!("b{i}.test")), b"x"))
            .collect();
        let started = std::time::Instant::now();

        let failures = forward(&entries, &policy).await;

        let elapsed = started.elapsed();
        assert!(
            failures.is_empty(),
            "{:?}",
            &failures[..failures.len().min(3)]
        );
        assert_eq!(builder.seen().len(), count);
        assert!(elapsed < BATCH_DEADLINE / 2, "took {elapsed:?}");
    }

    /// A builder whose name is slow to resolve holds up only its own
    /// entries: another builder's is submitted meanwhile, and the slow one
    /// fails at the batch deadline. Nothing waits for every builder's lookup
    /// before the first submission.
    #[tokio::test]
    async fn a_slow_name_holds_up_only_its_own_builder() {
        let builder = FakeBuilder::accepting().await;
        let resolver: Resolver = Arc::new(|host: String, port: u16| {
            Box::pin(async move {
                if host == "slow.test" {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                Ok(vec![SocketAddr::new(loopback(), port)])
            })
        });
        let policy = BuilderEgress {
            resolver,
            batch_deadline: Duration::from_millis(800),
            ..BuilderEgress::new(true)
        };
        let entries = [
            entry(&builder.named_url("slow.test"), b"x"),
            entry(&builder.named_url("fast.test"), b"x"),
        ];

        let failures = forward(&entries, &policy).await;

        assert_eq!(failures.len(), 1, "{failures:?}");
        assert_eq!(failures[0].index, 0);
        assert!(failures[0].message.contains("timed out"));
        assert_eq!(builder.seen().len(), 1, "the fast builder was reached");
    }

    /// A builder's name is resolved once per batch, however many entries name
    /// it, and so is a name that does not resolve.
    #[tokio::test]
    async fn a_builders_name_is_resolved_once_per_batch() {
        let builder = FakeBuilder::accepting().await;
        let lookups: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let counted = lookups.clone();
        let resolver: Resolver = Arc::new(move |host: String, port: u16| {
            *counted.lock().unwrap().entry(host.clone()).or_default() += 1;
            Box::pin(async move {
                if host == "unknown.test" {
                    return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unknown"));
                }
                Ok(vec![SocketAddr::new(loopback(), port)])
            })
        });
        let policy = BuilderEgress {
            resolver,
            ..BuilderEgress::new(true)
        };
        let mut entries = Vec::new();
        for _ in 0..5 {
            entries.push(entry(&builder.named_url("a.test"), b"x"));
            entries.push(entry(&builder.named_url("b.test"), b"x"));
            entries.push(entry(&builder.named_url("unknown.test"), b"x"));
        }

        let failures = forward(&entries, &policy).await;

        assert_eq!(failures.len(), 5);
        assert_eq!(builder.seen().len(), 10);
        let lookups = lookups.lock().unwrap();
        for name in ["a.test", "b.test", "unknown.test"] {
            assert_eq!(lookups[name], 1, "{name}");
        }
    }

    /// A batch builds one client per builder, on its first entry, and every
    /// later entry for that builder gets that same client rather than a new
    /// one: one cell per authority, whatever the number of entries, a
    /// resolver asked once each, and a failure kept like a client.
    #[tokio::test]
    async fn a_batch_builds_one_client_per_builder() {
        let lookups: Arc<Mutex<HashMap<String, usize>>> = Arc::default();
        let counted = lookups.clone();
        let resolver: Resolver = Arc::new(move |host: String, port: u16| {
            *counted.lock().unwrap().entry(host.clone()).or_default() += 1;
            Box::pin(async move {
                if host == "unknown.test" {
                    return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unknown"));
                }
                Ok(vec![SocketAddr::new(loopback(), port)])
            })
        });
        let policy = BuilderEgress {
            resolver,
            ..BuilderEgress::new(true)
        };
        let authority = |host: &str| Authority {
            scheme: "http".to_owned(),
            host: host_of(host),
            port: 18_550,
        };
        let clients = BuilderClients::default();
        for _ in 0..4 {
            assert!(clients.of(&policy, &authority("a.test")).await.is_ok());
            assert!(clients.of(&policy, &authority("b.test")).await.is_ok());
            assert!(clients.of(&policy, &authority("127.0.0.1")).await.is_ok());
            assert!(
                clients
                    .of(&policy, &authority("unknown.test"))
                    .await
                    .is_err()
            );
        }
        let cells = clients.0.lock().unwrap();
        assert_eq!(cells.len(), 4, "one cell per builder");
        assert!(cells.values().all(|cell| cell.initialized()));
        let lookups = lookups.lock().unwrap();
        assert_eq!(lookups.len(), 3, "a literal is never resolved");
        assert!(lookups.values().all(|&count| count == 1), "{lookups:?}");
    }

    /// A kept client is reused without another lookup, and a failed lookup is
    /// not held for as long: the next caller after it asks again.
    #[tokio::test]
    async fn a_kept_client_is_reused_and_a_failed_lookup_soon_forgotten() {
        let lookups = Arc::new(Mutex::new(HashMap::<String, usize>::new()));
        let counted = lookups.clone();
        let resolver: Resolver = Arc::new(move |host: String, port: u16| {
            *counted.lock().unwrap().entry(host.clone()).or_default() += 1;
            Box::pin(async move {
                if host == "unknown.test" {
                    return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "unknown"));
                }
                Ok(vec![SocketAddr::new(loopback(), port)])
            })
        });
        let policy = BuilderEgress {
            resolver,
            ..BuilderEgress::new(true)
        };
        let authority = |host: &str| Authority {
            scheme: "http".to_owned(),
            host: host_of(host),
            port: 18_550,
        };
        let clients = KeptClients::default();
        let age = |host: &str, by: Duration| {
            let mut kept = clients.0.lock().unwrap();
            kept.get_mut(&authority(host)).unwrap().since -= by;
        };
        for _ in 0..3 {
            assert!(clients.of(&policy, &authority("a.test")).await.is_ok());
            assert!(
                clients
                    .of(&policy, &authority("unknown.test"))
                    .await
                    .is_err()
            );
        }
        let count = |host: &str| lookups.lock().unwrap()[host];
        assert_eq!((count("a.test"), count("unknown.test")), (1, 1));

        age("a.test", FAILED_CLIENT_LIFETIME);
        age("unknown.test", FAILED_CLIENT_LIFETIME);
        let _ = clients.of(&policy, &authority("a.test")).await;
        let _ = clients.of(&policy, &authority("unknown.test")).await;
        assert_eq!((count("a.test"), count("unknown.test")), (1, 2));

        // Past its lifetime the name is resolved, and checked, again.
        age("a.test", KEPT_CLIENT_LIFETIME);
        let _ = clients.of(&policy, &authority("a.test")).await;
        assert_eq!(count("a.test"), 2);
    }

    /// The connection a submission opens is closed once its answer is read,
    /// not kept idle in a pool until the batch ends: here the batch goes on
    /// for its whole deadline (another builder never resolves), and the first
    /// builder sees its connection close long before that.
    #[tokio::test]
    async fn a_connection_is_closed_once_its_answer_is_read() {
        use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let (closed, closed_after) = tokio::sync::oneshot::channel();
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            // Read the request (headers and its JSON body) before answering.
            let mut request = Vec::new();
            let mut buffer = [0u8; 4096];
            while !request.windows(4).any(|window| window == b"\r\n\r\n")
                || !request.ends_with(b"}")
            {
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0, "the request was cut short");
                request.extend_from_slice(&buffer[..read]);
            }
            socket
                .write_all(b"HTTP/1.1 202 Accepted\r\ncontent-length: 0\r\n\r\n")
                .await
                .unwrap();
            let answered = std::time::Instant::now();
            // Wait for the client to close its end.
            while matches!(socket.read(&mut buffer).await, Ok(read) if read > 0) {}
            let _ = closed.send(answered.elapsed());
        });
        let resolver: Resolver = Arc::new(|host: String, port: u16| {
            Box::pin(async move {
                if host == "never.test" {
                    tokio::time::sleep(Duration::from_secs(30)).await;
                }
                Ok(vec![SocketAddr::new(loopback(), port)])
            })
        });
        let deadline = Duration::from_millis(1500);
        let policy = BuilderEgress {
            resolver,
            batch_deadline: deadline,
            ..BuilderEgress::new(true)
        };
        let entries = [
            entry(&format!("http://{address}"), b"x"),
            entry("http://never.test:1", b"x"),
        ];

        let failures = forward(&entries, &policy).await;

        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].index, 1);
        let open_for = closed_after.await.expect("the builder saw the request");
        assert!(
            open_for < deadline / 2,
            "the connection stayed open {open_for:?} after its answer"
        );
    }

    /// A lookup that outlives its timeout answers at the timeout but keeps
    /// its slot until its blocking thread returns, and while it does, a lookup
    /// that cannot get a slot in time never starts.
    #[tokio::test]
    async fn a_lookup_that_outlives_its_timeout_keeps_its_slot() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let slots = Arc::new(Semaphore::new(1));
        let started = std::time::Instant::now();
        let slow = bounded_lookup(slots.clone(), Duration::from_millis(100), || {
            std::thread::sleep(Duration::from_millis(600));
            Ok(Vec::new())
        })
        .await;
        assert_eq!(
            slow.expect_err("timed out").kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(started.elapsed() < Duration::from_millis(500));
        assert_eq!(slots.available_permits(), 0, "the thread still holds it");

        let ran = Arc::new(AtomicBool::new(false));
        let flag = ran.clone();
        let queued = bounded_lookup(slots.clone(), Duration::from_millis(100), move || {
            flag.store(true, Ordering::SeqCst);
            Ok(Vec::new())
        })
        .await;
        assert_eq!(
            queued.expect_err("no slot").kind(),
            std::io::ErrorKind::TimedOut
        );
        assert!(!ran.load(Ordering::SeqCst), "it never started");

        let released = tokio::time::timeout(Duration::from_secs(5), async {
            while slots.available_permits() == 0 {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await;
        assert!(
            released.is_ok(),
            "the slot is freed once the lookup returns"
        );
    }

    /// A lookup that answers in time hands back its addresses and frees its
    /// slot.
    #[tokio::test]
    async fn a_lookup_answers_and_frees_its_slot() {
        let slots = Arc::new(Semaphore::new(1));
        let address = SocketAddr::new(loopback(), 18550);
        let found = bounded_lookup(slots.clone(), Duration::from_secs(1), move || {
            Ok(vec![address])
        })
        .await
        .expect("answers");
        assert_eq!(found, vec![address]);
        assert_eq!(slots.available_permits(), 1);
    }

    /// A builder's words are reported on one line and cut short, with nothing
    /// in them that breaks, restyles or reorders it.
    #[tokio::test]
    async fn a_builders_message_is_reported_on_one_line() {
        let long: &'static str = Box::leak("x".repeat(10_000).into_boxed_str());
        for (body, reported) in [
            (
                r#"{"message":" a\r\nb\u001b[31mc\u202ed\u2028e "}"#,
                r"a\r\nb\u{1b}[31mc\u{202e}d\u{2028}e".to_owned(),
            ),
            (long, format!("{}...", "x".repeat(MAX_DIAGNOSTIC_BYTES - 3))),
        ] {
            let builder =
                FakeBuilder::start(StatusCode::BAD_REQUEST, body, Vec::new(), Duration::ZERO).await;
            let entries = [entry(&builder.url(), b"x")];
            let failures = forward(&entries, &egress(true, Vec::new())).await;
            assert_eq!(
                failures[0].message,
                format!("the builder answered 400: {reported}")
            );
        }
    }

    // ----- the endpoint ----------------------------------------------------

    fn store() -> Store {
        crate::test_utils::beacon_fixture(64).store
    }

    fn app(sync: SyncStatusController, policy: BuilderEgress) -> Router {
        routes()
            .with_state(store())
            .layer(Extension(sync))
            .layer(Extension(policy))
    }

    fn post_json(body: Vec<u8>, version: Option<&str>, content_type: &str) -> Request<Body> {
        let mut request = Request::post(PATH).header(header::CONTENT_TYPE, content_type);
        if let Some(version) = version {
            request = request.header("eth-consensus-version", version);
        }
        request.body(Body::from(body)).unwrap()
    }

    async fn respond(app: Router, request: Request<Body>) -> (StatusCode, serde_json::Value) {
        let response = app.oneshot(request).await.unwrap();
        let status = response.status();
        let body = response.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&body).unwrap_or_default())
    }

    #[tokio::test]
    async fn an_accepted_batch_is_a_200_as_json_and_as_ssz() {
        let builder = FakeBuilder::accepting().await;
        let entries = vec![entry(&builder.url(), b"x"), entry(&builder.url(), b"y")];

        let json = serde_json::to_vec(&entries).unwrap();
        let request = post_json(json, Some("gloas"), "application/json");
        let (status, _) = respond(app(Default::default(), egress(true, Vec::new())), request).await;
        assert_eq!(status, StatusCode::OK);

        let ssz = entries.to_ssz();
        let request = post_json(ssz, Some("gloas"), crate::SSZ_CONTENT_TYPE);
        let (status, _) = respond(app(Default::default(), egress(true, Vec::new())), request).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(builder.seen().len(), 4);
    }

    #[tokio::test]
    async fn a_partly_refused_batch_is_a_400_naming_the_failed_entries() {
        let builder = FakeBuilder::accepting().await;
        let entries = vec![
            entry("https://user:pw@b.example", b"x"),
            entry(&builder.url(), b"x"),
        ];
        let request = post_json(
            serde_json::to_vec(&entries).unwrap(),
            Some("gloas"),
            "application/json",
        );

        let (status, json) =
            respond(app(Default::default(), egress(true, Vec::new())), request).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(json["code"], 400);
        assert_eq!(json["failures"].as_array().unwrap().len(), 1);
        assert_eq!(json["failures"][0]["index"], 0);
        assert!(!json.to_string().contains("pw"));
        assert_eq!(builder.seen().len(), 1);
    }

    /// Without the policy layered, private addresses are refused: the safe
    /// default for a router built any other way.
    /// The builders that accepted are noted for their entry's slot, so their
    /// connections are opened ahead of it. One that refused is not.
    #[tokio::test]
    async fn only_the_builders_that_accepted_are_contacted_ahead_of_the_slot() {
        let accepting = FakeBuilder::accepting().await;
        let refusing =
            FakeBuilder::start(StatusCode::BAD_REQUEST, "", Vec::new(), Duration::ZERO).await;
        let store = store();
        let slot = current_slot(&store.config()) + 2;
        let entries = [&accepting, &refusing].map(|builder| {
            let mut entry = entry(&builder.url(), b"x");
            entry.auth.message.slot = slot;
            entry
        });
        let warm_ups = WarmUps::default();
        let app = routes()
            .with_state(store)
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(egress(true, Vec::new())))
            .layer(Extension(warm_ups.clone()));
        let request = post_json(
            serde_json::to_vec(&entries).unwrap(),
            Some("gloas"),
            "application/json",
        );

        let (status, _) = respond(app, request).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        let noted = warm_ups.take(slot);
        let ports: Vec<u16> = noted.keys().map(|authority| authority.port).collect();
        assert_eq!(ports, [accepting.address.port()]);
    }

    #[tokio::test]
    async fn a_router_without_a_policy_refuses_private_builders() {
        let builder = FakeBuilder::accepting().await;
        let entries = vec![entry(&builder.url(), b"x")];
        let request = post_json(
            serde_json::to_vec(&entries).unwrap(),
            Some("gloas"),
            "application/json",
        );
        let app = routes()
            .with_state(store())
            .layer(Extension(SyncStatusController::default()));

        let (status, json) = respond(app, request).await;

        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(
            json["failures"][0]["message"]
                .as_str()
                .unwrap()
                .contains("not publicly routable")
        );
        assert!(builder.seen().is_empty());
    }

    #[tokio::test]
    async fn malformed_requests_are_refused_before_anything_is_forwarded() {
        let builder = FakeBuilder::accepting().await;
        let one = serde_json::to_vec(&vec![entry(&builder.url(), b"x")]).unwrap();
        let cases: Vec<(Request<Body>, StatusCode)> = vec![
            (
                post_json(one.clone(), None, "application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(one.clone(), Some("fulu"), "application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(one.clone(), Some("garbage"), "application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(one.clone(), Some("gloas"), "text/plain"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                post_json(one.clone(), Some("gloas"), "application/octet-streamx"),
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
            ),
            (
                post_json(b"[]".to_vec(), Some("gloas"), "application/json"),
                StatusCode::BAD_REQUEST,
            ),
            // Media types are case-insensitive, so these get past the
            // Content-Type check to the body's (an empty list is a 400).
            (
                post_json(b"[]".to_vec(), Some("gloas"), "Application/JSON"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(
                    b"[]".to_vec(),
                    Some("gloas"),
                    "APPLICATION/JSON; charset=utf-8",
                ),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(vec![1, 2, 3], Some("gloas"), "Application/Octet-Stream"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(b"not json".to_vec(), Some("gloas"), "application/json"),
                StatusCode::BAD_REQUEST,
            ),
            (
                post_json(vec![1, 2, 3], Some("gloas"), crate::SSZ_CONTENT_TYPE),
                StatusCode::BAD_REQUEST,
            ),
        ];
        for (request, expected) in cases {
            let (status, json) =
                respond(app(Default::default(), egress(true, Vec::new())), request).await;
            assert_eq!(status, expected, "{json}");
            assert_eq!(json["code"], expected.as_u16());
        }
        assert!(builder.seen().is_empty());
    }

    #[tokio::test]
    async fn more_entries_than_the_list_holds_are_a_400() {
        let builder = FakeBuilder::accepting().await;
        let entries = vec![entry(&builder.url(), b"x"); max_builder_preferences() + 1];
        let request = post_json(
            serde_json::to_vec(&entries).unwrap(),
            Some("gloas"),
            "application/json",
        );
        let (status, _) = respond(app(Default::default(), egress(true, Vec::new())), request).await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert!(builder.seen().is_empty());
    }

    // ----- bounded decoding ------------------------------------------------

    fn content_type(value: &'static str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::CONTENT_TYPE,
            axum::http::HeaderValue::from_static(value),
        );
        headers
    }

    /// The message of a refusal for the list's length, or a panic naming
    /// what came back instead.
    fn refusal(decoded: Result<Vec<BuilderPreferencesEntry>, ApiError>) -> String {
        match decoded {
            Err(ApiError::BadRequestDetail(message)) => message,
            other => panic!("expected the limit's refusal, got {other:?}"),
        }
    }

    fn is_invalid(decoded: &Result<Vec<BuilderPreferencesEntry>, ApiError>) -> bool {
        matches!(decoded, Err(ApiError::BadRequest("invalid request body")))
    }

    /// `count` entries for one builder, each with auth data of its own.
    fn entries(count: usize) -> Vec<BuilderPreferencesEntry> {
        (0..count)
            .map(|i| entry("https://b.example", &[u8::try_from(i).unwrap()]))
            .collect()
    }

    /// At the limit both encodings decode every entry, as they were sent; one
    /// past it is refused with the limit named. An empty body is an empty
    /// list, which the handler refuses on its own.
    #[test]
    fn a_list_at_the_limit_decodes_and_one_past_it_is_refused_naming_it() {
        let limit = 3;
        let json = content_type("application/json");
        let ssz = content_type(crate::SSZ_CONTENT_TYPE);
        let at_limit = entries(limit);
        let past_limit = entries(limit + 1);

        let decoded = decode_bounded_entries(&json, &serde_json::to_vec(&at_limit).unwrap(), limit);
        assert_eq!(decoded.unwrap(), at_limit);
        let decoded = decode_bounded_entries(&ssz, &at_limit.to_ssz(), limit);
        assert_eq!(decoded.unwrap(), at_limit);

        let body = serde_json::to_vec(&past_limit).unwrap();
        let message = refusal(decode_bounded_entries(&json, &body, limit));
        assert!(message.contains("at most 3 are taken"), "{message}");
        let message = refusal(decode_bounded_entries(&ssz, &past_limit.to_ssz(), limit));
        assert!(message.contains("at most 3 are taken"), "{message}");

        assert_eq!(
            decode_bounded_entries(&ssz, &[], limit).unwrap(),
            Vec::new()
        );
        assert_eq!(
            decode_bounded_entries(&json, b"[]", limit).unwrap(),
            Vec::new()
        );
        // A limit of zero takes nothing.
        let one = serde_json::to_vec(&entries(1)).unwrap();
        refusal(decode_bounded_entries(&json, &one, 0));
        refusal(decode_bounded_entries(&ssz, &entries(1).to_ssz(), 0));
    }

    /// JSON: with `limit` entries decoded, the next element is only skipped
    /// over, never decoded as an entry, so a list one past the limit is
    /// refused for its length whatever that element is, even one that is no
    /// entry at all, and nothing after it is read. Within the limit the same
    /// element is decoded as an entry, and refused as an invalid body, as are
    /// trailing data and a body that is no list.
    #[test]
    fn a_json_element_past_the_limit_is_never_decoded_as_an_entry() {
        let limit = 3;
        let json = content_type("application/json");
        let listed = serde_json::to_string(&entries(limit)).unwrap();
        let open = listed.strip_suffix(']').unwrap();
        for extra in [
            "123",
            "{}",
            "null",
            "\"not an entry\"",
            "[[[]]]",
            "{\"proposer_pubkey\": 7}",
        ] {
            let past = format!("{open},{extra}]");
            let message = refusal(decode_bounded_entries(&json, past.as_bytes(), limit));
            assert!(
                message.contains("at most 3 are taken"),
                "{extra}: {message}"
            );
            // Nothing past that element is read, not even its syntax.
            let rest = format!("{open},{extra},this is not json at all");
            refusal(decode_bounded_entries(&json, rest.as_bytes(), limit));

            let within = format!("{open},{extra}]");
            let decoded = decode_bounded_entries(&json, within.as_bytes(), limit + 1);
            assert!(is_invalid(&decoded), "{extra}: {decoded:?}");
        }
        for bad in [
            format!("{listed}x"),
            format!("{listed}]"),
            format!("{open},"),
            "{}".to_string(),
            "not json".to_string(),
            String::new(),
        ] {
            let decoded = decode_bounded_entries(&json, bad.as_bytes(), limit);
            assert!(is_invalid(&decoded), "{bad}: {decoded:?}");
        }
    }

    /// SSZ: the count is read off the first offset before any entry is. An
    /// offset table naming more entries than the limit is refused for its
    /// length whatever follows it (garbage, offsets past the end, no entry
    /// bodies at all), and within the limit the same bytes are an invalid
    /// body. So is a first offset that cannot open a list.
    #[test]
    fn an_ssz_list_past_the_limit_is_refused_from_its_first_offset() {
        let limit = 3;
        let ssz = content_type(crate::SSZ_CONTENT_TYPE);
        let opening = |count: usize, len: usize| {
            let mut bytes = u32::try_from(count * 4).unwrap().to_le_bytes().to_vec();
            bytes.resize(len, 0xff);
            bytes
        };
        for len in [(limit + 1) * 4, (limit + 1) * 4 + 100, 64 * 1024] {
            let declared = len / 4;
            let past = opening(declared, len);
            let message = refusal(decode_bounded_entries(&ssz, &past, limit));
            assert!(message.contains("at most 3 are taken"), "{len}: {message}");
        }
        let within = opening(limit, limit * 4 + 100);
        let decoded = decode_bounded_entries(&ssz, &within, limit);
        assert!(is_invalid(&decoded), "{decoded:?}");

        for first in [0u32, 1, 3, 6, 1000] {
            let mut bytes = first.to_le_bytes().to_vec();
            bytes.resize(8, 0);
            let decoded = decode_bounded_entries(&ssz, &bytes, limit);
            assert!(is_invalid(&decoded), "{first}: {decoded:?}");
        }
        for short in [&[16u8][..], &[16, 0, 0]] {
            let decoded = decode_bounded_entries(&ssz, short, limit);
            assert!(is_invalid(&decoded), "{short:?}: {decoded:?}");
        }
    }

    /// The count is the one the full decoder finds, for variable-size and
    /// fixed-size elements alike.
    #[test]
    fn the_ssz_count_is_the_lists_own() {
        for count in [0, 1, 2, 7] {
            let encoded = entries(count).to_ssz();
            assert_eq!(
                ssz_list_len::<BuilderPreferencesEntry>(&encoded),
                Some(count)
            );
            let fixed: Vec<u64> = (0..count as u64).collect();
            assert_eq!(ssz_list_len::<u64>(&fixed.to_ssz()), Some(count));
        }
        assert_eq!(ssz_list_len::<BuilderPreferencesEntry>(&[4, 0, 0]), None);
    }

    /// Over HTTP, at the real limit: a full list is forwarded in both
    /// encodings, and one more entry is a 400 naming the limit with nothing
    /// forwarded, as is an SSZ offset table naming one more entry with no
    /// entry after it at all.
    #[tokio::test]
    async fn the_limit_holds_over_http_in_both_encodings() {
        let builder = FakeBuilder::accepting().await;
        let limit = max_builder_preferences();
        let past_limit = vec![entry(&builder.url(), b"x"); limit + 1];
        let at_limit = past_limit[..limit].to_vec();
        let json = "application/json";
        let ssz = crate::SSZ_CONTENT_TYPE;

        for (body, content_type) in [
            (serde_json::to_vec(&at_limit).unwrap(), json),
            (at_limit.to_ssz(), ssz),
        ] {
            let request = post_json(body, Some("gloas"), content_type);
            let app = app(Default::default(), egress(true, Vec::new()));
            let (status, answer) = respond(app, request).await;
            assert_eq!(status, StatusCode::OK, "{content_type}: {answer}");
        }
        assert_eq!(builder.seen().len(), 2 * limit);

        let mut bare_table = u32::try_from((limit + 1) * 4)
            .unwrap()
            .to_le_bytes()
            .to_vec();
        bare_table.resize((limit + 1) * 4, 0xff);
        for (body, content_type) in [
            (serde_json::to_vec(&past_limit).unwrap(), json),
            (past_limit.to_ssz(), ssz),
            (bare_table, ssz),
        ] {
            let request = post_json(body, Some("gloas"), content_type);
            let app = app(Default::default(), egress(true, Vec::new()));
            let (status, answer) = respond(app, request).await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{content_type}");
            let message = answer["message"].as_str().unwrap();
            assert!(
                message.contains(&format!("at most {limit} are taken")),
                "{content_type}: {message}"
            );
        }
        assert_eq!(builder.seen().len(), 2 * limit, "nothing more forwarded");
    }

    /// A body that never ends: a handler that tried to read it would never
    /// answer.
    fn endless_body() -> Body {
        Body::from_stream(stream::pending::<Result<Bytes, std::io::Error>>())
    }

    fn endless_request() -> Request<Body> {
        Request::post(PATH)
            .header("eth-consensus-version", "gloas")
            .header(header::CONTENT_TYPE, "application/json")
            .body(endless_body())
            .unwrap()
    }

    #[tokio::test]
    async fn a_syncing_node_answers_503_without_reading_the_body() {
        let syncing = SyncStatusController::new(SyncStatus::Syncing);
        let answer = tokio::time::timeout(
            Duration::from_secs(5),
            respond(app(syncing, Default::default()), endless_request()),
        )
        .await
        .expect("answered without reading the body");
        assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE);
    }

    /// With every submission slot taken, another is a 503 at once, its body
    /// unread.
    #[tokio::test]
    async fn a_saturated_node_answers_503_without_reading_the_body() {
        let app = Router::new()
            .route(PATH, post(post_builder_preferences))
            .with_state(store())
            .layer(Extension(Admission(Arc::new(Semaphore::new(0)))))
            .layer(Extension(SyncStatusController::default()));
        let answer = tokio::time::timeout(Duration::from_secs(5), respond(app, endless_request()))
            .await
            .expect("answered without reading the body");
        assert_eq!(answer.0, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(answer.1["code"], 503);
    }

    /// An admitted submission whose body never finishes is answered once the
    /// read deadline passes, and its permit is free again: a caller that
    /// stalls mid-body cannot keep the endpoint at `503`.
    #[tokio::test]
    async fn a_stalled_body_releases_its_permit_at_the_read_deadline() {
        let permits = Arc::new(Semaphore::new(1));
        let policy = BuilderEgress {
            body_read_timeout: Duration::from_millis(200),
            ..BuilderEgress::default()
        };
        let app = Router::new()
            .route(PATH, post(post_builder_preferences))
            .with_state(store())
            .layer(Extension(Admission(permits.clone())))
            .layer(Extension(SyncStatusController::default()))
            .layer(Extension(policy));
        let answer = tokio::time::timeout(Duration::from_secs(5), respond(app, endless_request()))
            .await
            .expect("answered at the read deadline");
        assert_eq!(answer.0, StatusCode::BAD_REQUEST);
        assert!(
            answer.1["message"].as_str().unwrap().contains("in time"),
            "{}",
            answer.1
        );
        assert_eq!(permits.available_permits(), 1, "the permit was released");
    }

    /// `MAX_BUILDER_ENTRIES * (MIN_SEED_LOOKAHEAD + 1) * SLOTS_PER_EPOCH`, the
    /// 4096 the JSON schema names on the mainnet preset.
    #[test]
    fn the_list_limit_is_the_specifications() {
        let expected = 64 * 2 * preset::slots_per_epoch() as usize;
        assert_eq!(max_builder_preferences(), expected);
        if preset::slots_per_epoch() == 32 {
            assert_eq!(max_builder_preferences(), 4096);
        }
    }

    #[test]
    fn debug_leaves_out_the_url_and_auth_data() {
        let rendered = format!("{:?}", entry("https://b.example/secret-path", b"token"));
        assert!(!rendered.contains("secret"), "{rendered}");
        assert!(!rendered.contains("token"), "{rendered}");
    }
}
