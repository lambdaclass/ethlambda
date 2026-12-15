//! Console-only coalescing of repeated warnings.
//!
//! [`DedupFilter`] is a per-layer filter for the console layer only; the file
//! layer never sees it, so files keep every event. It coalesces only WARN events
//! that come from an allowlisted target or carry an allowlisted diagnostic code.
//! The first occurrence is shown; repeats within the window are counted and later
//! summarized as one WARN line, `↳ previous warning repeated N× in last Xs`.
//! ERROR, INFO, DEBUG and TRACE events, and events with `dedup_bypass = true`,
//! always pass.
//!
//! Summaries are never emitted from inside the filter (that would dispatch an
//! event in the middle of dispatching another and deadlock on the bucket lock).
//! A flusher thread emits them once a window has passed, even if no further
//! event arrives, and [`DedupHandle::flush_now`] emits whatever is pending at
//! shutdown. Summaries waiting for the flusher are bounded by the capacity, so a
//! lagging flusher cannot grow memory. Once the handle is shut down (or the
//! flusher could not start) the filter passes everything, so a caller that drops
//! the guards early loses no warnings.

use std::{
    collections::{HashMap, VecDeque},
    hash::{DefaultHasher, Hash, Hasher},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use tracing::{
    Event, Level, Metadata,
    dispatcher::{self, Dispatch, WeakDispatch},
    subscriber::Interest,
};
use tracing_subscriber::{
    filter::LevelFilter,
    layer::{Context, Filter},
};

use crate::{
    formatters::{EventFields, with_event_fields},
    palette::Glyphs,
    sanitize::sanitize,
    subsystem::Subsystem,
    taint::redact_credentials,
    widgets::format_duration_secs,
};

/// The message a summary repeats: credentials, secret assignments, escapes
/// and controls removed from the whole message first, and only then cut to
/// [`MESSAGE_PREVIEW_CHARS`], so a cut can never split a credential from the
/// `@`, `=` or `.` that marks it and leave part of it unmasked.
fn preview_message(message: &str) -> String {
    sanitize(&redact_credentials(message))
        .chars()
        .take(MESSAGE_PREVIEW_CHARS)
        .collect()
}

/// Target of the summary events. The file sink drops it, since files already
/// hold every repeat.
pub const DEDUP_SUMMARY_TARGET: &str = "ethlambda_logging::dedup";

/// Longest message kept to identify a coalesced warning in its summary.
const MESSAGE_PREVIEW_CHARS: usize = 160;

#[derive(Clone, Debug)]
pub struct DedupConfig {
    /// How long repeats are suppressed after the first occurrence.
    pub window: Duration,
    /// Most distinct warnings tracked at once; the oldest is evicted (and its
    /// pending count flushed) when a new one arrives. Also bounds the summaries
    /// waiting for the flusher.
    pub capacity: usize,
    /// Targets whose warnings are coalesced, matched as module prefixes.
    pub targets: Vec<String>,
    /// Diagnostic codes whose warnings are coalesced. A trailing `*` matches a
    /// prefix, as in `W-P2P-*`.
    pub codes: Vec<String>,
    /// Use ASCII in the summary text.
    pub ascii: bool,
}

impl Default for DedupConfig {
    fn default() -> Self {
        Self {
            window: Duration::from_secs(10),
            capacity: 256,
            // Per-peer churn: dials, req/resp failures and discovery, which a
            // misbehaving or slow peer can repeat many times a second.
            targets: vec![
                "ethlambda_p2p::req_resp".to_string(),
                "ethlambda_p2p::discovery".to_string(),
                "ethlambda_p2p::beacon::handler".to_string(),
                "ethrex_p2p::discovery".to_string(),
            ],
            codes: vec![
                "W-P2P-*".to_string(),
                "W-GOSSIP-*".to_string(),
                "W-DA-*".to_string(),
            ],
            ascii: false,
        }
    }
}

impl DedupConfig {
    fn target_allowed(&self, target: &str) -> bool {
        self.targets.iter().any(|allowed| {
            target
                .strip_prefix(allowed.as_str())
                .is_some_and(|rest| rest.is_empty() || rest.starts_with("::"))
        })
    }

    fn code_allowed(&self, code: &str) -> bool {
        self.codes
            .iter()
            .any(|allowed| match allowed.strip_suffix('*') {
                Some(prefix) => code
                    .get(..prefix.len())
                    .is_some_and(|head| head.eq_ignore_ascii_case(prefix)),
                None => code.eq_ignore_ascii_case(allowed),
            })
    }
}

struct Bucket {
    started: Instant,
    suppressed: u64,
    subsystem: Subsystem,
    code: Option<String>,
    message: String,
}

/// A summary waiting to be emitted.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Summary {
    /// Key of the coalesced warning.
    key: u64,
    count: u64,
    started: Instant,
    ended: Instant,
    subsystem: Subsystem,
    code: Option<String>,
    message: String,
}

impl Summary {
    fn from_bucket(key: u64, bucket: &Bucket, now: Instant) -> Self {
        Self {
            key,
            count: bucket.suppressed,
            started: bucket.started,
            ended: now,
            subsystem: bucket.subsystem,
            code: bucket.code.clone(),
            message: bucket.message.clone(),
        }
    }

    /// Folds a later summary of the same warning into this one.
    fn absorb(&mut self, later: Summary) {
        self.count = self.count.saturating_add(later.count);
        self.started = self.started.min(later.started);
        self.ended = self.ended.max(later.ended);
    }

    fn text(&self, ascii: bool) -> String {
        let glyphs = Glyphs::for_mode(ascii);
        let elapsed = self.ended.saturating_duration_since(self.started);
        let seconds = elapsed.as_secs_f64();
        let elapsed = if seconds < 10.0 {
            format!("{seconds:.1}s")
        } else {
            format_duration_secs(elapsed.as_secs())
        };
        format!(
            "{} previous warning repeated {}{} in last {}",
            glyphs.continuation, self.count, glyphs.times, elapsed
        )
    }
}

#[derive(Default)]
struct State {
    buckets: HashMap<u64, Bucket>,
    /// Summaries of buckets that were evicted or restarted, waiting for the
    /// flusher. Holds at most the configured capacity; see [`State::push_ready`].
    ready: VecDeque<Summary>,
    /// Repeats whose summary was dropped because `ready` was full.
    overflow: u64,
    /// Set under the lock when shutdown begins: from then on nothing is suppressed.
    shut_down: bool,
}

/// Summaries due for emission.
#[derive(Default)]
struct Due {
    summaries: Vec<Summary>,
    /// Repeats whose summary was dropped because the queue was full.
    overflow: u64,
}

impl State {
    /// Queues a summary for the flusher, keeping at most `capacity` queued. When
    /// the queue is full, a queued summary of the same warning absorbs the new
    /// one; otherwise the oldest is dropped and its repeats are counted in
    /// `overflow`, which is reported with the next flush.
    fn push_ready(&mut self, summary: Summary, capacity: usize) {
        if self.ready.len() >= capacity {
            if let Some(queued) = self
                .ready
                .iter_mut()
                .find(|queued| queued.key == summary.key)
            {
                queued.absorb(summary);
                return;
            }
            while self.ready.len() >= capacity {
                let Some(dropped) = self.ready.pop_front() else {
                    break;
                };
                self.overflow = self.overflow.saturating_add(dropped.count);
            }
        }
        self.ready.push_back(summary);
    }

    /// Takes the summaries that are due: everything when `all`, otherwise those
    /// whose window has passed. Buckets whose window has passed are dropped.
    fn take_due(&mut self, all: bool, window: Duration, now: Instant) -> Due {
        let mut summaries: Vec<Summary> = self.ready.drain(..).collect();
        self.buckets.retain(|key, bucket| {
            let expired = now.saturating_duration_since(bucket.started) >= window;
            if bucket.suppressed > 0 && (all || expired) {
                summaries.push(Summary::from_bucket(*key, bucket, now));
                bucket.suppressed = 0;
                bucket.started = now;
            }
            !expired
        });
        Due {
            summaries,
            overflow: std::mem::take(&mut self.overflow),
        }
    }
}

struct Shared {
    config: DedupConfig,
    state: Mutex<State>,
    wake: Condvar,
    /// Set once shut down: the filter then passes every event.
    passthrough: AtomicBool,
    stop: AtomicBool,
    dispatch: OnceLock<WeakDispatch>,
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        // A panic while holding the lock leaves only counters behind; keep going.
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Records one coalescible warning. Returns whether to show it.
    fn observe(&self, key: u64, event: &Event<'_>, fields: &EventFields) -> bool {
        let now = Instant::now();
        let window = self.config.window;
        let capacity = self.config.capacity.max(1);
        let mut state = self.lock();
        // Shutdown may have begun after the caller's lock-free check.
        if state.shut_down {
            return true;
        }

        if let Some(bucket) = state.buckets.get_mut(&key) {
            if now.saturating_duration_since(bucket.started) < window {
                bucket.suppressed += 1;
                return false;
            }
            let summary = (bucket.suppressed > 0).then(|| Summary::from_bucket(key, bucket, now));
            bucket.started = now;
            bucket.suppressed = 0;
            if let Some(summary) = summary {
                state.push_ready(summary, capacity);
                self.wake.notify_one();
            }
            return true;
        }

        if state.buckets.len() >= capacity
            && let Some(oldest) = state
                .buckets
                .iter()
                .min_by_key(|(_, bucket)| bucket.started)
                .map(|(key, _)| *key)
            && let Some(evicted) = state.buckets.remove(&oldest)
            && evicted.suppressed > 0
        {
            state.push_ready(Summary::from_bucket(oldest, &evicted, now), capacity);
            self.wake.notify_one();
        }

        let message = preview_message(fields.message().unwrap_or(""));
        state.buckets.insert(
            key,
            Bucket {
                started: now,
                suppressed: 0,
                subsystem: fields
                    .component()
                    .unwrap_or_else(|| Subsystem::from_target(event.metadata().target())),
                code: fields.code().map(str::to_string),
                message,
            },
        );
        true
    }

    /// Takes the summaries that are due; see [`State::take_due`].
    fn take_due(&self, all: bool) -> Due {
        self.lock()
            .take_due(all, self.config.window, Instant::now())
    }

    fn emit(&self, due: Due) {
        let Due {
            summaries,
            overflow,
        } = due;
        if summaries.is_empty() && overflow == 0 {
            return;
        }
        let ascii = self.config.ascii;
        let emit_all = || {
            if overflow > 0 {
                let glyphs = Glyphs::for_mode(ascii);
                tracing::warn!(
                    target: DEDUP_SUMMARY_TARGET,
                    dedup_bypass = true,
                    coalesce_summary = true,
                    "{} {overflow} more repeated warnings were not summarized: too many \
                     summaries were pending",
                    glyphs.continuation
                );
            }
            for summary in &summaries {
                tracing::warn!(
                    target: DEDUP_SUMMARY_TARGET,
                    dedup_bypass = true,
                    coalesce_summary = true,
                    component = summary.subsystem.name(),
                    code = summary.code.as_deref(),
                    warning = summary.message.as_str(),
                    "{}",
                    summary.text(ascii)
                );
            }
        };
        match self.dispatch.get().and_then(WeakDispatch::upgrade) {
            Some(dispatch) => dispatcher::with_default(&dispatch, emit_all),
            None => emit_all(),
        }
    }
}

/// Hashes a message with every word that contains a digit replaced by `#`, so
/// `peer 0x12ab timed out after 30s` and `peer 0x99ff timed out after 31s` match.
/// Credentials and secret assignments are masked first
/// ([`redact_credentials`]), so two warnings that differ only in a secret
/// share one fingerprint and one summary, and no secret feeds the hash.
fn message_fingerprint(message: &str, hasher: &mut DefaultHasher) {
    let message = redact_credentials(message);
    let bytes = message.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index].is_ascii_alphanumeric() {
            let start = index;
            while index < bytes.len() && bytes[index].is_ascii_alphanumeric() {
                index += 1;
            }
            let word = &bytes[start..index];
            if word.iter().any(u8::is_ascii_digit) {
                hasher.write_u8(b'#');
            } else {
                hasher.write(word);
            }
        } else {
            hasher.write_u8(bytes[index]);
            index += 1;
        }
    }
}

/// Coalesces repeated warnings on the console. See the module docs.
#[derive(Clone)]
pub struct DedupFilter {
    shared: Arc<Shared>,
}

/// Owns the flusher thread; flushes and turns coalescing off when shut down.
pub struct DedupHandle {
    shared: Arc<Shared>,
    flusher_done: Option<mpsc::Receiver<()>>,
}

impl DedupFilter {
    pub fn new(config: DedupConfig) -> (DedupFilter, DedupHandle) {
        let shared = Arc::new(Shared {
            config,
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            passthrough: AtomicBool::new(false),
            stop: AtomicBool::new(false),
            dispatch: OnceLock::new(),
        });
        let (done_sender, done_receiver) = mpsc::channel();
        let flusher_shared = Arc::clone(&shared);
        let flusher = thread::Builder::new()
            .name("ethlambda-log-dedup".to_string())
            .spawn(move || {
                run_flusher(&flusher_shared);
                let _ = done_sender.send(());
            });
        let flusher_done = match flusher {
            Ok(_) => Some(done_receiver),
            Err(error) => {
                // Without a flusher, suppressed repeats might never be reported:
                // show every warning instead.
                shared.lock().shut_down = true;
                shared.passthrough.store(true, Ordering::Release);
                eprintln!(
                    "ethlambda: could not start the log coalescing thread ({error}); repeated \
                     warnings will not be coalesced"
                );
                None
            }
        };
        let handle = DedupHandle {
            shared: Arc::clone(&shared),
            flusher_done,
        };
        (DedupFilter { shared }, handle)
    }

    /// A filter that coalesces nothing and a handle with no thread behind it:
    /// what a process that must not start threads of its own uses
    /// ([`crate::config::RuntimePolicy::Shadow`]).
    pub fn passthrough(config: DedupConfig) -> (DedupFilter, DedupHandle) {
        let shared = Arc::new(Shared {
            config,
            state: Mutex::new(State::default()),
            wake: Condvar::new(),
            passthrough: AtomicBool::new(true),
            stop: AtomicBool::new(true),
            dispatch: OnceLock::new(),
        });
        shared.lock().shut_down = true;
        let handle = DedupHandle {
            shared: Arc::clone(&shared),
            flusher_done: None,
        };
        (DedupFilter { shared }, handle)
    }

    /// Whether this filter coalesces anything.
    pub fn is_passthrough(&self) -> bool {
        self.shared.passthrough.load(Ordering::Acquire)
    }

    fn should_show(&self, event: &Event<'_>) -> bool {
        let metadata = event.metadata();
        if *metadata.level() != Level::WARN
            || metadata.target() == DEDUP_SUMMARY_TARGET
            || self.shared.passthrough.load(Ordering::Acquire)
        {
            return true;
        }
        let config = &self.shared.config;
        with_event_fields(event, |fields| {
            if fields.dedup_bypass || fields.coalesce_summary {
                return true;
            }
            let code = fields.code();
            let coalescible = config.target_allowed(metadata.target())
                || code.is_some_and(|code| config.code_allowed(code));
            if !coalescible {
                return true;
            }
            let mut hasher = DefaultHasher::new();
            metadata.target().hash(&mut hasher);
            match code {
                Some(code) => code.to_ascii_uppercase().hash(&mut hasher),
                None => metadata.callsite().hash(&mut hasher),
            }
            message_fingerprint(fields.message().unwrap_or(""), &mut hasher);
            self.shared.observe(hasher.finish(), event, fields)
        })
    }
}

fn run_flusher(shared: &Shared) {
    let tick = (shared.config.window / 4).clamp(Duration::from_millis(10), Duration::from_secs(1));
    loop {
        {
            let state = shared.lock();
            let has_ready = !state.ready.is_empty();
            if !has_ready && !shared.stop.load(Ordering::Acquire) {
                let _ = shared
                    .wake
                    .wait_timeout(state, tick)
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
            }
        }
        if shared.stop.load(Ordering::Acquire) {
            return;
        }
        let due = shared.take_due(false);
        shared.emit(due);
    }
}

impl DedupHandle {
    /// Tells the filter which dispatcher to emit summaries through. Without it,
    /// summaries go to whatever dispatcher is current on the emitting thread.
    pub fn attach(&self, dispatch: &Dispatch) {
        let _ = self.shared.dispatch.set(dispatch.downgrade());
    }

    /// Emits a summary for every warning with pending repeats.
    pub fn flush_now(&self) {
        let due = self.shared.take_due(true);
        self.shared.emit(due);
    }

    /// Turns coalescing off, emits pending summaries and stops the flusher,
    /// waiting at most `timeout` for it. Idempotent.
    pub fn shutdown(&mut self, timeout: Duration) {
        // Turn coalescing off and take what is pending in one step under the lock:
        // a warning racing shutdown is then either counted before the final take
        // or shown, never suppressed afterwards.
        let due = {
            let mut state = self.shared.lock();
            state.shut_down = true;
            self.shared.passthrough.store(true, Ordering::Release);
            state.take_due(true, self.shared.config.window, Instant::now())
        };
        self.shared.emit(due);
        self.shared.stop.store(true, Ordering::Release);
        self.shared.wake.notify_all();
        if let Some(done) = self.flusher_done.take() {
            let _ = done.recv_timeout(timeout);
        }
    }
}

impl Drop for DedupHandle {
    fn drop(&mut self) {
        self.shutdown(Duration::from_secs(1));
    }
}

impl<S> Filter<S> for DedupFilter {
    fn enabled(&self, _metadata: &Metadata<'_>, _cx: &Context<'_, S>) -> bool {
        true
    }

    fn callsite_enabled(&self, _metadata: &'static Metadata<'static>) -> Interest {
        // Combined with `And`, `always` defers the callsite decision to the level filter.
        Interest::always()
    }

    fn event_enabled(&self, event: &Event<'_>, _cx: &Context<'_, S>) -> bool {
        self.should_show(event)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        // `And` takes the most restrictive hint and drops it when either side has
        // none, which would disable the global max-level fast path.
        Some(LevelFilter::TRACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fingerprint(message: &str) -> u64 {
        let mut hasher = DefaultHasher::new();
        message_fingerprint(message, &mut hasher);
        hasher.finish()
    }

    #[test]
    fn fingerprints_ignore_numbers_and_ids() {
        assert_eq!(
            fingerprint("peer 0x12ab timed out after 30s"),
            fingerprint("peer 0x99ff timed out after 31s")
        );
        assert_ne!(
            fingerprint("peer timed out"),
            fingerprint("peer disconnected")
        );
    }

    #[test]
    fn warnings_that_differ_only_in_a_secret_share_one_fingerprint() {
        for (first, second) in [
            (
                "relay refused password=\"first pass phrase\" for peer",
                "relay refused password=\"another secret entirely\" for peer",
            ),
            (
                "signer at https://alice:hunter@signer.example/ refused",
                "signer at https://bob:swordfish@signer.example/ refused",
            ),
            ("jwt_secret: abcdef rejected", "jwt_secret: zyxwvu rejected"),
            // Blanks before the separator.
            (
                "relay refused password = \"my secret\" for peer",
                "relay refused password = \"other words here\" for peer",
            ),
            // A scheme word opening a secret that is not an authorization
            // header is part of the secret.
            (
                "relay refused password = \"basic hunter2\" for peer",
                "relay refused password = \"token swordfish\" for peer",
            ),
        ] {
            assert_eq!(fingerprint(first), fingerprint(second), "{first}");
        }
        // The redaction does not merge warnings about different things.
        assert_ne!(
            fingerprint("relay refused password=\"x\" for peer"),
            fingerprint("relay accepted password=\"x\" for peer")
        );
    }

    #[test]
    fn a_passthrough_filter_starts_no_thread_and_coalesces_nothing() {
        let (filter, mut handle) = DedupFilter::passthrough(DedupConfig::default());
        assert!(filter.is_passthrough());
        assert!(handle.flusher_done.is_none());
        // Shutting it down is immediate and idempotent.
        handle.shutdown(Duration::from_millis(1));
        handle.shutdown(Duration::from_millis(1));
        assert!(filter.is_passthrough());
    }

    #[test]
    fn allowlists_match_prefixes_and_wildcards() {
        let config = DedupConfig::default();
        assert!(config.target_allowed("ethlambda_p2p::req_resp"));
        assert!(config.target_allowed("ethlambda_p2p::req_resp::handlers"));
        assert!(config.target_allowed("ethrex_p2p::discovery::server"));
        assert!(!config.target_allowed("ethlambda_p2p::req_respx"));
        assert!(!config.target_allowed("ethlambda_blockchain"));
        assert!(config.code_allowed("W-P2P-001"));
        assert!(config.code_allowed("w-p2p-003"));
        assert!(config.code_allowed("W-GOSSIP-001"));
        assert!(config.code_allowed("W-DA-001"));
        assert!(!config.code_allowed("W-VAL-001"));
        assert!(!config.code_allowed("E-SIGN-001"));
        assert!(!config.code_allowed("W-P2"));
    }

    fn summary(key: u64, count: u64) -> Summary {
        let ended = Instant::now();
        Summary {
            key,
            count,
            started: ended.checked_sub(Duration::from_secs(10)).unwrap_or(ended),
            ended,
            subsystem: Subsystem::P2p,
            code: None,
            message: "x".to_string(),
        }
    }

    #[test]
    fn a_preview_is_scrubbed_before_it_is_cut() {
        // A credential straddling the cut, whatever its length: the cut
        // never leaves a part of it unmasked.
        for pad in 120..MESSAGE_PREVIEW_CHARS {
            let filler = "x".repeat(pad);
            let previews: Vec<String> = ["hunter2hunter2", "s3cr3t-s3cr3t-z"]
                .into_iter()
                .map(|secret| {
                    preview_message(&format!(
                        "{filler} https://user:{secret}@relay.example/ password=\"{secret} two\" \u{1b}[2J"
                    ))
                })
                .collect();
            for preview in &previews {
                assert!(preview.chars().count() <= MESSAGE_PREVIEW_CHARS);
                for fragment in ["hunter", "s3cr3t", "\u{1b}"] {
                    assert!(!preview.contains(fragment), "{pad}: {preview}");
                }
            }
            assert_eq!(previews[0], previews[1], "{pad}");
        }
    }

    #[test]
    fn summary_text_in_unicode_and_ascii() {
        let summary = summary(1, 4);
        assert_eq!(
            summary.text(false),
            "↳ previous warning repeated 4× in last 10s"
        );
        assert_eq!(
            summary.text(true),
            "-> previous warning repeated 4x in last 10s"
        );
    }

    #[test]
    fn pending_summaries_never_exceed_the_capacity() {
        let capacity = 4;
        let mut state = State::default();
        for key in 0..20 {
            state.push_ready(summary(key, 3), capacity);
            assert!(
                state.ready.len() <= capacity,
                "{} queued",
                state.ready.len()
            );
        }
        assert_eq!(state.ready.len(), capacity);
        // The 16 oldest were dropped and their repeats counted.
        assert_eq!(state.overflow, 16 * 3);
        let keys: Vec<u64> = state.ready.iter().map(|queued| queued.key).collect();
        assert_eq!(keys, vec![16, 17, 18, 19]);

        // A full queue folds a later summary of a queued warning into it.
        let queued = state.ready.iter().find(|queued| queued.key == 17).unwrap();
        let later = Summary {
            count: 5,
            started: queued.ended,
            ended: queued.ended + Duration::from_secs(4),
            ..queued.clone()
        };
        state.push_ready(later, capacity);
        assert_eq!(state.ready.len(), capacity);
        assert_eq!(state.overflow, 16 * 3);
        let merged = state.ready.iter().find(|queued| queued.key == 17).unwrap();
        assert_eq!(merged.count, 3 + 5);
        assert_eq!(
            merged.ended.saturating_duration_since(merged.started),
            Duration::from_secs(14)
        );

        // Taking them empties the queue and reports the overflow once.
        let due = state.take_due(true, Duration::from_secs(10), Instant::now());
        assert_eq!(due.summaries.len(), capacity);
        assert_eq!(due.overflow, 16 * 3);
        assert!(state.ready.is_empty());
        assert_eq!(state.overflow, 0);
    }
}
