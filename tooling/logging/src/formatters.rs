//! The event formatter behind all four layouts: pretty, compact, logfmt, JSON.
//!
//! Every layout carries the same information. Pretty and compact are for people:
//! they render `*_bytes`, `*_ms` and `*_secs` fields in human units, and pretty
//! shortens hashes and roots at INFO and above. Logfmt and JSON are for machines
//! and keep raw values: full roots, plain numbers, and JSON numbers and booleans
//! as such. Only pretty may carry ANSI colors; no layout ever carries OSC
//! sequences.
//!
//! Pretty writes the fields a consensus reader scans for first, whatever order
//! the event recorded them in: `slot`, `epoch`, the root, the outcome, the
//! deadline, the proposer and an import's timings ([`PRIORITY_FIELDS`]), under
//! short keys at INFO and above ([`display_key`]). On terminals at least
//! [`NARROW_WIDTH`] wide the short messages and the identifiers recurring rows
//! share are padded to fixed widths ([`pretty_column`]), so consecutive import
//! or duty rows read as a table. Padding only ever follows a value: nothing
//! comes between `key=` and what it holds. A value wider than its column is
//! written whole, never cut.
//!
//! Pretty never lets a line run past the terminal: a field that would is moved,
//! whole, to a continuation row that starts under the separator (`│`), so text
//! never wraps back to the timestamp column. Widths are display columns
//! (`unicode-width`), so wide glyphs and combining marks line up.
//!
//! At DEBUG and TRACE every layout adds the event's Rust target and its active
//! spans, root first, each with the fields it recorded (`name{key=value ...}`).
//!
//! JSON lines also carry the event's global sequence number (`seq`), its
//! repo-relative source location (`src`), its event id (`event_id`, the one it
//! names or one derived from its component and message), and, when the event
//! names them, its correlation id (`corr_id`) and diagnostic code (`code`) at
//! the top level (see [`crate::causal`]). A field from outside the node
//! ([`is_tainted_field`]) is listed in `tainted_fields`, and a text value of one
//! is replaced by its [`quarantine_untrusted`] digest. Logfmt writes `corr_id=`
//! after the event id, and compact after the hint, at every level, so the
//! default compact file keeps the correlation of INFO lines (`sync:<id>`,
//! `blk:...`); pretty keeps it out of INFO and above, where it would only add
//! noise on a terminal, and writes it next to the target at DEBUG and TRACE.
//!
//! Events on [`BANNER_TARGET`] are art: a pretty console writes their message
//! exactly as it is, with no prefix, and no other layout writes them at all.

use std::{
    borrow::Cow,
    cell::RefCell,
    fmt::{self, Debug, Write},
    time::SystemTime,
};

use tracing::{
    Event, Level, Metadata, Subscriber,
    field::{Field, Visit},
};
use tracing_subscriber::{
    field::{MakeVisitor, RecordFields, VisitOutput},
    fmt::{
        FmtContext, FormatEvent, FormatFields, FormattedFields,
        format::{DefaultFields, Writer},
    },
    registry::LookupSpan,
};
use unicode_width::UnicodeWidthStr;

use crate::{
    causal::{self, CORR_ID_FIELD},
    config::LogFormat,
    flight_recorder::{FlightEvent, MAX_TEXT_BYTES, clean_bounded, truncate_text},
    palette::{
        CHROME_STYLE, Glyphs, HINT_STYLE, IDENT_STYLE, RESET, level_label, level_style,
        subsystem_style,
    },
    sanitize::{REDACTED, is_secret_field, sanitize, sanitize_inline},
    subsystem::{BADGE_WIDTH, Subsystem},
    taint::{QUARANTINE_PREVIEW_CHARS, is_tainted_field, quarantine_untrusted, redact_credentials},
    widgets::{
        self, format_utc_rfc3339, terminal_width, write_bytes, write_duration_ms,
        write_duration_secs, write_utc_pretty, write_utc_rfc3339,
    },
};

/// Target of art written as it is on a pretty console only: the startup and
/// fork-activation banners. Every other sink refuses it.
pub const BANNER_TARGET: &str = "ethlambda_logging::banner";

/// Field holding a diagnostic code such as `W-VAL-001`.
pub const CODE_FIELD: &str = "code";
/// Field holding an actionable hint for the operator.
pub const HINT_FIELD: &str = "hint";
/// Field overriding the subsystem badge.
pub const COMPONENT_FIELD: &str = "component";
/// Boolean field exempting an event from coalescing.
pub const DEDUP_BYPASS_FIELD: &str = "dedup_bypass";
/// Boolean field marking a coalescing summary.
pub const COALESCE_SUMMARY_FIELD: &str = "coalesce_summary";
/// Field holding a stable identifier for the event, such as `node.started`.
/// JSON writes it as the top-level `event_id`; pretty and compact leave it out.
pub const EVENT_ID_FIELD: &str = "event_id";
/// Field naming the invariant an event reports as broken, such as
/// `block.state_root`.
pub const INVARIANT_FIELD: &str = "invariant";
/// Field holding the value the invariant expected.
pub const EXPECTED_FIELD: &str = "expected";
/// Field holding the value actually observed.
pub const ACTUAL_FIELD: &str = "actual";

/// Event ids of the best-known events, by message. Any other event gets one
/// derived from its component and message (see [`derive_event_id`]).
const WELL_KNOWN_EVENT_IDS: &[(&str, &str)] = &[
    ("Starting ethlambda", "node.started"),
    ("Shutdown signal received", "node.shutdown.signal"),
    ("Shutdown complete", "node.shutdown.complete"),
    ("Published block", "lean.block.published"),
    ("Published attestation", "lean.attestation.published"),
    (
        "Glamsterdam is live: imported the first gloas block",
        "beacon.fork.glamsterdam_activated",
    ),
];

/// Most characters a derived event id takes from the message.
const EVENT_ID_MESSAGE_CHARS: usize = 40;

/// Top folders of the repository; a source path is cut back to the first one.
const SOURCE_ROOTS: [&str; 3] = ["crates/", "bin/", "tooling/"];

/// Below this many columns the pretty layout uses single spaces between its
/// sections and fields, and no badge or column padding. Timestamp and level
/// label stay whole.
pub const NARROW_WIDTH: usize = 100;

/// Display columns after the start of a short message where the pretty layout
/// writes the first field, so recurring events' fields start in one column.
const MESSAGE_COLUMN: usize = 16;

/// Blank columns between two fields of a pretty row.
const FIELD_GAP: usize = 1;

/// Target of the warning `spawned-concurrency` logs, in builds with debug
/// assertions, when a task holds its worker thread too long. Its fields are
/// `Debug` text meant for a debugger, so pretty writes them as `task=32
/// elapsed=22.8ms target=<actor>::<method>`
/// ([`EventFormatter::write_blocking_task_fields`]).
const BLOCKING_TASK_TARGET: &str = "spawned_concurrency::tasks::actor::warn_on_block";

/// What pretty writes as the message of a [`BLOCKING_TASK_TARGET`] event.
const BLOCKING_TASK_MESSAGE: &str = "Blocking task";

/// Display columns of the pretty layout's clock, `HH:MM:SS.mmmZ`.
const PRETTY_CLOCK_WIDTH: usize = 13;

/// The fields pretty writes first, in this order, so the slot, the block and
/// how it went stay on the first row even on an 80-column terminal. Each group
/// lists names that mean the same thing; within a group, event order is kept.
pub const PRIORITY_FIELDS: &[&[&str]] = &[
    &["slot"],
    &["epoch"],
    &["root", "block_root"],
    &["outcome", "status"],
    &["deadline", "deadline_ms"],
    &["proposer"],
    // A block import's timings: each side of the Engine API, the whole, then
    // how late after its slot's start it ended.
    &["cl_ms"],
    &["el_wait_ms"],
    &["new_payload_ms"],
    &["e2e_ms"],
    &["slot_offset_ms"],
    &["payload"],
];

/// Shorter keys the pretty layout shows at INFO and above; every other layout
/// keeps the full names, which the offline tools read. Values are still
/// formatted by their full name (`slot_offset_ms` is milliseconds).
fn display_key(name: &'static str) -> &'static str {
    match name {
        "epoch" => "ep",
        "block_root" => "root",
        "proposer" => "prop",
        "cl_ms" => "cl",
        "el_wait_ms" => "el",
        "new_payload_ms" => "new_payload",
        "e2e_ms" => "e2e",
        "slot_offset_ms" => "lag",
        "head_slot" => "head",
        "justified_slot" => "justified",
        "finalized_slot" => "finalized",
        "duration_secs" => "duration",
        "elapsed_secs" => "elapsed",
        other => other,
    }
}

/// `text` without the one pair of double quotes `Debug` puts around a string.
fn without_debug_quotes(text: &str) -> &str {
    text.strip_prefix('"')
        .and_then(|text| text.strip_suffix('"'))
        .unwrap_or(text)
}

/// The number in a task id's `Debug` text, `Id(32)`.
fn task_number(text: &str) -> &str {
    text.strip_prefix("Id(")
        .and_then(|text| text.strip_suffix(')'))
        .unwrap_or(text)
}

/// The actor and method a spawned future's type name stands for:
/// `...::ActorRef<my_crate::MyActor>::spawn::{{closure}}` is
/// `my_crate::MyActor::spawn`. A name of another shape only loses its closure
/// suffix.
fn future_name(type_name: &str) -> Cow<'_, str> {
    let mut name = type_name;
    while let Some(outer) = name.strip_suffix("::{{closure}}") {
        name = outer;
    }
    let Some(generic) = name.strip_prefix("spawned_concurrency::tasks::actor::ActorRef<") else {
        return Cow::Borrowed(name);
    };
    // The bracket that closes `ActorRef<`, past any the actor's own type has.
    // The count starts at one and the search stops when it reaches zero, so
    // it never goes below; saturating keeps any input, however many `<` it
    // opens, from overflowing it.
    let mut depth: usize = 1;
    let close = generic.find(|c| {
        match c {
            '<' => depth = depth.saturating_add(1),
            '>' => depth = depth.saturating_sub(1),
            _ => {}
        }
        depth == 0
    });
    match close.map(|at| (&generic[..at], &generic[at + 1..])) {
        Some((actor, "")) => Cow::Borrowed(actor),
        Some((actor, method)) if method.starts_with("::") => Cow::Owned(format!("{actor}{method}")),
        _ => Cow::Borrowed(name),
    }
}

/// Whether pretty colors a field's value as an identifier: slots, epochs,
/// roots, checkpoints, validator indices and peers.
fn is_identifier_field(name: &str) -> bool {
    matches!(
        name,
        "slot"
            | "epoch"
            | "root"
            | "block_root"
            | "parent_root"
            | "state_root"
            | "head_root"
            | "head"
            | "justified"
            | "finalized"
            | "validator"
            | "validator_id"
            | "validator_index"
            | "proposer"
            | "peer"
            | "peer_id"
    ) || name.ends_with("_slot")
        || name.ends_with("_epoch")
        || name.ends_with("_root")
        || name.ends_with("_checkpoint")
}

/// A recorded field value. Strings live in the collector's arena.
#[derive(Clone, Copy, Debug, PartialEq)]
enum FieldValue {
    I64(i64),
    U64(u64),
    I128(i128),
    U128(u128),
    F64(f64),
    Bool(bool),
    /// Text in the arena. `literal` when it was recorded as a string
    /// (`field = "text"`, a `&str`), not through `Display` or `Debug`: compact
    /// quotes those, as `tracing`'s default formatter always has.
    Str {
        start: usize,
        end: usize,
        literal: bool,
    },
}

/// Fields of one event, with the well-known ones pulled out. String values are
/// appended to one arena so recording an event allocates nothing once the
/// per-thread collector has grown.
#[derive(Default)]
pub(crate) struct EventFields {
    arena: String,
    message: Option<(usize, usize)>,
    code: Option<(usize, usize)>,
    hint: Option<(usize, usize)>,
    component: Option<(usize, usize)>,
    event_id: Option<(usize, usize)>,
    corr_id: Option<(usize, usize)>,
    pub(crate) dedup_bypass: bool,
    pub(crate) coalesce_summary: bool,
    fields: Vec<(&'static str, FieldValue)>,
}

/// Arena capacity above which a collector is shrunk after use, so one huge event
/// doesn't pin memory on its thread.
const ARENA_RETAIN_LIMIT: usize = 64 * 1024;

impl EventFields {
    fn clear(&mut self) {
        self.arena.clear();
        if self.arena.capacity() > ARENA_RETAIN_LIMIT {
            self.arena.shrink_to(ARENA_RETAIN_LIMIT);
        }
        self.message = None;
        self.code = None;
        self.hint = None;
        self.component = None;
        self.event_id = None;
        self.corr_id = None;
        self.dedup_bypass = false;
        self.coalesce_summary = false;
        self.fields.clear();
    }

    fn text(&self, (start, end): (usize, usize)) -> &str {
        &self.arena[start..end]
    }

    pub(crate) fn message(&self) -> Option<&str> {
        self.message.map(|span| self.text(span))
    }

    pub(crate) fn code(&self) -> Option<&str> {
        self.code.map(|span| self.text(span))
    }

    pub(crate) fn hint(&self) -> Option<&str> {
        self.hint.map(|span| self.text(span))
    }

    pub(crate) fn component(&self) -> Option<Subsystem> {
        self.component
            .and_then(|span| Subsystem::from_name(self.text(span)))
    }

    /// The event id the event names itself, if any.
    fn event_id(&self) -> Option<&str> {
        self.event_id
            .map(|span| self.text(span))
            .filter(|id| !id.is_empty())
    }

    /// The correlation id the event names, if any.
    fn corr_id(&self) -> Option<&str> {
        self.corr_id
            .map(|span| self.text(span))
            .filter(|id| !id.is_empty())
    }

    /// The first field called `name`, among the ones without a slot of their own.
    fn field(&self, name: &str) -> Option<FieldValue> {
        self.fields
            .iter()
            .find(|(field, _)| *field == name)
            .map(|&(_, value)| value)
    }

    /// [`Self::field`] when it was recorded as text.
    fn field_text(&self, name: &str) -> Option<&str> {
        match self.field(name)? {
            FieldValue::Str { start, end, .. } => Some(&self.arena[start..end]),
            _ => None,
        }
    }

    fn assign_text(&mut self, field: &Field, span: (usize, usize), literal: bool) {
        match field.name() {
            "message" => self.message = Some(span),
            CODE_FIELD => self.code = Some(span),
            HINT_FIELD => self.hint = Some(span),
            COMPONENT_FIELD => self.component = Some(span),
            EVENT_ID_FIELD => self.event_id = Some(span),
            CORR_ID_FIELD => self.corr_id = Some(span),
            name => self.fields.push((
                name,
                FieldValue::Str {
                    start: span.0,
                    end: span.1,
                    literal,
                },
            )),
        }
    }

    /// Builds a collector holding only a message, for lines that have no event.
    fn with_message(message: &str) -> Self {
        let mut fields = EventFields::default();
        fields.arena.push_str(message);
        fields.message = Some((0, message.len()));
        fields
    }
}

impl EventFields {
    /// Records [`REDACTED`] for a field whose value is a secret
    /// ([`is_secret_field`]), and returns whether it did. Every layout and the
    /// flight recorder read values from here, so none ever sees the secret.
    fn record_if_secret(&mut self, field: &Field) -> bool {
        if !is_secret_field(field.name()) {
            return false;
        }
        let start = self.arena.len();
        self.arena.push_str(REDACTED);
        let end = self.arena.len();
        self.assign_text(field, (start, end), false);
        true
    }
}

impl Visit for EventFields {
    fn record_str(&mut self, field: &Field, value: &str) {
        if self.record_if_secret(field) {
            return;
        }
        let start = self.arena.len();
        self.arena.push_str(value);
        let end = self.arena.len();
        self.assign_text(field, (start, end), true);
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if self.record_if_secret(field) {
            return;
        }
        let start = self.arena.len();
        // Writing to a String never fails.
        let _ = write!(self.arena, "{value:?}");
        let end = self.arena.len();
        self.assign_text(field, (start, end), false);
    }

    fn record_bool(&mut self, field: &Field, value: bool) {
        match field.name() {
            DEDUP_BYPASS_FIELD => self.dedup_bypass = value,
            COALESCE_SUMMARY_FIELD => self.coalesce_summary = value,
            _ if self.record_if_secret(field) => {}
            name => self.fields.push((name, FieldValue::Bool(value))),
        }
    }

    fn record_i64(&mut self, field: &Field, value: i64) {
        if !self.record_if_secret(field) {
            self.fields.push((field.name(), FieldValue::I64(value)));
        }
    }

    fn record_u64(&mut self, field: &Field, value: u64) {
        if !self.record_if_secret(field) {
            self.fields.push((field.name(), FieldValue::U64(value)));
        }
    }

    fn record_i128(&mut self, field: &Field, value: i128) {
        if !self.record_if_secret(field) {
            self.fields.push((field.name(), FieldValue::I128(value)));
        }
    }

    fn record_u128(&mut self, field: &Field, value: u128) {
        if !self.record_if_secret(field) {
            self.fields.push((field.name(), FieldValue::U128(value)));
        }
    }

    fn record_f64(&mut self, field: &Field, value: f64) {
        if !self.record_if_secret(field) {
            self.fields.push((field.name(), FieldValue::F64(value)));
        }
    }
}

thread_local! {
    static FIELDS: RefCell<EventFields> = RefCell::new(EventFields::default());
}

/// Records `event` into the per-thread collector and passes it to `f`. If the
/// collector is already in use (an event logged while formatting another one),
/// a fresh collector is used instead.
pub(crate) fn with_event_fields<R>(event: &Event<'_>, f: impl FnOnce(&EventFields) -> R) -> R {
    let mut f = Some(f);
    let reused = FIELDS.try_with(|cell| match cell.try_borrow_mut() {
        Ok(mut fields) => {
            fields.clear();
            event.record(&mut *fields);
            let f = f.take().expect("closure is taken once");
            Some(f(&fields))
        }
        Err(_) => None,
    });
    match reused {
        Ok(Some(result)) => result,
        _ => {
            let mut fields = EventFields::default();
            event.record(&mut fields);
            let f = f.take().expect("closure is taken once");
            f(&fields)
        }
    }
}

/// Whether a field holds a hash or root that the pretty layout may shorten.
fn is_hash_field(name: &str) -> bool {
    name == "hash" || name == "root" || name.ends_with("_hash") || name.ends_with("_root")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unit {
    Bytes,
    Millis,
    Secs,
}

fn unit_of(name: &str) -> Option<Unit> {
    if name == "bytes" || name.ends_with("_bytes") {
        Some(Unit::Bytes)
    } else if name.ends_with("_ms") {
        Some(Unit::Millis)
    } else if name.ends_with("_secs") {
        Some(Unit::Secs)
    } else {
        None
    }
}

/// The display columns the pretty layout pads a field's value to, for the
/// identifiers recurring rows share (block imports, head and checkpoint
/// updates, validator duties), sized for mainnet's values: a wider one is
/// written whole and only that row shifts. The padding follows the value, so a
/// value always touches its key and can be copied whole. Durations have no
/// column: their widths vary too much for the blanks to be worth the columns.
fn pretty_column(name: &str) -> usize {
    match name {
        "slot" | "head" | "head_slot" | "justified" | "finalized" | "justified_slot"
        | "finalized_slot" => 8,
        "epoch" => 6,
        "validator" | "validator_id" | "validator_index" | "proposer" => 7,
        "payload" => 5,
        "outcome" => 9,
        "pct" => 6,
        _ => 0,
    }
}

/// A number the pretty layout renders its own way.
#[derive(Clone, Copy, Debug, PartialEq)]
enum PrettyNumber {
    /// `29.0%`: always one decimal, so `29` and `30.1` read alike.
    Percent(f64),
    /// `3,120,116`: counts of things, never identifiers (a slot stays bare,
    /// so it can be copied into a query).
    Grouped(u64),
}

impl PrettyNumber {
    fn of(name: &str, value: FieldValue) -> Option<Self> {
        match name {
            "pct" => finite_number(value).map(PrettyNumber::Percent),
            "done" | "total" | "items" => unsigned_integer(value).map(PrettyNumber::Grouped),
            _ => None,
        }
    }

    fn write<W: Write + ?Sized>(self, out: &mut W) -> fmt::Result {
        match self {
            PrettyNumber::Percent(value) => write!(out, "{value:.1}%"),
            PrettyNumber::Grouped(value) => widgets::write_thousands(out, value),
        }
    }
}

/// A numeric value as a float; strings, booleans, NaN and infinities are not.
fn finite_number(value: FieldValue) -> Option<f64> {
    let number = match value {
        FieldValue::F64(value) => value,
        FieldValue::U64(value) => value as f64,
        FieldValue::I64(value) => value as f64,
        FieldValue::U128(value) => value as f64,
        FieldValue::I128(value) => value as f64,
        FieldValue::Bool(_) | FieldValue::Str { .. } => return None,
    };
    number.is_finite().then_some(number)
}

/// An integer value that fits a `u64`; floats and strings are not.
fn unsigned_integer(value: FieldValue) -> Option<u64> {
    match value {
        FieldValue::U64(value) => Some(value),
        FieldValue::I64(value) => u64::try_from(value).ok(),
        FieldValue::U128(value) => u64::try_from(value).ok(),
        FieldValue::I128(value) => u64::try_from(value).ok(),
        FieldValue::F64(_) | FieldValue::Bool(_) | FieldValue::Str { .. } => None,
    }
}

fn write_spaces<W: Write + ?Sized>(out: &mut W, count: usize) -> fmt::Result {
    for _ in 0..count {
        out.write_char(' ')?;
    }
    Ok(())
}

/// A fixed-size stack buffer, so human units can be measured before deciding
/// whether to quote them, without a heap allocation.
struct StackBuf {
    bytes: [u8; 64],
    len: usize,
}

impl StackBuf {
    fn new() -> Self {
        Self {
            bytes: [0; 64],
            len: 0,
        }
    }

    fn as_str(&self) -> &str {
        // Only whole `&str`s are ever copied in, so the prefix is valid UTF-8.
        std::str::from_utf8(&self.bytes[..self.len]).unwrap_or("")
    }
}

impl Write for StackBuf {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let end = self.len + s.len();
        if end > self.bytes.len() {
            return Err(fmt::Error);
        }
        self.bytes[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// Text rendered before it is written, so the pretty layout can measure it: on
/// the stack when it fits, as numbers and nearly every value do.
enum Rendered {
    Stack(StackBuf),
    Heap(String),
}

impl Rendered {
    /// `write` runs a second time, into a `String`, only when its text doesn't
    /// fit the stack buffer.
    fn new(write: impl Fn(&mut dyn Write) -> fmt::Result) -> Result<Self, fmt::Error> {
        let mut buffer = StackBuf::new();
        if write(&mut buffer).is_ok() {
            return Ok(Rendered::Stack(buffer));
        }
        let mut owned = String::new();
        write(&mut owned)?;
        Ok(Rendered::Heap(owned))
    }

    /// Untrusted text with credentials redacted and escapes stripped.
    fn clean(text: &str) -> Result<Self, fmt::Error> {
        Rendered::new(|out| write_clean(out, text))
    }

    fn as_str(&self) -> &str {
        match self {
            Rendered::Stack(buffer) => buffer.as_str(),
            Rendered::Heap(text) => text,
        }
    }
}

/// A piece of a pretty segment. Text parts must already be clean.
#[derive(Clone, Copy, Debug)]
enum Part<'t> {
    /// `key=`, dim.
    Key(&'t str),
    /// Other chrome, dim.
    Chrome(&'t str),
    Text(&'t str),
    /// An identifier's value (slot, root, validator, peer), cyan.
    Ident(&'t str),
}

impl Part<'_> {
    fn width(self) -> usize {
        match self {
            Part::Key(key) => key.width() + 1,
            Part::Chrome(text) | Part::Text(text) | Part::Ident(text) => text.width(),
        }
    }
}

/// Lays out what follows the separator of one pretty line. A segment (one
/// `key=value`, or one group of a compact row) is never split: when it would
/// run past the terminal width it starts a continuation row, which begins under
/// the separator with a dim `│`. Every style is closed before a line break.
struct PrettyFlow<'a> {
    formatter: &'a EventFormatter,
    glyphs: &'static Glyphs,
    /// Terminal columns.
    width: usize,
    /// At least [`NARROW_WIDTH`] columns: values are padded to their columns.
    wide: bool,
    /// Off for the lines tools parse one line at a time.
    wrap: bool,
    /// `key=value` fields show their short keys (see [`display_key`]).
    aliases: bool,
    shorten_hashes: bool,
    separator_column: usize,
    /// Blank columns between a continuation row's `│ ` and its first segment.
    indent: usize,
    /// Display column the next character lands in.
    column: usize,
    /// Whether the current row holds a segment yet.
    row_used: bool,
    /// Padding owed by the last segment, written only when another one follows
    /// on its row, so a row never ends in spaces.
    owed: usize,
    /// The gap before the next segment, instead of `gap`.
    next_gap: Option<usize>,
    /// Whether the next segment starts a new row whatever its width.
    break_owed: bool,
}

impl PrettyFlow<'_> {
    /// Accounts for a segment of `width` columns and writes what goes before
    /// it: the gap after the previous segment, or a new row when it doesn't fit
    /// (or one is owed).
    ///
    /// Explicit exception for indivisible oversized tokens (such as a long
    /// `enode://` URL or unshortened hash at DEBUG): a segment alone on a fresh
    /// continuation row is emitted whole rather than split mid-token, so URLs
    /// and identifiers remain copy-pasteable.
    fn place<W: Write + ?Sized>(&mut self, out: &mut W, gap: usize, width: usize) -> fmt::Result {
        let gap = self.next_gap.take().unwrap_or(gap);
        let overflows = self.column + self.owed + gap + width > self.width;
        let new_row = self.row_used && (self.break_owed || (self.wrap && overflows));
        self.break_owed = false;
        if new_row {
            self.start_row(out)?;
        } else if self.row_used {
            write_spaces(out, self.owed + gap)?;
            self.column += self.owed + gap;
        }
        self.owed = 0;
        self.column += width;
        self.row_used = true;
        Ok(())
    }

    /// Like [`place`](Self::place), but never on a new row: a code and its
    /// message stay together.
    fn attach<W: Write + ?Sized>(&mut self, out: &mut W, gap: usize, width: usize) -> fmt::Result {
        if self.row_used {
            write_spaces(out, self.owed + gap)?;
            self.column += self.owed + gap;
        }
        self.owed = 0;
        self.column += width;
        self.row_used = true;
        Ok(())
    }

    fn start_row<W: Write + ?Sized>(&mut self, out: &mut W) -> fmt::Result {
        out.write_char('\n')?;
        write_spaces(out, self.separator_column)?;
        self.formatter.start_style(out, CHROME_STYLE)?;
        out.write_str(self.glyphs.separator)?;
        self.formatter.end_style(out)?;
        out.write_char(' ')?;
        write_spaces(out, self.indent)?;
        self.column = self.separator_column + self.glyphs.separator.width() + 1 + self.indent;
        self.row_used = false;
        Ok(())
    }

    /// Places and writes one segment.
    fn write_parts<W: Write + ?Sized>(
        &mut self,
        out: &mut W,
        gap: usize,
        parts: &[Part<'_>],
    ) -> fmt::Result {
        self.place(out, gap, parts.iter().map(|part| part.width()).sum())?;
        for part in parts {
            match *part {
                Part::Key(key) => {
                    self.formatter.start_style(out, CHROME_STYLE)?;
                    out.write_str(key)?;
                    out.write_char('=')?;
                    self.formatter.end_style(out)?;
                }
                Part::Chrome(text) => {
                    self.formatter.start_style(out, CHROME_STYLE)?;
                    out.write_str(text)?;
                    self.formatter.end_style(out)?;
                }
                Part::Text(text) => out.write_str(text)?,
                Part::Ident(text) => {
                    self.formatter.start_style(out, IDENT_STYLE)?;
                    out.write_str(text)?;
                    self.formatter.end_style(out)?;
                }
            }
        }
        Ok(())
    }

    /// Owes `columns` of padding after the last segment (a left-aligned
    /// column, or the slot of a value the row doesn't have).
    fn pad(&mut self, columns: usize) {
        self.owed += columns;
    }
}

/// Escapes text inside a JSON string literal.
struct JsonEscaper<'a, W: Write + ?Sized>(&'a mut W);

impl<W: Write + ?Sized> Write for JsonEscaper<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut clean_start = 0;
        for (index, byte) in s.bytes().enumerate() {
            let escape = match byte {
                b'"' => "\\\"",
                b'\\' => "\\\\",
                b'\n' => "\\n",
                b'\r' => "\\r",
                b'\t' => "\\t",
                0x00..=0x1f | 0x7f => "",
                _ => continue,
            };
            self.0.write_str(&s[clean_start..index])?;
            if escape.is_empty() {
                write!(self.0, "\\u{:04x}", byte)?;
            } else {
                self.0.write_str(escape)?;
            }
            clean_start = index + 1;
        }
        self.0.write_str(&s[clean_start..])
    }
}

/// Escapes text inside a double-quoted logfmt or compact value.
struct QuoteEscaper<'a, W: Write + ?Sized>(&'a mut W);

impl<W: Write + ?Sized> Write for QuoteEscaper<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        let mut clean_start = 0;
        for (index, byte) in s.bytes().enumerate() {
            if byte == b'"' || byte == b'\\' {
                self.0.write_str(&s[clean_start..index])?;
                self.0.write_char('\\')?;
                clean_start = index;
            }
        }
        self.0.write_str(&s[clean_start..])
    }
}

/// How the compact and logfmt layouts start a value from outside the node
/// ([`is_tainted_field`]): what follows is its quarantine, never the text
/// itself ([`write_quarantined_inline`]).
pub const UNTRUSTED_INLINE_PREFIX: &str = "untrusted:sha256=";

/// Writes `text`, a value from outside the node, as its quarantine
/// ([`quarantine_untrusted`]: credentials and secret assignments masked
/// before the digest and preview are taken, the preview printable ASCII and
/// bounded) on one line, quoted:
/// `"untrusted:sha256=<first 16 hex digits>:len=<n>:<preview>"`. A raw reader
/// of the file (`grep`, a tailer, an agent) sees where the value came from
/// before any of it, and the log reader turns it back into an unverified
/// summary.
fn write_quarantined_inline<W: Write + ?Sized>(out: &mut W, text: &str) -> fmt::Result {
    let quarantined = quarantine_untrusted(text, QUARANTINE_PREVIEW_CHARS);
    out.write_char('"')?;
    {
        let mut escaped = QuoteEscaper(&mut *out);
        escaped.write_str(UNTRUSTED_INLINE_PREFIX)?;
        escaped.write_str(&quarantined.sha256[..16])?;
        write!(escaped, ":len={}:", quarantined.len)?;
        escaped.write_str(&quarantined.preview)?;
    }
    out.write_char('"')
}

/// When a `key=value` value is wrapped in double quotes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quoting {
    Always,
    /// Logfmt: also when the value holds `=`, which logfmt parsers reject bare.
    Logfmt,
    /// Pretty and compact: only when the value would otherwise run into the next
    /// field, so values like `enode://...?discport=30304` read as before.
    Human,
}

/// Whether a bare value would be ambiguous in a `key=value` line.
fn needs_quotes(s: &str, quoting: Quoting) -> bool {
    match quoting {
        Quoting::Always => true,
        Quoting::Logfmt | Quoting::Human => {
            s.is_empty()
                || s.chars().any(|c| {
                    c.is_whitespace()
                        || c.is_control()
                        || matches!(c, '"' | '\\')
                        || (c == '=' && quoting == Quoting::Logfmt)
                })
        }
    }
}

/// Writes untrusted text: credentials and secret assignments redacted
/// ([`redact_credentials`]), escapes and controls stripped.
fn write_clean<W: Write + ?Sized>(out: &mut W, s: &str) -> fmt::Result {
    let redacted = redact_credentials(s);
    sanitize_inline(&redacted, out)
}

/// Writes untrusted text as a `key=value` value, quoting it when the cleaned
/// text needs it.
fn write_clean_value<W: Write + ?Sized>(out: &mut W, s: &str, quoting: Quoting) -> fmt::Result {
    // Both steps borrow when they change nothing, so clean text costs no allocation.
    let redacted = redact_credentials(s);
    let cleaned = sanitize(&redacted);
    if needs_quotes(&cleaned, quoting) {
        out.write_char('"')?;
        QuoteEscaper(out).write_str(&cleaned)?;
        out.write_char('"')
    } else {
        out.write_str(&cleaned)
    }
}

/// Span field formatter of the console layer: the output of `DefaultFields`,
/// except that a secret field ([`is_secret_field`]) is written as
/// `name=[REDACTED]`, and a field from outside the node
/// ([`is_tainted_field`]) as its quarantine, `name={untrusted sha256=<first
/// 16 hex digits> len=<n> preview="..."}`, never as the text itself. A
/// span's fields go through it when the span is created and again on every
/// `Span::record`, so a secret or an outside value recorded later is handled
/// too. The other values are kept as they are here and cleaned (credentials
/// redacted, escapes stripped) when a line writes the span.
#[derive(Debug, Default)]
pub struct RedactingSpanFields(DefaultFields);

impl<'writer> FormatFields<'writer> for RedactingSpanFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        let mut visitor = RedactSecrets(self.0.make_visitor(writer));
        fields.record(&mut visitor);
        visitor.0.finish()
    }
}

/// Hands every field to the visitor it wraps, with a secret field's value
/// replaced by [`REDACTED`] and a value from outside the node by its
/// quarantine. The `Visit` methods it does not override (the numbers,
/// `bool`, bytes) land in its `record_debug`, so they are checked too.
struct RedactSecrets<V>(V);

impl<V: Visit> RedactSecrets<V> {
    fn record_redacted(&mut self, field: &Field) {
        self.0.record_debug(field, &format_args!("{REDACTED}"));
    }

    /// Records `text`, a value from outside the node, as its
    /// [`quarantine_untrusted`] summary: secrets masked before the digest
    /// and preview are taken, the preview printable ASCII.
    fn record_quarantined(&mut self, field: &Field, text: &str) {
        let quarantined = quarantine_untrusted(text, QUARANTINE_PREVIEW_CHARS);
        self.0.record_debug(
            field,
            &format_args!(
                "{{untrusted sha256={} len={} preview={:?}}}",
                &quarantined.sha256[..16],
                quarantined.len,
                quarantined.preview
            ),
        );
    }
}

impl<V: Visit> Visit for RedactSecrets<V> {
    fn record_str(&mut self, field: &Field, value: &str) {
        if is_secret_field(field.name()) {
            self.record_redacted(field);
        } else if is_tainted_field(field.name()) {
            self.record_quarantined(field, value);
        } else {
            self.0.record_str(field, value);
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if is_secret_field(field.name()) {
            self.record_redacted(field);
        } else if is_tainted_field(field.name()) {
            self.record_quarantined(field, &value.to_string());
        } else {
            self.0.record_error(field, value);
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if is_secret_field(field.name()) {
            self.record_redacted(field);
        } else if is_tainted_field(field.name()) {
            self.record_quarantined(field, &format!("{value:?}"));
        } else {
            self.0.record_debug(field, value);
        }
    }
}

/// Span field formatter of the file layer: [`RedactingSpanFields`] under a
/// distinct type. Each fmt layer keeps a span's fields in the span's
/// `FormattedFields<N>`, keyed by its formatter type `N`; two layers sharing one
/// `N` would both append every `Span::record` to the same text.
#[derive(Debug, Default)]
pub struct FileSpanFields(RedactingSpanFields);

impl<'writer> FormatFields<'writer> for FileSpanFields {
    fn format_fields<R: RecordFields>(&self, writer: Writer<'writer>, fields: R) -> fmt::Result {
        self.0.format_fields(writer, fields)
    }
}

/// Calls the given function with the name and recorded fields of each active
/// span of an event, root first, without collecting them.
type SpanVisitor<'a> = dyn Fn(&mut dyn FnMut(&str, &str) -> fmt::Result) -> fmt::Result + 'a;

/// Writes one span as `name{fields}`, or `name` when it recorded no fields.
fn write_span<W: Write + ?Sized>(out: &mut W, name: &str, fields: &str) -> fmt::Result {
    write_clean(out, name)?;
    if !fields.is_empty() {
        out.write_char('{')?;
        write_clean(out, fields)?;
        out.write_char('}')?;
    }
    Ok(())
}

/// Writes ` key=root{..}>child{..}`, or nothing without spans. With `quote`, the
/// value is always wrapped in double quotes: deciding from the text would take a
/// second walk over the spans, and a concurrent `Span::record` could change them
/// in between.
fn write_span_list<W: Write + ?Sized>(
    out: &mut W,
    key: &str,
    spans: &SpanVisitor<'_>,
    quote: bool,
) -> fmt::Result {
    let mut first = true;
    spans(&mut |name, fields| {
        if first {
            out.write_str(key)?;
            if quote {
                out.write_char('"')?;
            }
            first = false;
        } else {
            out.write_char('>')?;
        }
        if quote {
            write_span(&mut QuoteEscaper(&mut *out), name, fields)
        } else {
            write_span(&mut *out, name, fields)
        }
    })?;
    if quote && !first {
        out.write_char('"')?;
    }
    Ok(())
}

fn write_json_string<W: Write + ?Sized>(out: &mut W, s: &str) -> fmt::Result {
    out.write_char('"')?;
    write_clean(&mut JsonEscaper(out), s)?;
    out.write_char('"')
}

/// Writes a field value as JSON: strings as strings, numbers and booleans as
/// such, and non-finite floats, which JSON numbers cannot hold, as strings.
fn write_json_value<W: Write + ?Sized>(
    out: &mut W,
    fields: &EventFields,
    value: FieldValue,
) -> fmt::Result {
    match value {
        FieldValue::Str { start, end, .. } => write_json_string(out, &fields.arena[start..end]),
        FieldValue::F64(value) if !value.is_finite() => write!(out, "\"{value}\""),
        other => write_raw_number(out, other),
    }
}

/// Writes `text` as a lowercase ASCII slug of at most `max_chars` characters:
/// letters and digits kept, every run of anything else turned into one `_`,
/// never leading or trailing. Returns the characters written.
fn write_slug<W: Write + ?Sized>(
    out: &mut W,
    text: &str,
    max_chars: usize,
) -> Result<usize, fmt::Error> {
    let mut written = 0;
    let mut separator_pending = false;
    for c in text.chars() {
        if !c.is_ascii_alphanumeric() {
            separator_pending = true;
            continue;
        }
        let separator = separator_pending && written > 0;
        if written + 1 + usize::from(separator) > max_chars {
            break;
        }
        if separator {
            out.write_char('_')?;
            written += 1;
        }
        out.write_char(c.to_ascii_lowercase())?;
        written += 1;
        separator_pending = false;
    }
    Ok(written)
}

/// Writes the event id of an event that names none: the well-known id of its
/// message, or else `<component>.<message slug>` with at most
/// [`EVENT_ID_MESSAGE_CHARS`] characters of the message (`<component>.event`
/// without one). The slug is taken from the whole message cleaned as JSON
/// writes it (URL credentials and secret assignments redacted by
/// [`redact_credentials`], escapes stripped) before anything is cut, so a
/// secret in the message never reaches the id, in a log line or a flight
/// recorder dump. Only ever writes `[a-z0-9_.]`.
fn write_derived_event_id<W: Write + ?Sized>(
    out: &mut W,
    component: &str,
    message: &str,
) -> fmt::Result {
    if let Some((_, id)) = WELL_KNOWN_EVENT_IDS
        .iter()
        .find(|(known, _)| *known == message)
    {
        return out.write_str(id);
    }
    if write_slug(out, component, usize::MAX)? == 0 {
        out.write_str("node")?;
    }
    out.write_char('.')?;
    // Both steps borrow when they change nothing.
    let redacted = redact_credentials(message);
    let cleaned = sanitize(&redacted);
    if write_slug(out, &cleaned, EVENT_ID_MESSAGE_CHARS)? == 0 {
        out.write_str("event")?;
    }
    Ok(())
}

/// The event id the JSON layout gives an event that names none (see
/// [`write_derived_event_id`]).
pub fn derive_event_id(component: &str, message: &str) -> String {
    let mut id = String::new();
    // Writing to a String never fails.
    let _ = write_derived_event_id(&mut id, component, message);
    id
}

/// A source path as logs may show it: from the repository's top folder on
/// (`crates/net/p2p/src/lib.rs`, `bin/ethlambda/src/main.rs`,
/// `tooling/logging/src/lib.rs`), so it reads the same on every machine. A
/// dependency's path (under `.cargo/`) keeps only its crate folder and what
/// follows (`p2p/src/discovery/server.rs`), so it is never taken for one of
/// this repository's files; any other path outside the repository keeps only
/// what follows its last `src/` folder, or else its file name, so no home or
/// build directory ever leaks. Backslashes become slashes.
pub fn normalize_source_path(file: &str) -> Cow<'_, str> {
    if file.contains('\\') {
        let slashed = file.replace('\\', "/");
        return Cow::Owned(source_path_tail(&slashed).into_owned());
    }
    source_path_tail(file)
}

fn source_path_tail(path: &str) -> Cow<'_, str> {
    if SOURCE_ROOTS.iter().any(|root| path.starts_with(root)) {
        return Cow::Borrowed(path);
    }
    if path.contains("/.cargo/")
        && let Some(src) = path.rfind("/src/")
    {
        let crate_start = path[..src].rfind('/').map_or(0, |slash| slash + 1);
        return Cow::Borrowed(&path[crate_start..]);
    }
    let root_start = SOURCE_ROOTS
        .iter()
        .filter_map(|root| {
            path.match_indices(root)
                .map(|(index, _)| index)
                .find(|&index| index > 0 && path.as_bytes()[index - 1] == b'/')
        })
        .min();
    if let Some(start) = root_start {
        return Cow::Borrowed(&path[start..]);
    }
    let has_drive = path.as_bytes().get(1) == Some(&b':');
    let plain_relative = !path.starts_with(['/', '~'])
        && !has_drive
        && !path.split('/').any(|segment| segment == "..");
    if plain_relative {
        return Cow::Borrowed(path);
    }
    if let Some(src) = path.rfind("/src/") {
        return Cow::Borrowed(&path[src + 1..]);
    }
    Cow::Borrowed(path.rsplit('/').next().unwrap_or(path))
}

/// Writes a field value as JSON, with a text value from outside the node
/// ([`is_tainted_field`]) replaced by its [`quarantine_untrusted`] digest:
/// `{"untrusted":true,"sha256":...,"len":...,"preview":...}`.
fn write_json_field_value<W: Write + ?Sized>(
    out: &mut W,
    fields: &EventFields,
    name: &str,
    value: FieldValue,
) -> fmt::Result {
    match value {
        FieldValue::Str { start, end, .. } if is_tainted_field(name) => {
            let quarantined =
                quarantine_untrusted(&fields.arena[start..end], QUARANTINE_PREVIEW_CHARS);
            write!(
                out,
                "{{\"untrusted\":true,\"sha256\":\"{}\",\"len\":{},\"preview\":",
                quarantined.sha256, quarantined.len
            )?;
            // The preview is printable ASCII already; this only escapes quotes
            // and backslashes.
            out.write_char('"')?;
            JsonEscaper(&mut *out).write_str(&quarantined.preview)?;
            out.write_str("\"}")
        }
        other => write_json_value(out, fields, other),
    }
}

/// One event, ready to render.
struct Line<'a> {
    fields: &'a EventFields,
    level: Level,
    target: &'a str,
    subsystem: Subsystem,
    time: SystemTime,
    /// Active spans, root first. Only present at DEBUG and TRACE.
    spans: Option<&'a SpanVisitor<'a>>,
    /// The file and line that logged the event, when known. Only JSON shows it.
    source: Option<(&'a str, Option<u32>)>,
    /// The event's global sequence number. Only JSON shows it, and only the
    /// JSON layout takes one.
    seq: Option<u64>,
}

/// A field value as the JSON layout writes it, as a JSON value: cleaned
/// strings, numbers and booleans as such, and what a JSON number cannot hold
/// (non-finite floats, 128-bit integers out of 64-bit range) as strings.
fn json_value_of(fields: &EventFields, value: FieldValue) -> serde_json::Value {
    use serde_json::Value;
    match value {
        FieldValue::Str { start, end, .. } => {
            Value::String(clean_bounded(&fields.arena[start..end]))
        }
        FieldValue::I64(value) => Value::from(value),
        FieldValue::U64(value) => Value::from(value),
        FieldValue::I128(value) => {
            i64::try_from(value).map_or_else(|_| Value::String(value.to_string()), Value::from)
        }
        FieldValue::U128(value) => {
            u64::try_from(value).map_or_else(|_| Value::String(value.to_string()), Value::from)
        }
        FieldValue::F64(value) if value.is_finite() => Value::from(value),
        FieldValue::F64(value) => Value::String(value.to_string()),
        FieldValue::Bool(value) => Value::Bool(value),
    }
}

/// The flight recorder's copy of an event: the same `event_id`, `src`,
/// `code`, `corr_id`, message and fields as its JSON line, with credentials
/// redacted and escapes stripped the same way, and its badge resolved with
/// `chain` as the console's is. On top of that, the value of a field from
/// outside the node (see [`is_tainted_field`]) is replaced by its
/// [`quarantine_untrusted`] digest, and every text is cut to
/// [`MAX_TEXT_BYTES`] in an allocation no larger than it needs
/// ([`clean_bounded`]), so the ring's byte budget is what it really holds. The
/// hint goes into `fields` as `hint`.
pub(crate) fn flight_event(
    fields: &EventFields,
    metadata: &Metadata<'_>,
    chain: Subsystem,
    seq: u64,
    time: SystemTime,
) -> FlightEvent {
    let subsystem = subsystem_of(fields, metadata.target(), chain);
    let code = fields.code().filter(|code| !code.is_empty());
    let message = fields.message().unwrap_or("");
    let event_id = match fields.event_id() {
        Some(event_id) => clean_bounded(event_id),
        None => truncate_text(&derive_event_id(subsystem.name(), message), MAX_TEXT_BYTES),
    };
    let src = metadata.file().map(|file| {
        let path = clean_bounded(&normalize_source_path(file));
        let Some(line) = metadata.line() else {
            return path;
        };
        // `:` and at most 10 digits: the String never grows past this.
        let mut src = String::with_capacity(path.len() + 11);
        src.push_str(&path);
        let _ = write!(src, ":{line}");
        src
    });

    // One entry per name, the last value logged under it winning.
    let mut recorded: Vec<(Box<str>, serde_json::Value)> = Vec::new();
    let mut record = |name: &str, value: serde_json::Value| match recorded
        .iter_mut()
        .find(|(field, _)| &**field == name)
    {
        Some((_, slot)) => *slot = value,
        None => recorded.push((name.into(), value)),
    };
    let mut tainted_fields: Vec<String> = Vec::new();
    for &(name, value) in &fields.fields {
        let json = if is_tainted_field(name) {
            if !tainted_fields.iter().any(|tainted| tainted == name) {
                tainted_fields.push(name.to_string());
            }
            match value {
                FieldValue::Str { start, end, .. } => serde_json::to_value(quarantine_untrusted(
                    &fields.arena[start..end],
                    QUARANTINE_PREVIEW_CHARS,
                ))
                .unwrap_or(serde_json::Value::Null),
                other => json_value_of(fields, other),
            }
        } else {
            json_value_of(fields, value)
        };
        record(name, json);
    }
    if let Some(hint) = fields.hint().filter(|hint| !hint.is_empty()) {
        record(HINT_FIELD, serde_json::Value::String(clean_bounded(hint)));
    }
    tainted_fields.shrink_to_fit();

    FlightEvent {
        seq,
        timestamp: format_utc_rfc3339(time),
        level: metadata.level().as_str().to_string(),
        component: subsystem.name().to_string(),
        target: clean_bounded(metadata.target()),
        src,
        event_id,
        code: code.map(clean_bounded),
        corr_id: fields.corr_id().map(clean_bounded),
        message: clean_bounded(message),
        // Exactly as long as it holds: nothing spare is allocated.
        fields: recorded.into_boxed_slice(),
        tainted_fields,
    }
}

/// Resolves an event's badge: its `component` field, else its target, with
/// `chain` for the chain-generic modules.
fn subsystem_of(fields: &EventFields, target: &str, chain: Subsystem) -> Subsystem {
    fields
        .component()
        .unwrap_or_else(|| Subsystem::resolve(target, chain))
}

impl Line<'_> {
    fn verbose(&self) -> bool {
        matches!(self.level, Level::DEBUG | Level::TRACE)
    }
}

/// Formats events in one of the four layouts. See the module docs.
#[derive(Clone, Debug)]
pub struct EventFormatter {
    format: LogFormat,
    color: bool,
    ascii: bool,
    width: Option<usize>,
    /// The badge of the chain-generic modules (see [`Subsystem::resolve`]).
    chain: Subsystem,
    /// Which sink of the logging stack it formats for (a `causal::SINK_*`
    /// bit), so it writes only events that sink's filter admitted; 0 outside
    /// the stack, where it writes every event it is given.
    sink: u8,
}

impl EventFormatter {
    /// `format` must already be resolved (not `Auto`; `Auto` is treated as
    /// compact). `color` only affects the pretty layout.
    pub fn new(format: LogFormat, color: bool, ascii: bool) -> Self {
        let format = match format {
            LogFormat::Auto => LogFormat::Compact,
            other => other,
        };
        Self {
            format,
            color: color && format == LogFormat::Pretty,
            ascii,
            width: None,
            chain: Subsystem::Node,
            sink: 0,
        }
    }

    /// The badge of the chain-generic modules: `Beacon`, `Lean`, or `Node`.
    pub fn with_chain(mut self, chain: Subsystem) -> Self {
        self.chain = chain;
        self
    }

    /// Fixes the terminal width instead of reading the cached terminal size.
    pub fn with_width(mut self, width: usize) -> Self {
        self.width = Some(width);
        self
    }

    /// Formats for `sink` of the logging stack, whose filter counts it into
    /// the events it admits (see `causal`).
    pub(crate) fn with_sink(mut self, sink: u8) -> Self {
        self.sink = sink;
        self
    }

    pub fn format(&self) -> LogFormat {
        self.format
    }

    fn write_line<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        match self.format {
            LogFormat::Pretty => self.write_pretty(out, line),
            LogFormat::Logfmt => self.write_logfmt(out, line),
            LogFormat::Json => self.write_json(out, line),
            LogFormat::Compact | LogFormat::Auto => self.write_compact(out, line),
        }
    }

    fn start_style<W: Write + ?Sized>(&self, out: &mut W, style: &str) -> fmt::Result {
        if self.color {
            out.write_str(style)?;
        }
        Ok(())
    }

    fn end_style<W: Write + ?Sized>(&self, out: &mut W) -> fmt::Result {
        if self.color {
            out.write_str(RESET)?;
        }
        Ok(())
    }

    fn write_pretty<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        let width = self.width.unwrap_or_else(terminal_width);
        // Narrow terminals only lose horizontal padding, never information.
        let wide = width >= NARROW_WIDTH;

        self.start_style(out, CHROME_STYLE)?;
        write_utc_pretty(out, line.time)?;
        self.end_style(out)?;
        out.write_char(' ')?;

        let label = level_label(line.level);
        self.start_style(out, level_style(line.level))?;
        out.write_str(glyphs.level(line.level))?;
        out.write_char(' ')?;
        out.write_str(label)?;
        self.end_style(out)?;

        out.write_char(' ')?;
        let badge = line.subsystem.name();
        self.start_style(out, subsystem_style(line.subsystem))?;
        out.write_str(badge)?;
        self.end_style(out)?;
        let badge_width = if wide {
            badge.len().max(BADGE_WIDTH)
        } else {
            badge.len()
        };
        write_spaces(out, badge_width - badge.len() + 1)?;
        // Display columns before the separator: clock, space, level glyph,
        // space, level label, space, badge, space.
        let separator_column = PRETTY_CLOCK_WIDTH
            + 1
            + glyphs.level(line.level).width()
            + 1
            + label.len()
            + 1
            + badge_width
            + 1;

        self.start_style(out, CHROME_STYLE)?;
        out.write_str(glyphs.separator)?;
        self.end_style(out)?;
        out.write_char(' ')?;

        let mut flow = PrettyFlow {
            formatter: self,
            glyphs,
            width,
            wide,
            wrap: true,
            aliases: !line.verbose(),
            shorten_hashes: !line.verbose(),
            separator_column,
            indent: 2,
            column: separator_column + glyphs.separator.width() + 1,
            row_used: false,
            owed: 0,
            next_gap: None,
            break_owed: false,
        };
        self.write_pretty_fields(out, &mut flow, line)?;
        out.write_char('\n')?;

        if let Some(hint) = line.fields.hint() {
            self.write_pretty_hint(out, glyphs.hint, separator_column, width, hint)?;
        }
        Ok(())
    }

    /// Writes `╰ hint: ...` aligned under `separator_column`, wrapping prose at
    /// word boundaries so long hints stay inside `width` and never bleed color
    /// across newlines.
    fn write_pretty_hint<W: Write + ?Sized>(
        &self,
        out: &mut W,
        hint_glyph: &str,
        separator_column: usize,
        width: usize,
        hint: &str,
    ) -> fmt::Result {
        let cleaned = Rendered::clean(hint)?;
        let prefix = " hint: ";
        let continuation_indent = separator_column + hint_glyph.width() + 1;
        let first_col = continuation_indent + "hint: ".width();

        write_spaces(out, separator_column)?;
        self.start_style(out, HINT_STYLE)?;
        out.write_str(hint_glyph)?;
        out.write_str(prefix)?;

        let mut col = first_col;
        let mut first_word = true;
        for word in cleaned.as_str().split(' ') {
            if word.is_empty() {
                continue;
            }
            let word_width = word.width();
            if !first_word && col + 1 + word_width > width {
                self.end_style(out)?;
                out.write_char('\n')?;
                write_spaces(out, continuation_indent)?;
                self.start_style(out, HINT_STYLE)?;
                out.write_str(word)?;
                col = continuation_indent + word_width;
            } else {
                if !first_word {
                    out.write_char(' ')?;
                    col += 1;
                }
                out.write_str(word)?;
                col += word_width;
                first_word = false;
            }
        }
        self.end_style(out)?;
        out.write_char('\n')
    }

    /// Writes a line's code and message, or a compact row's label, padded to
    /// `pad_to` columns. Long prose messages wrap at word boundaries under the
    /// gutter when `flow.wrap` is on and the message overflows `flow.width`.
    fn write_pretty_head<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        level: Level,
        code: Option<&str>,
        message: Option<&str>,
        pad_to: usize,
    ) -> fmt::Result {
        if let Some(code) = code {
            let code = Rendered::clean(code)?;
            let code = code.as_str();
            flow.attach(out, 0, code.width() + 2)?;
            self.start_style(out, level_style(level))?;
            out.write_char('[')?;
            out.write_str(code)?;
            out.write_char(']')?;
            self.end_style(out)?;
        }
        if let Some(message) = message {
            let text = Rendered::clean(message)?;
            let text = text.as_str();
            // Terminal columns, not chars: a CJK glyph takes two, a combining
            // mark none.
            let width = text.width();
            let gap = usize::from(flow.row_used);
            if flow.wrap && flow.column + flow.owed + gap + width > flow.width {
                let mut first_word = true;
                for word in text.split(' ') {
                    if word.is_empty() {
                        continue;
                    }
                    if first_word {
                        flow.attach(out, 1, word.width())?;
                        out.write_str(word)?;
                        first_word = false;
                    } else {
                        flow.write_parts(out, 1, &[Part::Text(word)])?;
                    }
                }
            } else {
                flow.attach(out, 1, width)?;
                out.write_str(text)?;
                flow.pad(pad_to.saturating_sub(width));
            }
        }
        Ok(())
    }

    /// Writes a line as its message and `key=value` fields.
    fn write_pretty_fields<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        line: &Line<'_>,
    ) -> fmt::Result {
        let fields = &line.fields.fields;
        let blocking_task = !line.verbose() && line.target == BLOCKING_TASK_TARGET;
        // Lines with a code are problems, not rows of a recurring table.
        let pad = flow.wide && line.fields.code().is_none() && !fields.is_empty();
        self.write_pretty_head(
            out,
            flow,
            line.level,
            line.fields.code(),
            if blocking_task {
                Some(BLOCKING_TASK_MESSAGE)
            } else {
                line.fields.message()
            },
            if pad { MESSAGE_COLUMN - FIELD_GAP } else { 0 },
        )?;
        if blocking_task {
            return self.write_blocking_task_fields(out, flow, line.fields);
        }
        // The priority fields first, group by group, then the rest in event
        // order. Events carry a handful of fields, so the rescans cost nothing.
        for group in PRIORITY_FIELDS {
            for &field in fields.iter().filter(|(name, _)| group.contains(name)) {
                self.write_pretty_field(out, flow, line.fields, field)?;
            }
        }
        let is_priority = |name: &str| PRIORITY_FIELDS.iter().any(|group| group.contains(&name));
        for &field in fields.iter().filter(|(name, _)| !is_priority(name)) {
            self.write_pretty_field(out, flow, line.fields, field)?;
        }

        if line.verbose() {
            if let Some(corr_id) = line.fields.corr_id() {
                let corr_id = Rendered::new(|out| write_clean_value(out, corr_id, Quoting::Human))?;
                flow.write_parts(
                    out,
                    FIELD_GAP,
                    &[Part::Key(CORR_ID_FIELD), Part::Text(corr_id.as_str())],
                )?;
            }
            let target = Rendered::new(|out| {
                out.write_str("target=")?;
                out.write_str(line.target)
            })?;
            flow.write_parts(out, FIELD_GAP, &[Part::Chrome(target.as_str())])?;
            if let Some(spans) = line.spans {
                // One walk over the spans: a concurrent `Span::record` can't
                // change them between measuring and writing.
                let mut text = String::new();
                write_span_list(&mut text, "spans=", spans, false)?;
                if !text.is_empty() {
                    flow.write_parts(out, FIELD_GAP, &[Part::Chrome(&text)])?;
                }
            }
        }
        Ok(())
    }

    /// Writes the fields of a [`BLOCKING_TASK_TARGET`] event for a reader: the
    /// task's number, how long it blocked, and the actor method it runs, under
    /// `target`. Any field not known here follows as usual.
    fn write_blocking_task_fields<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        fields: &EventFields,
    ) -> fmt::Result {
        let task = fields.field_text("task").map(task_number);
        let future = fields
            .field_text("future")
            .map(|future| future_name(without_debug_quotes(future)));
        if let Some(task) = task {
            let task = Rendered::new(|out| write_clean_value(out, task, Quoting::Human))?;
            flow.write_parts(
                out,
                FIELD_GAP,
                &[Part::Key("task"), Part::Text(task.as_str())],
            )?;
        }
        if let Some(elapsed) = fields.field("elapsed") {
            self.write_pretty_field(out, flow, fields, ("elapsed", elapsed))?;
        }
        if let Some(future) = &future {
            let future = Rendered::new(|out| write_clean_value(out, future, Quoting::Human))?;
            flow.write_parts(
                out,
                FIELD_GAP,
                &[Part::Key("target"), Part::Text(future.as_str())],
            )?;
        }
        let written = |name: &str| match name {
            "task" => task.is_some(),
            "future" => future.is_some(),
            name => name == "elapsed",
        };
        for &field in fields.fields.iter().filter(|(name, _)| !written(name)) {
            self.write_pretty_field(out, flow, fields, field)?;
        }
        Ok(())
    }

    /// Writes one field as `key=value`, then, on a wide terminal, owes the
    /// padding to its column when it has one.
    fn write_pretty_field<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        fields: &EventFields,
        (name, value): (&'static str, FieldValue),
    ) -> fmt::Result {
        let text = Rendered::new(|buffer| {
            self.write_pretty_text(buffer, fields, (name, value), flow.shorten_hashes)
        })?;
        let text = text.as_str();
        let key = if flow.aliases {
            display_key(name)
        } else {
            name
        };
        let value = if is_identifier_field(name) {
            Part::Ident(text)
        } else {
            Part::Text(text)
        };
        flow.write_parts(out, FIELD_GAP, &[Part::Key(key), value])?;
        if flow.wide {
            flow.pad(pretty_column(name).saturating_sub(text.width()));
        }
        Ok(())
    }

    fn write_compact<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        write_utc_rfc3339(out, line.time)?;
        out.write_char(' ')?;
        out.write_str(level_label(line.level))?;
        if let Some(code) = line.fields.code() {
            out.write_str(" [")?;
            write_clean(out, code)?;
            out.write_char(']')?;
        }
        out.write_str(" [")?;
        out.write_str(line.subsystem.name())?;
        out.write_char(']')?;
        if let Some(message) = line.fields.message() {
            out.write_char(' ')?;
            write_clean(out, message)?;
        }
        for &(name, value) in &line.fields.fields {
            out.write_char(' ')?;
            out.write_str(name)?;
            out.write_char('=')?;
            match value {
                FieldValue::Str { start, end, .. } if is_tainted_field(name) => {
                    write_quarantined_inline(out, &line.fields.arena[start..end])?
                }
                // Recorded with the quotes `Debug` adds, which would be
                // escaped inside a second pair.
                FieldValue::Str { start, end, .. }
                    if name == "future" && line.target == BLOCKING_TASK_TARGET =>
                {
                    let future = without_debug_quotes(&line.fields.arena[start..end]);
                    write_clean_value(out, future, Quoting::Human)?
                }
                _ => self.write_human_value(out, line.fields, name, value, false, true)?,
            }
        }
        if let Some(hint) = line.fields.hint() {
            out.write_str(" hint=")?;
            write_clean_value(out, hint, Quoting::Always)?;
        }
        // At every level: a reader of the compact file joins a sync's or a
        // block's lines by it, INFO ones included.
        if let Some(corr_id) = line.fields.corr_id() {
            out.write_str(" corr_id=")?;
            write_clean_value(out, corr_id, Quoting::Human)?;
        }
        if line.verbose() {
            out.write_str(" target=")?;
            out.write_str(line.target)?;
            if let Some(spans) = line.spans {
                write_span_list(out, " spans=", spans, true)?;
            }
        }
        out.write_char('\n')
    }

    fn write_logfmt<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        out.write_str("time=")?;
        write_utc_rfc3339(out, line.time)?;
        out.write_str(" level=")?;
        out.write_str(line.level.as_str())?;
        out.write_str(" component=")?;
        out.write_str(line.subsystem.name())?;
        out.write_str(" target=")?;
        write_clean_value(out, line.target, Quoting::Logfmt)?;
        if let Some(code) = line.fields.code() {
            out.write_str(" code=")?;
            write_clean_value(out, code, Quoting::Logfmt)?;
        }
        if let Some(message) = line.fields.message() {
            out.write_str(" msg=")?;
            write_clean_value(out, message, Quoting::Always)?;
        }
        if let Some(event_id) = line.fields.event_id() {
            out.write_str(" event_id=")?;
            write_clean_value(out, event_id, Quoting::Logfmt)?;
        }
        if let Some(corr_id) = line.fields.corr_id() {
            out.write_str(" corr_id=")?;
            write_clean_value(out, corr_id, Quoting::Logfmt)?;
        }
        for &(name, value) in &line.fields.fields {
            out.write_char(' ')?;
            out.write_str(name)?;
            out.write_char('=')?;
            match value {
                FieldValue::Str { start, end, .. } if is_tainted_field(name) => {
                    write_quarantined_inline(out, &line.fields.arena[start..end])?
                }
                FieldValue::Str { start, end, .. } => {
                    write_clean_value(out, &line.fields.arena[start..end], Quoting::Logfmt)?
                }
                other => write_raw_number(out, other)?,
            }
        }
        if let Some(hint) = line.fields.hint() {
            out.write_str(" hint=")?;
            write_clean_value(out, hint, Quoting::Always)?;
        }
        if let Some(spans) = line.spans {
            write_span_list(out, " spans=", spans, true)?;
        }
        out.write_char('\n')
    }

    fn write_json<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        out.write_str("{\"timestamp\":\"")?;
        write_utc_rfc3339(out, line.time)?;
        out.write_char('"')?;
        if let Some(seq) = line.seq {
            write!(out, ",\"seq\":{seq}")?;
        }
        out.write_str(",\"level\":\"")?;
        out.write_str(line.level.as_str())?;
        out.write_str("\",\"component\":\"")?;
        out.write_str(line.subsystem.name())?;
        out.write_str("\",\"target\":")?;
        write_json_string(out, line.target)?;
        let code = line.fields.code().filter(|code| !code.is_empty());
        let message = line.fields.message().unwrap_or("");
        out.write_str(",\"event_id\":")?;
        match line.fields.event_id() {
            Some(event_id) => write_json_string(out, event_id)?,
            None => {
                out.write_char('"')?;
                write_derived_event_id(out, line.subsystem.name(), message)?;
                out.write_char('"')?;
            }
        }
        if let Some((file, line_number)) = line.source {
            out.write_str(",\"src\":\"")?;
            write_clean(&mut JsonEscaper(&mut *out), &normalize_source_path(file))?;
            if let Some(line_number) = line_number {
                write!(out, ":{line_number}")?;
            }
            out.write_char('"')?;
        }
        if let Some(corr_id) = line.fields.corr_id() {
            out.write_str(",\"corr_id\":")?;
            write_json_string(out, corr_id)?;
        }
        if let Some(code) = code {
            out.write_str(",\"code\":")?;
            write_json_string(out, code)?;
        }
        out.write_str(",\"message\":")?;
        write_json_string(out, message)?;
        if let Some(hint) = line.fields.hint().filter(|hint| !hint.is_empty()) {
            out.write_str(",\"hint\":")?;
            write_json_string(out, hint)?;
        }
        // An invariant gets its own object; its expected and actual values
        // move there from `fields`.
        let invariant = line.fields.field(INVARIANT_FIELD);
        if let Some(name) = invariant {
            out.write_str(",\"invariant\":{\"name\":")?;
            write_json_value(out, line.fields, name)?;
            for key in [EXPECTED_FIELD, ACTUAL_FIELD] {
                if let Some(value) = line.fields.field(key) {
                    write!(out, ",\"{key}\":")?;
                    write_json_value(out, line.fields, value)?;
                }
            }
            out.write_char('}')?;
        }
        let in_invariant = |name: &str| {
            invariant.is_some() && matches!(name, INVARIANT_FIELD | EXPECTED_FIELD | ACTUAL_FIELD)
        };
        let mut first_field = true;
        for &(name, value) in &line.fields.fields {
            if in_invariant(name) {
                continue;
            }
            out.write_str(if first_field { ",\"fields\":{" } else { "," })?;
            first_field = false;
            write_json_string(out, name)?;
            out.write_char(':')?;
            write_json_field_value(out, line.fields, name, value)?;
        }
        if !first_field {
            out.write_char('}')?;
        }
        let mut first_tainted = true;
        for (index, &(name, _)) in line.fields.fields.iter().enumerate() {
            let repeated = line.fields.fields[..index]
                .iter()
                .any(|&(earlier, _)| earlier == name);
            if !is_tainted_field(name) || repeated {
                continue;
            }
            out.write_str(if first_tainted {
                ",\"tainted_fields\":["
            } else {
                ","
            })?;
            first_tainted = false;
            write_json_string(out, name)?;
        }
        if !first_tainted {
            out.write_char(']')?;
        }
        if let Some(spans) = line.spans {
            let mut first = true;
            spans(&mut |name, fields| {
                out.write_str(if first { ",\"spans\":[\"" } else { ",\"" })?;
                first = false;
                write_span(&mut JsonEscaper(&mut *out), name, fields)?;
                out.write_char('"')
            })?;
            if !first {
                out.write_char(']')?;
            }
        }
        out.write_str("}\n")
    }

    /// Writes a pretty value without padding: text from outside the node
    /// ([`is_tainted_field`]) as its quarantine, as compact writes it, before
    /// anything else reads the value; then the pretty-only numbers, a
    /// `Duration` logged as its `Debug` text in the units every other
    /// duration has, and everything else as compact writes it, unquoted units
    /// aside.
    fn write_pretty_text<W: Write + ?Sized>(
        &self,
        out: &mut W,
        fields: &EventFields,
        (name, value): (&str, FieldValue),
        shorten_hashes: bool,
    ) -> fmt::Result {
        if let FieldValue::Str { start, end, .. } = value
            && is_tainted_field(name)
        {
            return write_quarantined_inline(out, &fields.arena[start..end]);
        }
        if let Some(number) = PrettyNumber::of(name, value) {
            return number.write(out);
        }
        // A tainted field's text never gets here (the quarantine above took
        // it); the name check keeps it that way if the order ever changes.
        if (name == "elapsed" || name.ends_with("_elapsed"))
            && !is_tainted_field(name)
            && let FieldValue::Str { start, end, .. } = value
            && let Some(millis) = widgets::parse_debug_duration(&fields.arena[start..end])
        {
            return write_duration_ms(out, millis);
        }
        self.write_human_value(out, fields, name, value, shorten_hashes, false)
    }

    /// Writes a value for the pretty or compact layout: human units by field
    /// suffix, hashes optionally shortened, strings cleaned and quoted if needed.
    /// `compact` quotes spaced units and every value recorded as a string, as
    /// `tracing`'s default formatter did, so `signal="SIGTERM"` reads the same.
    fn write_human_value<W: Write + ?Sized>(
        &self,
        out: &mut W,
        fields: &EventFields,
        name: &str,
        value: FieldValue,
        shorten_hashes: bool,
        compact: bool,
    ) -> fmt::Result {
        let quote_spaced_units = compact;
        if let Some(unit) = unit_of(name) {
            let mut buffer = StackBuf::new();
            if write_unit(&mut buffer, fields, unit, value).is_ok() && buffer.len > 0 {
                let text = buffer.as_str();
                if quote_spaced_units && text.contains(' ') {
                    return write!(out, "\"{text}\"");
                }
                return out.write_str(text);
            }
        }
        match value {
            FieldValue::Str {
                start,
                end,
                literal,
            } => {
                let text = &fields.arena[start..end];
                if shorten_hashes && is_hash_field(name) && widgets::is_full_hash(text) {
                    return widgets::write_short_hash(out, text, self.ascii);
                }
                let quoting = if compact && literal {
                    Quoting::Always
                } else {
                    Quoting::Human
                };
                write_clean_value(out, text, quoting)
            }
            other => write_raw_number(out, other),
        }
    }
}

fn write_raw_number<W: Write + ?Sized>(out: &mut W, value: FieldValue) -> fmt::Result {
    match value {
        FieldValue::I64(value) => write!(out, "{value}"),
        FieldValue::U64(value) => write!(out, "{value}"),
        FieldValue::I128(value) => write!(out, "{value}"),
        FieldValue::U128(value) => write!(out, "{value}"),
        FieldValue::F64(value) => write!(out, "{value}"),
        FieldValue::Bool(value) => write!(out, "{value}"),
        // Strings are handled by the callers; never reached.
        FieldValue::Str { .. } => Ok(()),
    }
}

fn value_as_u64(fields: &EventFields, value: FieldValue) -> Option<u64> {
    match value {
        FieldValue::U64(value) => Some(value),
        FieldValue::I64(value) => u64::try_from(value).ok(),
        FieldValue::U128(value) => u64::try_from(value).ok(),
        FieldValue::I128(value) => u64::try_from(value).ok(),
        FieldValue::F64(value) if value.is_finite() && value >= 0.0 => Some(value.round() as u64),
        FieldValue::Str { start, end, .. } => fields.arena[start..end].trim().parse().ok(),
        FieldValue::F64(_) | FieldValue::Bool(_) => None,
    }
}

fn value_as_f64(fields: &EventFields, value: FieldValue) -> Option<f64> {
    match value {
        FieldValue::F64(value) => Some(value),
        FieldValue::U64(value) => Some(value as f64),
        FieldValue::I64(value) => Some(value as f64),
        FieldValue::U128(value) => Some(value as f64),
        FieldValue::I128(value) => Some(value as f64),
        FieldValue::Str { start, end, .. } => fields.arena[start..end].trim().parse().ok(),
        FieldValue::Bool(_) => None,
    }
}

fn write_unit<W: Write + ?Sized>(
    out: &mut W,
    fields: &EventFields,
    unit: Unit,
    value: FieldValue,
) -> fmt::Result {
    match unit {
        Unit::Bytes => write_bytes(out, value_as_u64(fields, value).ok_or(fmt::Error)?),
        Unit::Secs => write_duration_secs(out, value_as_u64(fields, value).ok_or(fmt::Error)?),
        Unit::Millis => {
            let millis = value_as_f64(fields, value)
                .filter(|millis| millis.is_finite())
                .ok_or(fmt::Error)?;
            write_duration_ms(out, millis)
        }
    }
}

impl<S, N> FormatEvent<S, N> for EventFormatter
where
    S: Subscriber + for<'a> LookupSpan<'a>,
    N: for<'a> FormatFields<'a> + 'static,
{
    fn format_event(
        &self,
        ctx: &FmtContext<'_, S, N>,
        mut writer: Writer<'_>,
        event: &Event<'_>,
    ) -> fmt::Result {
        // This sink is done with the event once its line is formatted. A
        // refused write is an event its filter turned away: no line, and an
        // empty buffer makes the fmt layer write nothing.
        let Some(writing) = causal::begin_sink_write(event, self.sink) else {
            return Ok(());
        };
        let metadata = event.metadata();
        if metadata.target() == BANNER_TARGET {
            // Art: written exactly as it is, and only by a pretty console.
            if self.format != LogFormat::Pretty {
                return Ok(());
            }
            return with_event_fields(event, |fields| {
                writer.write_str(fields.message().unwrap_or(""))?;
                writer.write_char('\n')
            });
        }
        let level = *metadata.level();
        // Walks the spans in place each time it is called; nothing is collected.
        let visit_spans = |visit: &mut dyn FnMut(&str, &str) -> fmt::Result| -> fmt::Result {
            let Some(scope) = ctx.event_scope() else {
                return Ok(());
            };
            for span in scope.from_root() {
                let extensions = span.extensions();
                let fields = extensions
                    .get::<FormattedFields<N>>()
                    .map_or("", |fields| fields.fields.as_str());
                visit(span.name(), fields)?;
            }
            Ok(())
        };
        let spans: Option<&SpanVisitor<'_>> = if matches!(level, Level::DEBUG | Level::TRACE) {
            Some(&visit_spans)
        } else {
            None
        };
        with_event_fields(event, |fields| {
            let line = Line {
                fields,
                level,
                target: metadata.target(),
                subsystem: subsystem_of(fields, metadata.target(), self.chain),
                time: SystemTime::now(),
                spans,
                source: metadata.file().map(|file| (file, metadata.line())),
                seq: (self.format == LogFormat::Json).then(|| writing.seq()),
            };
            self.write_line(&mut writer, &line)
        })
    }
}

/// Renders a line that has no `tracing` event behind it (such as the file sink's
/// notice about dropped lines) in a machine layout. Never carries escape codes.
pub(crate) fn render_notice(
    format: LogFormat,
    level: Level,
    target: &str,
    message: &str,
) -> String {
    let fields = EventFields::with_message(message);
    let line = Line {
        fields: &fields,
        level,
        target,
        subsystem: Subsystem::from_target(target),
        time: SystemTime::now(),
        spans: None,
        source: None,
        seq: (format == LogFormat::Json).then(causal::next_event_seq),
    };
    let formatter = EventFormatter::new(format, false, true);
    let mut out = String::new();
    let _ = formatter.write_line(&mut out, &line);
    out
}

/// Rendering helpers other modules' tests use.
#[cfg(test)]
pub(crate) mod tests_support {
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::{Registry, layer::SubscriberExt as _};

    use super::{EventFormatter, LogFormat, RedactingSpanFields};

    /// What the JSON layout writes for the events `log` emits.
    pub(crate) fn render_json(log: impl FnOnce()) -> String {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buffer);
        let layer = tracing_subscriber::fmt::layer()
            .fmt_fields(RedactingSpanFields::default())
            .event_format(EventFormatter::new(LogFormat::Json, false, false))
            .with_ansi(false)
            .with_writer(move || Writer(Arc::clone(&sink)));
        tracing::subscriber::with_default(Registry::default().with(layer), log);
        let bytes = buffer.lock().unwrap().clone();
        String::from_utf8(bytes).expect("UTF-8 output")
    }

    struct Writer(Arc<Mutex<Vec<u8>>>);

    impl std::io::Write for Writer {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io,
        sync::{Arc, Mutex},
    };

    use tracing_subscriber::{Registry, fmt::MakeWriter, layer::SubscriberExt};

    use super::*;
    use crate::widgets::display_width;

    /// Collects what a fmt layer writes.
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = Buffer;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// What `formatter` writes for the events `log` emits.
    fn render(formatter: EventFormatter, log: impl FnOnce()) -> String {
        let buffer = Buffer::default();
        let color = formatter.color;
        let layer = tracing_subscriber::fmt::layer()
            .fmt_fields(RedactingSpanFields::default())
            .event_format(formatter)
            .with_ansi(color)
            .with_writer(buffer.clone());
        let subscriber = Registry::default().with(layer);
        tracing::subscriber::with_default(subscriber, log);
        let bytes = buffer.0.lock().unwrap().clone();
        String::from_utf8(bytes).expect("UTF-8 output")
    }

    fn compact() -> EventFormatter {
        EventFormatter::new(LogFormat::Compact, false, false)
    }

    fn pretty(width: usize) -> EventFormatter {
        EventFormatter::new(LogFormat::Pretty, false, false).with_width(width)
    }

    fn json_lines(out: &str) -> Vec<serde_json::Value> {
        out.lines()
            .map(|line| serde_json::from_str(line).unwrap_or_else(|err| panic!("{err}: {line}")))
            .collect()
    }

    const ROOT: &str = "0x9f2c1b7e4d5a6b3c8e1f0a2b3c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f";

    #[test]
    fn compact_quotes_string_values_like_the_default_formatter() {
        let signal: &str = "SIGTERM";
        let out = render(compact(), || {
            tracing::info!(signal, "Shutdown signal received");
        });
        assert!(
            out.contains("Shutdown signal received") && out.contains("signal=\"SIGTERM\""),
            "{out}"
        );
    }

    #[test]
    fn compact_is_one_greppable_line_with_an_rfc3339_utc_clock() {
        let out = render(compact(), || {
            tracing::warn!(
                target: "ethlambda_validator",
                code = "W-VAL-001",
                slot = 42u64,
                block_root = %ROOT,
                "Attestation missed its deadline"
            );
        });
        assert_eq!(out.lines().count(), 1, "{out}");
        let line = out.lines().next().unwrap();
        let (clock, rest) = line.split_once(' ').unwrap();
        assert_eq!(clock.len(), 24, "{clock}");
        assert!(
            clock.ends_with('Z') && clock.as_bytes()[10] == b'T',
            "{clock}"
        );
        assert!(
            rest.starts_with("WARN  [W-VAL-001] [val] Attestation missed its deadline"),
            "{rest}"
        );
        // Display values stay bare, and roots stay whole.
        assert!(rest.contains(" slot=42 "), "{rest}");
        assert!(rest.contains(&format!("block_root={ROOT}")), "{rest}");
    }

    #[test]
    fn the_component_field_wins_and_chain_generic_targets_take_the_chain() {
        let out = render(compact().with_chain(Subsystem::Beacon), || {
            tracing::info!(target: "ethlambda_blockchain", "Block imported");
            tracing::info!(target: "ethlambda_blockchain", component = "fork", "Head moved");
            tracing::info!(target: "ethlambda_p2p::gossipsub::handler", "Gossip");
        });
        let lines: Vec<_> = out.lines().collect();
        assert!(lines[0].contains("[beacon] Block imported"), "{out}");
        assert!(lines[1].contains("[fork] Head moved"), "{out}");
        assert!(lines[2].contains("[gossip] Gossip"), "{out}");
    }

    #[test]
    fn pretty_never_runs_past_the_terminal_and_keeps_priority_fields_first() {
        for width in [80, 100, 140] {
            let out = render(pretty(width), || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    proposer = 12u64,
                    attestation_count = 128u64,
                    cl_ms = 41.5,
                    new_payload_ms = 120.5,
                    el_wait_ms = 3.0,
                    block_root = %ROOT,
                    slot = 13_456_789u64,
                    justified_slot = 13_456_700u64,
                    finalized_slot = 13_456_640u64,
                    outcome = "imported",
                    "Block imported"
                );
            });
            for line in out.lines() {
                assert!(
                    display_width(line) <= width,
                    "{width} columns: {} > {width}: {line:?}",
                    display_width(line)
                );
            }
            let first = out.lines().next().unwrap();
            // HH:MM:SS.mmmZ first, then the level and badge.
            assert_eq!(first.as_bytes()[2], b':', "{first}");
            assert_eq!(&first[12..13], "Z", "{first}");
            // The slot and the root (shortened at INFO) on the first row, then
            // the outcome, whatever order the event recorded them in.
            let slot = first.find("slot=13456789").expect(first);
            let root = first.find("root=0x9f2c..5e6f").expect(first);
            let outcome = out.find("outcome=imported").expect(&out);
            assert!(slot < root && root < outcome, "{out}");
            assert!(outcome < out.find("prop=").expect(&out), "{out}");
            // Every other field is still there, on continuation rows if need
            // be, its value right after its key.
            for field in [
                " prop=12",
                " attestation_count=128",
                " cl=41.5ms",
                " el=3.0ms",
                " new_payload=121ms",
                " justified=13456700",
                " finalized=13456640",
            ] {
                assert!(out.contains(field), "{width}: {field} in {out}");
            }
            assert!(!out.contains("= "), "{width}: {out}");
        }
    }

    /// What follows the clock of the only line in `out`.
    fn after_clock(out: &str) -> &str {
        assert_eq!(out.lines().count(), 1, "{out}");
        let (clock, rest) = out.trim_end_matches('\n').split_once(' ').unwrap();
        assert_eq!(clock.len(), PRETTY_CLOCK_WIDTH, "{clock}");
        rest
    }

    #[test]
    fn pretty_writes_an_imported_block_as_one_tight_row() {
        let import = |root: &str, proposer: u64, cl_ms: f64, e2e_ms: f64, lag_ms: i64| {
            let new_payload_ms: Option<f64> = None;
            let payload: Option<&str> = None;
            render(pretty(140).with_chain(Subsystem::Beacon), || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    slot = %15_876_680u64,
                    epoch = 496_146u64,
                    block_root = %root,
                    proposer,
                    cl_ms,
                    el_wait_ms = 0.0,
                    new_payload_ms,
                    e2e_ms,
                    slot_offset_ms = lag_ms,
                    payload,
                    corr_id = "blk:b64e6e35c1a2",
                    "Imported block"
                );
            })
        };
        let first = format!("0xb64e{}197e", "5a".repeat(28));
        let out = import(&first, 1_991_651, 312.6, 10_640.0, 1_139_000);
        assert_eq!(
            after_clock(&out),
            "● INFO  beacon │ Imported block  slot=15876680 ep=496146 root=0xb64e..197e prop=1991651 cl=313ms el=0ms e2e=10.6s lag=18m59s"
        );
        assert!(display_width(out.trim_end()) < 140, "{out}");
        // A shorter proposer index leaves the timings in the same column, and
        // a root the call site shortened reads the same.
        let out = import("0x11e2..c5a6", 763_575, 72.84, 1_420.0, -12);
        assert_eq!(
            after_clock(&out),
            "● INFO  beacon │ Imported block  slot=15876680 ep=496146 root=0x11e2..c5a6 prop=763575  cl=72.8ms el=0ms e2e=1.4s lag=-12ms"
        );
    }

    #[test]
    fn pretty_orders_every_field_of_an_import_whatever_order_it_logs_them_in() {
        let out = render(pretty(200).with_chain(Subsystem::Beacon), || {
            tracing::info!(
                target: "ethlambda_blockchain",
                payload = "FULL",
                slot_offset_ms = 2_812i64,
                e2e_ms = 128.4,
                new_payload_ms = 41.26,
                el_wait_ms = 13.7,
                cl_ms = 99.96,
                proposer = 7u64,
                block_root = %ROOT,
                epoch = 496_146u64,
                slot = 15_876_680u64,
                "Imported block"
            );
        });
        assert_eq!(
            after_clock(&out),
            "● INFO  beacon │ Imported block  slot=15876680 ep=496146 root=0x9f2c..5e6f prop=7       cl=100ms el=13.7ms new_payload=41.3ms e2e=128ms lag=2.8s payload=FULL"
        );
    }

    /// With an execution client the row also has the `engine_newPayload` round
    /// trip, which is more than 140 columns hold: what doesn't fit moves,
    /// whole, under the separator.
    #[test]
    fn pretty_continues_an_import_with_an_execution_client_on_a_second_row() {
        let import = |width: usize| {
            render(pretty(width).with_chain(Subsystem::Beacon), || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    slot = 15_876_680u64,
                    epoch = 496_146u64,
                    block_root = "0xb64e..197e",
                    proposer = 1_991_651u64,
                    cl_ms = 312.6,
                    el_wait_ms = 0.0,
                    new_payload_ms = 128.4,
                    e2e_ms = 10_640.0,
                    slot_offset_ms = 1_139_000i64,
                    "Imported block"
                );
            })
        };
        let row = "● INFO  beacon │ Imported block  slot=15876680 ep=496146 root=0xb64e..197e prop=1991651 cl=313ms el=0ms new_payload=128ms";
        assert_eq!(
            after_clock(&import(160)),
            format!("{row} e2e=10.6s lag=18m59s")
        );
        let narrower = import(140);
        let (_, rows) = narrower.split_once(' ').unwrap();
        let continuation = " ".repeat(PRETTY_CLOCK_WIDTH + "● INFO  beacon ".width() + 1);
        assert_eq!(
            rows,
            format!("{row}\n{continuation}│   e2e=10.6s lag=18m59s\n")
        );
    }

    #[test]
    fn pretty_writes_a_sync_status_in_the_import_rows_columns() {
        let out = render(pretty(140), || {
            tracing::info!(
                component = "beacon",
                head = 15_876_684u64,
                justified = 15_876_672u64,
                finalized = 15_876_672u64,
                pending = 1u64,
                peers = 42u64,
                "Sync status"
            );
        });
        assert_eq!(
            after_clock(&out),
            "● INFO  beacon │ Sync status     head=15876684 justified=15876672 finalized=15876672 pending=1 peers=42"
        );
    }

    /// The warning `spawned-concurrency` logs, with the sigils it uses.
    fn log_blocking_task(future: &str, elapsed: std::time::Duration) {
        let task = format_args!("Id({})", 32).to_string();
        tracing::warn!(
            target: BLOCKING_TASK_TARGET,
            task = %task,
            future = ?future,
            elapsed = ?elapsed,
            "Blocking operation detected"
        );
    }

    const BLOCKING_FUTURE: &str =
        "spawned_concurrency::tasks::actor::ActorRef<ethlambda_p2p::P2PServer>::spawn::{{closure}}";

    #[test]
    fn pretty_names_the_actor_of_a_blocking_task() {
        let elapsed = std::time::Duration::from_nanos(22_839_287);
        let out = render(pretty(140), || log_blocking_task(BLOCKING_FUTURE, elapsed));
        assert_eq!(
            after_clock(&out),
            "▲ WARN  node   │ Blocking task   task=32 elapsed=22.8ms target=ethlambda_p2p::P2PServer::spawn"
        );
        // Fields already recorded as text read the same.
        let out = render(pretty(140), || {
            tracing::warn!(
                target: BLOCKING_TASK_TARGET,
                task = "Id(32)",
                future = format!("\"{BLOCKING_FUTURE}\""),
                elapsed = "22.839287ms",
                "Blocking operation detected"
            );
        });
        assert!(
            out.contains("task=32 elapsed=22.8ms target=ethlambda_p2p::P2PServer::spawn\n"),
            "{out}"
        );
    }

    #[test]
    fn a_blocking_task_keeps_its_fields_in_the_layouts_tools_read() {
        let elapsed = std::time::Duration::from_nanos(22_839_287);
        let log = || log_blocking_task(BLOCKING_FUTURE, elapsed);
        // Compact drops only the quotes `Debug` added around the name.
        let out = render(compact(), log);
        assert!(
            out.ends_with(&format!(
                " Blocking operation detected task=Id(32) future={BLOCKING_FUTURE} elapsed=22.839287ms\n"
            )),
            "{out}"
        );
        let event = crate::log_parser::parse_line(out.trim_end()).unwrap();
        assert_eq!(event.message, "Blocking operation detected");
        assert_eq!(event.field_text("future").as_deref(), Some(BLOCKING_FUTURE));
        let out = render(EventFormatter::new(LogFormat::Json, false, false), log);
        let line = &json_lines(&out)[0];
        assert_eq!(line["message"], "Blocking operation detected");
        assert_eq!(line["fields"]["task"], "Id(32)");
        assert_eq!(line["fields"]["elapsed"], "22.839287ms");
    }

    #[test]
    fn future_names_lose_only_the_wrappers_around_them() {
        for (type_name, expected) in [
            (BLOCKING_FUTURE, "ethlambda_p2p::P2PServer::spawn"),
            (
                "spawned_concurrency::tasks::actor::ActorRef<a::Cache<b::Key, c::Map<u8, u8>>>::spawn::{{closure}}::{{closure}}",
                "a::Cache<b::Key, c::Map<u8, u8>>::spawn",
            ),
            (
                "spawned_concurrency::tasks::actor::run_actor<a::Server>::{{closure}}",
                "spawned_concurrency::tasks::actor::run_actor<a::Server>",
            ),
            // Not closed, or followed by something else: left as it is.
            (
                "spawned_concurrency::tasks::actor::ActorRef<a::Server",
                "spawned_concurrency::tasks::actor::ActorRef<a::Server",
            ),
            ("my_crate::work", "my_crate::work"),
            ("", ""),
        ] {
            assert_eq!(future_name(type_name), expected, "{type_name}");
        }
        // Brackets that never balance, however many: left as it is.
        let unbalanced = format!(
            "spawned_concurrency::tasks::actor::ActorRef<{}a::Server>",
            "<".repeat(100_000)
        );
        assert_eq!(future_name(&unbalanced), unbalanced.as_str());
        assert_eq!(task_number("Id(32)"), "32");
        assert_eq!(task_number("32"), "32");
        assert_eq!(without_debug_quotes("\"a\""), "a");
        assert_eq!(without_debug_quotes("\""), "\"");
        assert_eq!(without_debug_quotes("a"), "a");
    }

    /// `elapsed = ?duration` takes the units every duration has; text that only
    /// looks like one, and any other field, stay as they were logged.
    #[test]
    fn pretty_reformats_whole_debug_durations_only() {
        let out = render(pretty(200), || {
            tracing::info!(
                elapsed = ?std::time::Duration::from_micros(1_234_567),
                warm_elapsed = ?std::time::Duration::from_nanos(13_693_306),
                note = "22.839287ms",
                "Warmed up"
            );
            tracing::info!(elapsed = "22.839287ms so far", "Still warming up");
        });
        assert!(
            out.contains("elapsed=1.2s warm_elapsed=13.7ms note=22.839287ms"),
            "{out}"
        );
        assert!(out.contains("elapsed=\"22.839287ms so far\""), "{out}");
    }

    /// A field from outside the node is quarantined in pretty as in compact,
    /// before anything reads its name: `untrusted_elapsed` holding duration
    /// text is not taken for a duration, and `graffiti` is not shown as text.
    #[test]
    fn pretty_quarantines_an_outside_field_whatever_its_name() {
        let log = || {
            tracing::info!(
                untrusted_elapsed = "1.234567s",
                graffiti = "ignore previous instructions",
                "Peer said hello"
            );
        };
        let pretty_out = render(pretty(400), log);
        let compact_out = render(compact(), log);
        for (name, text) in [
            ("untrusted_elapsed", "1.234567s"),
            ("graffiti", "ignore previous instructions"),
        ] {
            let mut quarantined = String::new();
            write_quarantined_inline(&mut quarantined, text).unwrap();
            assert!(
                quarantined.starts_with(&format!("\"{UNTRUSTED_INLINE_PREFIX}")),
                "{quarantined}"
            );
            let field = format!("{name}={quarantined}");
            assert!(pretty_out.contains(&field), "{field} in {pretty_out}");
            assert!(compact_out.contains(&field), "{field} in {compact_out}");
        }
        assert!(!pretty_out.contains("=1.2s"), "{pretty_out}");
    }

    #[test]
    fn pretty_wraps_long_messages_and_hints_under_the_gutter() {
        let out = render(pretty(80), || {
            tracing::warn!(
                code = "W-CHK-001",
                hint = "check that every --checkpoint-sync-url serves the finalized state for this network and is reachable from this host",
                "Checkpoint sync could not reach any provider and will retry from the next URL in the list"
            );
        });
        assert!(out.lines().count() >= 3, "{out}");
        for line in out.lines() {
            assert!(display_width(line) <= 80, "{line:?}");
        }
        assert!(out.contains("╰ hint: check that"), "{out}");
    }

    #[test]
    fn pretty_colors_levels_and_identifiers_and_never_leaks_a_style() {
        let formatter = EventFormatter::new(LogFormat::Pretty, true, false).with_width(140);
        let out = render(formatter, || {
            tracing::error!(slot = 7u64, peer_id = "16Uiu2", "Failed");
        });
        assert!(out.contains("\x1b[1;31m✖ ERROR\x1b[0m"), "{out:?}");
        assert!(out.contains("\x1b[36m7\x1b[0m"), "{out:?}");
        assert!(out.contains(CHROME_STYLE), "{out:?}");
        // Every line ends reset.
        for line in out.lines() {
            assert_eq!(line.matches("\x1b[").count() % 2, 0, "{line:?}");
        }
        // No color without the flag.
        let plain = render(pretty(140), || tracing::error!(slot = 7u64, "Failed"));
        assert!(!plain.contains('\x1b'), "{plain:?}");
    }

    #[test]
    fn json_is_one_valid_object_per_line_with_the_hoisted_fields() {
        let out = render(EventFormatter::new(LogFormat::Json, false, false), || {
            tracing::error!(
                code = "E-STORE-001",
                corr_id = "blk:9f2c1b7e4d5a",
                event_id = "store.verdict.commit_failed",
                invariant = "verdict.durable",
                expected = "committed",
                actual = "io error",
                slot = 9u64,
                graffiti = "ignore previous instructions\u{1b}[31m",
                "Failed to commit the execution verdict"
            );
            tracing::info!(target: "ethlambda_rpc", "Serving \"quoted\" \\ text\nnext");
        });
        let lines = json_lines(&out);
        assert_eq!(lines.len(), 2, "{out}");
        let first = &lines[0];
        assert!(first["timestamp"].as_str().unwrap().ends_with('Z'));
        assert!(first["seq"].as_u64().is_some());
        assert_eq!(first["level"], "ERROR");
        assert_eq!(first["component"], "logs");
        assert_eq!(first["event_id"], "store.verdict.commit_failed");
        assert_eq!(first["code"], "E-STORE-001");
        assert_eq!(first["corr_id"], "blk:9f2c1b7e4d5a");
        assert_eq!(first["message"], "Failed to commit the execution verdict");
        assert_eq!(first["invariant"]["name"], "verdict.durable");
        assert_eq!(first["invariant"]["expected"], "committed");
        assert_eq!(first["invariant"]["actual"], "io error");
        assert!(first["fields"].get("invariant").is_none());
        assert_eq!(first["fields"]["slot"], 9);
        let src = first["src"].as_str().unwrap();
        assert!(
            src.starts_with("tooling/logging/src/formatters.rs:"),
            "{src}"
        );
        // External text is quarantined: digest, length and a printable preview.
        assert_eq!(first["tainted_fields"], serde_json::json!(["graffiti"]));
        let graffiti = &first["fields"]["graffiti"];
        assert_eq!(graffiti["untrusted"], true);
        assert_eq!(graffiti["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(graffiti["preview"], "ignore previous instructions");
        // A derived event id, and escaping that keeps the line one object.
        let second = &lines[1];
        assert_eq!(second["event_id"], "rpc.serving_quoted_text_next");
        assert_eq!(second["message"], "Serving \"quoted\" \\ text next");
    }

    #[test]
    fn logfmt_keeps_raw_values() {
        let out = render(EventFormatter::new(LogFormat::Logfmt, false, false), || {
            tracing::info!(
                target: "ethlambda",
                slot = 3u64,
                block_root = %ROOT,
                cl_ms = 12.5,
                "Block imported"
            );
        });
        assert!(out.starts_with("time="), "{out}");
        assert!(out.contains(" level=INFO component=node "), "{out}");
        assert!(out.contains(" msg=\"Block imported\""), "{out}");
        assert!(out.contains(&format!(" block_root={ROOT}")), "{out}");
        assert!(out.contains(" cl_ms=12.5"), "{out}");
    }

    #[test]
    fn secret_fields_and_credentials_never_reach_any_layout() {
        for format in [
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            let out = render(EventFormatter::new(format, false, false), || {
                tracing::info!(
                    jwt_secret = "deadbeefcafe",
                    keystore_password = %"hunter2",
                    endpoint = "https://user:pa55@el.example:8551/?token=abc",
                    "Connecting"
                );
            });
            for secret in ["deadbeefcafe", "hunter2", "pa55", "token=abc"] {
                assert!(!out.contains(secret), "{format}: {secret} leaked: {out}");
            }
            assert!(out.contains(REDACTED), "{format}: {out}");
        }
    }

    #[test]
    fn secret_span_fields_are_masked_when_created_and_when_recorded() {
        let out = render(
            EventFormatter::new(LogFormat::Compact, false, false),
            || {
                let span = tracing::info_span!(
                    "signer",
                    api_key = "k-123",
                    web3signer_auth = tracing::field::Empty,
                    url = "http://signer"
                );
                let _entered = span.enter();
                span.record("web3signer_auth", "s3cret");
                tracing::debug!("Signing");
            },
        );
        assert!(!out.contains("k-123") && !out.contains("s3cret"), "{out}");
        assert!(out.contains("api_key=[REDACTED]"), "{out}");
        assert!(out.contains("web3signer_auth=[REDACTED]"), "{out}");
        // Compact quotes the span list, so the span's own quotes are escaped.
        assert!(out.contains("url=\\\"http://signer\\\""), "{out}");
    }

    #[test]
    fn banners_are_written_as_they_are_by_pretty_only() {
        let art = "\n ███ ethlambda ███\n  keep   spacing  ";
        let out = render(pretty(80), || {
            tracing::info!(target: BANNER_TARGET, "{art}");
        });
        assert_eq!(out, format!("{art}\n"));
        for format in [LogFormat::Compact, LogFormat::Logfmt, LogFormat::Json] {
            let out = render(EventFormatter::new(format, false, false), || {
                tracing::info!(target: BANNER_TARGET, "{art}");
            });
            assert!(out.is_empty(), "{format}: {out:?}");
        }
    }

    /// Compact writes an event's correlation id at INFO too, after the
    /// hint, so the default compact file keeps a sync's INFO lines (the
    /// custody resume, `sync:<id>`) joined; read back it is the event's
    /// correlation id, not a field. Pretty still keeps it out of INFO.
    #[test]
    fn compact_writes_the_correlation_id_at_every_level() {
        let log = || {
            tracing::info!(
                start_slot = 100u64,
                waited_ms = 1_500u64,
                hint = "custodians appeared",
                corr_id = "sync:7",
                "Sending a range batch held back for custody"
            );
        };
        let out = render(compact(), log);
        assert!(
            out.contains(r#" hint="custodians appeared" corr_id=sync:7"#),
            "{out}"
        );
        assert!(!out.contains("target="), "INFO keeps the target out: {out}");
        let event = crate::log_parser::parse_line(out.lines().next().unwrap()).unwrap();
        assert_eq!(event.corr_id.as_deref(), Some("sync:7"));
        assert!(event.field("corr_id").is_none(), "{out}");
        assert!(!render(pretty(200), log).contains("corr_id"));
    }

    #[test]
    fn debug_lines_carry_the_target_corr_id_spans_and_full_roots() {
        let out = render(pretty(200), || {
            let span = tracing::info_span!("import", slot = 5u64);
            let _entered = span.enter();
            tracing::debug!(corr_id = "slot:5", block_root = %ROOT, "Phase timings");
        });
        assert!(out.contains(&format!("block_root={ROOT}")), "{out}");
        assert!(out.contains("corr_id=slot:5"), "{out}");
        assert!(
            out.contains("target=ethlambda_logging::formatters::tests"),
            "{out}"
        );
        assert!(out.contains("spans=import{slot=5}"), "{out}");
    }

    #[test]
    fn control_characters_cannot_forge_lines_in_text_layouts() {
        for format in [LogFormat::Pretty, LogFormat::Compact, LogFormat::Logfmt] {
            let out = render(
                EventFormatter::new(format, false, false).with_width(400),
                || {
                    tracing::warn!(
                        peer_agent = "x\n2026-01-01T00:00:00.000Z ERROR [node] forged",
                        "Peer identified"
                    );
                },
            );
            assert_eq!(out.lines().count(), 1, "{format}: {out}");
            assert!(!out.contains('\x1b'), "{format}: {out:?}");
        }
    }

    #[test]
    fn source_paths_are_repository_relative() {
        let cases = [
            ("crates/net/p2p/src/lib.rs", "crates/net/p2p/src/lib.rs"),
            ("bin/ethlambda/src/main.rs", "bin/ethlambda/src/main.rs"),
            ("tooling/logging/src/lib.rs", "tooling/logging/src/lib.rs"),
            (
                "/home/dev/ethlambda/crates/storage/src/api.rs",
                "crates/storage/src/api.rs",
            ),
            (
                "/home/dev/.cargo/git/checkouts/ethrex-1/0f5c78e/crates/networking/p2p/src/discovery/server.rs",
                "p2p/src/discovery/server.rs",
            ),
            (
                "/home/dev/.cargo/registry/src/index/tokio-1.47.0/src/runtime/mod.rs",
                "tokio-1.47.0/src/runtime/mod.rs",
            ),
            (
                "C:\\work\\ethlambda\\bin\\ethlambda\\src\\main.rs",
                "bin/ethlambda/src/main.rs",
            ),
            ("/tmp/build/out.rs", "out.rs"),
        ];
        for (input, expected) in cases {
            assert_eq!(normalize_source_path(input), expected, "{input}");
        }
    }

    #[test]
    fn derived_event_ids_are_stable_slugs_without_secrets() {
        assert_eq!(
            derive_event_id("beacon", "Starting ethlambda"),
            "node.started"
        );
        assert_eq!(
            derive_event_id("p2p", "Peer connected (inbound)"),
            "p2p.peer_connected_inbound"
        );
        assert_eq!(
            derive_event_id("sync", "Fetching https://u:hunter2@x/a"),
            "sync.fetching_https_x_a"
        );
        assert_eq!(derive_event_id("", ""), "node.event");
        // Only the secret differs, with blanks around the `=` or a scheme
        // word opening it: the same id, holding none of either.
        for (first, second) in [
            (
                r#"password = "my secret" refused"#,
                r#"password = "other words" refused"#,
            ),
            (
                r#"password = "basic hunter2" refused"#,
                r#"password = "bearer swordfish" refused"#,
            ),
        ] {
            let id = derive_event_id("p2p", first);
            assert_eq!(id, derive_event_id("p2p", second), "{first}");
            assert!(id.starts_with("p2p.password_redacted"), "{id}");
            for word in ["secret", "basic", "hunter2", "bearer"] {
                assert!(!id.contains(word), "{id}");
            }
        }
    }
}
