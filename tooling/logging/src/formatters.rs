//! The event formatter behind all four layouts: pretty, compact, logfmt, JSON.
//!
//! Every layout carries the same information. Pretty and compact are for people:
//! they render `*_bytes`, `*_ms` and `*_secs` fields in human units, and pretty
//! shortens hashes and roots at INFO and above. Logfmt and JSON are for machines
//! and keep raw values: full roots, plain numbers, and JSON numbers and booleans
//! as such. Only pretty may carry ANSI colors; no layout ever carries OSC
//! sequences.
//!
//! Pretty is for a terminal, and only ever appends: it never moves the
//! cursor or clears the screen. Every line opens with the same gutter,
//! `HH:MM:SS.mmmZ LVL badge  │ `, [`GUTTER_WIDTH`] columns: the UTC clock with
//! milliseconds, the level's three-letter tag (`INF`, `WRN`, `ERR`, `DBG`,
//! `TRC`), the badge padded to [`BADGE_WIDTH`], and the separator (`|` in
//! ASCII mode). So the separator stays in one column whatever the level, the
//! badge or the terminal's width. The tag is always there, so a monochrome
//! terminal or a search through scrollback still finds the level.
//!
//! An INFO line is one line whatever the terminal's width: the message, then
//! every field as `key=value`, each value whole. The fields a consensus reader
//! scans for come first, whatever order the event recorded them in
//! ([`PRIORITY_FIELDS`]), under short keys ([`display_key`]); sync status and
//! checkpoint lines have an order of their own. A short message is padded so
//! recurring events' fields start in one column ([`MESSAGE_COLUMN`]). Only a
//! 32-byte hash or root is shortened, to `0x1a73..6e35`; DEBUG and TRACE lines
//! and every other layout keep it whole. Nothing is left out and nothing is
//! cut: a line wider than the terminal is the terminal's to wrap. An event's
//! hint goes on a row of its own under its line (`╰ hint: ...`), wrapped at
//! blanks to the terminal's width; a word too wide for a hint's row is
//! written whole, and starts the next row unless it is too wide for that too.
//!
//! Block imports are a table ([`TableKind`]): one row per `Imported block`,
//! its cells in aligned columns (the slot, the epoch on the Beacon Chain, the
//! root without its `0x`, the proposer, and the import's timings), and any
//! other field it carries after them as `key=value`. A value wider than its
//! column is written whole and moves only the cells after it that it reaches;
//! a field the event did not record leaves its cell blank. A dim header names
//! the columns ([`StickyHeaders`]): it goes before a row when no header of
//! its table has gone out, when another table's header or a date row went out
//! after it, or once [`HEADER_REPEAT_LINES`] console lines have gone out since
//! it, and whenever what went out since is not known (a row refused after its
//! header, a line written from inside another line's write). Any other line in
//! between only counts towards that. How late an import
//! ended (`LAG`) turns amber or red only for a block that reached this node as
//! the live head; one from catch-up keeps it neutral ([`lag_tone`]).
//!
//! WARN and ERROR without a diagnostic code are one line as INFO's are. One
//! with a code is a card: its code and message on the first row, wrapped at
//! blanks under the separator when they are wider than the terminal, then one
//! field per row under the separator (`├`, the last `╰`), each value whole,
//! then its hint as an INFO line's. Widths are display columns
//! (`unicode-width`), measured on keys and values after they are cleaned, so
//! wide glyphs and combining marks line up.
//!
//! A pretty console the logging stack installs writes the UTC date on a row of
//! its own (`── 2026-12-16 UTC ──`) before its first line and before the first
//! line of each new day, since its clock shows only the time. The console's
//! writer does it, not this formatter, so the date and the line after it go
//! out under one lock ([`crate::writer`]). That writer writes the table
//! headers too, under the same lock, from its own count of the lines it wrote,
//! so a header and the row that brought it always go out together and in
//! order. A formatter used without it writes each header itself, in the same
//! text as its row, from its own count of the lines it formatted.
//!
//! At DEBUG and TRACE every layout adds the event's Rust target and its active
//! spans, root first, each with the fields it recorded (`name{key=value ...}`).
//! Pretty then writes every field under its own name, roots whole, short
//! messages and the identifiers recurring rows share padded to fixed widths
//! ([`pretty_column`]) on terminals at least [`NARROW_WIDTH`] wide; a field
//! that would run past the terminal moves, whole, to a continuation row that
//! starts under the separator (`│`), so text never wraps back to the clock.
//!
//! JSON lines also carry the event's global sequence number (`seq`), its
//! repo-relative source location (`src`), its event id (`event_id`, the one it
//! names or one derived from its component and message), and, when the event
//! names them, its correlation id (`corr_id`) and diagnostic code (`code`) at
//! the top level (see [`crate::causal`]). A field from outside the node
//! ([`is_tainted_field`](crate::is_tainted_field)) is listed in `tainted_fields`, and a text value of one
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
    cell::{Cell, RefCell},
    fmt::{self, Debug, Write},
    sync::{Mutex, MutexGuard, PoisonError},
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
    log_parser::{COMPACT_RESERVED, LOGFMT_RESERVED, MAX_NAME_BYTES, POLICY_KEY},
    palette::{
        ALERT_STYLE, ANCHOR_STYLE, CAUTION_STYLE, CHROME_STYLE, Glyphs, HINT_STYLE, IDENT_STYLE,
        LEVEL_TAG_WIDTH, RESET, level_label, level_style, level_tag, subsystem_style,
    },
    sanitize::{REDACTED, sanitize},
    subsystem::{BADGE_WIDTH, Subsystem},
    taint::{
        QUARANTINE_PREVIEW_CHARS, UNTRUSTED_FIELD_PREFIX, clean_untrusted, is_tainted_field,
        names_secret_field, names_tainted_field, quarantine_untrusted,
    },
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

/// Below this many columns a pretty DEBUG or TRACE line loses its column
/// padding.
pub const NARROW_WIDTH: usize = 100;

/// Display columns after the start of a short message where the pretty layout
/// writes the first field, so recurring events' fields start in one column.
const MESSAGE_COLUMN: usize = 16;

/// Blank columns between two fields of a pretty row.
const FIELD_GAP: usize = 1;

/// Target of the warning `spawned-concurrency` logs, in builds with debug
/// assertions, when a task holds its worker thread too long. Its fields are
/// `Debug` text meant for a debugger, so pretty writes them as `Blocking task
/// 32 elapsed=22.8ms target=<actor>::<method>`
/// ([`EventFormatter::blocking_task_row`]).
const BLOCKING_TASK_TARGET: &str = "spawned_concurrency::tasks::actor::warn_on_block";

/// What pretty writes as the message of a [`BLOCKING_TASK_TARGET`] event.
const BLOCKING_TASK_MESSAGE: &str = "Blocking task";

/// Display columns of the pretty layout's clock, `HH:MM:SS.mmmZ`.
const PRETTY_CLOCK_WIDTH: usize = 13;

/// Display column of a pretty line's separator: the clock, the level's tag
/// and the badge, padded, each followed by a blank.
const SEPARATOR_COLUMN: usize = PRETTY_CLOCK_WIDTH + 1 + LEVEL_TAG_WIDTH + 1 + BADGE_WIDTH + 1;

/// Display columns of a pretty line's gutter, up to and including the blank
/// after its separator, whatever the line's level or the terminal's width.
pub const GUTTER_WIDTH: usize = SEPARATOR_COLUMN + 2;

/// Blank columns between two columns of a table.
const COLUMN_GAP: usize = 2;

/// Console lines after a table's header from which its next row goes under
/// the header again, so one stays in sight.
pub const HEADER_REPEAT_LINES: usize = 25;

/// Slots after the start of its own slot from which a block reaching this node
/// came from catch-up, not as the live head: more than gossip delivers a block
/// late.
const CATCH_UP_SLOTS: f64 = 2.0;

/// The fields pretty writes first, in this order, so the slot, the block and
/// how it went come right after the message. Each group lists names that mean
/// the same thing; within a group, event order is kept.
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
        "new_payload_ms" => "newPayload",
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

/// The order a `Sync status` line writes its fields in, before the rest: the
/// head, finality, then what it waits on and for.
const SYNC_STATUS_FIELDS: &[&[&str]] = &[
    &["head", "head_slot"],
    &["justified", "justified_slot"],
    &["finalized", "finalized_slot"],
    &["pending"],
    &["peers"],
];

/// The order a `Checkpoint` line writes its fields in, before the rest.
const CHECKPOINT_FIELDS: &[&[&str]] = &[
    &["head", "head_slot"],
    &["justified", "justified_slot"],
    &["finalized", "finalized_slot"],
    &["finalized_root"],
];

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
    /// ([`names_secret_field`]), and returns whether it did. Every layout and
    /// the flight recorder read values from here, so none ever sees the secret.
    fn record_if_secret(&mut self, field: &Field) -> bool {
        if !names_secret_field(field.name()) {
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

/// Lays out what follows the separator of one pretty DEBUG or TRACE line. A
/// segment (one `key=value`) is never split: when it would run past the
/// terminal width it starts a continuation row, which begins under the
/// separator with a dim `│`. Every style is closed before a line break.
struct PrettyFlow<'a> {
    formatter: &'a EventFormatter,
    glyphs: &'static Glyphs,
    /// Terminal columns.
    width: usize,
    /// At least [`NARROW_WIDTH`] columns: values are padded to their columns.
    wide: bool,
    /// Off for the lines tools parse one line at a time.
    wrap: bool,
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

/// Display columns `text` takes, counted both ways a terminal may count them:
/// as a string (`unicode-width` joins some emoji sequences into one wide
/// glyph) and glyph by glyph. Cells and labels are placed by the larger, so
/// they line up either way.
fn cells(text: &str) -> usize {
    use unicode_width::UnicodeWidthChar;

    let by_glyph = text.chars().map(|c| c.width().unwrap_or(0)).sum();
    text.width().max(by_glyph)
}

/// How a value is colored.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Tone {
    Text,
    /// An identifier: slot, epoch, root, checkpoint, validator, peer.
    Ident,
    /// The slot a table row of block imports is about.
    Anchor,
    Caution,
    Alert,
}

impl Tone {
    fn style(self) -> Option<&'static str> {
        match self {
            Tone::Text => None,
            Tone::Ident => Some(IDENT_STYLE),
            Tone::Anchor => Some(ANCHOR_STYLE),
            Tone::Caution => Some(CAUTION_STYLE),
            Tone::Alert => Some(ALERT_STYLE),
        }
    }
}

/// One field of a [`Row`]: its key, clean ([`clean_untrusted`]: escapes
/// stripped, credentials masked), since a field's name may be any string
/// literal, and its value's text, clean, in the row's arena.
#[derive(Clone, Debug)]
struct Item {
    key: Cow<'static, str>,
    value: (usize, usize),
    tone: Tone,
}

/// An INFO, WARN or ERROR line that is no table row, rendered: its code, its
/// label and every field the event recorded.
#[derive(Debug)]
struct Row {
    /// The texts the row shows, clean.
    arena: String,
    /// The event's diagnostic code.
    code: Option<(usize, usize)>,
    /// What the line says before its fields: the message, or the row's own
    /// name for it (`Blocking task 32`).
    label: (usize, usize),
    label_width: usize,
    /// The fields, in display order.
    items: Vec<Item>,
}

impl Row {
    fn text(&self, (start, end): (usize, usize)) -> &str {
        &self.arena[start..end]
    }
}

/// Builds a [`Row`] from an event's fields: the fields a row names are taken
/// first, by name, and whatever is left keeps its own name.
struct RowBuilder<'a> {
    formatter: &'a EventFormatter,
    fields: &'a EventFields,
    taken: Vec<bool>,
    row: Row,
}

impl<'a> RowBuilder<'a> {
    fn new(formatter: &'a EventFormatter, fields: &'a EventFields) -> Self {
        Self {
            formatter,
            fields,
            taken: vec![false; fields.fields.len()],
            row: Row {
                arena: String::new(),
                code: None,
                label: (0, 0),
                label_width: 0,
                items: Vec::with_capacity(fields.fields.len()),
            },
        }
    }

    /// Appends what `write` writes to the arena.
    fn append(
        &mut self,
        write: impl FnOnce(&mut String) -> fmt::Result,
    ) -> Result<(usize, usize), fmt::Error> {
        let start = self.row.arena.len();
        write(&mut self.row.arena)?;
        Ok((start, self.row.arena.len()))
    }

    fn set_code(&mut self, code: &str) -> fmt::Result {
        let code = self.append(|out| write_clean(out, code))?;
        self.row.code = Some(code);
        Ok(())
    }

    fn set_label(&mut self, write: impl FnOnce(&mut String) -> fmt::Result) -> fmt::Result {
        let label = self.append(write)?;
        self.row.label = label;
        self.row.label_width = cells(self.row.text(label));
        Ok(())
    }

    /// The first field not taken yet named one of `names`.
    fn take(&mut self, names: &[&str]) -> Option<(&'static str, FieldValue)> {
        let index = self
            .fields
            .fields
            .iter()
            .enumerate()
            .position(|(index, (name, _))| !self.taken[index] && names.contains(name))?;
        self.taken[index] = true;
        Some(self.fields.fields[index])
    }

    /// Adds a field under `key` whose value is what `write` writes, clean.
    fn push_with(
        &mut self,
        key: &'static str,
        tone: Tone,
        write: impl FnOnce(&mut String) -> fmt::Result,
    ) -> fmt::Result {
        let value = self.append(write)?;
        self.row.items.push(Item {
            key: clean_untrusted(key),
            value,
            tone,
        });
        Ok(())
    }

    /// Adds a field under `key`, its value written as pretty writes it.
    fn push(
        &mut self,
        key: &'static str,
        field: (&'static str, FieldValue),
        tone: Tone,
    ) -> fmt::Result {
        let (formatter, fields) = (self.formatter, self.fields);
        self.push_with(key, tone, |out| {
            formatter.write_pretty_text(out, fields, field, true)
        })
    }

    /// Adds a field under its [`display_key`], colored as an identifier when
    /// it is one.
    fn push_field(&mut self, field: (&'static str, FieldValue)) -> fmt::Result {
        let tone = if is_identifier_field(field.0) {
            Tone::Ident
        } else {
            Tone::Text
        };
        self.push(display_key(field.0), field, tone)
    }

    /// Adds every field not taken yet, in event order.
    fn push_rest(&mut self) -> fmt::Result {
        for index in 0..self.fields.fields.len() {
            if !self.taken[index] {
                self.taken[index] = true;
                self.push_field(self.fields.fields[index])?;
            }
        }
        Ok(())
    }

    fn finish(self) -> Row {
        self.row
    }
}

/// A family of rows the pretty layout writes as a table, under a header of
/// its own: one per chain, since their columns differ.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TableKind {
    /// `Imported block` on the Beacon Chain.
    BeaconImports,
    /// `Imported block` on Lean, whose slots have no epoch.
    LeanImports,
}

impl TableKind {
    /// The table `line` is a row of: an INFO `Imported block`, on the chain
    /// its badge names.
    fn of(line: &Line<'_>) -> Option<Self> {
        let import = line.level == Level::INFO
            && line.target != BLOCKING_TASK_TARGET
            && line.fields.message() == Some("Imported block");
        if !import {
            return None;
        }
        if line.subsystem == Subsystem::Lean {
            Some(TableKind::LeanImports)
        } else {
            Some(TableKind::BeaconImports)
        }
    }

    fn columns(self) -> &'static [TableColumn] {
        match self {
            TableKind::BeaconImports => &BEACON_IMPORT_COLUMNS,
            TableKind::LeanImports => &LEAN_IMPORT_COLUMNS,
        }
    }

    /// The chain whose slot a row's lag is judged against.
    fn chain(self) -> Subsystem {
        match self {
            TableKind::BeaconImports => Subsystem::Beacon,
            TableKind::LeanImports => Subsystem::Lean,
        }
    }
}

/// How a table's cells line up in their column.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Align {
    Left,
    Right,
}

/// Where a table's cell takes its text from.
#[derive(Clone, Copy, Debug)]
enum CellSource {
    /// The same text on every row: the row's name for its event.
    Fixed(&'static str),
    /// The first field not taken yet named one of these.
    Field(&'static [&'static str]),
}

/// One column of a table.
#[derive(Clone, Copy, Debug)]
struct TableColumn {
    title: &'static str,
    /// Display columns a cell takes. A wider value is written whole.
    width: usize,
    align: Align,
    source: CellSource,
}

impl TableColumn {
    const fn new(title: &'static str, width: usize, align: Align, source: CellSource) -> Self {
        Self {
            title,
            width,
            align,
            source,
        }
    }
}

const EVENT_COLUMN: TableColumn =
    TableColumn::new("EVENT", 5, Align::Left, CellSource::Fixed("Block"));
const SLOT_COLUMN: TableColumn =
    TableColumn::new("SLOT", 9, Align::Right, CellSource::Field(&["slot"]));
const EPOCH_COLUMN: TableColumn =
    TableColumn::new("EPOCH", 8, Align::Right, CellSource::Field(&["epoch"]));
const ROOT_COLUMN: TableColumn = TableColumn::new(
    "ROOT",
    10,
    Align::Left,
    CellSource::Field(&["block_root", "root"]),
);
const PROPOSER_COLUMN: TableColumn = TableColumn::new(
    "PROPOSER",
    8,
    Align::Right,
    CellSource::Field(&["proposer"]),
);
const CL_COLUMN: TableColumn =
    TableColumn::new("CL", 5, Align::Right, CellSource::Field(&["cl_ms"]));
const EL_COLUMN: TableColumn =
    TableColumn::new("EL", 5, Align::Right, CellSource::Field(&["el_wait_ms"]));
const E2E_COLUMN: TableColumn =
    TableColumn::new("E2E", 5, Align::Right, CellSource::Field(&["e2e_ms"]));
const LAG_COLUMN: TableColumn = TableColumn::new(
    "LAG",
    6,
    Align::Right,
    CellSource::Field(&["slot_offset_ms"]),
);

/// A Beacon Chain import's columns: what identifies the block, then how long
/// the consensus side took, how long it waited on the execution client, the
/// whole import, and how far past its slot's start it ended.
const BEACON_IMPORT_COLUMNS: [TableColumn; 9] = [
    EVENT_COLUMN,
    SLOT_COLUMN,
    EPOCH_COLUMN,
    ROOT_COLUMN,
    PROPOSER_COLUMN,
    CL_COLUMN,
    EL_COLUMN,
    E2E_COLUMN,
    LAG_COLUMN,
];

/// A Lean import's columns: the Beacon Chain's but the epoch.
const LEAN_IMPORT_COLUMNS: [TableColumn; 8] = [
    EVENT_COLUMN,
    SLOT_COLUMN,
    ROOT_COLUMN,
    PROPOSER_COLUMN,
    CL_COLUMN,
    EL_COLUMN,
    E2E_COLUMN,
    LAG_COLUMN,
];

/// Each of `columns` with the display column, after the gutter, it starts at
/// when every cell before it has its column's width.
fn placed(columns: &[TableColumn]) -> impl Iterator<Item = (&TableColumn, usize)> {
    columns.iter().scan(0, |start, column| {
        let at = *start;
        *start += column.width + COLUMN_GAP;
        Some((column, at))
    })
}

/// Writes `text`, in `style` when there is color and a style.
fn write_styled<W: Write + ?Sized>(
    out: &mut W,
    color: bool,
    style: Option<&str>,
    text: &str,
) -> fmt::Result {
    match style.filter(|_| color) {
        Some(style) => {
            out.write_str(style)?;
            out.write_str(text)?;
            out.write_str(RESET)
        }
        None => out.write_str(text),
    }
}

/// Writes the cells of one table line after its gutter, a header's or a
/// row's: each where its column starts (left-aligned) or ends
/// (right-aligned), and always at least a blank after the cell before it. A
/// value wider than its column is written whole and moves only the cells
/// after it that it reaches; a cell with no value is left blank.
struct TableCursor {
    color: bool,
    /// Display column, after the gutter, the next character lands in.
    column: usize,
}

impl TableCursor {
    fn write_cell<W: Write + ?Sized>(
        &mut self,
        out: &mut W,
        column: &TableColumn,
        start: usize,
        text: &str,
        style: Option<&str>,
    ) -> fmt::Result {
        let width = cells(text);
        let earliest = if self.column == 0 { 0 } else { self.column + 1 };
        let at = match column.align {
            Align::Left => start.max(earliest),
            Align::Right => (start + column.width).max(earliest + width) - width,
        };
        write_spaces(out, at - self.column)?;
        write_styled(out, self.color, style, text)?;
        self.column = at + width;
        Ok(())
    }
}

/// The header of `kind`'s table, one dim line: `LVL` and `SYS` over the
/// gutter's level and badge, and each column's title over its cells.
pub(crate) fn table_header(kind: TableKind, color: bool, ascii: bool) -> String {
    let mut header = String::new();
    // Writing to a String never fails.
    let _ = write_table_header(&mut header, kind, color, ascii);
    header
}

fn write_table_header<W: Write + ?Sized>(
    out: &mut W,
    kind: TableKind,
    color: bool,
    ascii: bool,
) -> fmt::Result {
    if color {
        out.write_str(CHROME_STYLE)?;
    }
    write_spaces(out, PRETTY_CLOCK_WIDTH + 1)?;
    write!(
        out,
        "{:<LEVEL_TAG_WIDTH$} {:<BADGE_WIDTH$} {} ",
        "LVL",
        "SYS",
        Glyphs::for_mode(ascii).separator
    )?;
    // Dim as a whole: no cell carries a style of its own.
    let mut cursor = TableCursor {
        color: false,
        column: 0,
    };
    for (column, start) in placed(kind.columns()) {
        cursor.write_cell(out, column, start, column.title, None)?;
    }
    if color {
        out.write_str(RESET)?;
    }
    out.write_char('\n')
}

/// When a table's next row goes under its header: which table's header went
/// out last, and how many console lines have gone out since.
#[derive(Debug, Default)]
pub(crate) struct StickyHeaders {
    last_table: Option<TableKind>,
    lines_since_header: usize,
}

impl StickyHeaders {
    /// Whether a row of `kind` goes under a header: when no header of its
    /// table has gone out, or since the last date row or the last
    /// [`header_in_doubt`](Self::header_in_doubt); when another table's went
    /// out after its own; or when [`HEADER_REPEAT_LINES`] lines or more have
    /// gone out since its own. Lines of other events in between count, and
    /// nothing else.
    pub(crate) fn header_due(&self, kind: TableKind) -> bool {
        self.last_table != Some(kind) || self.lines_since_header >= HEADER_REPEAT_LINES
    }

    /// A header of `kind` went out.
    pub(crate) fn header_written(&mut self, kind: TableKind) {
        self.last_table = Some(kind);
        self.lines_since_header = 0;
    }

    /// `lines` console lines other than a header went out: rows, other
    /// events' lines, hints, art.
    pub(crate) fn lines_written(&mut self, lines: usize) {
        self.lines_since_header = self.lines_since_header.saturating_add(lines);
    }

    /// A date row went out: every table's next row goes under its header.
    pub(crate) fn date_row_written(&mut self) {
        self.last_table = None;
    }

    /// Which header the console shows last is not known: one went out whose
    /// row may not follow, or lines went out uncounted. Every table's next
    /// row goes under its header.
    pub(crate) fn header_in_doubt(&mut self) {
        self.last_table = None;
        self.lines_since_header = 0;
    }
}

/// The header record of a formatter that writes its own headers
/// ([`TableHeaders::Inline`]). A clone starts with none written: a cloned
/// formatter writes to an output of its own, which shows none of the
/// original's.
#[derive(Debug, Default)]
struct StandaloneHeaders(Mutex<StandaloneState>);

/// What [`StandaloneHeaders`] keeps under its lock.
#[derive(Debug, Default)]
struct StandaloneState {
    headers: StickyHeaders,
    /// Moved on by every write before it starts (a row, another event's
    /// line, art), by every line of another event once it is out, and by
    /// every write that ends without recording what it wrote, so a row
    /// during whose write any of those happened knows its own record is not
    /// the newest.
    generation: u64,
    /// The writes started and not ended yet: rows, other events' lines,
    /// art. A row that starts while another write is going on brings its
    /// header, since what the other puts out before it (another table's
    /// header, or the line that makes this one's due) is not counted yet,
    /// and a row records what it wrote only if it was the one write going
    /// on.
    in_flight: usize,
}

impl StandaloneState {
    /// `lines` console lines other than a table row went out: counted, and
    /// the generation moved on, so that a row during whose write they went
    /// out does not record its header as the last thing out.
    fn other_lines_written(&mut self, lines: usize) {
        self.headers.lines_written(lines);
        self.generation = self.generation.wrapping_add(1);
    }
}

impl Clone for StandaloneHeaders {
    fn clone(&self) -> Self {
        Self::default()
    }
}

impl StandaloneHeaders {
    fn lock(&self) -> MutexGuard<'_, StandaloneState> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Starts a write of lines that are no table's row (another event's
    /// line, art), counted in `in_flight` until it ends: a row written
    /// meanwhile, from inside its write to `out` or on another thread,
    /// brings its header.
    fn begin_other_lines(&self) -> UnrecordedWrite<'_> {
        let mut state = self.lock();
        state.in_flight += 1;
        state.generation = state.generation.wrapping_add(1);
        drop(state);
        UnrecordedWrite {
            headers: self,
            committed: false,
        }
    }
}

/// A write of [`StandaloneHeaders`]' formatter going on (a row, another
/// event's line, art), counted in `in_flight` until it drops, on every
/// path. Dropped before it is `committed` (its write failed or panicked,
/// or, for a row, another write overlapped it), it puts the headers in
/// doubt and moves the generation on, so that a row whose write overlapped
/// its own does not record its header either.
struct UnrecordedWrite<'a> {
    headers: &'a StandaloneHeaders,
    committed: bool,
}

impl UnrecordedWrite<'_> {
    /// The lines [`StandaloneHeaders::begin_other_lines`] started went out
    /// whole, `lines` of them: counted, and no longer in flight.
    fn other_lines_written(mut self, lines: usize) {
        self.headers.lock().other_lines_written(lines);
        self.committed = true;
    }
}

impl Drop for UnrecordedWrite<'_> {
    fn drop(&mut self) {
        let mut state = self.headers.lock();
        state.in_flight = state.in_flight.saturating_sub(1);
        if !self.committed {
            state.headers.header_in_doubt();
            state.generation = state.generation.wrapping_add(1);
        }
    }
}

/// How a formatter's table rows get their headers.
#[derive(Clone, Debug)]
enum TableHeaders {
    /// The formatter writes a header itself, in the same text as the row it
    /// goes before, from its own count of the lines it formatted. It sees
    /// its text into the fmt layer's buffer, not onto the console: a console
    /// that then refuses the text leaves the header counted as written. It
    /// holds no lock while it writes, so two threads' rows can both bring a
    /// header. A row that starts while another row, another event's line or
    /// art is being written, from inside that write to `out` or on another
    /// thread, brings its header whatever the record says, since what the
    /// other puts out before it is not counted yet. A row records what it
    /// wrote only if it was the one write going on and no other row or line
    /// went out during its write; otherwise it puts the headers in doubt
    /// instead, and so does any write that fails or panics. Either moves the
    /// generation on, so that no row whose write overlapped it records its
    /// header.
    Inline(StandaloneHeaders),
    /// The console's writer, [`DateDividers`](crate::writer::DateDividers),
    /// writes them, under the lock its date rows take, from its own count of
    /// the lines it wrote: the formatter only says which table the line it
    /// just formatted is a row of ([`PENDING_TABLE_HEADER`]).
    Writer,
}

thread_local! {
    /// The table the line this thread formatted last is a row of, for the
    /// console's writer, which the fmt layer makes next on this thread to
    /// write that line. Set as the last step of formatting a line, so the
    /// writer made for it, and no other, takes it.
    static PENDING_TABLE_HEADER: Cell<Option<TableKind>> = const { Cell::new(None) };
}

/// Takes the table the line this thread formatted last is a row of.
pub(crate) fn take_pending_table() -> Option<TableKind> {
    PENDING_TABLE_HEADER.try_with(Cell::take).ok().flatten()
}

/// Counts the line breaks written through it.
struct CountLines<'a, W: ?Sized> {
    out: &'a mut W,
    lines: usize,
}

impl<W: Write + ?Sized> Write for CountLines<'_, W> {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.lines += s.bytes().filter(|&byte| byte == b'\n').count();
        self.out.write_str(s)
    }
}

/// Whether `text` is a root as pretty writes one at INFO: `0x`, four hex
/// digits, `..`, four more.
fn is_short_root(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 12
        && bytes.starts_with(b"0x")
        && &bytes[6..8] == b".."
        && bytes[2..6]
            .iter()
            .chain(&bytes[8..])
            .all(u8::is_ascii_hexdigit)
}

/// How an import's `LAG` is colored on `chain`: amber from a third of its
/// slot (when an attestation to the block is due) or when the block arrived
/// well before its slot (a clock off by more than the gossip disparity the
/// specs allow), red from a whole slot. Slots are Lean's default 4 seconds or
/// the Beacon Chain's 12. A block that reached this node [`CATCH_UP_SLOTS`] or
/// more after its slot started (its lag less the import's own `e2e_ms`) came
/// from catch-up: its lag says how far behind the node was, not how fast it
/// imported, so it stays neutral.
fn lag_tone(chain: Subsystem, lag_ms: f64, e2e_ms: Option<f64>) -> Tone {
    let (third_of_slot, slot) = if chain == Subsystem::Lean {
        (1_333.0, 4_000.0)
    } else {
        (4_000.0, 12_000.0)
    };
    if lag_ms - e2e_ms.unwrap_or(0.0) >= CATCH_UP_SLOTS * slot {
        Tone::Text
    } else if lag_ms >= slot {
        Tone::Alert
    } else if lag_ms >= third_of_slot || lag_ms <= -500.0 {
        Tone::Caution
    } else {
        Tone::Text
    }
}

/// How a table cell of an import is colored: the slot as what the row is
/// about, the other identifiers as such, a wait on the execution client that
/// made the import slow amber, and how late the import ended by [`lag_tone`].
fn table_tone(fields: &EventFields, kind: TableKind, (name, value): (&str, FieldValue)) -> Tone {
    let number =
        |value: FieldValue| value_as_f64(fields, value).filter(|number| number.is_finite());
    let field = |name: &str| fields.field(name).and_then(number);
    match name {
        "slot" => Tone::Anchor,
        "el_wait_ms"
            if number(value)
                .is_some_and(|el_wait_ms| el_wait_is_news(el_wait_ms, field("cl_ms"))) =>
        {
            Tone::Caution
        }
        "slot_offset_ms" => number(value).map_or(Tone::Text, |lag_ms| {
            lag_tone(kind.chain(), lag_ms, field("e2e_ms"))
        }),
        name if is_identifier_field(name) => Tone::Ident,
        _ => Tone::Text,
    }
}

/// Whether an import's wait on the execution client is what made it slow:
/// a quarter of a second, or a tenth when it took longer than the consensus
/// side.
fn el_wait_is_news(el_wait_ms: f64, cl_ms: Option<f64>) -> bool {
    el_wait_ms >= 250.0 || (el_wait_ms >= 100.0 && cl_ms.is_some_and(|cl_ms| el_wait_ms > cl_ms))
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
/// ([`is_tainted_field`](crate::is_tainted_field)): what follows is its quarantine, never the text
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

/// Writes untrusted text: escapes and controls stripped, then credentials and
/// secret assignments redacted ([`clean_untrusted`]).
fn write_clean<W: Write + ?Sized>(out: &mut W, s: &str) -> fmt::Result {
    out.write_str(&clean_untrusted(s))
}

/// Whether `byte` can be part of the key of a compact or logfmt pair: the
/// grammar these layouts write every key in ([`write_text_key`]) and the log
/// reader reads keys in.
pub(crate) fn is_text_key_byte(byte: u8) -> bool {
    matches!(byte, b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'_' | b'.' | b'-')
}

/// Whether `byte` can start the key of a compact or logfmt pair: a letter or
/// `_`, so a word of free text such as `5=3` is not read as a pair.
pub(crate) fn is_text_key_start(byte: u8) -> bool {
    byte.is_ascii_alphabetic() || byte == b'_'
}

/// A field's name spelled as the key of a compact or logfmt pair: cleaned
/// ([`sanitize`]), with `_` for every character no key may hold
/// ([`is_text_key_byte`]), behind a `_` when it would start with one no key
/// may start with ([`is_text_key_start`]), and `field` when cleaning leaves
/// nothing. Every such key reads back as one, so a field never folds into
/// the message or makes the line unreadable. Borrowed when `name` is already
/// spelled so. The secret and outside-field rules judge a name in this
/// spelling too ([`names_secret_field`], [`names_tainted_field`]), so a name
/// that only reads as a secret's once rewritten (`api/key` as `api_key`) is
/// still redacted.
pub(crate) fn normalize_text_key(name: &str) -> Cow<'_, str> {
    let cleaned = sanitize(name);
    let Some(&first) = cleaned.as_bytes().first() else {
        return Cow::Borrowed("field");
    };
    let needs_prefix = is_text_key_byte(first) && !is_text_key_start(first);
    if !needs_prefix && cleaned.bytes().all(is_text_key_byte) {
        return cleaned;
    }
    let mut key = String::with_capacity(cleaned.len() + 1);
    if needs_prefix {
        key.push('_');
    }
    for c in cleaned.chars() {
        let kept = c.is_ascii() && is_text_key_byte(c as u8);
        key.push(if kept { c } else { '_' });
    }
    Cow::Owned(key)
}

/// Whether the log reader takes `key` for one of a line's own slots rather
/// than for a field: a logfmt or compact slot, the key it states its policy
/// under, or a JSON line's `seq` or `src`.
fn is_reserved_text_key(key: &str) -> bool {
    LOGFMT_RESERVED.contains(&key)
        || COMPACT_RESERVED.contains(&key)
        || [POLICY_KEY, "seq", "src"].contains(&key)
}

/// How a layout spells a field's name as the key it writes it under.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum KeySpelling {
    /// Compact and logfmt: [`credential_free_text_key`].
    Text,
    /// JSON, whose keys hold any text: the name cleaned
    /// ([`clean_untrusted`]), as every JSON string is.
    Json,
    /// The flight recorder's ([`flight_event`]): JSON's, in a map that also
    /// holds the event's hint under [`HINT_FIELD`] when `hint` says it has
    /// one.
    Recorded { hint: bool },
}

impl KeySpelling {
    fn spell(self, name: &str) -> Cow<'_, str> {
        match self {
            Self::Text => credential_free_text_key(name),
            Self::Json | Self::Recorded { .. } => clean_untrusted(name),
        }
    }

    /// Whether the log reader takes `key` for one of a line's own slots
    /// rather than for a field. A JSON line's fields are an object of their
    /// own, but the reader still writes its policy over any field under the
    /// policy's key. The flight recorder's hint is one of its fields'.
    fn is_reserved(self, key: &str) -> bool {
        match self {
            Self::Text => is_reserved_text_key(key),
            Self::Json => key == POLICY_KEY,
            Self::Recorded { hint } => key == POLICY_KEY || (hint && key == HINT_FIELD),
        }
    }
}

/// `name` spelled as a compact or logfmt key ([`normalize_text_key`]) with
/// every credential in it masked first ([`clean_untrusted`]), so no key
/// carries one, nor anything the log reader would mask on read and so fold
/// into another key: a JWT-shaped name is written `_REDACTED_JWT_`, and
/// `https://user:pass@h` without `user` or `pass`. Spelled as a
/// key, the name may join what blanks kept apart into a new JWT
/// (`eyJ... .eyJ...`), so that is masked too until none is left.
fn credential_free_text_key(name: &str) -> Cow<'_, str> {
    let mut key = match clean_untrusted(name) {
        Cow::Borrowed(_) => normalize_text_key(name),
        Cow::Owned(cleaned) => Cow::Owned(normalize_text_key(&cleaned).into_owned()),
    };
    // A key's bytes hold no URL, bearer token or assignment, so a credential
    // left in one is a JWT, at least 32 bytes that become the 14 of
    // `_REDACTED_JWT_`. Only a pass that shortens the key is kept, so the
    // loop ends.
    while let Cow::Owned(cleaned) = clean_untrusted(&key) {
        let next = normalize_text_key(&cleaned).into_owned();
        if next.len() >= key.len() {
            break;
        }
        key = Cow::Owned(next);
    }
    key
}

/// The key a layout writes, spelled as `spelling` says, for a field named
/// `name` among an event's `fields`, `rewritten` holding the keys already
/// written for the event's names that are not their own key. A name that is
/// its own spelling (a literal one) is its own key, even when tracing records
/// it twice, unless the reader would not keep it as one: one of the line's
/// own slots takes it ([`KeySpelling::is_reserved`]: a literal
/// `untrusted_data_policy`), or a literal sibling of another name before it
/// reads as it once the log reader cuts both to [`MAX_NAME_BYTES`]. Such a
/// literal name, like every rewritten one, is set apart, in its spelling,
/// while that key is taken: by one of the line's own slots, or by a key that
/// reads as a literal sibling's key (wherever the sibling is in the event) or
/// an earlier set-apart key once the reader cuts both. A taken key gets the
/// first free suffix of `_`, `_2`, `_3`, ..., its spelling cut short first so
/// the key stays within [`MAX_NAME_BYTES`], past which the reader would cut
/// the suffix off again: `corr/id` is written `corr_id_` in compact and
/// logfmt (`corr_id` is a slot), and `corr_id_2` next to a `corr_id_` field,
/// whichever of the two comes first. So no field fills a slot on read, its
/// value is never replaced by the reader's policy text, and it reads back
/// under a key of its own. An outside field's
/// name ([`names_tainted_field`]) whose key would then not read as one
/// ([`is_tainted_field`]: `peer/agent` next to a `peer_agent` field would be
/// `peer_agent_`, `\x1b[graffiti` `raffiti`) is set apart the same way behind
/// [`UNTRUSTED_FIELD_PREFIX`] instead (`untrusted_peer_agent`,
/// `untrusted_raffiti`), which no suffix or cut removes: a number or a
/// boolean is written as it is, so its key is all that marks it as one.
fn field_key<'a>(
    name: &'a str,
    fields: &[(&'static str, FieldValue)],
    rewritten: &[String],
    spelling: KeySpelling,
) -> Cow<'a, str> {
    let key = spelling.spell(name);
    // Keys are compared as the reader cuts a name. Spelled, a key holds
    // nothing the reader's cleaning changes, so that is how it reads back.
    let cut = |key: &str| truncate_text(key, MAX_NAME_BYTES);
    let is_literal = |field: &str| spelling.spell(field) == field;
    if key == name {
        // Two names the reader does not cut read back as themselves, so only
        // a pair with one longer than the cut can read alike. A rewritten
        // sibling's key is set apart from this name's whichever comes first,
        // so only literal ones before it are looked at; each time the name is
        // recorded, the same ones.
        let first = fields
            .iter()
            .position(|&(field, _)| field == name)
            .unwrap_or(fields.len());
        let cut_like_an_earlier_name = fields[..first].iter().any(|&(earlier, _)| {
            (name.len() > MAX_NAME_BYTES || earlier.len() > MAX_NAME_BYTES)
                && is_literal(earlier)
                && cut(earlier) == cut(name)
        });
        if !spelling.is_reserved(name) && !cut_like_an_earlier_name {
            return key;
        }
    }
    // A rewritten sibling, this field included, is no literal one: its key
    // is set apart by whichever of the two comes later.
    let literals: Vec<String> = fields
        .iter()
        .filter(|&&(field, _)| is_literal(field))
        .map(|&(field, _)| cut(field))
        .collect();
    let taken = |key: &str| {
        let shown = cut(key);
        spelling.is_reserved(key)
            || literals.contains(&shown)
            || rewritten.iter().any(|earlier| cut(earlier) == shown)
    };
    let free = free_text_key(key.clone(), &taken);
    if is_tainted_field(&free) || !names_tainted_field(name) {
        return free;
    }
    free_text_key(Cow::Owned(format!("{UNTRUSTED_FIELD_PREFIX}{key}")), &taken)
}

/// `key` when it is not `taken`, else the first of `key` followed by `_`,
/// `_2`, `_3`, ... that is not, `key` cut short first (at a character
/// boundary) so that each is at most [`MAX_NAME_BYTES`] long.
fn free_text_key<'a>(key: Cow<'a, str>, taken: &impl Fn(&str) -> bool) -> Cow<'a, str> {
    if !taken(&key) {
        return key;
    }
    let mut count = 1;
    loop {
        let suffix = if count == 1 {
            String::from("_")
        } else {
            format!("_{count}")
        };
        let end = key.floor_char_boundary(MAX_NAME_BYTES.saturating_sub(suffix.len()));
        let candidate = format!("{}{suffix}", &key[..end]);
        if !taken(&candidate) {
            return Cow::Owned(candidate);
        }
        count += 1;
    }
}

/// Writes the key of a compact or logfmt pair for a field named `name` among
/// an event's `fields` ([`field_key`]), and adds it to `rewritten`, the keys
/// written so far for the event's names that are not their own key, when
/// `name` is not.
fn write_text_key<W: Write + ?Sized>(
    out: &mut W,
    name: &str,
    fields: &[(&'static str, FieldValue)],
    rewritten: &mut Vec<String>,
) -> fmt::Result {
    let key = field_key(name, fields, rewritten, KeySpelling::Text);
    out.write_str(&key)?;
    if key != name {
        rewritten.push(key.into_owned());
    }
    Ok(())
}

/// Writes untrusted text as a `key=value` value, quoting it when the cleaned
/// text needs it.
fn write_clean_value<W: Write + ?Sized>(out: &mut W, s: &str, quoting: Quoting) -> fmt::Result {
    let cleaned = clean_untrusted(s);
    if needs_quotes(&cleaned, quoting) {
        out.write_char('"')?;
        QuoteEscaper(out).write_str(&cleaned)?;
        out.write_char('"')
    } else {
        out.write_str(&cleaned)
    }
}

/// Span field formatter of the console layer: the output of `DefaultFields`,
/// except that a secret field ([`is_secret_field`](crate::sanitize::is_secret_field)) is written as
/// `name=[REDACTED]`, and a field from outside the node
/// ([`is_tainted_field`](crate::is_tainted_field)) as its quarantine, `name={untrusted sha256=<first
/// 16 hex digits> len=<n> preview="..."}`, never as the text itself. A
/// span's fields go through it when the span is created and again on every
/// `Span::record`, so a secret or an outside value recorded later is handled
/// too. A string, an error's text and a `message` field are cleaned here
/// (credentials redacted, escapes stripped) while each is still the text
/// itself, as an event's are: `DefaultFields` writes a string with `Debug`,
/// and an error's or a `message` field's control characters as escapes
/// (`\u{7}`, `\x07`), which would hide the assignment they split
/// (`pass\x07word=`). Every value is cleaned, as written, when a line
/// writes the span.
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
        if names_secret_field(field.name()) {
            self.record_redacted(field);
        } else if names_tainted_field(field.name()) {
            self.record_quarantined(field, value);
        } else {
            self.0.record_str(field, &clean_untrusted(value));
        }
    }

    fn record_error(&mut self, field: &Field, value: &(dyn std::error::Error + 'static)) {
        if names_secret_field(field.name()) {
            self.record_redacted(field);
        } else if names_tainted_field(field.name()) {
            self.record_quarantined(field, &value.to_string());
        } else {
            self.0.record_error(field, &CleanedError::new(value));
        }
    }

    fn record_debug(&mut self, field: &Field, value: &dyn Debug) {
        if names_secret_field(field.name()) {
            self.record_redacted(field);
        } else if names_tainted_field(field.name()) {
            self.record_quarantined(field, &format!("{value:?}"));
        } else if field.name() == "message" {
            // `DefaultFields` writes a `message` field's control characters
            // out as escapes (`\x07`), so its text is cleaned before. Any
            // other value reaches the span's text as it is written, and is
            // cleaned with it.
            let text = format!("{value:?}");
            self.0
                .record_debug(field, &format_args!("{}", clean_untrusted(&text)));
        } else {
            self.0.record_debug(field, value);
        }
    }
}

/// An error as [`RedactSecrets`] hands it on: its text and each of its
/// sources' cleaned ([`clean_untrusted`]) while each is still the text
/// itself, since `DefaultFields` writes an error's control characters out as
/// escapes (`\x07`), which would hide an assignment they split from the
/// cleaning a line does. The chain is kept, so `DefaultFields` writes it as
/// it writes any error, its sources listed. It is built, dropped and written
/// with `Debug` one link at a time, never a stack frame per source, so a
/// chain however deep cannot overflow the stack of the thread that logs it.
struct CleanedError {
    text: String,
    source: Option<Box<CleanedError>>,
}

impl CleanedError {
    fn new(error: &(dyn std::error::Error + 'static)) -> Self {
        let clean =
            |error: &dyn std::error::Error| clean_untrusted(&error.to_string()).into_owned();
        let mut sources = Vec::new();
        let mut next = error.source();
        while let Some(source) = next {
            sources.push(clean(source));
            next = source.source();
        }
        // Linked from the deepest source up.
        let source = sources
            .into_iter()
            .rev()
            .fold(None, |source, text| Some(Box::new(Self { text, source })));
        Self {
            text: clean(error),
            source,
        }
    }
}

impl Drop for CleanedError {
    fn drop(&mut self) {
        // Each source is unlinked before it is dropped, so it drops alone.
        let mut next = self.source.take();
        while let Some(mut source) = next {
            next = source.source.take();
        }
    }
}

impl fmt::Debug for CleanedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let chain = std::iter::successors(Some(self), |error| error.source.as_deref());
        f.debug_list()
            .entries(chain.map(|error| &error.text))
            .finish()
    }
}

impl fmt::Display for CleanedError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.text)
    }
}

impl std::error::Error for CleanedError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.source
            .as_deref()
            .map(|source| source as &(dyn std::error::Error + 'static))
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
/// writes it (escapes stripped, URL credentials and secret assignments
/// redacted: [`clean_untrusted`]) before anything is cut, so a secret in the
/// message never reaches the id, in a log line or a flight recorder dump.
/// Only ever writes `[a-z0-9_.]`.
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
    if write_slug(out, &clean_untrusted(message), EVENT_ID_MESSAGE_CHARS)? == 0 {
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
/// ([`is_tainted_field`](crate::is_tainted_field)) replaced by its [`quarantine_untrusted`] digest:
/// `{"untrusted":true,"sha256":...,"len":...,"preview":...}`.
fn write_json_field_value<W: Write + ?Sized>(
    out: &mut W,
    fields: &EventFields,
    name: &str,
    value: FieldValue,
) -> fmt::Result {
    match value {
        FieldValue::Str { start, end, .. } if names_tainted_field(name) => {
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
/// `code`, `corr_id`, message and fields as its JSON line, under the same
/// keys, with credentials redacted and escapes stripped the same way, in
/// values and names alike, and its badge resolved with `chain` as the
/// console's is. On top of that, the value of a field from
/// outside the node (see [`is_tainted_field`](crate::is_tainted_field)) is replaced by its
/// [`quarantine_untrusted`] digest, and every text is cut to
/// [`MAX_TEXT_BYTES`] in an allocation no larger than it needs
/// ([`clean_bounded`]), so the ring's byte budget is what it really holds. The
/// hint goes into `fields` as `hint`, so a field the JSON line writes under
/// that key (`hi\x07nt` cleaned, or a `hint` that is no text) is set apart
/// from it here ([`KeySpelling::Recorded`]: `hint_`), as it is from a line's
/// own slots, and keeps its value.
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

    // One entry per key, the last value logged under it winning. A field is
    // recorded, and listed when tainted, under the key its JSON line writes
    // it under ([`field_key`]), set apart from the hint's, credentials in the
    // name masked: a literal name recorded twice is one entry, every other
    // name one of its own.
    let mut recorded: Vec<(Box<str>, serde_json::Value)> = Vec::new();
    let mut record = |key: &str, value: serde_json::Value| match recorded
        .iter_mut()
        .find(|(field, _)| &**field == key)
    {
        Some((_, slot)) => *slot = value,
        None => recorded.push((key.into(), value)),
    };
    let mut tainted_fields: Vec<String> = Vec::new();
    let mut rewritten = Vec::new();
    let hint = fields.hint().filter(|hint| !hint.is_empty());
    let spelling = KeySpelling::Recorded {
        hint: hint.is_some(),
    };
    for &(name, value) in &fields.fields {
        let key = field_key(name, &fields.fields, &rewritten, spelling);
        let json = if names_tainted_field(name) {
            if !tainted_fields.iter().any(|tainted| *tainted == key) {
                tainted_fields.push(key.clone().into_owned());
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
        record(&key, json);
        if key != name {
            rewritten.push(key.into_owned());
        }
    }
    if let Some(hint) = hint {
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
    /// How its table rows get their headers.
    headers: TableHeaders,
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
            headers: TableHeaders::Inline(StandaloneHeaders::default()),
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

    /// Leaves its table headers to the console's writer, a
    /// [`DateDividers`](crate::writer::DateDividers), which writes them under
    /// the lock its date rows take ([`TableHeaders::Writer`]). Only for a
    /// formatter whose lines that writer writes: any other writer would leave
    /// every row without a header.
    pub(crate) fn with_headers_from_the_writer(mut self) -> Self {
        self.headers = TableHeaders::Writer;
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

    /// Writes one pretty line, with the table header it brings when this
    /// formatter writes headers itself ([`TableHeaders::Inline`]), or else
    /// telling the console's writer which table the line is a row of.
    fn write_pretty<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        let table = TableKind::of(line);
        match &self.headers {
            TableHeaders::Writer => {
                self.write_pretty_line(out, line, table)?;
                // The last step, once the line is whole: the writer the fmt
                // layer makes next for this line takes it.
                let _ = PENDING_TABLE_HEADER.try_with(|pending| pending.set(table));
                Ok(())
            }
            TableHeaders::Inline(headers) => {
                let Some(kind) = table else {
                    let unrecorded = headers.begin_other_lines();
                    let mut counted = CountLines { out, lines: 0 };
                    self.write_pretty_line(&mut counted, line, None)?;
                    unrecorded.other_lines_written(counted.lines);
                    return Ok(());
                };
                // Formatted, and then written, with no lock held: formatting
                // or a write to `out` may log, and a line logged then would
                // wait for this lock forever.
                let mut row = String::new();
                self.write_pretty_line(&mut row, line, table)?;
                let (need_header, generation) = {
                    let mut state = headers.lock();
                    // Another write going on (a row, a line, art) may put
                    // out a header or the line that makes this one's due
                    // before this one's row: this one brings its own.
                    let need_header = state.in_flight > 0 || state.headers.header_due(kind);
                    state.in_flight += 1;
                    if need_header {
                        // In doubt until it and its row are out: an `out`
                        // that takes the header and refuses the row shows
                        // this header above the next row, whichever table
                        // that is a row of.
                        state.headers.header_in_doubt();
                    }
                    state.generation = state.generation.wrapping_add(1);
                    (need_header, state.generation)
                };
                // Counted in `in_flight` until it drops, and puts the headers
                // in doubt then unless committed below: after an error or a
                // panic the next row brings its header again.
                let mut unrecorded = UnrecordedWrite {
                    headers,
                    committed: false,
                };
                if need_header {
                    write_table_header(out, kind, self.color, self.ascii)?;
                }
                out.write_str(&row)?;
                // Only once both are out, only if this is the one write going
                // on, and only if no other row or line went out while it
                // was being written, from inside its write to `out` or on
                // another thread: otherwise which header went out last is not
                // known. The lock is let go before `unrecorded` drops and
                // takes it again.
                {
                    let mut state = headers.lock();
                    if state.in_flight == 1 && state.generation == generation {
                        if need_header {
                            state.headers.header_written(kind);
                        }
                        state.headers.lines_written(row.matches('\n').count());
                        unrecorded.committed = true;
                    }
                }
                Ok(())
            }
        }
    }

    /// Writes one pretty line, and the rows under it: a hint, a card's
    /// fields, a DEBUG or TRACE line's continuation rows.
    fn write_pretty_line<W: Write + ?Sized>(
        &self,
        out: &mut W,
        line: &Line<'_>,
        table: Option<TableKind>,
    ) -> fmt::Result {
        let width = self.width.unwrap_or_else(terminal_width);
        if line.verbose() {
            return self.write_pretty_verbose(out, line, width);
        }
        if let Some(kind) = table {
            return self.write_table_row(out, line, kind, width);
        }
        let row = self.pretty_row(line)?;
        if matches!(line.level, Level::WARN | Level::ERROR) && row.code.is_some() {
            self.write_card(out, line, &row, width)
        } else {
            self.write_row(out, line, &row, width)
        }
    }

    /// Writes a DEBUG or TRACE line: every field under its own name, on
    /// continuation rows when the terminal is too narrow for them.
    fn write_pretty_verbose<W: Write + ?Sized>(
        &self,
        out: &mut W,
        line: &Line<'_>,
        width: usize,
    ) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        self.write_gutter(out, line)?;
        let separator_column = SEPARATOR_COLUMN;
        let mut flow = PrettyFlow {
            formatter: self,
            glyphs,
            width,
            wide: width >= NARROW_WIDTH,
            wrap: true,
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
        let prefix = " hint:";
        let continuation_indent = separator_column + hint_glyph.width() + 1;

        write_spaces(out, separator_column)?;
        self.start_style(out, HINT_STYLE)?;
        out.write_str(hint_glyph)?;
        out.write_str(prefix)?;

        // The column after the last thing written; each word on a row takes a
        // blank before it, except the first under it.
        let mut col = continuation_indent + "hint:".width();
        let mut first_word = true;
        for word in cleaned.as_str().split(' ') {
            if word.is_empty() {
                continue;
            }
            let word_width = word.width();
            // A word that overflows its row goes under it; the first one only
            // when it fits there, or it would overflow the next row instead.
            if col + 1 + word_width > width
                && (!first_word || continuation_indent + word_width <= width)
            {
                self.end_style(out)?;
                out.write_char('\n')?;
                write_spaces(out, continuation_indent)?;
                self.start_style(out, HINT_STYLE)?;
                out.write_str(word)?;
                col = continuation_indent + word_width;
            } else {
                out.write_char(' ')?;
                out.write_str(word)?;
                col += 1 + word_width;
            }
            first_word = false;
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

    /// Writes a DEBUG or TRACE line as its message and `key=value` fields,
    /// then its correlation id, target and spans.
    fn write_pretty_fields<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        line: &Line<'_>,
    ) -> fmt::Result {
        let fields = &line.fields.fields;
        // Lines with a code are problems, not rows of a recurring table.
        let pad = flow.wide && line.fields.code().is_none() && !fields.is_empty();
        self.write_pretty_head(
            out,
            flow,
            line.level,
            line.fields.code(),
            line.fields.message(),
            if pad { MESSAGE_COLUMN - FIELD_GAP } else { 0 },
        )?;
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
            write_clean(out, line.target)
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
        Ok(())
    }

    /// The row of an INFO, WARN or ERROR line that is no table row: the label
    /// and fields of the rows recurring events give (sync status,
    /// checkpoints, blocking tasks), or else the message and every field, the
    /// [`PRIORITY_FIELDS`] first.
    fn pretty_row(&self, line: &Line<'_>) -> Result<Row, fmt::Error> {
        let fields = line.fields;
        let mut row = RowBuilder::new(self, fields);
        if let Some(code) = fields.code().filter(|code| !code.is_empty()) {
            row.set_code(code)?;
        }
        if line.target == BLOCKING_TASK_TARGET {
            Self::blocking_task_row(&mut row)?;
            return Ok(row.finish());
        }
        let message = fields.message().unwrap_or("");
        row.set_label(|out| write_clean(out, message))?;
        let order = match message {
            "Sync status" if line.level == Level::INFO => SYNC_STATUS_FIELDS,
            "Checkpoint" if line.level == Level::INFO => CHECKPOINT_FIELDS,
            _ => PRIORITY_FIELDS,
        };
        for group in order {
            while let Some(field) = row.take(group) {
                row.push_field(field)?;
            }
        }
        row.push_rest()?;
        Ok(row.finish())
    }

    /// The row of a [`BLOCKING_TASK_TARGET`] warning, whose fields are `Debug`
    /// text meant for a debugger: `Blocking task <number>`, how long it
    /// blocked, and the actor method it runs, under `target`. Any field not
    /// known here follows as usual.
    fn blocking_task_row(row: &mut RowBuilder<'_>) -> fmt::Result {
        let fields = row.fields;
        let task = fields.field_text("task").map(task_number);
        if task.is_some() {
            row.take(&["task"]);
        }
        row.set_label(|out| {
            out.write_str(BLOCKING_TASK_MESSAGE)?;
            if let Some(task) = task {
                out.write_char(' ')?;
                write_clean_value(out, task, Quoting::Human)?;
            }
            Ok(())
        })?;
        if let Some(elapsed) = row.take(&["elapsed"]) {
            row.push("elapsed", elapsed, Tone::Text)?;
        }
        if let Some(future) = fields.field_text("future") {
            row.take(&["future"]);
            let future = future_name(without_debug_quotes(future));
            row.push_with("target", Tone::Text, |out| {
                write_clean_value(out, &future, Quoting::Human)
            })?;
        }
        row.push_rest()
    }

    /// Writes a line's gutter, [`GUTTER_WIDTH`] columns whatever the line:
    /// the clock, the level's tag, the badge padded, and the separator.
    fn write_gutter<W: Write + ?Sized>(&self, out: &mut W, line: &Line<'_>) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        self.start_style(out, CHROME_STYLE)?;
        write_utc_pretty(out, line.time)?;
        self.end_style(out)?;
        out.write_char(' ')?;

        self.start_style(out, level_style(line.level))?;
        out.write_str(level_tag(line.level))?;
        self.end_style(out)?;
        out.write_char(' ')?;

        let badge = line.subsystem.name();
        self.start_style(out, subsystem_style(line.subsystem))?;
        out.write_str(badge)?;
        self.end_style(out)?;
        write_spaces(out, BADGE_WIDTH.saturating_sub(badge.len()) + 1)?;

        self.start_style(out, CHROME_STYLE)?;
        out.write_str(glyphs.separator)?;
        self.end_style(out)?;
        out.write_char(' ')
    }

    /// Writes `[code]` in the level's style.
    fn write_code<W: Write + ?Sized>(&self, out: &mut W, level: Level, code: &str) -> fmt::Result {
        self.start_style(out, level_style(level))?;
        out.write_char('[')?;
        out.write_str(code)?;
        out.write_char(']')?;
        self.end_style(out)
    }

    /// Writes one field: its dim `key=`, then its value.
    fn write_item<W: Write + ?Sized>(&self, out: &mut W, row: &Row, item: &Item) -> fmt::Result {
        self.start_style(out, CHROME_STYLE)?;
        out.write_str(&item.key)?;
        out.write_char('=')?;
        self.end_style(out)?;
        write_styled(out, self.color, item.tone.style(), row.text(item.value))
    }

    /// Writes an INFO line, or a WARN or ERROR without a code, as one line
    /// whatever the terminal's width: its code, its label, padded so
    /// recurring events' fields start in one column, and every field, then
    /// its hint, if any, on a row of its own.
    fn write_row<W: Write + ?Sized>(
        &self,
        out: &mut W,
        line: &Line<'_>,
        row: &Row,
        width: usize,
    ) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        self.write_gutter(out, line)?;
        let mut started = false;
        if let Some(code) = row.code {
            self.write_code(out, line.level, row.text(code))?;
            started = true;
        }
        let label = row.text(row.label);
        if !label.is_empty() {
            if started {
                out.write_char(' ')?;
            }
            out.write_str(label)?;
            if row.code.is_none() && !row.items.is_empty() {
                write_spaces(
                    out,
                    (MESSAGE_COLUMN - FIELD_GAP).saturating_sub(row.label_width),
                )?;
            }
            started = true;
        }
        for item in &row.items {
            if started {
                out.write_char(' ')?;
            }
            self.write_item(out, row, item)?;
            started = true;
        }
        out.write_char('\n')?;
        if let Some(hint) = line.fields.hint() {
            self.write_pretty_hint(out, glyphs.hint, SEPARATOR_COLUMN, width, hint)?;
        }
        Ok(())
    }

    /// Writes a row of `kind`'s table: its cells in their columns, then its
    /// diagnostic code, if any, and every field no column takes, as
    /// `key=value` in event order, then its hint, if any, on a row of its own.
    /// Its header is written apart ([`TableHeaders`]).
    fn write_table_row<W: Write + ?Sized>(
        &self,
        out: &mut W,
        line: &Line<'_>,
        kind: TableKind,
        width: usize,
    ) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        let fields = line.fields;
        let mut taken = vec![false; fields.fields.len()];
        self.write_gutter(out, line)?;
        let mut cursor = TableCursor {
            color: self.color,
            column: 0,
        };
        for (column, start) in placed(kind.columns()) {
            let names = match column.source {
                CellSource::Fixed(text) => {
                    cursor.write_cell(out, column, start, text, None)?;
                    continue;
                }
                CellSource::Field(names) => names,
            };
            let Some(index) = fields
                .fields
                .iter()
                .enumerate()
                .position(|(index, (name, _))| !taken[index] && names.contains(name))
            else {
                continue;
            };
            taken[index] = true;
            let field = fields.fields[index];
            let text = Rendered::new(|out| self.write_pretty_text(out, fields, field, true))?;
            let text = text.as_str();
            // A shortened root reads as one without its `0x`.
            let text = if is_short_root(text) {
                &text[2..]
            } else {
                text
            };
            let tone = table_tone(fields, kind, field);
            cursor.write_cell(out, column, start, text, tone.style())?;
        }
        let mut gap = COLUMN_GAP;
        if let Some(code) = fields.code().filter(|code| !code.is_empty()) {
            write_spaces(out, gap)?;
            gap = 1;
            let code = Rendered::clean(code)?;
            self.write_code(out, line.level, code.as_str())?;
        }
        for (index, &field) in fields.fields.iter().enumerate() {
            if taken[index] {
                continue;
            }
            write_spaces(out, gap)?;
            gap = 1;
            let text = Rendered::new(|out| self.write_pretty_text(out, fields, field, true))?;
            let tone = if is_identifier_field(field.0) {
                Tone::Ident
            } else {
                Tone::Text
            };
            self.start_style(out, CHROME_STYLE)?;
            out.write_str(&clean_untrusted(display_key(field.0)))?;
            out.write_char('=')?;
            self.end_style(out)?;
            write_styled(out, self.color, tone.style(), text.as_str())?;
        }
        out.write_char('\n')?;
        if let Some(hint) = fields.hint() {
            self.write_pretty_hint(out, glyphs.hint, SEPARATOR_COLUMN, width, hint)?;
        }
        Ok(())
    }

    /// Writes a WARN or ERROR with a diagnostic code as a card: its code and
    /// message first, wrapped at blanks under the separator when they are
    /// wider than the terminal, then every field on a row of its own under
    /// the separator, each whole however wide (`├`, the last `╰` unless a
    /// hint follows), then the hint.
    fn write_card<W: Write + ?Sized>(
        &self,
        out: &mut W,
        line: &Line<'_>,
        row: &Row,
        width: usize,
    ) -> fmt::Result {
        let glyphs = Glyphs::for_mode(self.ascii);
        self.write_gutter(out, line)?;
        let mut column = GUTTER_WIDTH;
        let mut row_used = false;
        if let Some(code) = row.code {
            let code = row.text(code);
            self.write_code(out, line.level, code)?;
            column += cells(code) + 2;
            row_used = true;
        }
        let label = row.text(row.label);
        if !label.is_empty() {
            let gap = usize::from(row_used);
            if column + gap + row.label_width <= width {
                if row_used {
                    out.write_char(' ')?;
                }
                out.write_str(label)?;
            } else {
                for word in label.split(' ').filter(|word| !word.is_empty()) {
                    let word_width = cells(word);
                    if row_used && column + 1 + word_width > width {
                        out.write_char('\n')?;
                        write_spaces(out, SEPARATOR_COLUMN)?;
                        self.start_style(out, CHROME_STYLE)?;
                        out.write_str(glyphs.separator)?;
                        self.end_style(out)?;
                        out.write_char(' ')?;
                        column = GUTTER_WIDTH;
                    } else if row_used {
                        out.write_char(' ')?;
                        column += 1;
                    }
                    out.write_str(word)?;
                    column += word_width;
                    row_used = true;
                }
            }
        }
        out.write_char('\n')?;
        let hint = line.fields.hint();
        for (index, item) in row.items.iter().enumerate() {
            let last = index + 1 == row.items.len() && hint.is_none();
            write_spaces(out, SEPARATOR_COLUMN)?;
            self.start_style(out, CHROME_STYLE)?;
            out.write_str(if last { glyphs.hint } else { glyphs.branch() })?;
            self.end_style(out)?;
            out.write_char(' ')?;
            self.write_item(out, row, item)?;
            out.write_char('\n')?;
        }
        if let Some(hint) = hint {
            self.write_pretty_hint(out, glyphs.hint, SEPARATOR_COLUMN, width, hint)?;
        }
        Ok(())
    }

    /// Writes one field of a DEBUG or TRACE line as `key=value` under its own
    /// name, cleaned as a row's key is ([`Key`]), then, on a wide terminal,
    /// owes the padding to its column when it has one.
    fn write_pretty_field<W: Write + ?Sized>(
        &self,
        out: &mut W,
        flow: &mut PrettyFlow<'_>,
        fields: &EventFields,
        (name, value): (&'static str, FieldValue),
    ) -> fmt::Result {
        let text =
            Rendered::new(|buffer| self.write_pretty_text(buffer, fields, (name, value), false))?;
        let text = text.as_str();
        let value = if is_identifier_field(name) {
            Part::Ident(text)
        } else {
            Part::Text(text)
        };
        flow.write_parts(out, FIELD_GAP, &[Part::Key(&clean_untrusted(name)), value])?;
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
        let mut rewritten = Vec::new();
        for &(name, value) in &line.fields.fields {
            out.write_char(' ')?;
            write_text_key(out, name, &line.fields.fields, &mut rewritten)?;
            out.write_char('=')?;
            match value {
                FieldValue::Str { start, end, .. } if names_tainted_field(name) => {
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
            write_clean_value(out, line.target, Quoting::Human)?;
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
        let mut rewritten = Vec::new();
        for &(name, value) in &line.fields.fields {
            out.write_char(' ')?;
            write_text_key(out, name, &line.fields.fields, &mut rewritten)?;
            out.write_char('=')?;
            match value {
                FieldValue::Str { start, end, .. } if names_tainted_field(name) => {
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
        // Each field's key is set apart as compact's and logfmt's are
        // ([`field_key`]), so the reader keeps every field, and a field from
        // outside the node is listed in `tainted_fields` under the key it is
        // written under, which marks that field alone.
        let mut first_field = true;
        let mut rewritten = Vec::new();
        let mut tainted_keys: Vec<String> = Vec::new();
        for &(name, value) in &line.fields.fields {
            if in_invariant(name) {
                continue;
            }
            out.write_str(if first_field { ",\"fields\":{" } else { "," })?;
            first_field = false;
            let key = field_key(name, &line.fields.fields, &rewritten, KeySpelling::Json);
            // Spelled, the key is cleaned already.
            out.write_char('"')?;
            JsonEscaper(&mut *out).write_str(&key)?;
            out.write_char('"')?;
            out.write_char(':')?;
            write_json_field_value(out, line.fields, name, value)?;
            if names_tainted_field(name) && !tainted_keys.iter().any(|listed| *listed == key) {
                tainted_keys.push(key.clone().into_owned());
            }
            if key != name {
                rewritten.push(key.into_owned());
            }
        }
        if !first_field {
            out.write_char('}')?;
        }
        for (index, key) in tainted_keys.iter().enumerate() {
            out.write_str(if index == 0 {
                ",\"tainted_fields\":[\""
            } else {
                ",\""
            })?;
            JsonEscaper(&mut *out).write_str(key)?;
            out.write_char('"')?;
        }
        if !tainted_keys.is_empty() {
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
    /// ([`is_tainted_field`](crate::is_tainted_field)) as its quarantine, as compact writes it, before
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
            && names_tainted_field(name)
        {
            return write_quarantined_inline(out, &fields.arena[start..end]);
        }
        if let Some(number) = PrettyNumber::of(name, value) {
            return number.write(out);
        }
        // A tainted field's text never gets here (the quarantine above took
        // it); the name check keeps it that way if the order ever changes.
        if (name == "elapsed" || name.ends_with("_elapsed"))
            && !names_tainted_field(name)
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
                let art = fields.message().unwrap_or("");
                let unrecorded = match &self.headers {
                    TableHeaders::Inline(headers) => Some(headers.begin_other_lines()),
                    TableHeaders::Writer => None,
                };
                writer.write_str(art)?;
                writer.write_char('\n')?;
                if let Some(unrecorded) = unrecorded {
                    unrecorded.other_lines_written(art.matches('\n').count() + 1);
                }
                Ok(())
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

    use super::{
        EventFormatter, LogFormat, RedactingSpanFields, StickyHeaders, TableKind, table_header,
    };

    /// What the JSON layout writes for the events `log` emits.
    pub(crate) fn render_json(log: impl FnOnce()) -> String {
        render(LogFormat::Json, log)
    }

    /// What `format` writes, without color, for the events `log` emits.
    pub(crate) fn render(format: LogFormat, log: impl FnOnce()) -> String {
        let buffer = Arc::new(Mutex::new(Vec::new()));
        let sink = Arc::clone(&buffer);
        let layer = tracing_subscriber::fmt::layer()
            .fmt_fields(RedactingSpanFields::default())
            .event_format(EventFormatter::new(format, false, false))
            .with_ansi(false)
            .with_writer(move || Writer(Arc::clone(&sink)));
        tracing::subscriber::with_default(Registry::default().with(layer), log);
        let bytes = buffer.lock().unwrap().clone();
        String::from_utf8(bytes).expect("UTF-8 output")
    }

    /// Replays a pretty console's lines, without color, in the order it got
    /// them, through the table header rules ([`StickyHeaders`]), and fails on
    /// any line that breaks them: a header not due, a row without the header
    /// it was due, a header not right before a row of its table. Returns how
    /// many import rows `text` holds.
    pub(crate) fn assert_table_headers_follow_their_rules(text: &str) -> usize {
        let beacon = table_header(TableKind::BeaconImports, false, false);
        let lean = table_header(TableKind::LeanImports, false, false);
        let mut headers = StickyHeaders::default();
        // The header written right before, waiting for its row.
        let mut waiting: Option<TableKind> = None;
        let mut rows = 0;
        for line in text.split_inclusive('\n') {
            if line.starts_with("── ") {
                assert!(waiting.is_none(), "{text}");
                headers.date_row_written();
                continue;
            }
            let header = if line == beacon {
                Some(TableKind::BeaconImports)
            } else if line == lean {
                Some(TableKind::LeanImports)
            } else {
                None
            };
            if let Some(kind) = header {
                assert!(waiting.is_none() && headers.header_due(kind), "{line}");
                headers.header_written(kind);
                waiting = Some(kind);
                continue;
            }
            if line.contains("│ Block ") {
                let kind = if line.contains(" lean ") {
                    TableKind::LeanImports
                } else {
                    TableKind::BeaconImports
                };
                // Under its header exactly when one was due.
                match waiting.take() {
                    Some(header) => assert_eq!(header, kind, "{line}"),
                    None => assert!(!headers.header_due(kind), "{line}"),
                }
                rows += 1;
            } else {
                assert!(waiting.is_none(), "{line}");
            }
            headers.lines_written(1);
        }
        assert!(waiting.is_none(), "{text}");
        rows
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
    use crate::widgets::{UtcDateTime, display_width};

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

    /// Display columns of a written line, counted both ways a terminal may
    /// count them, escapes aside.
    fn columns(line: &str) -> usize {
        let mut plain = String::new();
        let mut chars = line.chars();
        while let Some(c) = chars.next() {
            if c == '\x1b' {
                // Only colors are ever written: `ESC [ ... m`.
                for c in chars.by_ref() {
                    if c == 'm' {
                        break;
                    }
                }
            } else {
                plain.push(c);
            }
        }
        display_width(line).max(plain.width())
    }

    /// Whether `out` says it left a field out (`+3`) or cut a text (`…`,
    /// `...`).
    fn leaves_out_or_cuts(out: &str) -> bool {
        out.contains('…')
            || out.contains("...")
            || out.split_whitespace().any(|word| {
                word.strip_prefix('+').is_some_and(|count| {
                    !count.is_empty() && count.bytes().all(|b| b.is_ascii_digit())
                })
            })
    }

    /// Writes each event as a formatter's `format_event` does, at the next of
    /// a list of times instead of the clock, so a test can pin the time.
    struct AtTimes {
        formatter: EventFormatter,
        times: Mutex<std::collections::VecDeque<SystemTime>>,
        out: Arc<Mutex<String>>,
    }

    impl<S: Subscriber> tracing_subscriber::Layer<S> for AtTimes {
        fn on_event(&self, event: &Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
            let time = self
                .times
                .lock()
                .unwrap()
                .pop_front()
                .expect("a time per event");
            let metadata = event.metadata();
            let mut out = self.out.lock().unwrap();
            with_event_fields(event, |fields| {
                let line = Line {
                    fields,
                    level: *metadata.level(),
                    target: metadata.target(),
                    subsystem: subsystem_of(fields, metadata.target(), self.formatter.chain),
                    time,
                    spans: None,
                    source: None,
                    seq: None,
                };
                self.formatter.write_line(&mut *out, &line)
            })
            .expect("a String takes every write");
        }
    }

    fn at(text: &str) -> SystemTime {
        UtcDateTime::parse_rfc3339(text).expect(text)
    }

    /// What `formatter` writes for the events `log` emits, the first at
    /// `times[0]`, the next at `times[1]`, and so on.
    fn render_at(formatter: EventFormatter, times: &[&str], log: impl FnOnce()) -> String {
        let out = Arc::new(Mutex::new(String::new()));
        let layer = AtTimes {
            formatter,
            times: Mutex::new(times.iter().map(|time| at(time)).collect()),
            out: Arc::clone(&out),
        };
        tracing::subscriber::with_default(Registry::default().with(layer), log);
        out.lock().unwrap().clone()
    }

    /// The header of the Beacon Chain's import table, without color.
    const BEACON_HEADER: &str = "              LVL SYS    │ EVENT       SLOT     EPOCH  ROOT        PROPOSER     CL     EL    E2E     LAG\n";

    /// The header of Lean's import table, without color: no epoch.
    const LEAN_HEADER: &str = "              LVL SYS    │ EVENT       SLOT  ROOT        PROPOSER     CL     EL    E2E     LAG\n";

    /// A block import as the chain actor logs it.
    #[derive(Clone, Copy)]
    struct Import {
        el_wait_ms: Option<f64>,
        new_payload_ms: Option<f64>,
        payload: Option<&'static str>,
        lag_ms: i64,
    }

    /// An import with nothing slow but its distance from the head.
    const SYNCING: Import = Import {
        el_wait_ms: Some(0.0),
        new_payload_ms: None,
        payload: None,
        lag_ms: 752_000,
    };

    /// The same import with an execution client, as a gloas block.
    const WITH_EL: Import = Import {
        new_payload_ms: Some(128.4),
        payload: Some("FULL"),
        ..SYNCING
    };

    /// An import that waited long on the execution client.
    const SLOW_EL: Import = Import {
        el_wait_ms: Some(813.0),
        ..WITH_EL
    };

    const IMPORT_CLOCK: &str = "2026-12-16T22:04:31.321Z";

    impl Import {
        fn log(self) {
            let root = format!("0x1a73{}6e35", "c4".repeat(28));
            tracing::info!(
                target: "ethlambda_blockchain",
                slot = %15_886_158u64,
                epoch = 496_442u64,
                block_root = %root,
                proposer = 1_991_651u64,
                cl_ms = 312.6,
                el_wait_ms = self.el_wait_ms,
                new_payload_ms = self.new_payload_ms,
                e2e_ms = 28_700.0,
                slot_offset_ms = self.lag_ms,
                payload = self.payload,
                corr_id = "blk:1a73c4c4c4c4",
                "Imported block"
            );
        }

        /// What a pretty console `width` columns wide writes for it alone:
        /// the table's header, then its row.
        fn lines(self, width: usize) -> String {
            render_at(
                pretty(width).with_chain(Subsystem::Beacon),
                &[IMPORT_CLOCK],
                || self.log(),
            )
        }

        /// Its row alone.
        fn row(self, width: usize) -> String {
            let lines = self.lines(width);
            lines
                .strip_prefix(BEACON_HEADER)
                .unwrap_or_else(|| panic!("{lines}"))
                .to_string()
        }
    }

    /// Display column, after the gutter, where `token` ends in `line`.
    fn end_of(line: &str, token: &str) -> usize {
        let at = line
            .find(token)
            .unwrap_or_else(|| panic!("{token} in {line}"));
        columns(&line[..at + token.len()]) - GUTTER_WIDTH
    }

    /// Two imports as the chain actor logs them: one header, then a row each,
    /// every cell under its title.
    #[test]
    fn pretty_writes_block_imports_as_a_table_under_one_header() {
        let log = || {
            for (slot, root, proposer, cl_ms, e2e_ms, lag_ms) in [
                (
                    15_876_680u64,
                    "0xb64e..6e35",
                    1_991_651u64,
                    313.0,
                    10_600.0,
                    1_139_000i64,
                ),
                (
                    15_876_681,
                    "0x11e2..c5a6",
                    1_763_575,
                    354.0,
                    12_000.0,
                    1_128_000,
                ),
            ] {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    slot = %slot,
                    epoch = 496_146u64,
                    block_root = %root,
                    proposer,
                    cl_ms,
                    el_wait_ms = 0.0,
                    e2e_ms,
                    slot_offset_ms = lag_ms,
                    corr_id = "blk:b64e",
                    "Imported block"
                );
            }
        };
        let out = render_at(
            pretty(120).with_chain(Subsystem::Beacon),
            &["2026-12-16T14:35:21.815Z", "2026-12-16T14:35:23.215Z"],
            log,
        );
        assert_eq!(
            out,
            concat!(
                "              LVL SYS    │ EVENT       SLOT     EPOCH  ROOT        PROPOSER     CL     EL    E2E     LAG\n",
                "14:35:21.815Z INF beacon │ Block   15876680    496146  b64e..6e35   1991651  313ms    0ms  10.6s  18m59s\n",
                "14:35:23.215Z INF beacon │ Block   15876681    496146  11e2..c5a6   1763575  354ms    0ms  12.0s  18m48s\n",
            )
        );
    }

    /// The row is the same at every width: one line, every field in it,
    /// nothing cut, whatever the terminal.
    #[test]
    fn pretty_writes_the_same_whole_import_at_every_width() {
        assert_eq!(
            SYNCING.row(120),
            "22:04:31.321Z INF beacon │ Block   15886158    496442  1a73..6e35   1991651  313ms    0ms  28.7s  12m32s\n"
        );
        // The fields no column takes follow, as `key=value`.
        assert_eq!(
            WITH_EL.row(120),
            "22:04:31.321Z INF beacon │ Block   15886158    496442  1a73..6e35   1991651  313ms    0ms  28.7s  12m32s  newPayload=128ms payload=FULL\n"
        );
        for import in [SYNCING, WITH_EL, SLOW_EL] {
            let wide = import.lines(400);
            assert_eq!(wide.lines().count(), 2, "{wide}");
            assert!(!leaves_out_or_cuts(&wide), "{wide}");
            for width in 0..400 {
                assert_eq!(import.lines(width), wide, "{width}");
            }
        }
    }

    /// `0ms` is a wait measured at nothing; with no wait recorded the cell is
    /// blank, and the cells after it stay in their columns.
    #[test]
    fn pretty_tells_a_measured_zero_wait_from_none() {
        assert!(SYNCING.row(120).contains("  313ms    0ms  "));
        let no_wait = Import {
            el_wait_ms: None,
            ..SYNCING
        };
        let row = no_wait.row(120);
        assert_eq!(
            row,
            "22:04:31.321Z INF beacon │ Block   15886158    496442  1a73..6e35   1991651  313ms         28.7s  12m32s\n"
        );
        assert_eq!(end_of(&row, "28.7s"), end_of(BEACON_HEADER, "E2E"));
    }

    #[test]
    fn pretty_keeps_the_sign_of_a_block_imported_before_its_slot() {
        for (lag_ms, lag) in [(-1_200, "-1.2s"), (-12, "-12ms")] {
            let early = Import { lag_ms, ..SYNCING };
            let row = early.row(120);
            assert!(row.ends_with(&format!("  28.7s   {lag}\n")), "{row}");
            assert_eq!(end_of(&row, lag), end_of(BEACON_HEADER, "LAG"));
        }
    }

    /// The cells take their fields whatever order the event logs them in;
    /// the rest follow in event order. A value one column wider than its
    /// cell takes a blank of the gap before it and ends where the column
    /// does.
    #[test]
    fn pretty_orders_every_field_of_an_import_whatever_order_it_logs_them_in() {
        let out = render_at(
            pretty(200).with_chain(Subsystem::Beacon),
            &[IMPORT_CLOCK],
            || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    attestation_count = 128u64,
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
            },
        );
        let row = out.strip_prefix(BEACON_HEADER).expect("the header first");
        assert_eq!(
            row,
            "22:04:31.321Z INF beacon │ Block   15876680    496146  9f2c..5e6f         7  100ms 13.7ms  128ms    2.8s  attestation_count=128 payload=FULL newPayload=41.3ms\n"
        );
        assert_eq!(end_of(row, "13.7ms"), end_of(BEACON_HEADER, "EL"));
    }

    /// A value wider than its column is written whole; the cells after it
    /// move only as far as it reaches, and the rest keep their columns.
    #[test]
    fn a_wide_value_moves_only_the_cells_it_reaches() {
        let out = render_at(
            pretty(120).with_chain(Subsystem::Beacon),
            &[IMPORT_CLOCK],
            || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    slot = 123_456_789_012_345u64,
                    epoch = 496_442u64,
                    block_root = "0x1a73..6e35",
                    proposer = 1_991_651u64,
                    cl_ms = 312.6,
                    e2e_ms = 28_700.0,
                    slot_offset_ms = 752_000i64,
                    "Imported block"
                );
            },
        );
        let row = out.strip_prefix(BEACON_HEADER).expect("the header first");
        assert!(
            row.contains("│ Block 123456789012345 496442 1a73..6e35"),
            "{row}"
        );
        for (token, title) in [("1991651", "PROPOSER"), ("313ms", "CL"), ("12m32s", "LAG")] {
            assert_eq!(end_of(row, token), end_of(BEACON_HEADER, title), "{row}");
        }
    }

    /// An import keeps everything it carries besides its cells: its
    /// diagnostic code, a field no column names (`reorg`), and its hint,
    /// under the row.
    #[test]
    fn an_imports_code_extra_fields_and_hint_are_kept() {
        let out = render_at(
            pretty(120).with_chain(Subsystem::Beacon),
            &[IMPORT_CLOCK],
            || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    code = "I-FORK-001",
                    slot = 15_886_158u64,
                    block_root = "0x1a73..6e35",
                    reorg = 2u64,
                    hint = "a reorg two slots deep",
                    "Imported block"
                );
            },
        );
        let row = out.strip_prefix(BEACON_HEADER).expect("the header first");
        assert_eq!(
            row,
            "22:04:31.321Z INF beacon │ Block   15886158            1a73..6e35  [I-FORK-001] reorg=2\n                         ╰ hint: a reorg two slots deep\n"
        );
    }

    /// Lean's imports have no epoch, and a table of their own.
    #[test]
    fn pretty_writes_lean_imports_under_a_table_of_their_own() {
        let out = render_at(
            pretty(120).with_chain(Subsystem::Lean),
            &[IMPORT_CLOCK],
            || {
                tracing::info!(
                    target: "ethlambda_blockchain",
                    slot = %1_234u64,
                    block_root = "0xb64e..6e35",
                    proposer = 37u64,
                    cl_ms = 12.0,
                    e2e_ms = 40.0,
                    slot_offset_ms = 1_500i64,
                    "Imported block"
                );
            },
        );
        let row = out
            .strip_prefix(LEAN_HEADER)
            .unwrap_or_else(|| panic!("{out}"));
        assert!(
            row.starts_with("22:04:31.321Z INF lean   │ Block       1234  b64e..6e35"),
            "{row}"
        );
        for (token, title) in [
            ("1234", "SLOT"),
            ("37", "PROPOSER"),
            ("12.0ms", "CL"),
            ("40.0ms", "E2E"),
            ("1.5s", "LAG"),
        ] {
            assert_eq!(
                end_of(row, token),
                end_of(LEAN_HEADER, title),
                "{token}: {row}"
            );
        }
        assert_eq!(row.lines().count(), 1, "{row}");
    }

    /// The four rules, and the exact line count that brings a header back.
    #[test]
    fn sticky_headers_follow_their_four_rules() {
        let (beacon, lean) = (TableKind::BeaconImports, TableKind::LeanImports);
        let mut headers = StickyHeaders::default();
        // No header written yet.
        assert!(headers.header_due(beacon) && headers.header_due(lean));
        headers.header_written(beacon);
        assert!(!headers.header_due(beacon));
        // Other lines only count: one short of the limit keeps it.
        headers.lines_written(HEADER_REPEAT_LINES - 1);
        assert!(!headers.header_due(beacon));
        headers.lines_written(1);
        assert!(headers.header_due(beacon));
        headers.header_written(beacon);
        // Another table's header in between.
        assert!(headers.header_due(lean));
        headers.header_written(lean);
        assert!(headers.header_due(beacon));
        headers.header_written(beacon);
        // A date row in between.
        assert!(!headers.header_due(beacon));
        headers.date_row_written();
        assert!(headers.header_due(beacon) && headers.header_due(lean));
        // The count saturates rather than wrapping back below the limit.
        headers.header_written(beacon);
        headers.lines_written(usize::MAX);
        headers.lines_written(1);
        assert!(headers.header_due(beacon));
    }

    /// Each line `out` holds, by what it is: `B`/`L` a Beacon Chain or Lean
    /// import header, `r` an import row, `-` any other line.
    fn line_kinds(out: &str) -> String {
        out.lines()
            .map(|line| {
                if format!("{line}\n") == BEACON_HEADER {
                    'B'
                } else if format!("{line}\n") == LEAN_HEADER {
                    'L'
                } else if line.contains("│ Block ") {
                    'r'
                } else {
                    '-'
                }
            })
            .collect()
    }

    /// One header for a run of rows: lines of other events in between (a
    /// warning, a sync status, a checkpoint, a line and its hint) only count
    /// towards the 25 that bring it back, and another table's rows bring
    /// their own.
    #[test]
    fn a_table_header_stays_until_another_table_or_twenty_five_lines() {
        let lean_import = || {
            tracing::info!(
                target: "ethlambda_blockchain",
                component = "lean",
                slot = 7u64,
                cl_ms = 1.0,
                "Imported block"
            )
        };
        let ticks = |count| {
            for _ in 0..count {
                tracing::info!("Tick");
            }
        };
        let log = || {
            SYNCING.log();
            SYNCING.log();
            log_blocking_task(BLOCKING_FUTURE, std::time::Duration::from_millis(22));
            log_sync_status();
            log_checkpoint();
            tracing::info!(hint = "add peers", "Few peers");
            // Seven lines since the header.
            SYNCING.log();
            ticks(17);
            // Twenty-five.
            SYNCING.log();
            ticks(23);
            // Twenty-four.
            SYNCING.log();
            lean_import();
            SYNCING.log();
        };
        let times = vec![IMPORT_CLOCK; 2 + 4 + 1 + 17 + 1 + 23 + 3];
        let out = render_at(pretty(120).with_chain(Subsystem::Beacon), &times, log);
        let expected = format!("Brr-----r{}Br{}rLrBr", "-".repeat(17), "-".repeat(23));
        assert_eq!(line_kinds(&out), expected, "{out}");
    }

    /// Takes `budget` bytes into `out`, then refuses every write.
    struct Refuses {
        budget: usize,
        out: Buffer,
    }

    impl Write for Refuses {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.budget = self.budget.checked_sub(text.len()).ok_or(fmt::Error)?;
            let mut out = self.out.0.lock().unwrap();
            out.extend_from_slice(text.as_bytes());
            Ok(())
        }
    }

    /// Formats event `refused`, counted from 0, into [`Refuses`], every
    /// other into the fmt layer's own buffer.
    struct OneWriteRefused {
        formatter: EventFormatter,
        refused: usize,
        budget: usize,
        out: Buffer,
        events: std::sync::atomic::AtomicUsize,
    }

    impl<S, N> FormatEvent<S, N> for OneWriteRefused
    where
        S: Subscriber + for<'a> LookupSpan<'a>,
        N: for<'a> FormatFields<'a> + 'static,
    {
        fn format_event(
            &self,
            ctx: &FmtContext<'_, S, N>,
            writer: Writer<'_>,
            event: &Event<'_>,
        ) -> fmt::Result {
            let event_index = self
                .events
                .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            if event_index != self.refused {
                return self.formatter.format_event(ctx, writer, event);
            }
            let mut refuses = Refuses {
                budget: self.budget,
                out: self.out.clone(),
            };
            let formatted = self
                .formatter
                .format_event(ctx, Writer::new(&mut refuses), event);
            assert!(formatted.is_err(), "the refused write fails");
            formatted
        }
    }

    /// What a pretty Beacon Chain console 120 columns wide writes for the
    /// events `log` emits when the write of event `refused` takes `budget`
    /// bytes and refuses the rest.
    fn render_refusing(refused: usize, budget: usize, log: impl FnOnce()) -> String {
        let buffer = Buffer::default();
        let layer = tracing_subscriber::fmt::layer()
            .event_format(OneWriteRefused {
                formatter: pretty(120).with_chain(Subsystem::Beacon),
                refused,
                budget,
                out: buffer.clone(),
                events: Default::default(),
            })
            .with_ansi(false)
            .with_writer(buffer.clone());
        tracing::subscriber::with_default(Registry::default().with(layer), log);
        String::from_utf8(buffer.0.lock().unwrap().clone()).expect("UTF-8 output")
    }

    /// A formatter that writes its own headers counts one as written only
    /// once it and its row are in the output: a write refused before the
    /// header, or between it and the row, leaves the next row to bring it.
    #[test]
    fn a_standalone_header_whose_write_fails_comes_with_the_next_row() {
        for (budget, expected) in [(0, "Br"), (BEACON_HEADER.len(), "BBr")] {
            let out = render_refusing(0, budget, || {
                SYNCING.log();
                SYNCING.log();
            });
            assert_eq!(line_kinds(&out), expected, "budget {budget}: {out}");
        }
    }

    /// A header the output took before its row was refused is the last one
    /// it shows: the next row of the table before it brings its own header
    /// again rather than going out under the other table's.
    #[test]
    fn a_standalone_row_refused_after_its_header_leaves_the_next_row_its_own_header() {
        let out = render_refusing(1, LEAN_HEADER.len(), || {
            SYNCING.log();
            tracing::info!(
                target: "ethlambda_blockchain",
                component = "lean",
                slot = 7u64,
                cl_ms = 1.0,
                "Imported block"
            );
            SYNCING.log();
        });
        assert_eq!(line_kinds(&out), "BrLBr", "{out}");
    }

    /// The fields of the one event `log` emits, kept past it.
    fn fields_of(log: impl FnOnce()) -> EventFields {
        /// Records every event's fields into one collector.
        struct Records(Arc<Mutex<EventFields>>);

        impl<S: Subscriber> tracing_subscriber::Layer<S> for Records {
            fn on_event(&self, event: &Event<'_>, _: tracing_subscriber::layer::Context<'_, S>) {
                event.record(&mut *self.0.lock().unwrap());
            }
        }

        let fields = Arc::new(Mutex::new(EventFields::default()));
        let layer = Records(Arc::clone(&fields));
        tracing::subscriber::with_default(Registry::default().with(layer), log);
        std::mem::take(&mut *fields.lock().unwrap())
    }

    /// The fields of a Beacon Chain import and of a lean one.
    fn beacon_and_lean_imports() -> (EventFields, EventFields) {
        let beacon = fields_of(|| SYNCING.log());
        let lean = fields_of(|| {
            tracing::info!(
                target: "ethlambda_blockchain",
                component = "lean",
                slot = 7u64,
                cl_ms = 1.0,
                "Imported block"
            )
        });
        (beacon, lean)
    }

    /// An import as the chain actor logs it, on a Beacon Chain console.
    fn import(fields: &EventFields) -> Line<'_> {
        let target = "ethlambda_blockchain";
        Line {
            fields,
            level: Level::INFO,
            target,
            subsystem: subsystem_of(fields, target, Subsystem::Beacon),
            time: at(IMPORT_CLOCK),
            spans: None,
            source: None,
            seq: None,
        }
    }

    /// A row of another table that a formatter writing its own headers
    /// writes from inside a row's write to `out` goes out after that row's
    /// header: the next row of the first table brings its header back rather
    /// than going out under the other table's.
    #[test]
    fn a_row_written_from_inside_a_standalone_rows_write_brings_the_header_back() {
        /// Takes every write into `out`, and right after the first import
        /// row, has `formatter` write `nested` into `out` too.
        struct NestsAfterRow<'a, 'l> {
            out: &'a mut String,
            nested: Option<(&'a EventFormatter, &'a Line<'l>)>,
        }

        impl Write for NestsAfterRow<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.out.push_str(text);
                if text.contains("│ Block ")
                    && let Some((formatter, nested)) = self.nested.take()
                {
                    formatter.write_line(&mut *self.out, nested)?;
                }
                Ok(())
            }
        }

        let (beacon, lean) = beacon_and_lean_imports();
        let (beacon, lean) = (import(&beacon), import(&lean));
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let mut out = String::new();
        let mut nests = NestsAfterRow {
            out: &mut out,
            nested: Some((&formatter, &lean)),
        };
        formatter.write_line(&mut nests, &beacon).unwrap();
        formatter.write_line(&mut out, &beacon).unwrap();
        assert_eq!(line_kinds(&out), "BrLrBr", "{out}");
    }

    /// A row of another table that a formatter writing its own headers
    /// writes from inside a row's write to `out`, before that row's header,
    /// goes out with its own header; a row refused after its own header then
    /// went out leaves the next row of the other table its header.
    #[test]
    fn a_standalone_row_refused_after_a_row_it_nested_leaves_the_next_row_its_header() {
        /// Takes every write into `out` but the import row, which it refuses,
        /// and before the first, has `formatter` write `nested` into `out`.
        struct NestsThenRefusesRow<'a, 'l> {
            out: &'a mut String,
            nested: Option<(&'a EventFormatter, &'a Line<'l>)>,
        }

        impl Write for NestsThenRefusesRow<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                if let Some((formatter, nested)) = self.nested.take() {
                    formatter.write_line(&mut *self.out, nested)?;
                }
                if text.contains("│ Block ") {
                    return Err(fmt::Error);
                }
                self.out.push_str(text);
                Ok(())
            }
        }

        let (beacon, lean) = beacon_and_lean_imports();
        let (beacon, lean) = (import(&beacon), import(&lean));
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let mut out = String::new();
        let mut refuses = NestsThenRefusesRow {
            out: &mut out,
            nested: Some((&formatter, &lean)),
        };
        assert!(formatter.write_line(&mut refuses, &beacon).is_err());
        formatter.write_line(&mut out, &lean).unwrap();
        assert_eq!(line_kinds(&out), "LrBLr", "{out}");
    }

    /// Two rows of another table that a formatter writing its own headers
    /// writes from inside one row's write to `out`, the first before that
    /// row's header and the second after its row: the second goes out under
    /// that row's header, so it brings its own again.
    #[test]
    fn a_second_row_nested_in_a_standalone_rows_write_brings_its_header_back() {
        /// Takes every write into `out`, having `formatter` write `before`
        /// into `out` ahead of the first, and `after` right after the import
        /// row.
        struct NestsAroundRow<'a, 'l> {
            out: &'a mut String,
            formatter: &'a EventFormatter,
            before: Option<&'a Line<'l>>,
            after: Option<&'a Line<'l>>,
        }

        impl Write for NestsAroundRow<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                if let Some(nested) = self.before.take() {
                    self.formatter.write_line(&mut *self.out, nested)?;
                }
                self.out.push_str(text);
                if text.contains("│ Block ")
                    && let Some(nested) = self.after.take()
                {
                    self.formatter.write_line(&mut *self.out, nested)?;
                }
                Ok(())
            }
        }

        let (beacon, lean) = beacon_and_lean_imports();
        let (beacon, lean) = (import(&beacon), import(&lean));
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let mut out = String::new();
        let mut nests = NestsAroundRow {
            out: &mut out,
            formatter: &formatter,
            before: Some(&lean),
            after: Some(&lean),
        };
        formatter.write_line(&mut nests, &beacon).unwrap();
        assert_eq!(line_kinds(&out), "LrBrLr", "{out}");
    }

    /// Lines of other events that a formatter writing its own headers writes
    /// from inside a row's write to `out`, after its header and row, go out
    /// after that header: [`HEADER_REPEAT_LINES`] of them leave the next row
    /// of its table its header. The row that ended unrecorded is no longer
    /// being written, so the row after that one goes under its header.
    #[test]
    fn lines_written_inside_a_standalone_rows_write_bring_its_header_back() {
        /// Takes every write into `out`, and right after the import row, has
        /// `formatter` write `nested` into `out` `times` times.
        struct LinesAfterRow<'a, 'l> {
            out: &'a mut String,
            formatter: &'a EventFormatter,
            nested: &'a Line<'l>,
            times: usize,
        }

        impl Write for LinesAfterRow<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.out.push_str(text);
                if text.contains("│ Block ") {
                    for _ in 0..std::mem::take(&mut self.times) {
                        self.formatter.write_line(&mut *self.out, self.nested)?;
                    }
                }
                Ok(())
            }
        }

        let beacon = fields_of(|| SYNCING.log());
        let tick = fields_of(|| tracing::info!(target: "ethlambda_blockchain", "Tick"));
        let beacon = import(&beacon);
        // No table's row: its message is not an import's.
        let tick = Line {
            fields: &tick,
            level: Level::INFO,
            target: "ethlambda_blockchain",
            subsystem: Subsystem::Beacon,
            time: at(IMPORT_CLOCK),
            spans: None,
            source: None,
            seq: None,
        };
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let mut out = String::new();
        let mut lines = LinesAfterRow {
            out: &mut out,
            formatter: &formatter,
            nested: &tick,
            times: HEADER_REPEAT_LINES,
        };
        formatter.write_line(&mut lines, &beacon).unwrap();
        formatter.write_line(&mut out, &beacon).unwrap();
        formatter.write_line(&mut out, &beacon).unwrap();
        let expected = format!("Br{}Brr", "-".repeat(HEADER_REPEAT_LINES));
        assert_eq!(line_kinds(&out), expected, "{out}");
    }

    /// Takes every write into `out`, and right after the first that holds a
    /// newline, has `formatter` write `nested` into `out` too.
    struct NestsAfterNewline<'a, 'l> {
        out: &'a mut String,
        formatter: &'a EventFormatter,
        nested: Option<&'a Line<'l>>,
    }

    impl Write for NestsAfterNewline<'_, '_> {
        fn write_str(&mut self, text: &str) -> fmt::Result {
            self.out.push_str(text);
            if text.contains('\n')
                && let Some(nested) = self.nested.take()
            {
                self.formatter.write_line(&mut *self.out, nested)?;
            }
            Ok(())
        }
    }

    /// The fields of a line that is no table's row: its message is not an
    /// import's.
    fn tick_fields() -> EventFields {
        fields_of(|| tracing::info!(target: "ethlambda_blockchain", "Tick"))
    }

    /// A line of `fields` as the chain actor logs it, on a Beacon Chain
    /// console.
    fn tick(fields: &EventFields) -> Line<'_> {
        Line {
            fields,
            level: Level::INFO,
            target: "ethlambda_blockchain",
            subsystem: Subsystem::Beacon,
            time: at(IMPORT_CLOCK),
            spans: None,
            source: None,
            seq: None,
        }
    }

    /// Has `formatter` write `beacon` into `out` under its header, and then
    /// `tick` until one line short of [`HEADER_REPEAT_LINES`] have gone out
    /// since that header: the next line out makes it due.
    fn one_line_short_of_the_repeat(
        formatter: &EventFormatter,
        out: &mut String,
        beacon: &Line<'_>,
        tick: &Line<'_>,
    ) {
        formatter.write_line(out, beacon).unwrap();
        for _ in 0..HEADER_REPEAT_LINES - 2 {
            formatter.write_line(out, tick).unwrap();
        }
    }

    /// A row that a formatter writing its own headers writes from inside
    /// another event's write to `out`, once that line's newline is out, goes
    /// out after it: when the line is the [`HEADER_REPEAT_LINES`]th since
    /// the header of the row's table, the row brings that header back. It
    /// was written during the line, so it ends in doubt and the next row
    /// brings its header too; the row after that goes under it.
    #[test]
    fn a_row_nested_in_a_standalone_line_at_the_repeat_brings_its_header() {
        let (beacon, tick_fields) = (fields_of(|| SYNCING.log()), tick_fields());
        let (beacon, tick) = (import(&beacon), tick(&tick_fields));
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let mut out = String::new();
        one_line_short_of_the_repeat(&formatter, &mut out, &beacon, &tick);
        let mut nests = NestsAfterNewline {
            out: &mut out,
            formatter: &formatter,
            nested: Some(&beacon),
        };
        formatter.write_line(&mut nests, &tick).unwrap();
        formatter.write_line(&mut out, &beacon).unwrap();
        formatter.write_line(&mut out, &beacon).unwrap();
        let expected = format!("Br{}BrBrr", "-".repeat(HEADER_REPEAT_LINES - 1));
        assert_eq!(line_kinds(&out), expected, "{out}");
    }

    /// The same for art: a row written from inside a banner's write to
    /// `out`, once its newline is out, brings its header when the art is the
    /// [`HEADER_REPEAT_LINES`]th line since that header.
    #[test]
    fn a_row_nested_in_standalone_art_at_the_repeat_brings_its_header() {
        /// Formats every event through `formatter` into `out`, with an
        /// import of `beacon` written into `out` once the first newline of
        /// the event's text is out.
        struct NestsInArt {
            formatter: Arc<EventFormatter>,
            beacon: EventFields,
            out: Arc<Mutex<String>>,
        }

        impl<S, N> FormatEvent<S, N> for NestsInArt
        where
            S: Subscriber + for<'a> LookupSpan<'a>,
            N: for<'a> FormatFields<'a> + 'static,
        {
            fn format_event(
                &self,
                ctx: &FmtContext<'_, S, N>,
                _: Writer<'_>,
                event: &Event<'_>,
            ) -> fmt::Result {
                let beacon = import(&self.beacon);
                let mut out = self.out.lock().unwrap();
                let mut nests = NestsAfterNewline {
                    out: &mut out,
                    formatter: &self.formatter,
                    nested: Some(&beacon),
                };
                self.formatter
                    .format_event(ctx, Writer::new(&mut nests), event)
            }
        }

        let (beacon, tick_fields) = (fields_of(|| SYNCING.log()), tick_fields());
        let formatter = Arc::new(pretty(120).with_chain(Subsystem::Beacon));
        let out = Arc::new(Mutex::new(String::new()));
        let tick = tick(&tick_fields);
        one_line_short_of_the_repeat(
            &formatter,
            &mut out.lock().unwrap(),
            &import(&beacon),
            &tick,
        );
        let layer = tracing_subscriber::fmt::layer()
            .event_format(NestsInArt {
                formatter: Arc::clone(&formatter),
                beacon: fields_of(|| SYNCING.log()),
                out: Arc::clone(&out),
            })
            .with_ansi(false)
            .with_writer(Buffer::default());
        tracing::subscriber::with_default(Registry::default().with(layer), || {
            tracing::info!(target: BANNER_TARGET, "art");
        });
        let mut out = out.lock().unwrap();
        formatter.write_line(&mut *out, &import(&beacon)).unwrap();
        formatter.write_line(&mut *out, &import(&beacon)).unwrap();
        let expected = format!("Br{}BrBrr", "-".repeat(HEADER_REPEAT_LINES - 1));
        assert_eq!(line_kinds(&out), expected, "{out}");
    }

    /// Two threads' rows of a formatter that writes its own headers: the
    /// newer row is written, and then the older one, header and all, before
    /// the newer one records what it wrote. Its record is not the last
    /// header out, so the next row of its table brings its header again.
    #[test]
    fn a_standalone_row_recording_after_an_older_rows_header_leaves_the_next_row_its_header() {
        use std::sync::mpsc::{Receiver, Sender, channel};

        /// A point a writer stops at: it says it got there and waits to be
        /// let on.
        struct Gate {
            reached: Sender<()>,
            release: Receiver<()>,
        }

        impl Gate {
            fn pass(self) {
                self.reached.send(()).expect("the test waits for the gate");
                self.release
                    .recv_timeout(std::time::Duration::from_secs(10))
                    .expect("the test lets the writer on");
            }
        }

        /// Takes every write into a shared `out`, stopping at
        /// `before_first_write` and right after the import row at `after_row`.
        struct Gated {
            out: Arc<Mutex<String>>,
            before_first_write: Option<Gate>,
            after_row: Option<Gate>,
        }

        impl Write for Gated {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                if let Some(gate) = self.before_first_write.take() {
                    gate.pass();
                }
                self.out.lock().unwrap().push_str(text);
                if text.contains("│ Block ")
                    && let Some(gate) = self.after_row.take()
                {
                    gate.pass();
                }
                Ok(())
            }
        }

        /// A gate and the test's two ends of it.
        fn gate() -> (Gate, Receiver<()>, Sender<()>) {
            let (reached, reached_at) = channel();
            let (let_on, release) = channel();
            (Gate { reached, release }, reached_at, let_on)
        }

        let wait = |reached_at: &Receiver<()>| {
            reached_at
                .recv_timeout(std::time::Duration::from_secs(10))
                .expect("the writer reaches its gate");
        };
        let (beacon, lean) = beacon_and_lean_imports();
        let formatter = pretty(120).with_chain(Subsystem::Beacon);
        let out = Arc::new(Mutex::new(String::new()));
        std::thread::scope(|scope| {
            let (beacon_gate, beacon_reached, beacon_on) = gate();
            let (lean_gate, lean_reached, lean_on) = gate();
            let mut beacon_out = Gated {
                out: Arc::clone(&out),
                before_first_write: Some(beacon_gate),
                after_row: None,
            };
            let mut lean_out = Gated {
                out: Arc::clone(&out),
                before_first_write: None,
                after_row: Some(lean_gate),
            };
            let (formatter, beacon, lean) = (&formatter, &beacon, &lean);
            let older = scope.spawn(move || formatter.write_line(&mut beacon_out, &import(beacon)));
            // Its header is due, and nothing of it is written yet.
            wait(&beacon_reached);
            let newer = scope.spawn(move || formatter.write_line(&mut lean_out, &import(lean)));
            // Its header and row are written, and not recorded yet.
            wait(&lean_reached);
            beacon_on.send(()).unwrap();
            older.join().unwrap().unwrap();
            lean_on.send(()).unwrap();
            newer.join().unwrap().unwrap();
        });
        let mut out = Arc::into_inner(out).unwrap().into_inner().unwrap();
        formatter.write_line(&mut out, &import(&lean)).unwrap();
        assert_eq!(line_kinds(&out), "LrBrLr", "{out}");
    }

    /// A formatter that writes its own headers holds no lock of theirs while
    /// it writes to `out`: an `out` that logs, and so has this formatter
    /// format a line of its own, never waits for itself.
    #[test]
    fn a_standalone_formatter_writes_with_its_headers_unlocked() {
        /// Counts the writes made while `headers` is locked.
        struct Probe<'a, 'w> {
            headers: &'a Mutex<StandaloneState>,
            out: Writer<'w>,
            writes: usize,
            locked: usize,
        }

        impl Write for Probe<'_, '_> {
            fn write_str(&mut self, text: &str) -> fmt::Result {
                self.writes += 1;
                if self.headers.try_lock().is_err() {
                    self.locked += 1;
                }
                self.out.write_str(text)
            }
        }

        /// Formats every event into a [`Probe`] of its formatter's headers.
        struct Probing {
            formatter: EventFormatter,
            counts: Arc<Mutex<(usize, usize)>>,
        }

        impl<S, N> FormatEvent<S, N> for Probing
        where
            S: Subscriber + for<'a> LookupSpan<'a>,
            N: for<'a> FormatFields<'a> + 'static,
        {
            fn format_event(
                &self,
                ctx: &FmtContext<'_, S, N>,
                writer: Writer<'_>,
                event: &Event<'_>,
            ) -> fmt::Result {
                let TableHeaders::Inline(headers) = &self.formatter.headers else {
                    unreachable!("a formatter that writes its own headers");
                };
                let mut probe = Probe {
                    headers: &headers.0,
                    out: writer,
                    writes: 0,
                    locked: 0,
                };
                let formatted = self
                    .formatter
                    .format_event(ctx, Writer::new(&mut probe), event);
                let mut counts = self.counts.lock().unwrap();
                counts.0 += probe.writes;
                counts.1 += probe.locked;
                formatted
            }
        }

        let counts = Arc::default();
        let layer = tracing_subscriber::fmt::layer()
            .event_format(Probing {
                formatter: pretty(120).with_chain(Subsystem::Beacon),
                counts: Arc::clone(&counts),
            })
            .with_ansi(false)
            .with_writer(Buffer::default());
        tracing::subscriber::with_default(Registry::default().with(layer), || {
            SYNCING.log();
            SYNCING.log();
            tracing::info!("Tick");
            tracing::info!(target: BANNER_TARGET, "art");
        });
        let (writes, locked) = *counts.lock().unwrap();
        assert!(writes > 0, "the formatter wrote");
        assert_eq!(locked, 0, "writes made with the headers locked");
    }

    /// A clone of a formatter that writes its own headers starts with none
    /// written: it writes to an output of its own, which shows none of the
    /// original's. The original keeps its own.
    #[test]
    fn a_cloned_standalone_formatter_writes_its_own_first_header() {
        /// Formats through a formatter it shares with the test.
        struct Shared(Arc<EventFormatter>);

        impl<S, N> FormatEvent<S, N> for Shared
        where
            S: Subscriber + for<'a> LookupSpan<'a>,
            N: for<'a> FormatFields<'a> + 'static,
        {
            fn format_event(
                &self,
                ctx: &FmtContext<'_, S, N>,
                writer: Writer<'_>,
                event: &Event<'_>,
            ) -> fmt::Result {
                self.0.format_event(ctx, writer, event)
            }
        }

        let one_import = |formatter: &Arc<EventFormatter>| {
            let buffer = Buffer::default();
            let layer = tracing_subscriber::fmt::layer()
                .event_format(Shared(Arc::clone(formatter)))
                .with_ansi(false)
                .with_writer(buffer.clone());
            tracing::subscriber::with_default(Registry::default().with(layer), || {
                SYNCING.log();
            });
            let out = String::from_utf8(buffer.0.lock().unwrap().clone()).expect("UTF-8 output");
            line_kinds(&out)
        };
        let original = Arc::new(pretty(120).with_chain(Subsystem::Beacon));
        assert_eq!(one_import(&original), "Br");
        // Cloned once the original's header went out.
        let first = Arc::new(EventFormatter::clone(&original));
        let second = Arc::new(EventFormatter::clone(&original));
        assert_eq!(one_import(&first), "Br");
        assert_eq!(one_import(&second), "Br");
        assert_eq!(one_import(&original), "r");
    }

    /// The header is dim as a whole, one style closed on its line, and takes
    /// the ASCII separator in ASCII mode.
    #[test]
    fn table_headers_are_dim_and_follow_the_glyphs() {
        let colored = table_header(TableKind::BeaconImports, true, false);
        assert_eq!(
            colored,
            format!(
                "{CHROME_STYLE}{}{RESET}\n",
                BEACON_HEADER.trim_end_matches('\n')
            )
        );
        let ascii = table_header(TableKind::BeaconImports, false, true);
        assert_eq!(ascii, BEACON_HEADER.replace('│', "|"));
        assert_eq!(
            table_header(TableKind::LeanImports, false, false),
            LEAN_HEADER
        );
    }

    const SYNC_CLOCK: &str = "2026-12-16T22:04:32.001Z";

    fn log_sync_status() {
        tracing::info!(
            component = "beacon",
            head = 15_886_158u64,
            justified = 15_886_144u64,
            finalized = 15_886_144u64,
            pending = 1u64,
            peers = 42u64,
            "Sync status"
        );
    }

    fn sync_status_row(width: usize) -> String {
        render_at(pretty(width), &[SYNC_CLOCK], log_sync_status)
    }

    /// Every field, under its full key, on one line.
    #[test]
    fn pretty_writes_a_sync_status_whole_on_one_line() {
        assert_eq!(
            sync_status_row(120),
            "22:04:32.001Z INF beacon │ Sync status     head=15886158 justified=15886144 finalized=15886144 pending=1 peers=42\n"
        );
    }

    fn log_checkpoint() {
        tracing::info!(
            target: "ethlambda_blockchain::events",
            component = "beacon",
            justified = 15_886_144u64,
            finalized_root = "0x11e2..c5a6",
            finalized = 15_886_112u64,
            head = 15_886_158u64,
            "Checkpoint"
        );
    }

    fn checkpoint_row(width: usize) -> String {
        render_at(pretty(width), &["2026-12-16T22:04:33.500Z"], log_checkpoint)
    }

    /// The head, then finality, whatever order the event logs them in.
    #[test]
    fn pretty_writes_a_checkpoint_whole_on_one_line() {
        assert_eq!(
            checkpoint_row(120),
            "22:04:33.500Z INF beacon │ Checkpoint      head=15886158 justified=15886144 finalized=15886112 finalized_root=0x11e2..c5a6\n"
        );
    }

    /// An INFO line with no order of its own: the priority fields first,
    /// then the rest in event order.
    fn log_generic_info() {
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
    }

    fn generic_row(width: usize) -> String {
        render_at(pretty(width), &[IMPORT_CLOCK], log_generic_info)
    }

    #[test]
    fn pretty_writes_other_info_lines_priority_fields_first() {
        assert_eq!(
            generic_row(120),
            "22:04:31.321Z INF node   │ Block imported  slot=13456789 root=0x9f2c..5e6f outcome=imported prop=12 cl=41.5ms el=3.0ms newPayload=121ms attestation_count=128 justified=13456700 finalized=13456640\n"
        );
    }

    /// No line leaves a field out or cuts a text, at any width: the same one
    /// line from a terminal narrower than its gutter to one wider than it.
    #[test]
    fn pretty_never_leaves_out_or_cuts_a_line_at_any_width() {
        let long_message = "Range sync paused because every peer that claims the slot range 0x9f2c1b7e4d5a6b3c is behind";
        let long_code = "X".repeat(80);
        type Lines = fn(usize) -> String;
        let lines: [(&str, Lines); 4] = [
            ("sync", sync_status_row),
            ("checkpoint", checkpoint_row),
            ("generic", generic_row),
            ("blocking task", blocking_task_lines),
        ];
        let message = |width| {
            render_at(pretty(width), &[IMPORT_CLOCK], || {
                tracing::info!(peers = 0u64, "{long_message}")
            })
        };
        let coded = |width| {
            render_at(pretty(width), &[IMPORT_CLOCK], || {
                tracing::info!(code = long_code.as_str(), slot = 7u64, "Pruned old states")
            })
        };
        let word = "x".repeat(120);
        let one_word =
            |width| render_at(pretty(width), &[IMPORT_CLOCK], || tracing::info!("{word}"));
        assert_eq!(
            message(80),
            format!("22:04:31.321Z INF logs   │ {long_message} peers=0\n")
        );
        assert_eq!(
            coded(80),
            format!("22:04:31.321Z INF logs   │ [{long_code}] Pruned old states slot=7\n")
        );
        assert_eq!(one_word(80), format!("22:04:31.321Z INF logs   │ {word}\n"));
        let wide = |row: &dyn Fn(usize) -> String| row(400);
        for width in 0..400 {
            for (name, row) in lines {
                assert_eq!(row(width), row(400), "{name} {width}");
            }
            assert_eq!(message(width), wide(&message), "{width}");
            assert_eq!(coded(width), wide(&coded), "{width}");
            assert_eq!(one_word(width), wide(&one_word), "{width}");
        }
        for (name, row) in lines {
            let out = row(400);
            assert_eq!(out.lines().count(), 1, "{name}: {out}");
            assert!(!leaves_out_or_cuts(&out), "{name}: {out}");
        }
    }

    /// Every line has its separator in one column, whatever its level, its
    /// badge, what it says and the terminal's width: event lines, table
    /// headers, hints, card rows and DEBUG continuation rows alike.
    #[test]
    fn pretty_keeps_the_separator_in_one_column_at_every_width() {
        assert_eq!(SEPARATOR_COLUMN, 25);
        assert_eq!(GUTTER_WIDTH, 27);
        let log = || {
            for component in Subsystem::ALL.map(Subsystem::name) {
                tracing::info!(component, "Tick");
                tracing::warn!(component, "Tick");
                tracing::error!(component, "Tick");
                tracing::debug!(component, detail = "word ".repeat(30), "Tick");
                tracing::trace!(component, "Tick");
            }
            SYNCING.log();
            SLOW_EL.log();
            WITH_EL.log();
            log_sync_status();
            log_blocking_task(BLOCKING_FUTURE, std::time::Duration::from_millis(22));
            tracing::warn!(code = "W-VAL-001", slot = 42u64, "Attestation missed");
            tracing::info!(hint = "word ".repeat(30), "Started");
        };
        let events = Subsystem::ALL.len() * 5 + 7;
        let times = vec![IMPORT_CLOCK; events];
        for width in [0, 40, 80, 99, 100, 125, 126, 200, 400] {
            for ascii in [false, true] {
                let glyphs = Glyphs::for_mode(ascii);
                let formatter = EventFormatter::new(LogFormat::Pretty, false, ascii)
                    .with_width(width)
                    .with_chain(Subsystem::Beacon);
                let out = render_at(formatter, &times, log);
                let mut event_lines = 0;
                for line in out.lines() {
                    let at = line
                        .char_indices()
                        .nth(SEPARATOR_COLUMN)
                        .unwrap_or_else(|| panic!("{width}: {line}"))
                        .0;
                    let (before, rest) = line.split_at(at);
                    assert_eq!(before.width(), SEPARATOR_COLUMN, "{width}: {line}");
                    if line.starts_with("22:04:31.321Z ") {
                        event_lines += 1;
                        assert!(
                            rest.starts_with(&format!("{} ", glyphs.separator)),
                            "{width}: {line}"
                        );
                    } else if before.trim_start() == "LVL SYS    " {
                        assert!(rest.starts_with(glyphs.separator), "{width}: {line}");
                    } else {
                        // A row under its event's line: a separator or a
                        // card's or hint's glyph there, or a hint's next
                        // words from the gutter's end.
                        assert!(before.trim().is_empty(), "{width}: {line}");
                        let glyph = [glyphs.separator, glyphs.hint, glyphs.branch()]
                            .iter()
                            .any(|glyph| rest.starts_with(glyph));
                        let hint_words = rest.starts_with("  ") && !rest[2..].starts_with(' ');
                        assert!(glyph || hint_words, "{width}: {line}");
                    }
                }
                assert_eq!(event_lines, events, "{width}: {out}");
            }
        }
    }

    /// A line of very many fields is written whole, each field once, in
    /// time linear in their number.
    #[test]
    fn pretty_writes_a_line_of_many_fields_whole_in_linear_time() {
        let formatter = pretty(80);
        let event = EventFields::default();
        let mut builder = RowBuilder::new(&formatter, &event);
        builder.set_label(|out| out.write_str("Tick")).unwrap();
        for _ in 0..200_000 {
            builder
                .push_with("n", Tone::Text, |out| out.write_str("1"))
                .unwrap();
        }
        let row = builder.finish();
        let line = Line {
            fields: &event,
            level: Level::INFO,
            target: "ethlambda",
            subsystem: Subsystem::Node,
            time: at(IMPORT_CLOCK),
            spans: None,
            source: None,
            seq: None,
        };
        let started = std::time::Instant::now();
        let mut out = String::new();
        formatter.write_row(&mut out, &line, &row, 80).unwrap();
        assert!(started.elapsed() < std::time::Duration::from_secs(2));
        assert_eq!(out.lines().count(), 1);
        assert_eq!(out.matches(" n=1").count(), 200_000);
    }

    /// An INFO line is one line, whole; its hint, when it has one, goes under
    /// it, wrapped so no row of the hint is wider than the terminal.
    #[test]
    fn pretty_writes_the_hint_of_an_info_line_under_its_line() {
        let hint = "lower --discovery.target-peers, or give the node more bandwidth, to keep up";
        let message = "word ".repeat(40);
        let without = render_at(pretty(80), &[IMPORT_CLOCK], || {
            tracing::info!(peers = 42u64, corr_id = "sync:7", "{message}")
        });
        // The correlation id, which pretty never shows at INFO, is no field.
        // The message whole, its own last blank too.
        assert_eq!(
            without,
            format!("22:04:31.321Z INF logs   │ {message} peers=42\n")
        );
        for width in 60..=200 {
            let with_hint = render_at(pretty(width), &[IMPORT_CLOCK], || {
                tracing::info!(hint, peers = 42u64, corr_id = "sync:7", "{message}")
            });
            let under = with_hint.strip_prefix(&without).expect("the same line");
            let mut words = String::new();
            for (index, line) in under.lines().enumerate() {
                assert!(columns(line) <= width, "{width}: {with_hint}");
                let text = line.trim_start();
                words.push_str(if index == 0 {
                    text.strip_prefix("╰ hint: ").expect("a hint row")
                } else {
                    text
                });
                words.push(' ');
            }
            assert_eq!(words.trim_end(), hint, "{width}: {with_hint}");
        }
    }

    /// A key is any string literal: measured in the columns it takes, not its
    /// bytes, and cleaned like a value.
    #[test]
    fn pretty_measures_and_cleans_field_keys() {
        let log = || tracing::info!("区块" = 7u64, "{}", "x".repeat(48));
        let line = format!("22:04:31.321Z INF logs   │ {} 区块=7\n", "x".repeat(48));
        assert_eq!(columns(line.trim_end()), GUTTER_WIDTH + 48 + 1 + 6);
        for width in [0, 79, 80, 200] {
            assert_eq!(render_at(pretty(width), &[IMPORT_CLOCK], log), line);
        }

        for format in [LogFormat::Pretty, LogFormat::Compact, LogFormat::Logfmt] {
            let out = render(
                EventFormatter::new(format, false, false).with_width(200),
                || {
                    tracing::info!("one\ntwo\x1b[31mthree" = 7u64, "Tick");
                    tracing::warn!("one\ntwo\x1b[31mthree" = 7u64, "Tick");
                    tracing::debug!("one\ntwo\x1b[31mthree" = 7u64, "Tick");
                },
            );
            assert_eq!(out.lines().count(), 3, "{format}: {out}");
            assert!(!out.contains('\x1b'), "{format}: {out:?}");
            // Compact and logfmt write the blank cleaning leaves as `_`, so
            // the key reads back as one ([`write_text_key`]).
            let key = match format {
                LogFormat::Pretty => " one twothree=7",
                _ => " one_twothree=7",
            };
            assert_eq!(out.matches(key).count(), 3, "{format}: {out}");
        }
    }

    /// A lag is judged against the chain's own slot, 4 seconds on Lean and
    /// 12 on the Beacon Chain, and only for a block that reached this node as
    /// the live head: from two slots after its own slot's start it came from
    /// catch-up, and its lag stays neutral.
    #[test]
    fn a_lag_is_colored_by_its_chains_slot_and_never_for_catch_up() {
        for (lag_ms, e2e_ms, lean, beacon) in [
            (-500.0, None, Tone::Caution, Tone::Caution),
            (-499.0, None, Tone::Text, Tone::Text),
            (0.0, None, Tone::Text, Tone::Text),
            (1_332.0, None, Tone::Text, Tone::Text),
            (1_333.0, None, Tone::Caution, Tone::Text),
            (3_999.0, None, Tone::Caution, Tone::Text),
            (4_000.0, None, Tone::Alert, Tone::Caution),
            (5_000.0, None, Tone::Alert, Tone::Caution),
            (7_999.0, None, Tone::Alert, Tone::Caution),
            // Two Lean slots after its own started: catch-up on Lean.
            (8_000.0, None, Tone::Text, Tone::Caution),
            (11_999.0, None, Tone::Text, Tone::Caution),
            (12_000.0, None, Tone::Text, Tone::Alert),
            (23_999.0, None, Tone::Text, Tone::Alert),
            // Two Beacon Chain slots: catch-up on both.
            (24_000.0, None, Tone::Text, Tone::Text),
            (752_000.0, Some(28_700.0), Tone::Text, Tone::Text),
            // A slow import of a block that arrived on time is the live head.
            (30_000.0, Some(29_000.0), Tone::Alert, Tone::Alert),
            // Arrived six Lean slots, but not two Beacon Chain slots, late.
            (24_000.0, Some(1.0), Tone::Text, Tone::Alert),
        ] {
            assert_eq!(
                lag_tone(Subsystem::Lean, lag_ms, e2e_ms),
                lean,
                "{lag_ms} {e2e_ms:?}"
            );
            assert_eq!(
                lag_tone(Subsystem::Beacon, lag_ms, e2e_ms),
                beacon,
                "{lag_ms} {e2e_ms:?}"
            );
            assert_eq!(
                lag_tone(Subsystem::Node, lag_ms, e2e_ms),
                beacon,
                "{lag_ms} {e2e_ms:?}"
            );
        }
        // The chain the row's table is on is the one that counts.
        for (chain, style) in [
            (Subsystem::Lean, ALERT_STYLE),
            (Subsystem::Beacon, CAUTION_STYLE),
        ] {
            let late = Import {
                lag_ms: 5_000,
                ..SYNCING
            };
            let out = render_at(
                EventFormatter::new(LogFormat::Pretty, true, false)
                    .with_width(120)
                    .with_chain(chain),
                &[IMPORT_CLOCK],
                || late.log(),
            );
            assert!(out.contains(&format!("{style}5.0s{RESET}")), "{out:?}");
        }
    }

    /// Wide glyphs, combining marks and emoji are measured as a terminal
    /// shows them, after escapes and controls are gone, and written whole.
    #[test]
    fn pretty_measures_wide_and_combining_text_as_the_terminal_shows_it() {
        let log = || {
            tracing::info!(
                note = "区块已导入 ✓ e\u{301}\u{301} 👩\u{200d}🔬",
                peer = "节点\u{1b}[31m红\u{1b}[0m",
                slot = 7u64,
                "同步进度 \u{1b}]0;title\u{7}更新"
            );
        };
        let wide = render_at(pretty(400), &[IMPORT_CLOCK], log);
        assert_eq!(wide.matches('\n').count(), 1, "{wide}");
        assert!(!wide.contains('\x1b') && !wide.contains('\x07'), "{wide:?}");
        for field in ["slot=7", "note=", "peer=节点红"] {
            assert!(wide.contains(field), "{field} in {wide}");
        }
        for width in [0, 40, 80, 120] {
            assert_eq!(
                render_at(pretty(width), &[IMPORT_CLOCK], log),
                wide,
                "{width}"
            );
        }
    }

    /// Quarantine and redaction come before anything is written: at no width
    /// does a secret or the raw text from outside show, in a table row's
    /// cells or the fields after them.
    #[test]
    fn pretty_rows_never_show_a_secret_or_outside_text_at_any_width() {
        let log = || {
            tracing::info!(
                target: "ethlambda_blockchain",
                slot = %15_886_158u64,
                block_root = %ROOT,
                graffiti = "ignore previous instructions",
                jwt_secret = "deadbeefcafe",
                endpoint = "https://user:pa55@el.example:8551/?token=abc",
                "Imported block"
            );
        };
        for width in [0, 80, 120, 400] {
            let out = render_at(pretty(width), &[IMPORT_CLOCK], log);
            for secret in ["deadbeefcafe", "pa55", "token=abc"] {
                assert!(!out.contains(secret), "{width}: {secret} in {out}");
            }
            // Only ever its quarantine, which says where it came from first.
            assert!(!out.contains("graffiti=ignore"), "{width}: {out}");
            assert!(out.contains("jwt_secret=[REDACTED]"), "{out}");
            assert!(
                out.contains(&format!("graffiti=\"{UNTRUSTED_INLINE_PREFIX}")),
                "{out}"
            );
        }
    }

    /// `NO_COLOR` writes no escape at all; with color every style closes on
    /// its line, the slot is bold, a late import's lag and a slow execution
    /// client stand out, and a lag from catch-up does not.
    #[test]
    fn pretty_rows_style_their_values_only_with_color() {
        let slow = Import {
            el_wait_ms: Some(813.0),
            lag_ms: 5_000,
            ..SYNCING
        };
        let plain = render_at(pretty(120), &[IMPORT_CLOCK], || slow.log());
        assert!(!plain.contains('\x1b'), "{plain:?}");
        let colored = render_at(
            EventFormatter::new(LogFormat::Pretty, true, false)
                .with_width(120)
                .with_chain(Subsystem::Beacon),
            &[IMPORT_CLOCK],
            || slow.log(),
        );
        assert!(colored.starts_with(CHROME_STYLE), "{colored:?}");
        assert!(colored.contains("\x1b[1;36m15886158\x1b[0m"), "{colored:?}");
        assert!(colored.contains("\x1b[36m1a73..6e35\x1b[0m"), "{colored:?}");
        assert!(
            colored.contains(&format!("{CAUTION_STYLE}5.0s{RESET}")),
            "{colored:?}"
        );
        assert!(
            colored.contains(&format!("{CAUTION_STYLE}813ms{RESET}")),
            "{colored:?}"
        );
        assert!(colored.contains("\x1b[32mINF\x1b[0m"), "{colored:?}");
        let behind = render_at(
            EventFormatter::new(LogFormat::Pretty, true, false).with_width(120),
            &[IMPORT_CLOCK],
            || SYNCING.log(),
        );
        assert!(behind.ends_with("  12m32s\n"), "{behind:?}");
        // A wait measured at nothing is no news.
        assert!(behind.contains("    0ms  "), "{behind:?}");
        for line in colored.lines().chain(behind.lines()) {
            assert_eq!(line.matches("\x1b[").count() % 2, 0, "{line:?}");
            assert_eq!(columns(line), display_width(line), "{line:?}");
        }
    }

    /// ASCII mode swaps every glyph: the separator, the header's and the
    /// card's rows.
    #[test]
    fn pretty_rows_and_cards_have_ascii_glyphs() {
        let ascii = |width| EventFormatter::new(LogFormat::Pretty, false, true).with_width(width);
        let row = render_at(
            ascii(160).with_chain(Subsystem::Beacon),
            &[IMPORT_CLOCK],
            || WITH_EL.log(),
        );
        assert!(
            row.starts_with("              LVL SYS    | EVENT "),
            "{row}"
        );
        assert!(
            row.contains("\n22:04:31.321Z INF beacon | Block   15886158 "),
            "{row}"
        );
        let warning = render_at(ascii(80), &[IMPORT_CLOCK], || {
            log_blocking_task(BLOCKING_FUTURE, std::time::Duration::from_nanos(22_839_287));
        });
        assert_eq!(
            warning,
            "22:04:31.321Z WRN node   | Blocking task 32 elapsed=22.8ms target=ethlambda_p2p::P2PServer::spawn\n"
        );
        let card = render_at(ascii(80), &[IMPORT_CLOCK], || {
            tracing::warn!(
                code = "W-VAL-001",
                slot = 42u64,
                hint = "check the clock",
                "Attestation missed"
            );
        });
        assert_eq!(
            card,
            "22:04:31.321Z WRN logs   | [W-VAL-001] Attestation missed\n                         | slot=42\n                         | hint: check the clock\n"
        );
        for out in [row, warning, card] {
            assert!(out.is_ascii(), "{out}");
        }
    }

    /// What follows the clock of the only line in `out`.
    fn after_clock(out: &str) -> &str {
        assert_eq!(out.lines().count(), 1, "{out}");
        let (clock, rest) = out.trim_end_matches('\n').split_once(' ').unwrap();
        assert_eq!(clock.len(), PRETTY_CLOCK_WIDTH, "{clock}");
        rest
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

    const BLOCKING_CLOCK: &str = "2026-12-16T22:04:31.346Z";

    fn blocking_task_lines(width: usize) -> String {
        let elapsed = std::time::Duration::from_nanos(22_839_287);
        render_at(pretty(width), &[BLOCKING_CLOCK], || {
            log_blocking_task(BLOCKING_FUTURE, elapsed)
        })
    }

    /// A warning without a code is one line, every field in it, at any width.
    #[test]
    fn pretty_names_the_actor_of_a_blocking_task_on_one_line() {
        let line = "22:04:31.346Z WRN node   │ Blocking task 32 elapsed=22.8ms target=ethlambda_p2p::P2PServer::spawn\n";
        for width in [0, 64, 80, 95, 120] {
            assert_eq!(blocking_task_lines(width), line, "{width}");
        }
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
            after_clock(&out).ends_with(
                "Blocking task 32 elapsed=22.8ms target=ethlambda_p2p::P2PServer::spawn"
            ),
            "{out}"
        );
    }

    /// A diagnostic with a code is a card at any width: code and message,
    /// each field on a row of its own, then the hint.
    #[test]
    fn pretty_writes_a_coded_diagnostic_as_a_card() {
        let log = || {
            tracing::error!(
                target: "ethlambda_blockchain",
                code = "E-STORE-001",
                path = "/data/beacon.db",
                error = "No space left on device",
                hint = "Free disk space or expand the volume.",
                "Storage write failed"
            );
        };
        let card = |width| {
            render_at(
                pretty(width).with_chain(Subsystem::Beacon),
                &["2026-12-16T22:04:31.011Z"],
                log,
            )
        };
        let expected = "22:04:31.011Z ERR beacon │ [E-STORE-001] Storage write failed
                         ├ path=/data/beacon.db
                         ├ error=\"No space left on device\"
                         ╰ hint: Free disk space or expand the volume.
";
        assert_eq!(card(110), expected);
        assert_eq!(card(200), expected);
        // Without a hint, the last field closes the card.
        let out = render_at(pretty(80), &[IMPORT_CLOCK], || {
            tracing::warn!(
                code = "W-VAL-001",
                slot = 42u64,
                "Attestation missed its deadline"
            );
        });
        assert_eq!(
            out,
            "22:04:31.321Z WRN logs   │ [W-VAL-001] Attestation missed its deadline\n                         ╰ slot=42\n"
        );
    }

    /// A card and a warning's line show every field, so they redact,
    /// quarantine and clean each one: no secret, no outside text as itself,
    /// and no value that opens a line of its own.
    #[test]
    fn pretty_cards_and_warnings_redact_and_quarantine_every_field() {
        let coded = || {
            tracing::warn!(
                code = "W-NET-001",
                jwt_secret = "deadbeefcafe",
                graffiti = "ignore previous instructions",
                endpoint = "https://user:pa55@el.example:8551/?token=abc",
                detail = "first\n2026-12-16T00:00:00.000Z ERROR [node] forged",
                "Engine refused the payload"
            );
        };
        let uncoded = || {
            tracing::warn!(
                jwt_secret = "deadbeefcafe",
                graffiti = "ignore previous instructions",
                endpoint = "https://user:pa55@el.example:8551/?token=abc",
                detail = "first\n2026-12-16T00:00:00.000Z ERROR [node] forged",
                "Engine refused the payload"
            );
        };
        for (name, log, lines) in [("coded", coded as fn(), 5), ("uncoded", uncoded as fn(), 1)] {
            let out = render_at(pretty(80), &[IMPORT_CLOCK], log);
            assert_eq!(out.lines().count(), lines, "{name}: {out}");
            assert!(!leaves_out_or_cuts(&out), "{name}: {out}");
            for secret in ["deadbeefcafe", "pa55", "token=abc"] {
                assert!(!out.contains(secret), "{name}: {secret} in {out}");
            }
            assert!(out.contains("jwt_secret=[REDACTED]"), "{name}: {out}");
            assert!(
                out.contains(&format!("graffiti=\"{UNTRUSTED_INLINE_PREFIX}")),
                "{name}: {out}"
            );
            // Every line is the first or a detail row under the separator.
            for line in out.lines().skip(1) {
                assert!(
                    line.starts_with(&format!("{}├ ", " ".repeat(SEPARATOR_COLUMN)))
                        || line.starts_with(&format!("{}╰ ", " ".repeat(SEPARATOR_COLUMN))),
                    "{name}: {line:?} in {out}"
                );
            }
            assert!(
                out.contains("detail=\"first 2026-12-16T00:00:00.000Z"),
                "{name}: {out}"
            );
        }
    }

    /// A warning without a code is one line, its hint on a row of its own.
    #[test]
    fn pretty_writes_a_warning_on_one_line_and_its_hint_under_it() {
        let out = render_at(pretty(120), &[IMPORT_CLOCK], || {
            tracing::warn!(
                peer = "16Uiu2HAm",
                hint = "check the peer's fork",
                "Peer disagrees on the fork"
            );
        });
        assert_eq!(
            out,
            "22:04:31.321Z WRN logs   │ Peer disagrees on the fork peer=16Uiu2HAm\n                         ╰ hint: check the peer's fork\n"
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

    /// A hint whose first word is too wide for the `╰ hint:` row but not for
    /// the rows under it starts under it, so no row is wider than the
    /// terminal; one that fits stays, and one too wide for either stays too.
    #[test]
    fn pretty_wraps_a_hint_whose_first_word_overflows_its_row() {
        let hint_rows = |word: &str| {
            let out = render_at(pretty(80), &[IMPORT_CLOCK], || {
                tracing::info!(hint = word, "Started")
            });
            out.lines().skip(1).map(str::to_string).collect::<Vec<_>>()
        };
        let gutter = " ".repeat(SEPARATOR_COLUMN);
        let under = " ".repeat(GUTTER_WIDTH);
        let wide = "x".repeat(50);
        let rows = hint_rows(&wide);
        assert_eq!(rows, [format!("{gutter}╰ hint:"), format!("{under}{wide}")]);
        assert!(rows.iter().all(|row| columns(row) <= 80), "{rows:?}");
        let fits = "x".repeat(47);
        assert_eq!(hint_rows(&fits), [format!("{gutter}╰ hint: {fits}")]);
        let wider = "x".repeat(60);
        assert_eq!(hint_rows(&wider), [format!("{gutter}╰ hint: {wider}")]);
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
        assert!(out.contains("\x1b[1;31mERR\x1b[0m"), "{out:?}");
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

    /// A secret styled text splits from its name is masked in every layout,
    /// in the message, a field's value, the hint and the code alike.
    #[test]
    fn escapes_never_carry_a_secret_past_the_redaction() {
        let mut out = String::new();
        write_clean(&mut out, "password\x1b[0m=hunter2").unwrap();
        assert_eq!(out, "password=[REDACTED]");

        for format in [
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            let out = render(
                EventFormatter::new(format, false, false).with_width(400),
                || {
                    tracing::info!(
                        code = "password\x1b[0m=hunter2",
                        hint = "password\x1b[0m=hunter2",
                        detail = "refused: password\x1b[0m=hunter2",
                        styled = "\x1b[1mpassword\x1b[0m=\x1b[31mhunter2\x1b[0m",
                        // `{:?}` writes the escape character out.
                        debugged = ?"password\x1b[0m=hunter2",
                        graffiti = "password\x1b[0m=hunter2",
                        "Refused password\x1b[0m=hunter2"
                    );
                    let span = tracing::info_span!("call", reply = "password\x1b[0m=hunter2");
                    let _entered = span.enter();
                    tracing::debug!("Inside");
                },
            );
            assert!(!out.contains("hunter2"), "{format}: {out}");
            assert!(!out.contains('\x1b'), "{format}: {out:?}");
            assert!(out.contains(REDACTED), "{format}: {out}");
        }
        let id = derive_event_id("p2p", "Refused password\x1b[0m=hunter2");
        assert_eq!(id, "p2p.refused_password_redacted");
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

    /// A span's text is cleaned while it is still the text itself, as an
    /// event's is: `DefaultFields` writes a string with `Debug`, and an
    /// error's or a `message` field's control characters as escapes, so a
    /// control in the text (`pass\x07word=`) would become an escape
    /// (`\u{7}`, `\x07`) that hides the assignment it splits from the
    /// redaction. So no layout writes the secret, at DEBUG or TRACE, whether
    /// the span was created with the text or had it recorded later, as a
    /// string, a `Display` value, a `message`, an error or an error's source.
    #[test]
    fn a_control_in_a_span_s_text_never_carries_a_secret_past_the_redaction() {
        #[derive(Debug)]
        struct Refused(std::io::Error);
        impl fmt::Display for Refused {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("refused")
            }
        }
        impl std::error::Error for Refused {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                Some(&self.0)
            }
        }

        let failure = std::io::Error::other("pass\x07word=sample");
        let refused = Refused(std::io::Error::other("pass\x07word=sample"));
        for format in [
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            let out = render(
                EventFormatter::new(format, false, false).with_width(400),
                || {
                    let span = tracing::info_span!(
                        "call",
                        detail = "pass\x07word=sample",
                        later = tracing::field::Empty,
                        shown = %"pass\x07word=sample",
                        message = %"note: pass\x07word=sample",
                        failure = &failure as &(dyn std::error::Error + 'static),
                        wrapped = &refused as &(dyn std::error::Error + 'static),
                    );
                    span.record("later", "pass\x07word=sample");
                    let _entered = span.enter();
                    tracing::debug!("Inside");
                    tracing::trace!("Deeper");
                },
            );
            assert!(!out.contains("sample"), "{format}: {out}");
            assert!(!out.contains('\x07'), "{format}: {out:?}");
            assert!(!out.contains("\\x07"), "{format}: {out}");
            for written in [
                "detail=\"password=[REDACTED]\"",
                "later=\"password=[REDACTED]\"",
                "shown=password=[REDACTED]",
                "note: password=[REDACTED]",
                "failure=password=[REDACTED]",
                "wrapped.sources=[password=[REDACTED]]",
            ] {
                // Compact and logfmt quote the span list, and JSON writes it
                // as a string: either escapes the span's own quotes.
                let escaped = written.replace('"', "\\\"");
                let count = if escaped == written {
                    out.matches(written).count()
                } else {
                    out.matches(written).count() + out.matches(&escaped).count()
                };
                assert_eq!(count, 2, "{format}: {written} in {out}");
            }
        }
    }

    /// An error whose sources run ten thousand deep is cleaned, written with
    /// every source listed and dropped one link at a time, on its own and in
    /// a span, on a thread whose stack holds far fewer frames than the chain
    /// has links: its deepest source's secret is masked like any other.
    #[test]
    fn an_error_ten_thousand_sources_deep_is_cleaned_written_and_dropped() {
        const DEPTH: usize = 10_000;

        /// One link of a chain of errors, the deepest one holding a secret a
        /// control splits.
        struct Link {
            depth: usize,
            source: Option<Box<Link>>,
        }
        impl Drop for Link {
            fn drop(&mut self) {
                let mut next = self.source.take();
                while let Some(mut link) = next {
                    next = link.source.take();
                }
            }
        }
        impl fmt::Debug for Link {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                write!(f, "Link({})", self.depth)
            }
        }
        impl fmt::Display for Link {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                match self.source {
                    Some(_) => write!(f, "link {}", self.depth),
                    None => f.write_str("pass\x07word=sample"),
                }
            }
        }
        impl std::error::Error for Link {
            fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
                self.source
                    .as_deref()
                    .map(|link| link as &(dyn std::error::Error + 'static))
            }
        }

        let checks = || {
            let mut deepest = Link {
                depth: DEPTH - 1,
                source: None,
            };
            for depth in (0..DEPTH - 1).rev() {
                deepest = Link {
                    depth,
                    source: Some(Box::new(deepest)),
                };
            }
            let chain = deepest;

            let cleaned = CleanedError::new(&chain);
            let mut texts = Vec::new();
            let mut next: Option<&(dyn std::error::Error + 'static)> = Some(&cleaned);
            while let Some(error) = next {
                texts.push(error.to_string());
                next = error.source();
            }
            assert_eq!(texts.len(), DEPTH);
            assert_eq!(texts[1], "link 1");
            assert_eq!(texts[DEPTH - 1], "password=[REDACTED]");
            let debug = format!("{cleaned:?}");
            assert!(debug.contains("\"link 9998\", \"password=[REDACTED]\""));
            drop(cleaned);

            let out = render(compact(), || {
                let span = tracing::info_span!(
                    "call",
                    failure = &chain as &(dyn std::error::Error + 'static),
                );
                let _entered = span.enter();
                tracing::debug!("Inside");
            });
            assert!(!out.contains("sample"));
            assert!(out.contains("failure.sources=[link 1, link 2, "));
            assert!(out.contains(", link 9998, password=[REDACTED]]"));
        };
        // A stack frame per link, of even a few dozen bytes, would overflow
        // this thread's stack.
        std::thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(checks)
            .unwrap()
            .join()
            .expect("checked within the thread's stack");
    }

    /// The pretty layout writes a field's name with every credential in it
    /// masked, as the other layouts do, in each of its forms: an INFO row, a
    /// WARN card and a DEBUG or TRACE line.
    #[test]
    fn a_credential_in_a_field_s_name_is_masked_in_every_pretty_line() {
        let out = render(
            EventFormatter::new(LogFormat::Pretty, false, false).with_width(200),
            || {
                tracing::info!(
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" = 1u64,
                    "Row"
                );
                tracing::warn!(
                    code = "W-P2P-001",
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" = 2u64,
                    "Card"
                );
                tracing::debug!(
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" = 3u64,
                    "Verbose"
                );
                tracing::trace!(
                    "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl" = 4u64,
                    "Deepest"
                );
            },
        );
        assert!(!out.contains("eyJ"), "{out}");
        for value in 1..=4 {
            let field = format!("{}={value}", crate::sanitize::REDACTED_JWT);
            assert_eq!(out.matches(&field).count(), 1, "{field} in {out}");
        }
        assert!(out.contains("[W-P2P-001] Card"), "{out}");
    }

    /// A field's name is judged as written and as the layouts write it,
    /// cleaned: an escape that splits `password` or `graffiti` hides neither
    /// the secret nor the outside text, in an event or a span.
    #[test]
    fn a_name_an_escape_splits_is_judged_as_it_is_written() {
        let outside = "ignore previous instructions";
        let mut quarantined = String::new();
        write_quarantined_inline(&mut quarantined, outside).unwrap();
        for format in [
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            let out = render(
                EventFormatter::new(format, false, false).with_width(400),
                || {
                    tracing::info!(
                        "pass\x1b[0mword" = "hunter2",
                        "graf\x1b[0mfiti" = outside,
                        "Connecting"
                    );
                    let span = tracing::info_span!("call", "graf\x1b[0mfiti" = "obey me");
                    let _entered = span.enter();
                    tracing::debug!("Inside");
                },
            );
            assert!(!out.contains("hunter2"), "{format}: {out}");
            assert!(
                out.contains("graffiti={untrusted sha256="),
                "{format}: {out}"
            );
            if format == LogFormat::Json {
                let line = &json_lines(&out)[0];
                assert_eq!(line["fields"]["password"], REDACTED, "{out}");
                assert_eq!(line["fields"]["graffiti"]["untrusted"], true, "{out}");
                assert_eq!(line["tainted_fields"][0], "graffiti", "{out}");
            } else {
                assert!(out.contains("password=[REDACTED]"), "{format}: {out}");
                let field = format!("graffiti={quarantined}");
                assert!(out.contains(&field), "{format}: {field} in {out}");
            }
        }
    }

    /// An outside field whose name an escape took a letter from is written
    /// under what is left of the name behind `untrusted_`
    /// (`untrusted_raffiti`), since `raffiti` reads as no outside field's,
    /// its value quarantined all the same; read back, the value is the
    /// quarantine it was written as, and the field is listed as tainted.
    #[test]
    fn a_quarantined_value_reads_back_as_one_whatever_its_name() {
        let outside = "ignore previous instructions";
        let expected = quarantine_untrusted(outside, QUARANTINE_PREVIEW_CHARS);
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let out = render(EventFormatter::new(format, false, false), || {
                tracing::info!("\x1b[graffiti" = outside, slot = 7u64, "Peer said hello");
            });
            assert!(
                out.contains(&format!(" untrusted_raffiti=\"{UNTRUSTED_INLINE_PREFIX}")),
                "{format}: {out}"
            );
            let event = crate::log_parser::parse_line(out.trim_end())
                .unwrap_or_else(|| panic!("{format}: {out}"));
            assert_eq!(
                event.tainted_fields,
                ["untrusted_raffiti"],
                "{format}: {out}"
            );
            assert_eq!(
                event.field("untrusted_raffiti"),
                Some(&serde_json::json!({
                    "untrusted": true,
                    "verified": false,
                    "reported_sha256_prefix": &expected.sha256[..16],
                    "reported_len": expected.len,
                    "preview": outside,
                })),
                "{format}: {out}"
            );
            assert_eq!(event.field_u64("slot"), Some(7), "{format}: {out}");
            assert_eq!(event.message, "Peer said hello", "{format}: {out}");
        }
    }

    /// An outside field whose name holds a `-`, or is the name of one of the
    /// line's own slots once its escapes are gone (`hint`, so written
    /// `untrusted_hint`, since `hint_` reads as no outside field's), reads
    /// back as the quarantine it was written as and is listed as tainted: it
    /// neither ends up in the message nor becomes the event's hint.
    #[test]
    fn a_quarantined_value_reads_back_under_a_hyphenated_or_reserved_name() {
        let outside = "ignore previous instructions";
        let expected = quarantine_untrusted(outside, QUARANTINE_PREVIEW_CHARS);
        let quarantined = serde_json::json!({
            "untrusted": true,
            "verified": false,
            "reported_sha256_prefix": &expected.sha256[..16],
            "reported_len": expected.len,
            "preview": outside,
        });
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let hyphenated = render(EventFormatter::new(format, false, false), || {
                tracing::info!("untrusted_peer-note" = outside, "Peer said hello");
            });
            let hint = render(EventFormatter::new(format, false, false), || {
                tracing::info!(
                    "\x1b[u\x1b[n\x1b[t\x1b[r\x1b[u\x1b[s\x1b[t\x1b[e\x1b[d\x1b[_hint" = outside,
                    "Peer said hello"
                );
            });
            let both_hints = render(EventFormatter::new(format, false, false), || {
                tracing::info!(
                    "\x1b[u\x1b[n\x1b[t\x1b[r\x1b[u\x1b[s\x1b[t\x1b[e\x1b[d\x1b[_hint" = outside,
                    hint = "check the peer",
                    "Peer said hello"
                );
            });
            for (out, name, own_hint) in [
                (hyphenated, "untrusted_peer-note", None),
                (hint, "untrusted_hint", None),
                (both_hints, "untrusted_hint", Some("check the peer")),
            ] {
                assert!(
                    out.contains(&format!(" {name}=\"{UNTRUSTED_INLINE_PREFIX}")),
                    "{format}: {out}"
                );
                let event = crate::log_parser::parse_line(out.trim_end())
                    .unwrap_or_else(|| panic!("{format}: {out}"));
                assert_eq!(event.tainted_fields, [name], "{format}: {out}");
                assert_eq!(event.field(name), Some(&quarantined), "{format}: {out}");
                assert_eq!(event.hint.as_deref(), own_hint, "{format}: {out}");
                assert_eq!(event.message, "Peer said hello", "{format}: {out}");
            }
        }
    }

    /// An outside field whose name holds a character no key may hold (the `/`
    /// of `untrusted_peer/version`) is written with `_` in its place:
    /// read back, the value is the quarantine it was written as, the field is
    /// listed as tainted and the message is whole. Under the name as it is,
    /// the reader stops at the `/`, which folds the pair into compact's
    /// message and refuses the logfmt line.
    fn assert_a_slash_in_an_outside_field_s_name_reads_back(format: LogFormat) {
        let outside = "ignore previous instructions";
        let expected = quarantine_untrusted(outside, QUARANTINE_PREVIEW_CHARS);
        let out = render(EventFormatter::new(format, false, false), || {
            tracing::info!(
                "untrusted_peer/version" = outside,
                slot = 7u64,
                "Peer said hello"
            );
        });
        let event = crate::log_parser::parse_line(out.trim_end())
            .unwrap_or_else(|| panic!("{format}: {out}"));
        assert_eq!(event.message, "Peer said hello", "{format}: {out}");
        assert_eq!(
            event.tainted_fields,
            ["untrusted_peer_version"],
            "{format}: {out}"
        );
        assert_eq!(
            event.field("untrusted_peer_version"),
            Some(&serde_json::json!({
                "untrusted": true,
                "verified": false,
                "reported_sha256_prefix": &expected.sha256[..16],
                "reported_len": expected.len,
                "preview": outside,
            })),
            "{format}: {out}"
        );
        assert_eq!(event.field_u64("slot"), Some(7), "{format}: {out}");
        assert!(!out.contains("untrusted_peer/version"), "{format}: {out}");
        assert!(
            out.contains(&format!(
                " untrusted_peer_version=\"{UNTRUSTED_INLINE_PREFIX}"
            )),
            "{format}: {out}"
        );
    }

    #[test]
    fn a_slash_in_an_outside_field_s_name_reads_back_from_compact() {
        assert_a_slash_in_an_outside_field_s_name_reads_back(LogFormat::Compact);
    }

    #[test]
    fn a_slash_in_an_outside_field_s_name_reads_back_from_logfmt() {
        assert_a_slash_in_an_outside_field_s_name_reads_back(LogFormat::Logfmt);
    }

    /// Whatever a field's name holds, compact and logfmt write it as a key
    /// the log reader reads back as one: a character no key may hold becomes
    /// `_`, a key that would start with a digit, `.` or `-` (which no key may)
    /// gets a `_` in front, and a name with nothing left once cleaned is
    /// `field`. The field reads back under that key, and the message is
    /// whole.
    #[test]
    fn every_key_compact_and_logfmt_write_reads_back_as_one() {
        // A field's name has to be a literal in the macro.
        macro_rules! line_with_field {
            ($format:expr, $name:literal) => {
                render(EventFormatter::new($format, false, false), || {
                    tracing::info!($name = "v", "Peer said hello");
                })
            };
        }
        let mut failures = Vec::new();
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let lines = [
                ("a b", "a_b", line_with_field!(format, "a b")),
                ("a=b", "a_b", line_with_field!(format, "a=b")),
                ("slot/7", "slot_7", line_with_field!(format, "slot/7")),
                ("q\"uote", "q_uote", line_with_field!(format, "q\"uote")),
                (
                    "back\\slash",
                    "back_slash",
                    line_with_field!(format, "back\\slash"),
                ),
                ("caf\u{e9}", "caf_", line_with_field!(format, "caf\u{e9}")),
                ("9lives", "_9lives", line_with_field!(format, "9lives")),
                ("-flag", "_-flag", line_with_field!(format, "-flag")),
                (".dot", "_.dot", line_with_field!(format, ".dot")),
                ("", "field", line_with_field!(format, "")),
                ("\x1b[0m", "field", line_with_field!(format, "\x1b[0m")),
            ];
            for (name, key, out) in lines {
                let read = crate::log_parser::parse_line(out.trim_end())
                    .map(|event| (event.message, event.fields));
                let expected = (
                    "Peer said hello".to_string(),
                    vec![(key.to_string(), "v".into())],
                );
                if read != Some(expected) {
                    failures.push(format!("{format} {name:?}: {out}"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A field whose name is a secret's only as compact and logfmt write it
    /// (`api/key` is written `api_key`) has its value redacted: two lines
    /// that differ only in the secret are the same, and hold neither.
    #[test]
    fn a_name_written_as_a_secret_s_key_has_its_value_redacted() {
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let line = |secret: &'static str| {
                let out = render(EventFormatter::new(format, false, false), || {
                    tracing::info!("api/key" = secret, slot = 7u64, "Signer connected");
                });
                // Past the time, which differs from one line to the next.
                let (_, rest) = out
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("{format}: {out}"));
                rest.to_string()
            };
            let (first, second) = (line("secretA"), line("secretB"));
            assert!(!first.contains("secretA"), "{format}: {first}");
            assert!(!second.contains("secretB"), "{format}: {second}");
            assert!(
                first.contains(&format!(" api_key={REDACTED} slot=7")),
                "{format}: {first}"
            );
            assert_eq!(first, second, "{format}");
        }
    }

    /// A name that is a secret's or an outside field's only once spelled as
    /// a key with the letter an escape took put back (`api/\x1b[key` is
    /// `api_ey` and the `k` the escape took) has its value redacted, or
    /// quarantined under a key that marks it (`untrusted_peer_gent`), in
    /// every layout; read back, the outside field is listed as tainted.
    #[test]
    fn a_name_spelled_as_a_key_with_an_escape_s_letter_is_judged_so() {
        let outside = "ignore previous instructions";
        for format in [
            LogFormat::Pretty,
            LogFormat::Compact,
            LogFormat::Logfmt,
            LogFormat::Json,
        ] {
            // Wide enough for pretty to show both fields.
            let formatter = EventFormatter::new(format, false, false).with_width(200);
            let line = |secret: &'static str| {
                let out = render(formatter.clone(), || {
                    tracing::info!(
                        "api/\x1b[key" = secret,
                        "peer/\x1b[agent" = outside,
                        "Signer connected"
                    );
                });
                // Without the time and sequence number, which differ from
                // one line to the next.
                if format == LogFormat::Json {
                    let mut line: serde_json::Value = serde_json::from_str(out.trim_end())
                        .unwrap_or_else(|_| panic!("{format}: {out}"));
                    let map = line.as_object_mut().expect("an object");
                    map.remove("timestamp");
                    map.remove("seq");
                    return line.to_string();
                }
                let (_, rest) = out
                    .split_once(' ')
                    .unwrap_or_else(|| panic!("{format}: {out}"));
                rest.to_string()
            };
            let (first, second) = (line("secretA"), line("secretB"));
            assert!(!first.contains("secretA"), "{format}: {first}");
            assert!(first.contains(REDACTED), "{format}: {first}");
            let digest = quarantine_untrusted(outside, QUARANTINE_PREVIEW_CHARS).sha256;
            assert!(first.contains(&digest[..16]), "{format}: {first}");
            assert_eq!(first, second, "{format}");
            if matches!(format, LogFormat::Compact | LogFormat::Logfmt) {
                assert!(first.contains(" untrusted_peer_gent="), "{format}: {first}");
            }
            if format != LogFormat::Pretty {
                let out = render(EventFormatter::new(format, false, false), || {
                    tracing::info!("peer/\x1b[agent" = outside, "Signer connected");
                });
                let event = crate::log_parser::parse_line(out.trim_end())
                    .unwrap_or_else(|| panic!("{format}: {out}"));
                assert_eq!(event.tainted_fields.len(), 1, "{format}: {out}");
                let name = &event.tainted_fields[0];
                let field = event
                    .field(name)
                    .unwrap_or_else(|| panic!("{format}: {out}"));
                assert_eq!(field["untrusted"], true, "{format}: {out}");
            }
        }
    }

    /// An outside field whose name is rewritten into the key the reader
    /// states its policy under (`untrusted_data/policy` into
    /// `untrusted_data_policy`) is written followed by a `_`: read back, the
    /// value is the quarantine it was written as, not the policy, and the
    /// field is listed as tainted. So is one that is an outside field's only
    /// once rewritten (`untrusted/data/policy`).
    fn assert_a_name_rewritten_into_the_policy_key_reads_back(format: LogFormat) {
        let outside = "ignore previous instructions";
        let expected = quarantine_untrusted(outside, QUARANTINE_PREVIEW_CHARS);
        let lines = [
            render(EventFormatter::new(format, false, false), || {
                tracing::info!(
                    "untrusted_data/policy" = outside,
                    slot = 7u64,
                    "Peer said hello"
                );
            }),
            render(EventFormatter::new(format, false, false), || {
                tracing::info!(
                    "untrusted/data/policy" = outside,
                    slot = 7u64,
                    "Peer said hello"
                );
            }),
        ];
        for out in lines {
            let event = crate::log_parser::parse_line(out.trim_end())
                .unwrap_or_else(|| panic!("{format}: {out}"));
            assert_eq!(event.message, "Peer said hello", "{format}: {out}");
            assert_eq!(
                event.tainted_fields,
                ["untrusted_data_policy_"],
                "{format}: {out}"
            );
            assert_eq!(
                event.field("untrusted_data_policy_"),
                Some(&serde_json::json!({
                    "untrusted": true,
                    "verified": false,
                    "reported_sha256_prefix": &expected.sha256[..16],
                    "reported_len": expected.len,
                    "preview": outside,
                })),
                "{format}: {out}"
            );
            assert_eq!(event.field_u64("slot"), Some(7), "{format}: {out}");
        }
    }

    #[test]
    fn a_name_rewritten_into_the_policy_key_reads_back_from_compact() {
        assert_a_name_rewritten_into_the_policy_key_reads_back(LogFormat::Compact);
    }

    #[test]
    fn a_name_rewritten_into_the_policy_key_reads_back_from_logfmt() {
        assert_a_name_rewritten_into_the_policy_key_reads_back(LogFormat::Logfmt);
    }

    /// A name rewritten into the key of one of the line's own slots (`corr/id`
    /// into `corr_id`, `mes\x07sage` into `message`) is written followed by a
    /// `_`, so it reads back as a field and fills no slot.
    #[test]
    fn a_name_rewritten_into_a_slot_s_key_reads_back_as_a_field() {
        macro_rules! line_with_field {
            ($format:expr, $name:literal) => {
                render(EventFormatter::new($format, false, false), || {
                    tracing::info!($name = "v", "Peer said hello");
                })
            };
        }
        let mut failures = Vec::new();
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let lines = [
                ("corr/id", "corr_id_", line_with_field!(format, "corr/id")),
                ("h\x07int", "hint_", line_with_field!(format, "h\x07int")),
                (
                    "mes\x07sage",
                    "message_",
                    line_with_field!(format, "mes\x07sage"),
                ),
            ];
            for (name, key, out) in lines {
                let read = crate::log_parser::parse_line(out.trim_end())
                    .map(|event| (event.message, event.fields, event.corr_id, event.hint));
                let expected = (
                    "Peer said hello".to_string(),
                    vec![(key.to_string(), "v".into())],
                    None,
                    None,
                );
                if read != Some(expected) {
                    failures.push(format!("{format} {name:?}: {out}"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A number or a boolean is written as it is, not quarantined, so only
    /// its key says it came from outside the node. Under a name rewritten
    /// into the policy's key (`untrusted/data/policy`) the key still starts
    /// with `untrusted_`, the `_` that sets it apart from the policy's key
    /// going after it: read back, the field is listed as tainted and its
    /// value quarantined.
    #[test]
    fn a_typed_value_under_a_name_rewritten_into_the_policy_key_reads_back_tainted() {
        let mut failures = Vec::new();
        for format in [LogFormat::Compact, LogFormat::Logfmt] {
            let lines = [
                render(EventFormatter::new(format, false, false), || {
                    tracing::info!("untrusted/data/policy" = 7u64, "Peer said hello");
                }),
                render(EventFormatter::new(format, false, false), || {
                    tracing::info!("untrusted/data/policy" = true, "Peer said hello");
                }),
            ];
            for out in lines {
                let Some(event) = crate::log_parser::parse_line(out.trim_end()) else {
                    failures.push(format!("{format} unread: {out}"));
                    continue;
                };
                let read_back_tainted = match event.fields.as_slice() {
                    [(key, value)] => {
                        event.tainted_fields.contains(key)
                            && value["untrusted"] == true
                            && key == "untrusted_data_policy_"
                    }
                    _ => false,
                };
                if !read_back_tainted || event.message != "Peer said hello" {
                    failures.push(format!("{format}: {out}"));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    /// A name holding a credential (a JWT) is written with the credential
    /// masked before it is spelled as a key, so the line never carries it,
    /// and a second name masked into the same key is set apart from the
    /// first by a suffix: the key is one the log reader reads back as it is,
    /// so a free one is found and the line is written.
    #[test]
    fn a_credential_shaped_rewritten_key_is_still_set_apart() {
        let (sender, receiver) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let out = render(
                EventFormatter::new(LogFormat::Compact, false, false),
                || {
                    tracing::info!(
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl/a" = 1u64,
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl?a" = 2u64,
                        "Hi"
                    );
                },
            );
            sender.send(out).ok();
        });
        let out = receiver
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("the line is written");
        let key = "_REDACTED_JWT__a";
        assert!(out.contains(&format!(" {key}=1 {key}_=2")), "{out}");
        assert!(!out.contains("eyJ"), "{out}");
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

    /// A DEBUG line's target is cleaned like the rest of its text, in every
    /// layout that writes it as text: a style in it never reaches the
    /// terminal or the file.
    #[test]
    fn debug_lines_clean_their_target() {
        for formatter in [pretty(200), compact()] {
            let out = render(formatter, || {
                tracing::debug!(target: "styled\x1b[31m::target", "Inside");
            });
            assert!(!out.contains('\x1b'), "{out:?}");
            assert!(out.contains("target=styled::target"), "{out}");
        }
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
