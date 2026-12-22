//! What links log events to each other: a global event sequence number and
//! correlation ids.
//!
//! Every event the logging stack writes gets one `seq`, taken from a single
//! process-wide counter, so events can be ordered across threads and joined
//! across sinks: a JSON console line, a JSON file line and the flight
//! recorder's copy of the same event carry the same `seq`.
//!
//! Each event being written has a frame on its thread. Every sink's filter
//! that lets the event through adds its sink ([`SINK_CONSOLE`], [`SINK_FILE`],
//! [`SINK_RECORDER`]) to the frame's admitted sinks ([`sink_will_write`]);
//! every sink holds a [`SinkWrite`] while it writes the event
//! ([`begin_sink_write`]), and dropping it (also when the sink panics) takes
//! that sink out. The first sink to ask takes the event's `seq`, the others
//! reuse it, and the frame closes when the last admitted sink is done. An
//! event logged while another is being written (from a writer, a formatter or
//! another layer) gets a frame of its own on top, so it gets its own `seq` and
//! leaves the outer event's alone.
//!
//! A sink is only ever handed an event its filter admitted, with one
//! exception this module closes: `tracing-subscriber` keeps which filters
//! admitted the event being dispatched in one per-thread state, and an event
//! dispatched from inside a sink overwrites it. The sinks after that one are
//! then called whether their filter admitted the outer event or not. Such a
//! sink is not in the frame's admitted sinks (or finds no frame at all, once
//! the admitted ones closed it), so [`begin_sink_write`] refuses it: it writes
//! nothing and leaves the frame as it was.
//!
//! A correlation id (`corr_id`) names the thing several events are about, so a
//! reader can follow it across actors: a block from gossip through the state
//! transition, the Engine API and fork choice ([`block_corr_id`]), everything
//! about one slot ([`slot_corr_id`]), one validator's duty at a slot
//! ([`val_corr_id`]), or one range-sync session ([`sync_corr_id`]).

use std::{
    cell::RefCell,
    sync::atomic::{AtomicU64, Ordering},
};

use tracing::Event;

/// Field holding a correlation id, such as `blk:1a2b3c4d5e6f`. JSON writes it
/// as the top-level `corr_id`, logfmt and compact as `corr_id=` at every
/// level; pretty shows it only at DEBUG and TRACE.
pub const CORR_ID_FIELD: &str = "corr_id";

/// Field of an incident's `opened` line listing the incidents that were
/// already open when it opened, as `INC-<id>:<code>` joined by commas.
pub const UPSTREAM_INCIDENTS_FIELD: &str = "upstream_incidents";

/// Prefix of a block's correlation id.
const BLOCK_CORR_ID_PREFIX: &str = "blk:";

/// Hex characters of the block hash a block's correlation id keeps.
const BLOCK_CORR_ID_HEX_CHARS: usize = 12;

static NEXT_EVENT_SEQ: AtomicU64 = AtomicU64::new(1);

/// The next number of the global event sequence: 1 for the first event, then
/// one more for each. Unique within the process; consecutive numbers say
/// nothing about which thread logged them.
pub fn next_event_seq() -> u64 {
    NEXT_EVENT_SEQ.fetch_add(1, Ordering::Relaxed)
}

/// The correlation id of a block: `blk:` and the first 12 hex digits of its
/// root, lowercase, without `0x`. The same block gets the same id whether the
/// root is written with or without `0x`, in upper or lower case. Characters
/// that are not hex digits are skipped, so the id is always `blk:` followed by
/// at most 12 of `[0-9a-f]`.
pub fn block_corr_id(root_hex: &str) -> String {
    let trimmed = root_hex.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut id = String::with_capacity(BLOCK_CORR_ID_PREFIX.len() + BLOCK_CORR_ID_HEX_CHARS);
    id.push_str(BLOCK_CORR_ID_PREFIX);
    id.extend(
        digits
            .chars()
            .filter(char::is_ascii_hexdigit)
            .take(BLOCK_CORR_ID_HEX_CHARS)
            .map(|c| c.to_ascii_lowercase()),
    );
    id
}

/// The correlation id of everything about one slot: `slot:<N>`.
pub fn slot_corr_id(slot: u64) -> String {
    format!("slot:{slot}")
}

/// The correlation id of one validator's duty at a slot: `val:<slot>:<index>`.
pub fn val_corr_id(slot: u64, validator_index: u64) -> String {
    format!("val:{slot}:{validator_index}")
}

/// The correlation id of one range-sync session: `sync:<session>`.
pub fn sync_corr_id(session: u64) -> String {
    format!("sync:{session}")
}

/// The console sink of the logging stack.
pub const SINK_CONSOLE: u8 = 1 << 0;
/// The file sink of the logging stack.
pub const SINK_FILE: u8 = 1 << 1;
/// A third sink of the logging stack (the flight recorder's bit, reserved).
pub const SINK_RECORDER: u8 = 1 << 2;

/// One event being written on this thread.
struct DispatchFrame {
    /// The event's address: unique among the events being written at once,
    /// since they are all alive.
    event: usize,
    /// Its `seq`, once a sink took one; 0 before.
    seq: u64,
    /// Sinks whose filter let it through.
    admitted_sinks: u8,
    /// Admitted sinks that have not finished writing it.
    remaining_sinks: u8,
    /// Set once a sink started writing: no more sinks count in after that,
    /// so a frame left behind by a panic is never taken for a new event's.
    writing: bool,
}

/// Frames a thread keeps at most; a legitimate stack is as deep as events
/// nest. Past it no frame that a sink is writing is ever dropped, since the
/// outer events are still being written: an event with no room gets no frame,
/// and every sink refuses it alike (see [`begin_sink_write`]), so no sink
/// writes an event another sink left out and no event gets a `seq` per sink.
/// Frames at the top of a full stack that no sink is writing (events admitted
/// but never written) are reclaimed first ([`sink_will_write`]), so leftovers
/// never silence the thread.
const MAX_DISPATCH_FRAMES: usize = 64;

thread_local! {
    /// The events being written on this thread, outermost first: more than
    /// one only while an event is logged from inside another's writing.
    static DISPATCH_FRAMES: RefCell<Vec<DispatchFrame>> = const { RefCell::new(Vec::new()) };
}

fn event_address(event: &Event<'_>) -> usize {
    event as *const Event<'_> as *const () as usize
}

/// Runs `f` on this thread's frames, unless they are unavailable (being
/// torn down, or borrowed by a caller up the stack).
fn with_frames<R>(f: impl FnOnce(&mut Vec<DispatchFrame>) -> R) -> Option<R> {
    DISPATCH_FRAMES
        .try_with(|frames| {
            frames
                .try_borrow_mut()
                .ok()
                .map(|mut frames| f(&mut frames))
        })
        .ok()
        .flatten()
}

/// Adds `sink` (one of the `SINK_*` bits) to the sinks that will write
/// `event`. Each sink's filter calls it from `event_enabled`, and only when it
/// lets the event through; `tracing` runs every filter's `event_enabled`
/// before any sink writes, so they all count into the same frame, opened by
/// the first.
pub(crate) fn sink_will_write(event: &Event<'_>, sink: u8) {
    let address = event_address(event);
    with_frames(|frames| {
        if frames.len() >= MAX_DISPATCH_FRAMES {
            reclaim_unwritten_frames(frames, address, sink);
        }
        let full = frames.len() >= MAX_DISPATCH_FRAMES;
        match frames.last_mut() {
            // A sink already in the frame means the frame is an earlier event's
            // that was admitted but never written: a sink counts in once per event.
            Some(top) if top.event == address && !top.writing && top.admitted_sinks & sink == 0 => {
                top.admitted_sinks |= sink;
                top.remaining_sinks |= sink;
            }
            // No room: the frames below stay as they are, and this event goes
            // without one.
            _ if full => {}
            _ => {
                frames.push(DispatchFrame {
                    event: address,
                    seq: 0,
                    admitted_sinks: sink,
                    remaining_sinks: sink,
                    writing: false,
                });
            }
        }
    });
}

/// Drops the frames at the top of a full stack that no sink started writing,
/// other than the frame this event's earlier filters opened: an event whose
/// filters admitted it but whose sinks never ran leaves one, and nothing
/// else would ever close it. A frame a sink is writing, and every frame below
/// it, stays.
fn reclaim_unwritten_frames(frames: &mut Vec<DispatchFrame>, address: usize, sink: u8) {
    while let Some(top) = frames.last() {
        let this_dispatch = top.event == address && top.admitted_sinks & sink == 0;
        if top.writing || this_dispatch {
            break;
        }
        frames.pop();
    }
}

/// The innermost frame of the event at `address`.
fn frame_of(frames: &mut [DispatchFrame], address: usize) -> Option<&mut DispatchFrame> {
    frames.iter_mut().rev().find(|frame| frame.event == address)
}

/// A sink writing an event. Dropping it, also while unwinding from a panic
/// in the sink, takes the sink out of the event's frame and closes the frame
/// after the last admitted one.
pub(crate) struct SinkWrite {
    /// The event's address; 0 for a write that belongs to no frame.
    event: usize,
    /// The sink's bit; 0 for a write that belongs to no frame.
    sink: u8,
}

/// Marks the start of `sink`'s writing of `event`, or refuses it. Hold the
/// result until the sink is done; on `None`, write nothing.
///
/// - `sink` 0 (a formatter used outside the logging stack): always allowed,
///   and the write belongs to no frame.
/// - `sink` among the admitted sinks of the event's frame, and not done yet:
///   allowed, and the write counts the sink out of the frame when dropped.
/// - Otherwise the sink's filter refused the event and `tracing-subscriber`
///   calls the sink anyway (see the module docs), or the sink already wrote
///   it: refused, and the frame is left as it was.
///
/// An event that got no frame because the stack was full
/// ([`MAX_DISPATCH_FRAMES`] events nested in each other's writing) is refused
/// by every sink alike: no sink writes it, so no two sinks disagree about it
/// and no outer frame is touched. Only when this thread's frames cannot be
/// reached at all (the thread is being torn down) is a write allowed without
/// one.
pub(crate) fn begin_sink_write(event: &Event<'_>, sink: u8) -> Option<SinkWrite> {
    if sink == 0 {
        return Some(SinkWrite::detached());
    }
    let address = event_address(event);
    with_frames(|frames| {
        let frame = frame_of(frames, address)?;
        if frame.remaining_sinks & sink == 0 {
            return None;
        }
        frame.writing = true;
        Some(SinkWrite {
            event: address,
            sink,
        })
    })
    .unwrap_or_else(|| Some(SinkWrite::detached()))
}

impl SinkWrite {
    /// A write that belongs to no frame: dropping it changes nothing, and
    /// [`Self::seq`] takes a new number at every call.
    pub(crate) fn detached() -> Self {
        SinkWrite { event: 0, sink: 0 }
    }

    /// The `seq` of the event being written: the one its frame already took,
    /// or a new one the frame keeps for the event's other sinks. A write
    /// without a frame gets a new number at every call, so numbers never
    /// repeat.
    pub(crate) fn seq(&self) -> u64 {
        if self.sink == 0 {
            return next_event_seq();
        }
        with_frames(|frames| {
            let frame = frame_of(frames, self.event)?;
            if frame.seq == 0 {
                frame.seq = next_event_seq();
            }
            Some(frame.seq)
        })
        .flatten()
        .unwrap_or_else(next_event_seq)
    }
}

impl Drop for SinkWrite {
    fn drop(&mut self) {
        if self.sink == 0 {
            return;
        }
        with_frames(|frames| {
            let Some(index) = frames.iter().rposition(|frame| frame.event == self.event) else {
                return;
            };
            let frame = &mut frames[index];
            frame.remaining_sinks &= !self.sink;
            if frame.remaining_sinks == 0 {
                // Frames above it were left by nested events whose sinks
                // panicked; they are done too.
                frames.truncate(index);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_sequence_only_goes_up() {
        let first = next_event_seq();
        let second = next_event_seq();
        assert!(first >= 1);
        assert!(second > first);
    }

    #[test]
    fn slot_validator_and_sync_corr_ids_have_fixed_shapes() {
        assert_eq!(slot_corr_id(0), "slot:0");
        assert_eq!(slot_corr_id(13_456_789), "slot:13456789");
        assert_eq!(val_corr_id(13_456_789, 42), "val:13456789:42");
        assert_eq!(sync_corr_id(7), "sync:7");
    }

    #[test]
    fn a_block_corr_id_keeps_twelve_lowercase_hex_digits() {
        let hash = "0x19AE1d2c3b4a5f6e7d8c9b0a1f2e3d4c5b6a79881726354453627180901a1008";
        assert_eq!(block_corr_id(hash), "blk:19ae1d2c3b4a");
        // Same block, written without `0x` or in another case.
        assert_eq!(block_corr_id(&hash[2..]), "blk:19ae1d2c3b4a");
        assert_eq!(block_corr_id(&hash.to_lowercase()), "blk:19ae1d2c3b4a");
        assert_eq!(block_corr_id("0X19AE1D2C3B4A5F"), "blk:19ae1d2c3b4a");
        assert_eq!(block_corr_id(&format!("  {hash}\n")), "blk:19ae1d2c3b4a");
    }

    use std::sync::{Arc, Mutex};

    use tracing::{
        Metadata, Subscriber,
        span::{Attributes, Id, Record},
    };

    type Seen = Arc<Mutex<Vec<(String, &'static str, u64)>>>;

    struct Message(String);

    impl tracing::field::Visit for Message {
        fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
            if field.name() == "message" {
                self.0 = format!("{value:?}");
            }
        }
    }

    /// An event like `like` (same callsite) with another message, dispatched
    /// to `subscriber` while `like` is being written: what a `tracing` macro
    /// does under the global dispatcher. A scoped one (`with_default`, which
    /// these tests use) drops events logged from inside another's dispatch.
    fn dispatch_nested(subscriber: &impl Subscriber, like: &Event<'_>, message: &str) {
        let metadata = like.metadata();
        let fields = metadata.fields();
        let field = fields.field("message").expect("a message field");
        let text = tracing::field::display(message);
        let values = [(&field, Some(&text as &dyn tracing::Value))];
        let values = fields.value_set(&values);
        let nested = Event::new(metadata, &values);
        if subscriber.event_enabled(&nested) {
            subscriber.event(&nested);
        }
    }

    const SINKS: [(&str, u8); 3] = [
        ("console", SINK_CONSOLE),
        ("file", SINK_FILE),
        ("recorder", SINK_RECORDER),
    ];

    fn message_of(event: &Event<'_>) -> String {
        let mut message = Message(String::new());
        event.record(&mut message);
        message.0
    }

    /// Three sinks, as the logging stack has: each counts in as its filter
    /// would, then writes holding a [`SinkWrite`] and records the `seq` it
    /// got. The filter of the sink named in `refused:<sink>` refuses that
    /// event, but every sink is still called, as `tracing-subscriber` does
    /// after a nested dispatch. Logs `inner` from inside the first sink's
    /// writing of `outer`, and panics in the second sink of `boom`.
    struct Sinks {
        seen: Seen,
    }

    impl Subscriber for Sinks {
        fn enabled(&self, _: &Metadata<'_>) -> bool {
            true
        }
        fn new_span(&self, _: &Attributes<'_>) -> Id {
            Id::from_u64(1)
        }
        fn record(&self, _: &Id, _: &Record<'_>) {}
        fn record_follows_from(&self, _: &Id, _: &Id) {}
        fn event_enabled(&self, event: &Event<'_>) -> bool {
            let message = message_of(event);
            for (name, bit) in SINKS {
                if message.strip_prefix("refused:") != Some(name) {
                    sink_will_write(event, bit);
                }
            }
            true
        }
        fn event(&self, event: &Event<'_>) {
            let message = Message(message_of(event));
            // Admitted by every filter, written by no sink: leaves its frame.
            if message.0.starts_with("unwritten") {
                return;
            }
            for (sink, bit) in SINKS {
                let Some(writing) = begin_sink_write(event, bit) else {
                    continue;
                };
                let seq = writing.seq();
                self.seen
                    .lock()
                    .unwrap()
                    .push((message.0.clone(), sink, seq));
                if message.0 == "outer" && sink == "console" {
                    dispatch_nested(self, event, "inner");
                }
                // `deep:<n>` logs `deep:<n + 1>` from inside its first sink's
                // writing, down to `deep:<DEEPEST>`.
                if sink == "console"
                    && let Some(depth) = message
                        .0
                        .strip_prefix("deep:")
                        .and_then(|depth| depth.parse::<usize>().ok())
                    && depth < DEEPEST
                {
                    dispatch_nested(self, event, &format!("deep:{}", depth + 1));
                }
                if message.0 == "boom" && sink == "file" {
                    panic!("a sink failed");
                }
            }
        }
        fn enter(&self, _: &Id) {}
        fn exit(&self, _: &Id) {}
    }

    /// How deep the `deep:<n>` events nest: past the frame cap.
    const DEEPEST: usize = MAX_DISPATCH_FRAMES + 6;

    #[test]
    fn nesting_past_the_frame_cap_never_drops_an_outer_frame() {
        let seen = Seen::default();
        let sinks = Sinks {
            seen: Arc::clone(&seen),
        };
        tracing::subscriber::with_default(sinks, || {
            tracing::info!("deep:0");
            tracing::info!("after");
        });
        for depth in 0..=DEEPEST {
            let seqs = seqs(&seen, &format!("deep:{depth}"));
            if depth < MAX_DISPATCH_FRAMES {
                // A frame each: every sink wrote it, under one `seq`.
                assert_eq!(seqs.len(), 3, "deep:{depth}: {seen:?}");
                assert!(
                    seqs.iter().all(|&seq| seq == seqs[0]),
                    "deep:{depth}: {seqs:?}"
                );
            } else {
                // No room: every sink refused it alike, so no sink wrote an
                // event another left out, under a number of its own.
                assert!(seqs.is_empty(), "deep:{depth}: {seqs:?}");
            }
        }
        // Every outer event kept its frame: all three sinks, one `seq`, the
        // last two written after everything nested in the first returned.
        for depth in 0..MAX_DISPATCH_FRAMES {
            let seqs = seqs(&seen, &format!("deep:{depth}"));
            assert!(seqs.iter().all(|&seq| seq == seqs[0]), "deep:{depth}");
        }
        // The outermost event's frame survived everything nested in it: its
        // last two sinks wrote it under its first sink's number.
        let outer = seqs(&seen, "deep:0");
        assert!(outer[0] < seqs(&seen, "deep:1")[0]);
        let after = seqs(&seen, "after");
        assert_eq!(after.len(), 3);
        assert!(after.iter().all(|&seq| seq == after[0]));
        // Every frame was closed.
        DISPATCH_FRAMES.with(|frames| assert!(frames.borrow().is_empty()));
    }

    #[test]
    fn frames_left_by_unwritten_events_never_silence_the_thread() {
        let seen = Seen::default();
        let sinks = Sinks {
            seen: Arc::clone(&seen),
        };
        tracing::subscriber::with_default(sinks, || {
            // A full stack of leftovers: admitted, never written.
            for _ in 0..MAX_DISPATCH_FRAMES {
                tracing::info!("unwritten");
            }
            tracing::info!("after");
            tracing::info!("deep:0");
        });
        let after = seqs(&seen, "after");
        assert_eq!(after.len(), 3, "{seen:?}");
        assert!(after.iter().all(|&seq| seq == after[0]));
        // The leftovers are gone, so nesting reaches the full depth again.
        let deepest = seqs(&seen, &format!("deep:{}", MAX_DISPATCH_FRAMES - 1));
        assert_eq!(deepest.len(), 3, "{seen:?}");
        DISPATCH_FRAMES.with(|frames| assert!(frames.borrow().is_empty()));
    }

    fn seqs(seen: &Seen, wanted: &str) -> Vec<u64> {
        seen.lock()
            .unwrap()
            .iter()
            .filter(|(message, _, _)| message == wanted)
            .map(|&(_, _, seq)| seq)
            .collect()
    }

    #[test]
    fn a_nested_event_keeps_the_outer_events_seq_intact() {
        let seen = Seen::default();
        let sinks = Sinks {
            seen: Arc::clone(&seen),
        };
        tracing::subscriber::with_default(sinks, || {
            tracing::info!("outer");
            tracing::info!("after");
        });

        let (outer, inner, after) = (
            seqs(&seen, "outer"),
            seqs(&seen, "inner"),
            seqs(&seen, "after"),
        );
        assert_eq!(outer.len(), 3, "{seen:?}");
        assert!(outer.iter().all(|&seq| seq == outer[0]), "{seen:?}");
        assert_eq!(inner.len(), 3, "{seen:?}");
        assert!(inner.iter().all(|&seq| seq == inner[0]), "{seen:?}");
        assert!(inner[0] > outer[0], "{seen:?}");
        assert_eq!(after.len(), 3, "{seen:?}");
        assert!(after.iter().all(|&seq| seq == after[0]), "{seen:?}");
        assert!(after[0] > inner[0], "{seen:?}");
        // Every frame was closed.
        DISPATCH_FRAMES.with(|frames| assert!(frames.borrow().is_empty()));
    }

    #[test]
    fn a_sink_that_panics_never_makes_a_later_event_reuse_its_seq() {
        let seen = Seen::default();
        let sinks = Sinks {
            seen: Arc::clone(&seen),
        };
        tracing::subscriber::with_default(sinks, || {
            for _ in 0..3 {
                let boom = std::panic::catch_unwind(|| tracing::info!("boom"));
                assert!(boom.is_err());
                tracing::info!("after");
            }
        });
        let booms = seqs(&seen, "boom");
        let afters = seqs(&seen, "after");
        // Each `boom` reached two sinks, which shared its seq.
        assert_eq!(booms.len(), 6, "{seen:?}");
        assert_eq!(afters.len(), 9, "{seen:?}");
        for round in 0..3 {
            let boom = &booms[2 * round..2 * round + 2];
            let after = &afters[3 * round..3 * round + 3];
            assert_eq!(boom[0], boom[1], "{seen:?}");
            assert!(after.iter().all(|&seq| seq == after[0]), "{seen:?}");
            assert!(after[0] > boom[0], "{seen:?}");
        }
        // A panic leaves at most the frames of the events it cut short.
        DISPATCH_FRAMES.with(|frames| assert!(frames.borrow().len() <= 3));
    }

    #[test]
    fn a_sink_its_filter_refused_writes_nothing_and_leaves_the_frame_alone() {
        let seen = Seen::default();
        let sinks = Sinks {
            seen: Arc::clone(&seen),
        };
        tracing::subscriber::with_default(sinks, || {
            // Refused before the last admitted sink: the frame is still open.
            tracing::info!("refused:file");
            // Refused after the last admitted sink closed the frame.
            tracing::info!("refused:recorder");
            tracing::info!("after");
        });
        let sinks_of = |wanted: &str| -> Vec<(&'static str, u64)> {
            seen.lock()
                .unwrap()
                .iter()
                .filter(|(message, _, _)| message == wanted)
                .map(|&(_, sink, seq)| (sink, seq))
                .collect()
        };
        let file_refused = sinks_of("refused:file");
        let recorder_refused = sinks_of("refused:recorder");
        let after = sinks_of("after");
        assert_eq!(
            file_refused
                .iter()
                .map(|&(sink, _)| sink)
                .collect::<Vec<_>>(),
            ["console", "recorder"],
            "{seen:?}"
        );
        // The refused sink never took the frame down: the recorder after it
        // joined the console's number.
        assert_eq!(file_refused[0].1, file_refused[1].1, "{seen:?}");
        assert_eq!(
            recorder_refused
                .iter()
                .map(|&(sink, _)| sink)
                .collect::<Vec<_>>(),
            ["console", "file"],
            "{seen:?}"
        );
        assert_eq!(recorder_refused[0].1, recorder_refused[1].1, "{seen:?}");
        assert!(recorder_refused[0].1 > file_refused[0].1, "{seen:?}");
        assert_eq!(after.len(), 3, "{seen:?}");
        assert!(after.iter().all(|&(_, seq)| seq == after[0].1), "{seen:?}");
        assert!(after[0].1 > recorder_refused[0].1, "{seen:?}");
        DISPATCH_FRAMES.with(|frames| assert!(frames.borrow().is_empty()));
    }

    #[test]
    fn a_write_outside_the_logging_stack_takes_a_new_seq_at_every_call() {
        struct Sink(Arc<Mutex<Vec<u64>>>);

        impl Subscriber for Sink {
            fn enabled(&self, _: &Metadata<'_>) -> bool {
                true
            }
            fn new_span(&self, _: &Attributes<'_>) -> Id {
                Id::from_u64(1)
            }
            fn record(&self, _: &Id, _: &Record<'_>) {}
            fn record_follows_from(&self, _: &Id, _: &Id) {}
            fn event(&self, event: &Event<'_>) {
                // A stack sink with no frame for the event: no filter of its
                // admitted it.
                assert!(begin_sink_write(event, SINK_FILE).is_none());
                let writing = begin_sink_write(event, 0).expect("always allowed");
                let mut seen = self.0.lock().unwrap();
                seen.push(writing.seq());
                seen.push(writing.seq());
            }
            fn enter(&self, _: &Id) {}
            fn exit(&self, _: &Id) {}
        }
        let seen = Arc::new(Mutex::new(Vec::new()));
        tracing::subscriber::with_default(Sink(Arc::clone(&seen)), || {
            tracing::info!("one");
            tracing::info!("two");
        });
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 4);
        assert!(seen.windows(2).all(|pair| pair[1] > pair[0]), "{seen:?}");
    }

    #[test]
    fn a_block_corr_id_never_holds_anything_but_hex_digits() {
        assert_eq!(block_corr_id("0xabc"), "blk:abc");
        assert_eq!(block_corr_id(""), "blk:");
        assert_eq!(block_corr_id("0x"), "blk:");
        assert_eq!(block_corr_id("0x12\u{1b}[31m34zz56"), "blk:12313456");
        assert_eq!(block_corr_id("not a hash"), "blk:aa");
    }
}
