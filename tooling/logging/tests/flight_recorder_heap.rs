//! The flight recorder's ring stays within its byte budget on the heap itself:
//! a counting allocator measures what the retained events and the ring's
//! buffer hold, independently of what the recorder charges them. One test per
//! binary, so no other test allocates while it measures.

use std::{
    alloc::{GlobalAlloc, Layout, System},
    fs,
    sync::atomic::{AtomicIsize, Ordering},
};

use ethlambda_logging::{FlightEvent, FlightRecorder};
use serde_json::{Value, json};

/// Bytes allocated and not yet freed, as asked for.
static LIVE: AtomicIsize = AtomicIsize::new(0);

struct Counting;

// SAFETY: every call is forwarded to the system allocator unchanged; the
// counter only records the sizes asked for.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            LIVE.fetch_add(layout.size() as isize, Ordering::SeqCst);
        }
        pointer
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
        LIVE.fetch_sub(layout.size() as isize, Ordering::SeqCst);
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let moved = unsafe { System.realloc(pointer, layout, new_size) };
        if !moved.is_null() {
            LIVE.fetch_add(new_size as isize - layout.size() as isize, Ordering::SeqCst);
        }
        moved
    }
}

#[global_allocator]
static ALLOCATOR: Counting = Counting;

/// An event whose size varies with `seq`: texts of every length, numbers,
/// a quarantine-shaped object (a map) and an array.
fn event(seq: u64) -> FlightEvent {
    let text = |len: u64| "x".repeat((len % 3_000) as usize);
    let mut fields: Vec<(Box<str>, Value)> = vec![
        ("slot".into(), Value::from(seq)),
        ("peer".into(), Value::String(text(seq * 37))),
    ];
    if seq.is_multiple_of(3) {
        fields.push((
            "peer_client".into(),
            json!({"untrusted": true, "sha256": "ab".repeat(32), "len": seq, "preview": text(seq % 200)}),
        ));
    }
    if seq.is_multiple_of(5) {
        fields.push((
            "roots".into(),
            Value::Array((0..seq % 40).map(|i| Value::String(text(i * 7))).collect()),
        ));
    }
    FlightEvent {
        seq,
        timestamp: "2026-12-12T15:30:45.123Z".to_string(),
        level: "INFO".to_string(),
        component: "beacon".to_string(),
        target: "ethlambda_blockchain".to_string(),
        src: Some("crates/blockchain/src/lib.rs:1".to_string()),
        event_id: "beacon.block_imported".to_string(),
        code: seq.is_multiple_of(7).then(|| "W-FORK-001".to_string()),
        corr_id: Some(format!("slot:{seq}")),
        message: text(seq * 13),
        fields: fields.into_boxed_slice(),
        tainted_fields: if seq.is_multiple_of(3) {
            vec!["peer_client".to_string()]
        } else {
            Vec::new()
        },
    }
}

#[test]
fn the_ring_holds_no_more_heap_than_its_budget() {
    let root = fs::canonicalize(std::env::temp_dir()).unwrap();
    let dir = tempfile::tempdir_in(root).unwrap();
    // 0 MiB is the smallest ring, 64 KiB.
    let recorder = FlightRecorder::start(0, dir.path()).unwrap();
    let budget = recorder.capacity_bytes() as isize;
    // Let the writer thread settle (its start-up pruning finds nothing).
    std::thread::sleep(std::time::Duration::from_millis(100));

    let before = LIVE.load(Ordering::SeqCst);
    let mut peak = 0isize;
    for seq in 0..20_000 {
        recorder.push(event(seq));
        // Only the ring holds anything the loop made: each event moved in.
        peak = peak.max(LIVE.load(Ordering::SeqCst) - before);
    }
    let held = LIVE.load(Ordering::SeqCst) - before;
    assert!(held <= budget, "{held} bytes held, budget {budget}");
    assert!(peak <= budget, "{peak} bytes at peak, budget {budget}");

    // What a dump writes of the ring fits the budget too.
    let snapshot = recorder.snapshot();
    assert!(!snapshot.events.is_empty());
    let serialized: usize = snapshot
        .events
        .iter()
        .map(|event| serde_json::to_vec(&**event).unwrap().len())
        .sum();
    assert!(
        serialized as isize <= budget,
        "{serialized} bytes serialized"
    );
    drop(snapshot);

    // An event larger than the budget is counted, and holds nothing.
    let before = LIVE.load(Ordering::SeqCst);
    let mut huge = event(1);
    huge.message = "y".repeat(budget as usize * 2);
    recorder.push(huge);
    assert!(LIVE.load(Ordering::SeqCst) - before <= 0);
    recorder.shutdown(std::time::Duration::from_secs(1));
}
