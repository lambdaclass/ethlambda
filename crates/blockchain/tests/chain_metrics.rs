//! The slot gauges a node starts serving with.
//!
//! In a test binary of its own, with one test: the gauges are global to the
//! process, and the crate's unit tests drive ticks that write them.

use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use ethlambda_blockchain::{metrics, seed_chain_metrics};
use ethlambda_storage::{Store, backend::InMemoryBackend};
use ethlambda_types::{
    beacon::config::Config, checkpoint::Checkpoint, primitives::H256, state::State,
};

fn gauge(name: &str) -> f64 {
    let families = ethlambda_metrics::gather();
    let family = families
        .iter()
        .find(|family| family.name() == name)
        .unwrap_or_else(|| panic!("{name} is registered"));
    family.get_metric()[0].get_gauge().value()
}

/// A store read back from disk answers for the slot gauges at once, on either
/// chain, instead of leaving them at 0 until the chain actor's first tick.
#[test]
fn a_resumed_store_seeds_the_slot_gauges() {
    metrics::init();
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();

    // Lean: an anchor at slot 40, on a chain 100 four-second slots old.
    let mut anchor = State::from_genesis(now.as_secs() - 400, Vec::new());
    anchor.slot = 40;
    anchor.latest_block_header.slot = 40;
    let backend = Arc::new(InMemoryBackend::new());
    Store::from_anchor_state(backend.clone(), anchor, 4_000);
    let resumed = Store::from_db_state(backend).unwrap().unwrap();
    seed_chain_metrics(&resumed);
    assert_eq!(gauge("lean_head_slot"), 40.0);
    assert_eq!(gauge("lean_safe_target_slot"), 40.0);
    assert_eq!(gauge("lean_latest_justified_slot"), 40.0);
    assert_eq!(gauge("lean_latest_finalized_slot"), 40.0);
    assert!((100.0..110.0).contains(&gauge("lean_current_slot")));

    // Beacon: a checkpoint at slot 64, on a chain 200 twelve-second slots old.
    // No block is stored, so there is no head to report.
    let store = Store::init_beacon(
        Arc::new(InMemoryBackend::new()),
        now.as_secs() - 2_400,
        Config::mainnet(),
        H256::ZERO,
        Checkpoint {
            root: H256::ZERO,
            slot: 64,
        },
        64,
    );
    seed_chain_metrics(&store);
    assert_eq!(gauge("lean_latest_justified_slot"), 64.0);
    assert_eq!(gauge("lean_latest_finalized_slot"), 64.0);
    assert!((200.0..205.0).contains(&gauge("lean_current_slot")));
}
