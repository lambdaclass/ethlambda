//! Incident lines follow their transitions even when two threads race.
//!
//! This test has its own binary on purpose: it blocks a thread inside an event,
//! and `tracing` caches each callsite's interest process-wide. Another test
//! hitting the same incident callsites in parallel, on a thread without a
//! subscriber, could cache them as disabled and hide this test's events.

use std::{
    sync::{Arc, Mutex, mpsc},
    thread,
    time::{Duration, Instant},
};

use ethlambda_logging::{IncidentAction, IncidentTracker};
use tracing::{
    Dispatch, Event, Subscriber, dispatcher,
    field::{Field, Visit},
};
use tracing_subscriber::{
    Layer, Registry,
    layer::{Context, SubscriberExt},
};

/// Records the `state` of every incident line, and holds the writer of the
/// `opened` line until the test releases it.
struct BlockingRecorder {
    states: Arc<Mutex<Vec<String>>>,
    opened_entered: mpsc::SyncSender<()>,
    release_opened: Mutex<mpsc::Receiver<()>>,
}

struct StateVisitor(Option<String>);

impl Visit for StateVisitor {
    fn record_str(&mut self, field: &Field, value: &str) {
        if field.name() == "state" {
            self.0 = Some(value.to_string());
        }
    }

    fn record_debug(&mut self, _field: &Field, _value: &dyn std::fmt::Debug) {}
}

impl<S: Subscriber> Layer<S> for BlockingRecorder {
    fn on_event(&self, event: &Event<'_>, _ctx: Context<'_, S>) {
        let mut visitor = StateVisitor(None);
        event.record(&mut visitor);
        let Some(state) = visitor.0 else {
            return;
        };
        if state == "opened" {
            self.opened_entered.send(()).unwrap();
            self.release_opened
                .lock()
                .unwrap()
                .recv_timeout(Duration::from_secs(10))
                .expect("the test releases the opened line");
        }
        self.states.lock().unwrap().push(state);
    }
}

#[test]
fn lines_follow_transitions_without_holding_the_state_lock() {
    let tracker = IncidentTracker::new(Duration::from_secs(300));
    let states = Arc::new(Mutex::new(Vec::new()));
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::channel();
    let dispatch = Dispatch::new(Registry::default().with(BlockingRecorder {
        states: Arc::clone(&states),
        opened_entered: entered_tx,
        release_opened: Mutex::new(release_rx),
    }));

    thread::scope(|scope| {
        let opener = scope.spawn(|| {
            dispatcher::with_default(&dispatch, || {
                tracker.open_or_update("W-P2P-001", "peers", "zero", "no peers", "")
            })
        });
        entered_rx
            .recv_timeout(Duration::from_secs(10))
            .expect("the opened line is being written");

        // While the opened line is being written, another thread resolves the
        // incident. The state lock is free, so the transition happens at once;
        // its line waits for the opened one.
        let resolver = scope.spawn(|| {
            dispatcher::with_default(&dispatch, || {
                tracker.resolve("W-P2P-001", "peers", "peers back")
            })
        });
        let (checked_tx, checked_rx) = mpsc::channel();
        let tracker = &tracker;
        scope.spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(10);
            while tracker.is_active("W-P2P-001", "peers") && Instant::now() < deadline {
                thread::sleep(Duration::from_millis(1));
            }
            checked_tx
                .send(!tracker.is_active("W-P2P-001", "peers"))
                .unwrap();
        });
        let resolved = checked_rx
            .recv_timeout(Duration::from_secs(15))
            .expect("the state lock is not held while a line is written");
        assert!(resolved, "the resolution did not go through");
        assert!(
            states.lock().unwrap().is_empty(),
            "the resolution was logged before the opening"
        );

        release_tx.send(()).unwrap();
        assert_eq!(opener.join().unwrap(), IncidentAction::Opened(1));
        assert_eq!(
            resolver.join().unwrap().map(|(id, _)| id),
            Some(1),
            "the resolver saw the open incident"
        );
    });
    assert_eq!(*states.lock().unwrap(), ["opened", "resolved"]);
}
