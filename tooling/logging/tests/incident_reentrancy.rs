//! A subscriber that reports an incident while the tracker is logging one:
//! the tracker must neither wait on itself nor lose a line. Its own test
//! binary, so no other test's subscriber shares `tracing`'s process-wide
//! callsite state with it.

use std::{
    fmt,
    sync::{Arc, Mutex, mpsc},
    time::Duration,
};

use ethlambda_logging::IncidentTracker;
use tracing::field::{Field, Visit};
use tracing_subscriber::{
    Layer,
    layer::{Context, SubscriberExt},
};

/// Records every line's message, and on the first incident's `opened` line
/// reports another incident to the same tracker from inside the logging call.
struct Reentrant {
    tracker: Arc<IncidentTracker>,
    lines: Arc<Mutex<Vec<String>>>,
}

struct Message(String);

impl Visit for Message {
    fn record_debug(&mut self, field: &Field, value: &dyn fmt::Debug) {
        if field.name() == "message" {
            self.0 = format!("{value:?}");
        }
    }
}

impl<S: tracing::Subscriber> Layer<S> for Reentrant {
    fn on_event(&self, event: &tracing::Event<'_>, _ctx: Context<'_, S>) {
        let mut message = Message(String::new());
        event.record(&mut message);
        let first = message.0.starts_with("incident #1 opened");
        self.lines.lock().unwrap().push(message.0);
        if first {
            self.tracker.open_or_update(
                "W-EL-001",
                "nested",
                "down",
                "reported from inside a subscriber",
                "",
            );
        }
    }
}

#[test]
fn an_incident_reported_while_one_is_logged_never_deadlocks() {
    let tracker = Arc::new(IncidentTracker::new(Duration::from_secs(300)));
    let lines = Arc::new(Mutex::new(Vec::new()));
    let subscriber = tracing_subscriber::registry().with(Reentrant {
        tracker: Arc::clone(&tracker),
        lines: Arc::clone(&lines),
    });
    let (done, finished) = mpsc::channel();
    let worker = Arc::clone(&tracker);
    std::thread::spawn(move || {
        tracing::subscriber::with_default(subscriber, || {
            worker.open_or_update("W-P2P-001", "peers", "none", "no connected peers", "");
            // The writer's flag was cleared: a later report is written at once.
            worker.open_or_update("W-DISK-001", "datadir", "low", "disk filling up", "");
        });
        let _ = done.send(());
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("the nested report returned: no deadlock");
    let lines = lines.lock().unwrap();
    assert_eq!(tracker.active_count(), 3, "{lines:?}");
    assert_eq!(lines.len(), 3, "{lines:?}");
    for (line, id) in lines.iter().zip(1..) {
        assert!(
            line.starts_with(&format!("incident #{id} opened")),
            "{lines:?}"
        );
    }
}
