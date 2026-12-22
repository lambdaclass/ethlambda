//! A pretty console whose writer logs while it writes: the date rows' lock,
//! held across that write, must not be taken again by the same thread. Its own
//! test binary, since it installs the process-wide subscriber: under a scoped
//! one `tracing` drops an event logged from inside another's writing, and
//! nothing would reach the console twice.

use std::{
    io,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::Duration,
};

use ethlambda_logging::{ConsoleSink, LogConfig, LogFormat, LoggingBuilder};
use tracing_subscriber::fmt::writer::BoxMakeWriter;

/// Logs one event while it writes the line `outer write`, and one while it
/// flushes the line `outer flush`.
#[derive(Clone, Default)]
struct LoggingConsole {
    written: Arc<Mutex<String>>,
    logged_in_write: Arc<AtomicBool>,
    flush_is_due: Arc<AtomicBool>,
}

impl io::Write for LoggingConsole {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let text = std::str::from_utf8(bytes).expect("UTF-8 output");
        // Let go before logging: the nested line comes back through here.
        self.written.lock().unwrap().push_str(text);
        if text.contains("outer write") && !self.logged_in_write.swap(true, Ordering::Relaxed) {
            tracing::info!("nested in write");
        }
        if text.contains("outer flush") {
            self.flush_is_due.store(true, Ordering::Relaxed);
        }
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        if self.flush_is_due.swap(false, Ordering::Relaxed) {
            tracing::info!("nested in flush");
        }
        Ok(())
    }
}

#[test]
fn an_event_logged_by_the_consoles_writer_never_deadlocks() {
    let console = LoggingConsole::default();
    let writer = console.clone();
    let config = LogConfig {
        format: LogFormat::Pretty,
        ..LogConfig::default()
    };
    let logging = LoggingBuilder::new(&config)
        .console(ConsoleSink {
            writer: BoxMakeWriter::new(move || writer.clone()),
            is_terminal: false,
        })
        .env_lookup(|_| None)
        .width(120)
        .build();
    let _guards = ethlambda_logging::install(logging).expect("first subscriber");

    // On a thread of its own, so a deadlock fails the test instead of hanging
    // it: the stuck thread is left behind.
    let (done, finished) = mpsc::channel();
    thread::spawn(move || {
        tracing::info!("outer write");
        tracing::info!("outer flush");
        tracing::info!("after");
        let _ = done.send(());
    });
    finished
        .recv_timeout(Duration::from_secs(10))
        .expect("the nested events returned: no deadlock");

    let written = console.written.lock().unwrap();
    let (date, lines) = written.split_once('\n').expect("a date row");
    assert!(
        date.starts_with("── ") && date.ends_with(" UTC ──"),
        "{written}"
    );
    let messages: Vec<&str> = lines
        .lines()
        // Midnight during the test brings a second row.
        .filter(|line| !line.starts_with("── "))
        .map(|line| line.rsplit("│ ").next().unwrap())
        .collect();
    assert_eq!(
        messages,
        [
            "outer write",
            "nested in write",
            "outer flush",
            "nested in flush",
            "after"
        ],
        "{written}"
    );
}
