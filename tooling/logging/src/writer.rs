//! Bounded, non-blocking, rolling log file sink.
//!
//! Lines go through a bounded queue to one writer thread, so logging never
//! blocks on disk. When the queue is full, or shutdown has begun, the line is
//! dropped and counted; the writer records how many lines were lost as soon as it
//! catches up. Admission and shutdown take the same lock, so every line is either
//! written or counted as dropped.
//!
//! Files are named `ethlambda_<label>_<start>.log`, where `<start>` is the process
//! start time in Unix seconds. When the active file would exceed the size limit,
//! or the UTC day changes, writing moves on to `ethlambda_<label>_<start>.<n>.log`.
//! Every file is created new, never reopened: when a name is taken (two nodes
//! with the same label started in the same second), the next free `<n>` is used.
//! Files are never renamed, so tailers such as Promtail read each one once. After
//! each new file, the oldest `ethlambda_*.log` files in the directory (from this run,
//! earlier runs or other nodes sharing the directory) are deleted so that at most
//! `max_files` remain. On Unix each run holds an advisory lock (`flock`) on its
//! active file; pruning never deletes this run's active file nor a file another
//! process holds locked, though both count towards `max_files`.
//!
//! The directory is opened once ([`LogDir`]: one component at a time, no
//! link followed) and every file is created, listed and deleted through that
//! handle, never by path, so a directory renamed or replaced after startup
//! never moves where the files go.
//!
//! With [`FileSinkConfig::synchronous`] (the Shadow runtime policy, which must
//! not start threads of its own) there is no queue and no writer thread: each
//! line is written and flushed on the thread that logged it, under a lock.

use std::{
    collections::VecDeque,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tracing::Level;
use tracing_subscriber::fmt::MakeWriter;

use crate::{
    config::LogFormat,
    formatters::render_notice,
    fs_at::{self, LogDir},
    widgets::UtcDateTime,
};

/// Lines buffered between the logging threads and the writer thread.
pub const DEFAULT_CHANNEL_CAPACITY: usize = 4096;
/// Longest wait for the writer to drain on shutdown.
pub const DEFAULT_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
/// Sequence numbers tried when creating a file before giving up.
const MAX_SEGMENT_ATTEMPTS: u32 = 10_000;

const NOTICE_TARGET: &str = "ethlambda_logging";

#[derive(Clone, Debug)]
pub struct FileSinkConfig {
    pub dir: PathBuf,
    /// Placed in file names; characters outside `[A-Za-z0-9._-]` become `-`.
    pub label: String,
    pub max_file_size_bytes: u64,
    /// At least one file is always kept.
    pub max_files: usize,
    /// Layout of the lines this sink receives, used for its own notices.
    pub format: LogFormat,
    pub channel_capacity: usize,
    /// Write on the logging thread instead of a writer thread of its own.
    pub synchronous: bool,
}

/// Counters shared by the producers and the writer thread.
#[derive(Debug, Default)]
pub struct FileSinkStats {
    /// Lines dropped because the queue was full or shutdown had begun.
    pub dropped_lines: AtomicU64,
    /// Failed writes, flushes, rotations or deletions.
    pub write_errors: AtomicU64,
    /// Prunes skipped because another user can replace entries in the
    /// directory ([`fs_at::Dir::is_replacement_controlled`]). Counted rather
    /// than logged: a prune runs on the thread writing the log file, under
    /// its lock when the sink is synchronous, where logging would re-enter
    /// the sink. Logging reports the directory once, at startup.
    pub prunes_skipped: AtomicU64,
}

/// Lines waiting for the writer thread.
struct QueueState {
    lines: VecDeque<Vec<u8>>,
    /// Set when shutdown begins: no line is admitted afterwards, and the writer
    /// stops once it has written every line admitted before.
    closed: bool,
}

/// The bounded queue between the logging threads and the writer thread. The
/// writer takes all queued lines at once, so up to twice `capacity` lines can be
/// in memory: one batch being written and a full queue.
struct Queue {
    state: Mutex<QueueState>,
    /// Signalled when a line is queued or the queue is closed.
    ready: Condvar,
    capacity: usize,
}

impl Queue {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(QueueState {
                lines: VecDeque::new(),
                closed: false,
            }),
            ready: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    /// Locks the queue. A thread that panicked while holding the lock left the
    /// queue consistent (every change is a single push, swap or flag), so a
    /// poisoned lock is used as is rather than losing logging.
    fn lock(&self) -> MutexGuard<'_, QueueState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Queues `line`, or returns false when the queue is full or closed.
    fn push(&self, line: &[u8]) -> bool {
        {
            let mut state = self.lock();
            if state.closed || state.lines.len() >= self.capacity {
                return false;
            }
            state.lines.push_back(line.to_vec());
        }
        self.ready.notify_one();
        true
    }

    /// Stops admitting lines and wakes the writer. Returns false if the queue
    /// was already closed.
    fn close(&self) -> bool {
        let newly_closed = !std::mem::replace(&mut self.lock().closed, true);
        self.ready.notify_all();
        newly_closed
    }
}

/// Where a line goes once it is formatted.
#[derive(Clone)]
enum Delivery {
    /// To the writer thread, through the bounded queue.
    Queued(Arc<Queue>),
    /// Straight into the file, on the logging thread. `None` once shut down.
    Direct(Arc<Mutex<Option<Segment>>>),
}

/// The owning side of the sink: shuts the writer thread down on drop.
pub struct FileSink {
    delivery: Delivery,
    stats: Arc<FileSinkStats>,
    done: Option<Receiver<()>>,
    active_path: PathBuf,
}

/// The [`MakeWriter`] handed to the file layer.
#[derive(Clone)]
pub struct FileSinkWriter {
    delivery: Delivery,
    stats: Arc<FileSinkStats>,
}

/// Sends one formatted event to the writer thread.
pub struct LineSender<'a> {
    sink: &'a FileSinkWriter,
}

impl io::Write for LineSender<'_> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let written = match &self.sink.delivery {
            Delivery::Queued(queue) => queue.push(buf),
            Delivery::Direct(segment) => {
                let mut segment = segment.lock().unwrap_or_else(PoisonError::into_inner);
                match segment.as_mut() {
                    Some(segment) => {
                        segment.write(buf, &self.sink.stats);
                        segment.flush(&self.sink.stats);
                        true
                    }
                    None => false,
                }
            }
        };
        if !written {
            self.sink
                .stats
                .dropped_lines
                .fetch_add(1, Ordering::Relaxed);
        }
        // Report success either way: a full queue must never block or fail the caller.
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for FileSinkWriter {
    type Writer = LineSender<'a>;

    fn make_writer(&'a self) -> Self::Writer {
        LineSender { sink: self }
    }
}

fn sanitize_label(label: &str) -> String {
    let label: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '-'
            }
        })
        .collect();
    if label.is_empty() || label.chars().all(|c| c == '.') {
        "unknown".to_string()
    } else {
        label
    }
}

/// File name for segment `sequence` of the run that started at `start`.
pub fn segment_file_name(label: &str, start: u64, sequence: u32) -> String {
    if sequence == 0 {
        format!("ethlambda_{label}_{start}.log")
    } else {
        format!("ethlambda_{label}_{start}.{sequence}.log")
    }
}

/// Parses `ethlambda_<label>_<start>[.<n>].log` into `(start, n)`.
pub fn parse_segment_file_name(name: &str) -> Option<(u64, u32)> {
    let stem = name.strip_prefix("ethlambda_")?.strip_suffix(".log")?;
    let (_label, tail) = stem.rsplit_once('_')?;
    let (start, sequence) = match tail.split_once('.') {
        Some((start, sequence)) => (start, sequence),
        None => (tail, "0"),
    };
    let all_digits = |s: &str| !s.is_empty() && s.bytes().all(|byte| byte.is_ascii_digit());
    if !all_digits(start) || !all_digits(sequence) {
        return None;
    }
    Some((start.parse().ok()?, sequence.parse().ok()?))
}

/// The file currently written, and when to move on from it.
struct Segment {
    dir: LogDir,
    label: String,
    start: u64,
    sequence: u32,
    max_size: u64,
    max_files: usize,
    day: u64,
    size: u64,
    path: PathBuf,
    file: BufWriter<File>,
}

impl Segment {
    fn open(
        dir: LogDir,
        config: &FileSinkConfig,
        label: String,
        start: u64,
        now: SystemTime,
    ) -> io::Result<Self> {
        let (sequence, path, file) = create_segment_file(&dir, &label, start, 0)?;
        Ok(Self {
            dir,
            label,
            start,
            sequence,
            max_size: config.max_file_size_bytes.max(1),
            max_files: config.max_files.max(1),
            day: UtcDateTime::day_number(now),
            size: 0,
            path,
            file: BufWriter::new(file),
        })
    }

    fn needs_new_file(&self, incoming: usize, today: u64) -> bool {
        self.size > 0
            && (self.size.saturating_add(incoming as u64) > self.max_size || today != self.day)
    }

    fn start_next_file(&mut self, today: u64) -> io::Result<()> {
        self.file.flush()?;
        let (sequence, path, file) = create_segment_file(
            &self.dir,
            &self.label,
            self.start,
            self.sequence.saturating_add(1),
        )?;
        self.size = 0;
        // Dropping the previous file closes it, which releases its lock.
        self.file = BufWriter::new(file);
        self.sequence = sequence;
        self.path = path;
        self.day = today;
        Ok(())
    }

    fn write(&mut self, bytes: &[u8], stats: &FileSinkStats) {
        let today = UtcDateTime::day_number(SystemTime::now());
        if self.needs_new_file(bytes.len(), today) {
            match self.start_next_file(today) {
                Ok(()) => {
                    prune_in(self.dir.dir(), self.max_files, &self.path, stats);
                }
                Err(error) => record_error(stats, "could not start a new log file", &error),
            }
        } else if self.size == 0 {
            self.day = today;
        }
        match self.file.write_all(bytes) {
            Ok(()) => self.size += bytes.len() as u64,
            Err(error) => record_error(stats, "could not write to the log file", &error),
        }
    }

    fn flush(&mut self, stats: &FileSinkStats) {
        if let Err(error) = self.file.flush() {
            record_error(stats, "could not flush the log file", &error);
        }
    }
}

/// Creates and locks the first free segment file numbered `sequence` or later,
/// returning its number, path and handle. A name is free when no file has it,
/// so a running node never shares a file with another one; a new file another
/// process locked first is being pruned, so it is skipped too. The file is
/// created through the directory's handle ([`fs_at::Dir::create_new`]:
/// exclusive, never through a link), mode `0o666` less the umask as before.
fn create_segment_file(
    dir: &LogDir,
    label: &str,
    start: u64,
    sequence: u32,
) -> io::Result<(u32, PathBuf, File)> {
    let last = sequence.saturating_add(MAX_SEGMENT_ATTEMPTS);
    for sequence in sequence..last {
        let name = segment_file_name(label, start, sequence);
        match dir.dir().create_new(OsStr::new(&name), 0o666) {
            Ok(file) => {
                if lock_active_file(&file) {
                    return Ok((sequence, dir.path().join(name), file));
                }
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!(
            "no free log file name in {} after {MAX_SEGMENT_ATTEMPTS} attempts",
            dir.path().display()
        ),
    ))
}

/// Takes the advisory lock that tells other processes pruning the same
/// directory that this file is in use. Held until the file is closed. Returns
/// false only when another process holds it already.
#[cfg(unix)]
fn lock_active_file(file: &File) -> bool {
    use std::fs::TryLockError;

    // `File::try_lock` is `flock(fd, LOCK_EX | LOCK_NB)` on Linux and macOS.
    // Where locking is unsupported, the file is used without a lock.
    !matches!(file.try_lock(), Err(TryLockError::WouldBlock))
}

#[cfg(not(unix))]
fn lock_active_file(_file: &File) -> bool {
    true
}

/// Counts an I/O failure and reports the first one on stderr, since the log file
/// itself is what failed.
fn record_error(stats: &FileSinkStats, what: &str, error: &io::Error) {
    if stats.write_errors.fetch_add(1, Ordering::Relaxed) == 0 {
        eprintln!("ethlambda: {what}: {error}; further log file errors are only counted");
    }
}

/// Deletes the oldest `ethlambda_*.log` files in the directory at `dir` so
/// that at most `max_files` remain ([`prune_in`] on it, opened as a
/// [`LogDir`] is). Returns how many files were deleted.
pub fn prune(dir: &Path, max_files: usize, active: &Path, stats: &FileSinkStats) -> usize {
    match LogDir::open_existing(dir) {
        Ok(dir) => prune_in(dir.dir(), max_files, active, stats),
        Err(error) => {
            record_error(stats, "could not open the log directory", &error);
            0
        }
    }
}

/// Deletes the oldest `ethlambda_*.log` files in `dir` so that at most
/// `max_files` remain. `active`, and files another process holds locked, are
/// never deleted but count towards `max_files`. Returns how many files were
/// deleted.
///
/// Nothing is deleted, and the skip is counted
/// ([`FileSinkStats::prunes_skipped`]), unless only this user can add, rename
/// or remove entries in `dir` ([`fs_at::Dir::is_replacement_controlled`]):
/// a deletion checks an entry and then removes it by name, and another user
/// able to write here could put a different entry under that name between
/// the two.
///
/// The directory is listed, probed and pruned through its open handle, never
/// by path, and only an entry [`fs_at::Dir::claim_for_deletion`] claims is
/// removed, and only while it is still the file claimed
/// ([`fs_at::Dir::unlink_claimed`]): whatever cannot be opened as a regular
/// file and locked, or was replaced since, stays.
fn prune_in(dir: &fs_at::Dir, max_files: usize, active: &Path, stats: &FileSinkStats) -> usize {
    if !dir.is_replacement_controlled() {
        stats.prunes_skipped.fetch_add(1, Ordering::Relaxed);
        return 0;
    }
    let mut files: Vec<((u64, u32), OsString)> = Vec::new();
    let listed = dir.list(usize::MAX, |name| {
        if let Some(order) = name.to_str().and_then(parse_segment_file_name) {
            files.push((order, name));
        }
    });
    if let Err(error) = listed {
        record_error(stats, "could not list the log directory", &error);
        return 0;
    }
    files.sort();

    let excess = files.len().saturating_sub(max_files.max(1));
    let active = active.file_name();
    let mut deleted = 0;
    // Oldest first; protected files are skipped before counting, and only as
    // many files are probed as needed.
    let candidates = files
        .into_iter()
        .map(|(_, name)| name)
        .filter(|name| Some(name.as_os_str()) != active)
        .filter_map(|name| Some((dir.claim_for_deletion(&name)?, name)))
        .take(excess);
    for (claim, name) in candidates {
        match dir.unlink_claimed(&name, &claim) {
            Ok(true) => deleted += 1,
            // Replaced since it was claimed: not the file claimed, so left alone.
            Ok(false) => {}
            // Another node sharing the directory deleted it first.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => record_error(stats, "could not delete an old log file", &error),
        }
        // Released only now that the file is gone.
        drop(claim);
    }
    deleted
}

impl FileSink {
    /// Opens (creating it if needed) `config.dir` as a [`LogDir`], then
    /// [`Self::open_in`] it.
    pub fn open(config: FileSinkConfig) -> io::Result<(FileSink, FileSinkWriter)> {
        let dir = LogDir::open(&config.dir)?;
        Self::open_in(dir, config)
    }

    /// Opens the first file in `dir` (the directory `config.dir` names,
    /// already opened), prunes old files and starts the writer thread.
    pub fn open_in(dir: LogDir, config: FileSinkConfig) -> io::Result<(FileSink, FileSinkWriter)> {
        let now = SystemTime::now();
        let start = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        let label = sanitize_label(&config.label);
        let segment = Segment::open(dir, &config, label, start, now)?;
        let stats = Arc::new(FileSinkStats::default());
        prune_in(segment.dir.dir(), segment.max_files, &segment.path, &stats);
        let active_path = segment.path.clone();

        if config.synchronous {
            let delivery = Delivery::Direct(Arc::new(Mutex::new(Some(segment))));
            let writer = FileSinkWriter {
                delivery: delivery.clone(),
                stats: Arc::clone(&stats),
            };
            let sink = FileSink {
                delivery,
                stats,
                done: None,
                active_path,
            };
            return Ok((sink, writer));
        }

        let queue = Arc::new(Queue::new(config.channel_capacity));
        let (done_sender, done_receiver) = mpsc::channel();
        let worker_queue = Arc::clone(&queue);
        let worker_stats = Arc::clone(&stats);
        let format = config.format;
        thread::Builder::new()
            .name("ethlambda-log-file".to_string())
            .spawn(move || {
                run_writer(&worker_queue, segment, &worker_stats, format);
                let _ = done_sender.send(());
            })?;

        let writer = FileSinkWriter {
            delivery: Delivery::Queued(Arc::clone(&queue)),
            stats: Arc::clone(&stats),
        };
        let sink = FileSink {
            delivery: Delivery::Queued(queue),
            stats,
            done: Some(done_receiver),
            active_path,
        };
        Ok((sink, writer))
    }

    pub fn stats(&self) -> &Arc<FileSinkStats> {
        &self.stats
    }

    /// Path of the first file of this run.
    pub fn first_path(&self) -> &Path {
        &self.active_path
    }

    /// Asks the writer to drain, flush, sync and stop, waiting at most
    /// `timeout`. Lines logged from now on are counted as dropped. Idempotent.
    pub fn shutdown(&mut self, timeout: Duration) {
        match &self.delivery {
            Delivery::Queued(queue) => {
                // Nothing is admitted from here on, so the writer only drains
                // what is queued, then stops.
                if !queue.close() {
                    return;
                }
                if let Some(done) = self.done.take() {
                    let _ = done.recv_timeout(timeout);
                }
            }
            Delivery::Direct(segment) => {
                let taken = segment
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .take();
                if let Some(mut segment) = taken {
                    segment.flush(&self.stats);
                    if let Err(error) = segment.file.get_ref().sync_data() {
                        record_error(&self.stats, "could not sync the log file", &error);
                    }
                }
            }
        }
    }

    /// Whether this sink writes on a thread of its own.
    pub fn is_threaded(&self) -> bool {
        matches!(self.delivery, Delivery::Queued(_))
    }
}

impl Drop for FileSink {
    fn drop(&mut self) {
        self.shutdown(DEFAULT_SHUTDOWN_TIMEOUT);
    }
}

fn run_writer(queue: &Queue, mut segment: Segment, stats: &FileSinkStats, format: LogFormat) {
    let mut reported_drops = 0;
    // Swapped with the queue's buffer, so both allocations are reused.
    let mut batch = VecDeque::new();
    loop {
        let closed = {
            let mut state = queue.lock();
            if state.lines.is_empty() && !state.closed {
                // Idle: make everything written so far visible to tailers.
                drop(state);
                segment.flush(stats);
                state = queue.lock();
                while state.lines.is_empty() && !state.closed {
                    state = queue
                        .ready
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
            }
            std::mem::swap(&mut state.lines, &mut batch);
            state.closed
        };
        for line in batch.drain(..) {
            segment.write(&line, stats);
            report_drops(&mut segment, stats, format, &mut reported_drops);
        }
        if closed {
            // Closing and taking the batch happened under one lock, so every
            // admitted line is written.
            report_drops(&mut segment, stats, format, &mut reported_drops);
            break;
        }
    }
    segment.flush(stats);
    if let Err(error) = segment.file.get_ref().sync_data() {
        record_error(stats, "could not sync the log file", &error);
    }
}

/// Writes a notice for lines dropped since the last one, once there is room.
fn report_drops(
    segment: &mut Segment,
    stats: &FileSinkStats,
    format: LogFormat,
    reported: &mut u64,
) {
    let dropped = stats.dropped_lines.load(Ordering::Relaxed);
    if dropped > *reported {
        let notice = render_notice(
            format,
            Level::WARN,
            NOTICE_TARGET,
            &format!(
                "log file writer fell behind: dropped {} lines",
                dropped - *reported
            ),
        );
        segment.write(notice.as_bytes(), stats);
        *reported = dropped;
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::{Barrier, atomic::AtomicBool},
        time::Instant,
    };

    use std::fs;

    use super::*;

    #[test]
    fn segment_names_round_trip() {
        assert_eq!(
            segment_file_name("main", 1_700, 0),
            "ethlambda_main_1700.log"
        );
        assert_eq!(
            segment_file_name("main", 1_700, 3),
            "ethlambda_main_1700.3.log"
        );
        assert_eq!(
            parse_segment_file_name("ethlambda_main_1700.log"),
            Some((1_700, 0))
        );
        assert_eq!(
            parse_segment_file_name("ethlambda_release_v1.2_1700.3.log"),
            Some((1_700, 3))
        );
        assert_eq!(parse_segment_file_name("ethlambda_main_17x0.log"), None);
        assert_eq!(parse_segment_file_name("other_main_1700.log"), None);
        assert_eq!(parse_segment_file_name("ethlambda_main_1700.log.gz"), None);
    }

    #[test]
    fn a_new_utc_day_starts_a_new_file() {
        let dir = crate::test_tempdir().unwrap();
        let config = FileSinkConfig {
            dir: dir.path().to_path_buf(),
            label: "test".to_string(),
            max_file_size_bytes: 1 << 20,
            max_files: 3,
            format: LogFormat::Compact,
            channel_capacity: 8,
            synchronous: false,
        };
        let now = SystemTime::now();
        let today = UtcDateTime::day_number(now);
        let mut segment = Segment::open(
            LogDir::open(&config.dir).unwrap(),
            &config,
            "test".to_string(),
            1_000,
            now,
        )
        .unwrap();
        assert!(
            !segment.needs_new_file(10, today + 1),
            "an empty file is kept across midnight"
        );

        let stats = FileSinkStats::default();
        segment.size = 5;
        assert!(!segment.needs_new_file(10, today));
        assert!(segment.needs_new_file(10, today + 1));
        segment.start_next_file(today + 1).unwrap();
        assert_eq!(
            segment.path.file_name().and_then(|name| name.to_str()),
            Some("ethlambda_test_1000.1.log")
        );
        assert_eq!(segment.day, today + 1);
        assert!(!segment.needs_new_file(10, today + 1));
        assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0);
    }

    fn test_config(dir: &Path, capacity: usize) -> FileSinkConfig {
        FileSinkConfig {
            dir: dir.to_path_buf(),
            label: "test".to_string(),
            max_file_size_bytes: u64::MAX,
            max_files: 3,
            format: LogFormat::Compact,
            channel_capacity: capacity,
            synchronous: false,
        }
    }

    /// Text of every log file in `dir`.
    fn read_logs(dir: &Path) -> String {
        let mut paths: Vec<PathBuf> = fs::read_dir(dir)
            .unwrap()
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|path| path.extension().is_some_and(|extension| extension == "log"))
            .collect();
        paths.sort();
        paths
            .iter()
            .map(|path| fs::read_to_string(path).unwrap())
            .collect()
    }

    /// A writer that cannot keep up with a full queue and a producer that keeps
    /// logging must not stall shutdown: producers stop queueing at once, the
    /// writer drains what is queued and exits.
    #[test]
    fn shutdown_drains_a_full_queue_promptly_while_producers_keep_logging() {
        const QUEUED: usize = 8;
        let dir = crate::test_tempdir().unwrap();
        let config = test_config(dir.path(), QUEUED);
        let segment = Segment::open(
            LogDir::open(&config.dir).unwrap(),
            &config,
            "test".to_string(),
            1_000,
            SystemTime::now(),
        )
        .unwrap();
        let active_path = segment.path.clone();
        let queue = Arc::new(Queue::new(QUEUED));
        let stats = Arc::new(FileSinkStats::default());
        let writer = FileSinkWriter {
            delivery: Delivery::Queued(Arc::clone(&queue)),
            stats: Arc::clone(&stats),
        };
        for index in 0..QUEUED {
            writer
                .make_writer()
                .write_all(format!("queued {index}\n").as_bytes())
                .unwrap();
        }
        writer.make_writer().write_all(b"over capacity\n").unwrap();
        assert_eq!(stats.dropped_lines.load(Ordering::Relaxed), 1);

        // The writer thread only starts once shutdown has closed the queue, so
        // shutdown meets a completely full queue.
        let (start_sender, start_receiver) = mpsc::channel::<()>();
        let (done_sender, done_receiver) = mpsc::channel();
        let worker = {
            let queue = Arc::clone(&queue);
            let stats = Arc::clone(&stats);
            thread::spawn(move || {
                let _ = start_receiver.recv();
                run_writer(&queue, segment, &stats, LogFormat::Compact);
                let _ = done_sender.send(());
            })
        };
        let mut sink = FileSink {
            delivery: Delivery::Queued(Arc::clone(&queue)),
            stats: Arc::clone(&stats),
            done: Some(done_receiver),
            active_path,
        };

        let producing = Arc::new(AtomicBool::new(true));
        let producer = {
            let producing = Arc::clone(&producing);
            thread::spawn(move || {
                while producing.load(Ordering::Relaxed) {
                    writer.make_writer().write_all(b"late\n").unwrap();
                }
            })
        };
        // Release the writer only once shutdown has closed the queue, however
        // the threads are scheduled.
        let starter = {
            let queue = Arc::clone(&queue);
            thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(5);
                while !queue.lock().closed && Instant::now() < deadline {
                    thread::yield_now();
                }
                let _ = start_sender.send(());
            })
        };

        let started = Instant::now();
        sink.shutdown(Duration::from_secs(10));
        let elapsed = started.elapsed();
        starter.join().unwrap();
        assert!(
            elapsed < Duration::from_secs(2),
            "shutdown took {elapsed:?}"
        );
        // The writer thread finished, it was not abandoned.
        worker.join().unwrap();

        // Lines logged after shutdown are counted, never queued or blocking.
        let dropped = stats.dropped_lines.load(Ordering::Relaxed);
        let deadline = Instant::now() + Duration::from_secs(5);
        while stats.dropped_lines.load(Ordering::Relaxed) == dropped {
            assert!(Instant::now() < deadline, "late lines not counted");
            thread::yield_now();
        }
        producing.store(false, Ordering::Relaxed);
        producer.join().unwrap();

        let text = fs::read_to_string(sink.first_path()).unwrap();
        for index in 0..QUEUED {
            assert!(text.contains(&format!("queued {index}\n")), "{text}");
        }
        assert!(
            !text.contains("late\n") && !text.contains("over capacity"),
            "nothing queued past capacity or after shutdown: {text}"
        );
        assert!(text.contains("dropped"), "drop notice missing: {text}");
        assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0);
    }

    /// Admission and shutdown take the same lock: with producers racing
    /// shutdown, every line ends up either in the file or in `dropped_lines`.
    #[test]
    fn every_line_is_written_or_counted_when_shutdown_races_producers() {
        const PRODUCERS: usize = 4;
        const LINES: usize = 5_000;
        let dir = crate::test_tempdir().unwrap();
        let (mut sink, writer) = FileSink::open(test_config(dir.path(), 64)).unwrap();
        let stats = Arc::clone(sink.stats());
        let barrier = Arc::new(Barrier::new(PRODUCERS + 1));
        let producers: Vec<_> = (0..PRODUCERS)
            .map(|producer| {
                let writer = writer.clone();
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    for index in 0..LINES {
                        writer
                            .make_writer()
                            .write_all(format!("p{producer} {index}\n").as_bytes())
                            .unwrap();
                    }
                })
            })
            .collect();
        barrier.wait();
        sink.shutdown(Duration::from_secs(30));
        for producer in producers {
            producer.join().unwrap();
        }

        let text = read_logs(dir.path());
        let written = text.lines().filter(|line| line.starts_with('p')).count() as u64;
        let dropped = stats.dropped_lines.load(Ordering::Relaxed);
        assert_eq!(
            written + dropped,
            (PRODUCERS * LINES) as u64,
            "written {written}, dropped {dropped}"
        );
        assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0);
    }

    /// Two nodes with the same label started in the same second never share a
    /// file, and moving to a new file skips names that are already taken.
    #[test]
    fn taken_file_names_move_on_to_the_next_free_sequence() {
        let dir = crate::test_tempdir().unwrap();
        let config = test_config(dir.path(), 8);
        let now = SystemTime::now();
        let first = Segment::open(
            LogDir::open(&config.dir).unwrap(),
            &config,
            "test".to_string(),
            1_000,
            now,
        )
        .unwrap();
        let mut second = Segment::open(
            LogDir::open(&config.dir).unwrap(),
            &config,
            "test".to_string(),
            1_000,
            now,
        )
        .unwrap();
        assert_eq!((first.sequence, second.sequence), (0, 1));
        assert_ne!(first.path, second.path);

        // A file left by an earlier run is never reopened either.
        let leftover = dir.path().join(segment_file_name("test", 1_000, 2));
        fs::write(&leftover, "leftover\n").unwrap();
        second
            .start_next_file(UtcDateTime::day_number(now))
            .unwrap();
        assert_eq!(second.sequence, 3);
        assert_eq!(
            second.path,
            dir.path().join(segment_file_name("test", 1_000, 3))
        );
        assert_eq!(fs::read_to_string(&leftover).unwrap(), "leftover\n");
    }

    #[cfg(unix)]
    #[test]
    fn rotation_stays_in_the_directory_opened_at_startup() {
        let root = crate::test_tempdir().unwrap();
        let config = FileSinkConfig {
            synchronous: true,
            max_file_size_bytes: 8,
            max_files: 100,
            ..test_config(&root.path().join("logs"), 1)
        };
        let (mut sink, writer) = FileSink::open(config).unwrap();
        let mut line = writer.make_writer();
        io::Write::write_all(&mut line, b"first\n").unwrap();
        // The configured path now names another directory, through a link.
        fs::rename(root.path().join("logs"), root.path().join("moved")).unwrap();
        fs::create_dir(root.path().join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(root.path().join("elsewhere"), root.path().join("logs"))
            .unwrap();
        for index in 0..3 {
            let mut line = writer.make_writer();
            io::Write::write_all(&mut line, format!("rotated {index}\n").as_bytes()).unwrap();
        }
        sink.shutdown(Duration::from_millis(1));
        let moved = read_logs(&root.path().join("moved"));
        assert_eq!(moved.lines().count(), 4, "{moved}");
        assert!(
            fs::read_dir(root.path().join("elsewhere"))
                .unwrap()
                .next()
                .is_none(),
            "nothing is written through the path after startup"
        );
    }

    #[test]
    fn labels_stay_one_path_component() {
        assert_eq!(sanitize_label("feat/rework logs"), "feat-rework-logs");
        assert_eq!(sanitize_label(".."), "unknown");
        assert_eq!(sanitize_label(""), "unknown");
        assert_eq!(sanitize_label("v33.0.0"), "v33.0.0");
    }

    #[test]
    fn a_synchronous_sink_writes_on_the_logging_thread_and_starts_no_thread() {
        let dir = crate::test_tempdir().unwrap();
        let config = FileSinkConfig {
            synchronous: true,
            ..test_config(dir.path(), 1)
        };
        let (mut sink, writer) = FileSink::open(config).unwrap();
        assert!(!sink.is_threaded());
        for index in 0..10 {
            let mut line = writer.make_writer();
            io::Write::write_all(&mut line, format!("line {index}\n").as_bytes()).unwrap();
        }
        // Written and flushed already: no writer thread to wait for.
        let logs = read_logs(dir.path());
        assert_eq!(logs.lines().count(), 10, "{logs}");
        sink.shutdown(Duration::from_millis(1));
        // Lines after shutdown are counted, not written.
        let mut line = writer.make_writer();
        io::Write::write_all(&mut line, b"late\n").unwrap();
        assert_eq!(sink.stats().dropped_lines.load(Ordering::Relaxed), 1);
        assert!(!read_logs(dir.path()).contains("late"));
    }

    /// A file past its size is closed and the next one opened, and once more
    /// than `max_files` exist the oldest are deleted, except a file another
    /// process holds locked, which stays and counts towards the limit.
    #[test]
    fn full_files_rotate_and_the_oldest_beyond_max_files_are_pruned() {
        let dir = crate::test_tempdir().unwrap();
        // Another node's file in the same directory, older than any of this
        // sink's, still locked: a second open file description conflicts with
        // it as another process's would.
        let foreign = dir.path().join(segment_file_name("other", 500, 0));
        let held = File::create(&foreign).unwrap();
        assert!(lock_active_file(&held));

        // Each 7-byte line overflows a 10-byte file, so every line opens a file.
        let config = FileSinkConfig {
            synchronous: true,
            max_file_size_bytes: 10,
            max_files: 3,
            ..test_config(dir.path(), 1)
        };
        let (mut sink, writer) = FileSink::open(config).unwrap();
        for index in 0..6 {
            let mut line = writer.make_writer();
            io::Write::write_all(&mut line, format!("line {index}\n").as_bytes()).unwrap();
        }
        let stats = Arc::clone(sink.stats());
        sink.shutdown(Duration::from_millis(1));

        // The locked file and this sink's two newest are the three kept.
        let mut kept: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        kept.sort();
        assert_eq!(kept.len(), 3, "{kept:?}");
        assert!(foreign.exists(), "{kept:?}");
        assert_eq!(read_logs(dir.path()), "line 4\nline 5\n");
        assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0);

        // Released, it is the oldest file and the first to go.
        drop(held);
        assert_eq!(prune(dir.path(), 2, Path::new(""), &stats), 1);
        assert!(!foreign.exists());
    }

    #[cfg(unix)]
    #[test]
    fn pruning_deletes_only_regular_files_it_can_lock() {
        use std::os::unix::fs::symlink;

        let outside = crate::test_tempdir().unwrap();
        let victim = outside.path().join("victim.log");
        fs::write(&victim, "keep").unwrap();
        let dir = crate::test_tempdir().unwrap();
        let name = |start: u64| dir.path().join(segment_file_name("node", start, 0));
        // The oldest four: a link out, a FIFO, a link to a file inside, and a
        // file another process holds locked. Then one old file nothing holds,
        // and the active one.
        symlink(&victim, name(100)).unwrap();
        crate::log_parser::make_fifo(&name(101));
        fs::write(name(104), "inside").unwrap();
        symlink(name(104), name(102)).unwrap();
        fs::write(name(103), "held").unwrap();
        let held = File::open(name(103)).unwrap();
        assert!(lock_active_file(&held));
        fs::write(name(105), "active").unwrap();

        let stats = FileSinkStats::default();
        let started = std::time::Instant::now();
        let deleted = prune(dir.path(), 1, &name(105), &stats);
        assert!(started.elapsed() < Duration::from_secs(1));
        // Only the regular, unlocked old file went.
        assert_eq!(deleted, 1);
        assert!(!name(104).exists());
        for kept in [100, 101, 102, 103, 105] {
            assert!(fs::symlink_metadata(name(kept)).is_ok(), "{kept}");
        }
        assert_eq!(fs::read_to_string(&victim).unwrap(), "keep");
        assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0);
        drop(held);
    }

    /// Old files go only from a directory no other user can replace entries
    /// in: world- or group-writable, nothing is deleted and the skip is
    /// counted; owner-only writable (`0o700`, `0o755`), the oldest go.
    #[cfg(unix)]
    #[test]
    fn pruning_runs_only_where_no_other_user_can_replace_entries() {
        use std::os::unix::fs::PermissionsExt;

        for (mode, prunes) in [
            (0o777, false),
            (0o775, false),
            (0o757, false),
            (0o700, true),
            (0o755, true),
        ] {
            let dir = crate::test_tempdir().unwrap();
            let name = |start: u64| dir.path().join(segment_file_name("node", start, 0));
            for start in 100..104 {
                fs::write(name(start), "old").unwrap();
            }
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            let stats = FileSinkStats::default();
            let deleted = prune(dir.path(), 1, &name(103), &stats);
            let left = fs::read_dir(dir.path()).unwrap().count();
            if prunes {
                assert_eq!((deleted, left), (3, 1), "{mode:o}");
                assert_eq!(stats.prunes_skipped.load(Ordering::Relaxed), 0, "{mode:o}");
            } else {
                assert_eq!((deleted, left), (0, 4), "{mode:o}");
                assert_eq!(stats.prunes_skipped.load(Ordering::Relaxed), 1, "{mode:o}");
            }
            assert_eq!(stats.write_errors.load(Ordering::Relaxed), 0, "{mode:o}");
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        }
    }
}
