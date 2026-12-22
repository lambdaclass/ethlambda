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
//!
//! The pretty console's writer, [`DateDividers`], is here too: it writes the
//! UTC date on a row of its own before the first line of each day.

use std::{
    cell::Cell,
    collections::VecDeque,
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use tracing::{Level, Metadata};
use tracing_subscriber::fmt::{MakeWriter, writer::BoxMakeWriter};

use crate::{
    config::LogFormat,
    formatters::{
        BANNER_TARGET, StickyHeaders, TableKind, render_notice, table_header, take_pending_table,
    },
    fs_at::{self, LogDir},
    palette::{CHROME_STYLE, Glyphs, RESET},
    widgets::{UtcDateTime, write_utc_date},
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

/// The pretty console's writer: before its first line and before the first
/// line of each new UTC day it writes the date on a row of its own
/// (`── 2026-12-16 UTC ──`), since the lines' clock shows only the time.
///
/// The clock is read, the date row written and the line after it written, each
/// flushed, under one lock, which every line takes. So no thread's line goes
/// between a date row and the line that brought it, and none stamped on a new
/// day goes out before that day's row: a line is stamped before it is written,
/// and whatever is written first once the day changes writes the row. The day
/// is the one the line is written on, and only moves forward: a line stamped
/// just before midnight and written just after goes under the new day's row,
/// and a clock set back writes no second one.
///
/// Banners ([`BANNER_TARGET`]) are art: they take the lock, so they never land
/// between a date row and its line, but never bring a row themselves.
///
/// It writes the pretty layout's table headers too, under the same lock: the
/// formatter says which table the line it just formatted is a row of, and the
/// writer made for that line decides by the rules of [`StickyHeaders`], from
/// the lines it wrote itself, whether the header goes before it. So a header
/// and the row that brought it go out together, no other thread's line between
/// them, and the lines counted since a header are the ones the console got,
/// in its order: art, hints, card rows and every other event's line alike.
///
/// The one line that does not take the lock is one logged while its thread is
/// inside a console's write, this console's or another's: its thread holds a
/// lock already, and would wait for itself forever, or for a thread inside the
/// other console's write that logs back to this one. So a thread holds at most
/// one console's lock. Such a line goes out where it was logged, without a
/// row, even between a date row and its line, and the next line written
/// outside any write brings the row it skipped. It is not counted towards a
/// header either, and may go out between a header and its row, or be a row of
/// another table, so it marks the console it went to as having its headers in
/// doubt, an atomic flag that takes no lock. That console's next row of every
/// table goes under its header: its write running when the line went out, if
/// any, takes the mark once done, and every write takes it before deciding on
/// a header. The mark is set before the line goes out and again after, even
/// when the console's writer panics, so a write that took it while the line
/// was going out leaves it set either way.
///
/// That covers this writer's own lock only. A console writer that holds a
/// lock of its own from the moment it is made, as a `Mutex<W>` does (its
/// `make_writer_for` locks, before [`DatedWriter`]'s write runs, and the
/// guard is held until the writer is dropped), waits for itself forever when
/// its write or flush logs: the fmt layer makes a writer for that line too.
/// Such a writer must not hold a lock that is not reentrant across a write or
/// flush that logs (see [`ConsoleSink`](crate::ConsoleSink)).
///
/// A row counts as written once the console's writer took it: a writer that
/// drops some events' lines drops the row with them, and the next line it
/// keeps that day has none. Filtering is the level filter's job, not the
/// writer's (see [`ConsoleSink`](crate::ConsoleSink)).
pub(crate) struct DateDividers<C = fn() -> SystemTime> {
    console: BoxMakeWriter,
    clock: C,
    color: bool,
    ascii: bool,
    state: Mutex<ConsoleState>,
    /// Whether a line went out taking no lock, and so counted by no header
    /// record, since a write holding the lock last looked.
    headers_in_doubt: AtomicBool,
    /// How many lines taking no lock are going out now. Each sets
    /// `headers_in_doubt` again before leaving this count, so a write holding
    /// the lock that sees neither has no such line out uncounted.
    nested_in_flight: AtomicUsize,
}

/// What [`DateDividers`] keeps under its lock.
#[derive(Default)]
struct ConsoleState {
    /// The last UTC day a date row was written for.
    last_day: Option<u64>,
    headers: StickyHeaders,
}

impl DateDividers {
    pub(crate) fn new(console: BoxMakeWriter, color: bool, ascii: bool) -> Self {
        Self::with_clock(console, color, ascii, SystemTime::now)
    }
}

impl<C: Fn() -> SystemTime> DateDividers<C> {
    fn with_clock(console: BoxMakeWriter, color: bool, ascii: bool, clock: C) -> Self {
        Self {
            console,
            clock,
            color,
            ascii,
            state: Mutex::default(),
            headers_in_doubt: AtomicBool::new(false),
            nested_in_flight: AtomicUsize::new(0),
        }
    }

    /// Puts `headers`, this console's under its lock, in doubt when a line
    /// went out uncounted since the last look, or one taking no lock is still
    /// going out (in its write or its flush).
    fn take_headers_in_doubt(&self, headers: &mut StickyHeaders) {
        let marked = self.headers_in_doubt.swap(false, Ordering::AcqRel);
        if marked || self.nested_in_flight.load(Ordering::Acquire) > 0 {
            headers.header_in_doubt();
        }
    }

    /// The date row of the day `time` falls on.
    fn date_row(&self, time: SystemTime) -> String {
        let rule = Glyphs::for_mode(self.ascii).rule();
        let (style, reset) = if self.color {
            (CHROME_STYLE, RESET)
        } else {
            ("", "")
        };
        let mut date = String::new();
        // Writing to a String never fails.
        let _ = write_utc_date(&mut date, time);
        format!("{style}{rule} {date} UTC {rule}{reset}\n")
    }
}

impl<'a, C: Fn() -> SystemTime + 'a> MakeWriter<'a> for DateDividers<C> {
    type Writer = DatedWriter<'a, C>;

    fn make_writer(&'a self) -> Self::Writer {
        // Before the console's writer is made, which could log a line of its
        // own on this thread.
        let table = take_pending_table();
        DatedWriter {
            dividers: self,
            console: self.console.make_writer(),
            dated: true,
            table,
        }
    }

    fn make_writer_for(&'a self, metadata: &Metadata<'_>) -> Self::Writer {
        let table = take_pending_table();
        DatedWriter {
            dividers: self,
            console: self.console.make_writer_for(metadata),
            dated: metadata.target() != BANNER_TARGET,
            table,
        }
    }
}

thread_local! {
    /// Whether this thread is inside a [`DatedWriter`]'s write, of any
    /// console. A line logged from there takes no lock, so no thread ever
    /// holds two consoles' locks at once and two consoles whose writers log
    /// to each other cannot wait for each other.
    static IN_DATED_WRITE: Cell<bool> = const { Cell::new(false) };
}

/// This thread's mark in [`IN_DATED_WRITE`], cleared on drop, so also when
/// the console's writer fails or panics.
struct DatedWrite;

impl DatedWrite {
    /// `None` when this thread is already inside a write, of this console or
    /// another, and so must not wait for a lock. Also while the thread is
    /// being torn down, when there is no telling: a missing date row is
    /// better than a thread that never ends.
    fn begin() -> Option<Self> {
        IN_DATED_WRITE
            .try_with(|inside| {
                // Built only when the mark was clear: a guard built and
                // dropped on the nested path would clear the outer write's.
                if inside.replace(true) {
                    None
                } else {
                    Some(Self)
                }
            })
            .ok()
            .flatten()
    }
}

impl Drop for DatedWrite {
    fn drop(&mut self) {
        let _ = IN_DATED_WRITE.try_with(|inside| inside.set(false));
    }
}

/// Marks a console's headers in doubt ([`DateDividers`]'s
/// `headers_in_doubt`) and leaves its `nested_in_flight` count when dropped,
/// so also when the console's writer panics.
struct MarkHeadersInDoubt<'a> {
    headers_in_doubt: &'a AtomicBool,
    nested_in_flight: &'a AtomicUsize,
}

impl Drop for MarkHeadersInDoubt<'_> {
    fn drop(&mut self) {
        // Marked before the count drops: a write that sees no line in flight
        // finds the mark instead, now or at its next look.
        self.headers_in_doubt.store(true, Ordering::Release);
        self.nested_in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Flushes `console`, again for as long as a signal interrupts the flush:
/// `write_all` calls `write` again with the same bytes when it returns
/// `Interrupted`, so an interrupted flush that reached it would write the
/// date row or the line a second time.
fn flush_retrying_interrupted(console: &mut (impl Write + ?Sized)) -> io::Result<()> {
    loop {
        match console.flush() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

/// Writes one event's line for [`DateDividers`].
pub(crate) struct DatedWriter<'a, C> {
    dividers: &'a DateDividers<C>,
    console: Box<dyn Write + 'a>,
    /// Off for a banner.
    dated: bool,
    /// The table the line is a row of, whose header may be due before it.
    table: Option<TableKind>,
}

impl<C> DatedWriter<'_, C> {
    fn write_line(&mut self, line: &[u8]) -> io::Result<usize> {
        self.console.write_all(line)?;
        flush_retrying_interrupted(&mut self.console)?;
        Ok(line.len())
    }
}

impl<C: Fn() -> SystemTime> Write for DatedWriter<'_, C> {
    /// Writes all of `line`, with the date row first when one is due, then
    /// its table's header when one is due. The row waits for this call rather
    /// than going out when the writer is made, which also happens for an
    /// event that ends up with nothing to write.
    ///
    /// All are flushed before the lock is let go: a console that buffers (a
    /// `BufWriter`) would otherwise send them whenever its writer is dropped,
    /// after a line another thread wrote next and flushed first.
    fn write(&mut self, line: &[u8]) -> io::Result<usize> {
        let table = self.table.take();
        let Some(_writing) = DatedWrite::begin() else {
            // Uncounted: in doubt before it goes out, in case the console's
            // writer panics, and after, in case a write holding the lock took
            // the mark in between. After on drop, so also when the writer
            // panics once that write took it. Counted in flight until then,
            // so a write holding the lock meanwhile, which may take the mark
            // before the line is out, still puts the headers in doubt.
            let dividers = self.dividers;
            dividers.nested_in_flight.fetch_add(1, Ordering::AcqRel);
            dividers.headers_in_doubt.store(true, Ordering::Release);
            let _mark_after = MarkHeadersInDoubt {
                headers_in_doubt: &dividers.headers_in_doubt,
                nested_in_flight: &dividers.nested_in_flight,
            };
            return self.write_line(line);
        };
        let mut state = self.dividers.state.lock().unwrap_or_else(|poisoned| {
            // A write that panicked holding the lock may have got lines out
            // it never counted.
            let mut state = poisoned.into_inner();
            state.headers.header_in_doubt();
            self.dividers.state.clear_poison();
            state
        });
        // Before a header is decided on: a line that went out uncounted since
        // the last write may be a row of another table.
        self.dividers.take_headers_in_doubt(&mut state.headers);
        let written = self.write_locked(&mut state, table, line);
        // After whatever the write recorded, and whether it failed or not: a
        // line written during it went out uncounted, maybe between a header
        // and its row, maybe a row of another table.
        self.dividers.take_headers_in_doubt(&mut state.headers);
        written
    }

    fn flush(&mut self) -> io::Result<()> {
        self.console.flush()
    }
}

impl<C: Fn() -> SystemTime> DatedWriter<'_, C> {
    /// [`write`](Write::write)'s work under the lock, `state` the console's.
    fn write_locked(
        &mut self,
        state: &mut ConsoleState,
        table: Option<TableKind>,
        line: &[u8],
    ) -> io::Result<usize> {
        if self.dated {
            let now = (self.dividers.clock)();
            let today = Some(UtcDateTime::day_number(now));
            if today > state.last_day {
                self.console
                    .write_all(self.dividers.date_row(now).as_bytes())?;
                flush_retrying_interrupted(&mut self.console)?;
                // Only once it is out: after an error the next line tries
                // again.
                state.last_day = today;
                state.headers.date_row_written();
            }
        }
        let header = table.filter(|&kind| state.headers.header_due(kind));
        if let Some(kind) = header {
            // In doubt until its row is out too: a console that takes the
            // header and refuses the row shows this header above the next
            // line, whichever table that line is a row of.
            state.headers.header_in_doubt();
            let header = table_header(kind, self.dividers.color, self.dividers.ascii);
            self.console.write_all(header.as_bytes())?;
        }
        // A line that failed partway may have some of its lines out, which
        // nothing counts: the next row brings its header again.
        self.write_line(line)
            .inspect_err(|_| state.headers.header_in_doubt())?;
        // Only once both are out: after an error the next row brings its
        // header again.
        if let Some(kind) = header {
            state.headers.header_written(kind);
        }
        let lines = line.iter().filter(|&&byte| byte == b'\n').count();
        state.headers.lines_written(lines);
        Ok(line.len())
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Barrier, time::Instant};

    use std::fs;

    use super::*;

    /// What a console under test wrote.
    #[derive(Clone, Default)]
    struct Console(Arc<Mutex<Vec<u8>>>);

    impl Console {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).expect("UTF-8 output")
        }
    }

    impl Write for Console {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn to(console: &Console) -> BoxMakeWriter {
        let console = console.clone();
        BoxMakeWriter::new(move || console.clone())
    }

    fn at(text: &str) -> SystemTime {
        UtcDateTime::parse_rfc3339(text).expect(text)
    }

    #[test]
    fn the_date_goes_before_the_first_line_and_each_new_day() {
        let times = [
            "2026-12-16T23:59:59.998Z",
            "2026-12-16T23:59:59.999Z",
            "2026-12-17T00:00:00.000Z",
            // A clock set back: no second row.
            "2026-12-16T23:59:59.999Z",
            "2026-12-18T00:00:00.001Z",
        ];
        for (color, ascii, rows) in [
            (
                false,
                false,
                [
                    "── 2026-12-16 UTC ──",
                    "── 2026-12-17 UTC ──",
                    "── 2026-12-18 UTC ──",
                ],
            ),
            (
                false,
                true,
                [
                    "-- 2026-12-16 UTC --",
                    "-- 2026-12-17 UTC --",
                    "-- 2026-12-18 UTC --",
                ],
            ),
            (
                true,
                false,
                [
                    "\x1b[2m── 2026-12-16 UTC ──\x1b[0m",
                    "\x1b[2m── 2026-12-17 UTC ──\x1b[0m",
                    "\x1b[2m── 2026-12-18 UTC ──\x1b[0m",
                ],
            ),
        ] {
            let console = Console::default();
            let next = AtomicU64::new(0);
            let dividers = DateDividers::with_clock(to(&console), color, ascii, || {
                at(times[next.fetch_add(1, Ordering::Relaxed) as usize])
            });
            for line in ["one\n", "two\n", "three\n", "four\n", "five\n"] {
                // Nothing to write, so nothing is: no row, no look at the clock.
                dividers.make_writer().write_all(b"").unwrap();
                dividers.make_writer().write_all(line.as_bytes()).unwrap();
            }
            let [first, second, third] = rows;
            assert_eq!(
                console.text(),
                format!("{first}\none\ntwo\n{second}\nthree\nfour\n{third}\nfive\n")
            );
        }
    }

    /// Through the console's layer: a banner is art, so no row goes before or
    /// inside it, and the first line after it brings the day's.
    #[test]
    fn banners_bring_no_date_row() {
        use tracing_subscriber::layer::SubscriberExt as _;

        let art = "\n ███ ethlambda ███\n  keep   spacing  ";
        let console = Console::default();
        let dividers = DateDividers::with_clock(to(&console), false, false, || {
            at("2026-12-16T12:00:00.000Z")
        });
        let layer = tracing_subscriber::fmt::layer()
            .event_format(
                crate::EventFormatter::new(LogFormat::Pretty, false, false).with_width(80),
            )
            .with_ansi(false)
            .with_writer(dividers);
        tracing::subscriber::with_default(
            tracing_subscriber::Registry::default().with(layer),
            || {
                tracing::info!(target: BANNER_TARGET, "{art}");
                assert_eq!(console.text(), format!("{art}\n"));
                tracing::info!("Started");
                tracing::info!(target: BANNER_TARGET, "{art}");
                tracing::info!("Running");
            },
        );
        let out = console.text();
        let rest = out.strip_prefix(&format!("{art}\n── 2026-12-16 UTC ──\n"));
        let rest = rest.unwrap_or_else(|| panic!("{out}"));
        let (started, rest) = rest.split_once('\n').unwrap();
        assert!(started.ends_with("│ Started"), "{out}");
        let running = rest.strip_prefix(&format!("{art}\n"));
        assert!(
            running.is_some_and(|line| line.ends_with("│ Running\n")),
            "{out}"
        );
    }

    /// A row that could not be written is written again before the next line.
    #[test]
    fn a_date_row_that_fails_is_tried_again() {
        struct FailsOnce(Console, Arc<AtomicBool>);

        impl Write for FailsOnce {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if !self.1.swap(true, Ordering::Relaxed) {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.0.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let failed = Arc::new(AtomicBool::new(false));
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || FailsOnce(inner.clone(), Arc::clone(&failed))),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        assert!(dividers.make_writer().write_all(b"one\n").is_err());
        dividers.make_writer().write_all(b"two\n").unwrap();
        assert_eq!(console.text(), "── 2026-12-16 UTC ──\ntwo\n");
    }

    /// A console that buffers (a `BufWriter`) has the row and the line out
    /// before the lock is let go, so a line another writer flushes first never
    /// goes ahead of them.
    #[test]
    fn a_buffered_console_has_the_row_and_line_out_before_the_next_line() {
        let console = Console::default();
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || io::BufWriter::new(inner.clone())),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        let mut first = dividers.make_writer();
        first.write_all(b"first\n").unwrap();
        // Out while its writer is still held.
        assert_eq!(console.text(), "── 2026-12-16 UTC ──\nfirst\n");
        let mut second = dividers.make_writer();
        second.write_all(b"second\n").unwrap();
        drop(second);
        drop(first);
        assert_eq!(console.text(), "── 2026-12-16 UTC ──\nfirst\nsecond\n");
    }

    /// A row a buffered console takes but cannot flush counts as not written:
    /// the next line brings it again.
    #[test]
    fn a_date_row_that_fails_to_flush_is_tried_again() {
        /// A stream that takes nothing, as a closed pipe does.
        struct Closed;

        impl Write for Closed {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let inner = console.clone();
        let first = AtomicBool::new(true);
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || -> Box<dyn Write> {
                if first.swap(false, Ordering::Relaxed) {
                    Box::new(io::BufWriter::new(Closed))
                } else {
                    Box::new(io::BufWriter::new(inner.clone()))
                }
            }),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        assert!(dividers.make_writer().write_all(b"one\n").is_err());
        assert_eq!(console.text(), "");
        dividers.make_writer().write_all(b"two\n").unwrap();
        assert_eq!(console.text(), "── 2026-12-16 UTC ──\ntwo\n");
    }

    /// A thread that stops in the middle of writing a date row holds every
    /// other line back until its own is out.
    #[test]
    fn no_line_overtakes_a_date_row_being_written() {
        /// Stops at its first write, the date row, until told to go on.
        struct StopsAtTheRow {
            console: Console,
            stopped: mpsc::Sender<()>,
            go_on: Arc<Mutex<Option<Receiver<()>>>>,
        }

        impl Write for StopsAtTheRow {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let go_on = self.go_on.lock().unwrap().take();
                if let Some(go_on) = go_on {
                    self.stopped.send(()).unwrap();
                    go_on.recv().unwrap();
                }
                self.console.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let (stopped, at_the_row) = mpsc::channel();
        let (release, go_on) = mpsc::channel();
        let go_on = Arc::new(Mutex::new(Some(go_on)));
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || StopsAtTheRow {
                console: inner.clone(),
                stopped: stopped.clone(),
                go_on: Arc::clone(&go_on),
            }),
            false,
            false,
            || at("2026-12-17T00:00:00.000Z"),
        );
        let dividers = &dividers;
        thread::scope(|scope| {
            scope.spawn(|| dividers.make_writer().write_all(b"first\n").unwrap());
            at_the_row.recv().unwrap();
            let (done, second_is_out) = mpsc::channel();
            scope.spawn(move || {
                dividers.make_writer().write_all(b"second\n").unwrap();
                done.send(()).unwrap();
            });
            assert_eq!(
                second_is_out.recv_timeout(Duration::from_millis(100)),
                Err(mpsc::RecvTimeoutError::Timeout)
            );
            assert_eq!(console.text(), "");
            release.send(()).unwrap();
            second_is_out.recv().unwrap();
        });
        assert_eq!(console.text(), "── 2026-12-17 UTC ──\nfirst\nsecond\n");
    }

    /// Two pretty consoles on one thread, each of whose writers logs to the
    /// other: a line written from inside either console's write takes no
    /// lock, so the first, entered again from inside its own write, neither
    /// waits for itself nor loses a line, and the second's nested line goes
    /// out without a row. The second's next line written outside any write
    /// brings the row.
    #[test]
    fn a_line_written_from_inside_any_consoles_write_takes_no_lock() {
        type Nested = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

        /// Calls `nested` from inside its first write, the date row.
        struct Nests(Console, Nested);

        impl Write for Nests {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                let written = self.0.write(bytes)?;
                let nested = self.1.lock().unwrap().take();
                if let Some(nested) = nested {
                    nested();
                }
                Ok(written)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        fn dividers(console: &Console, nested: &Nested) -> Arc<DateDividers> {
            let (console, nested) = (console.clone(), Arc::clone(nested));
            let writer = BoxMakeWriter::new(move || Nests(console.clone(), Arc::clone(&nested)));
            let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
            Arc::new(DateDividers::with_clock(writer, false, false, clock))
        }

        let (first_console, second_console) = (Console::default(), Console::default());
        let (in_first, in_second) = (Nested::default(), Nested::default());
        let first = dividers(&first_console, &in_first);
        let second = dividers(&second_console, &in_second);
        let to_second = Arc::clone(&second);
        *in_first.lock().unwrap() = Some(Box::new(move || {
            to_second
                .make_writer()
                .write_all(b"to the second\n")
                .unwrap();
        }));
        let again = Arc::clone(&first);
        *in_second.lock().unwrap() = Some(Box::new(move || {
            again
                .make_writer()
                .write_all(b"back to the first\n")
                .unwrap();
        }));

        // On a thread of its own, so a deadlock fails the test instead of
        // hanging it: the stuck thread is left behind.
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            first.make_writer().write_all(b"outer\n").unwrap();
            first.make_writer().write_all(b"after\n").unwrap();
            second.make_writer().write_all(b"later\n").unwrap();
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested writes returned: no deadlock");
        assert_eq!(
            first_console.text(),
            "── 2026-12-16 UTC ──\nback to the first\nouter\nafter\n"
        );
        assert_eq!(
            second_console.text(),
            "to the second\n── 2026-12-16 UTC ──\nlater\n"
        );
    }

    /// A console's writer that panics leaves nothing behind that would make
    /// the thread's later lines pass for nested ones, which bring no row.
    #[test]
    fn a_console_that_panics_never_costs_later_lines_their_date_row() {
        struct PanicsOnce(Console, Arc<AtomicBool>);

        impl Write for PanicsOnce {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                assert!(self.1.swap(true, Ordering::Relaxed), "the console is gone");
                self.0.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let panicked = Arc::new(AtomicBool::new(false));
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || PanicsOnce(inner.clone(), Arc::clone(&panicked))),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        let one = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            dividers.make_writer().write_all(b"one\n")
        }));
        assert!(one.is_err());
        dividers.make_writer().write_all(b"two\n").unwrap();
        assert_eq!(console.text(), "── 2026-12-16 UTC ──\ntwo\n");
    }

    /// Many threads logging over many day changes: every line, stamped before
    /// it is written as the formatter stamps it, goes under the row of its day
    /// or a later one, and every row is right before the line that brought it.
    #[test]
    fn no_line_goes_out_before_the_row_of_its_day() {
        const THREADS: usize = 8;
        const LINES: usize = 2_000;
        /// Six hours: a new day every fourth line or so.
        const STEP_SECS: u64 = 6 * 3_600;

        let console = Console::default();
        let seconds = AtomicU64::new(1_796_860_800);
        let clock = || UNIX_EPOCH + Duration::from_secs(seconds.load(Ordering::SeqCst));
        let dividers = DateDividers::with_clock(to(&console), false, false, clock);
        let start = Barrier::new(THREADS);
        thread::scope(|scope| {
            for _ in 0..THREADS {
                scope.spawn(|| {
                    start.wait();
                    for _ in 0..LINES {
                        seconds.fetch_add(STEP_SECS, Ordering::SeqCst);
                        let mut line = String::new();
                        write_utc_date(&mut line, clock()).unwrap();
                        line.push('\n');
                        dividers.make_writer().write_all(line.as_bytes()).unwrap();
                    }
                });
            }
        });
        let out = console.text();
        let mut day = "";
        let mut after_row = false;
        let mut lines = 0;
        for line in out.lines() {
            if let Some(row) = line.strip_prefix("── ") {
                let next = row.strip_suffix(" UTC ──").expect("a whole row");
                assert!(!after_row && next > day, "{next} after {day}");
                day = next;
                after_row = true;
            } else {
                assert!(line <= day, "a line of {line} under {day}");
                after_row = false;
                lines += 1;
            }
        }
        assert!(!after_row);
        assert_eq!(lines, THREADS * LINES);
    }

    /// A console whose flush is interrupted once, at its `nth` flush, as a
    /// signal arriving mid-call interrupts one.
    struct InterruptedFlush {
        console: Console,
        flushes: Arc<AtomicU64>,
        nth: u64,
    }

    impl Write for InterruptedFlush {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.console.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.flushes.fetch_add(1, Ordering::Relaxed) == self.nth {
                return Err(io::ErrorKind::Interrupted.into());
            }
            Ok(())
        }
    }

    /// `write_all` calls `write` again with the same bytes when it returns
    /// `Interrupted`, so an interrupted flush that reached the caller would
    /// write the date row or the line a second time. The flush after the date
    /// row and the flush after the line are each interrupted in turn.
    #[test]
    fn an_interrupted_flush_never_writes_the_row_or_the_line_twice() {
        for nth in [0, 1] {
            let console = Console::default();
            let flushes = Arc::new(AtomicU64::new(0));
            let inner = console.clone();
            let dividers = DateDividers::with_clock(
                BoxMakeWriter::new(move || InterruptedFlush {
                    console: inner.clone(),
                    flushes: Arc::clone(&flushes),
                    nth,
                }),
                false,
                false,
                || at("2026-12-16T12:00:00.000Z"),
            );
            dividers.make_writer().write_all(b"one\n").unwrap();
            dividers.make_writer().write_all(b"two\n").unwrap();
            assert_eq!(
                console.text(),
                "── 2026-12-16 UTC ──\none\ntwo\n",
                "interrupted flush {nth}"
            );
        }
    }

    /// Writes to `other` from inside its own write of `trigger`, once both
    /// threads of the test are inside a write of their own console.
    struct WritesToTheOther {
        console: Console,
        trigger: &'static [u8],
        message: &'static [u8],
        both_inside: Arc<Barrier>,
        other: Arc<std::sync::OnceLock<Arc<DateDividers>>>,
    }

    impl Write for WritesToTheOther {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let written = self.console.write(bytes)?;
            if bytes == self.trigger {
                self.both_inside.wait();
                let other = self.other.get().expect("both consoles exist");
                other.make_writer().write_all(self.message)?;
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// Two pretty consoles whose writers each log to the other, from two
    /// threads at once: one thread inside console A's write logs to B while
    /// the other, inside B's write, logs to A. Neither waits for the other's
    /// lock, so both lines and both nested lines go out.
    #[test]
    fn two_consoles_logging_to_each_other_from_two_threads_never_deadlock() {
        let both_inside = Arc::new(Barrier::new(2));
        let (to_a, to_b) = (
            Arc::new(std::sync::OnceLock::new()),
            Arc::new(std::sync::OnceLock::new()),
        );
        let console = |console: &Console, trigger, message, other: &Arc<_>| {
            let (console, both_inside, other) =
                (console.clone(), Arc::clone(&both_inside), Arc::clone(other));
            let writer = BoxMakeWriter::new(move || WritesToTheOther {
                console: console.clone(),
                trigger,
                message,
                both_inside: Arc::clone(&both_inside),
                other: Arc::clone(&other),
            });
            let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
            Arc::new(DateDividers::with_clock(writer, false, false, clock))
        };
        let (a_console, b_console) = (Console::default(), Console::default());
        let a = console(&a_console, b"one\n", b"from A\n", &to_b);
        let b = console(&b_console, b"two\n", b"from B\n", &to_a);
        to_a.set(Arc::clone(&a)).unwrap_or_else(|_| unreachable!());
        to_b.set(Arc::clone(&b)).unwrap_or_else(|_| unreachable!());

        // Detached threads, so a deadlock fails the test instead of hanging
        // it: the stuck threads are left behind.
        let (done, finished) = mpsc::channel();
        for (dividers, line) in [(a, b"one\n"), (b, b"two\n")] {
            let done = done.clone();
            thread::spawn(move || {
                dividers.make_writer().write_all(line).unwrap();
                let _ = done.send(());
            });
        }
        for _ in 0..2 {
            finished
                .recv_timeout(Duration::from_secs(10))
                .expect("both writes returned: no deadlock");
        }
        let (a_text, b_text) = (a_console.text(), b_console.text());
        for (text, own, nested) in [
            (&a_text, "one\n", "from B\n"),
            (&b_text, "two\n", "from A\n"),
        ] {
            assert!(text.starts_with("── 2026-12-16 UTC ──\n"), "{text}");
            assert_eq!(text.matches(own).count(), 1, "{text}");
            assert_eq!(text.matches(nested).count(), 1, "{text}");
        }
    }

    /// The fmt layer the logging stack builds for a pretty console, its
    /// formatter leaving the table headers to `dividers`.
    fn pretty_console<C>(dividers: DateDividers<C>) -> tracing::Dispatch
    where
        C: Fn() -> SystemTime + Send + Sync + 'static,
    {
        use tracing_subscriber::layer::SubscriberExt as _;

        let formatter = crate::EventFormatter::new(LogFormat::Pretty, false, false)
            .with_width(120)
            .with_chain(crate::Subsystem::Beacon)
            .with_headers_from_the_writer();
        let layer = tracing_subscriber::fmt::layer()
            .event_format(formatter)
            .with_ansi(false)
            .with_writer(dividers);
        tracing::Dispatch::new(tracing_subscriber::Registry::default().with(layer))
    }

    fn log_import(slot: u64, component: &str) {
        tracing::info!(
            target: "ethlambda_blockchain",
            component,
            slot,
            block_root = "0xb64e..6e35",
            cl_ms = 313.0,
            "Imported block"
        );
    }

    /// A line of a pretty console by what it is: `D` a date row, `H` a table
    /// header, `r` an import row, `-` any other line.
    fn line_kind(line: &str) -> char {
        if line.starts_with("── ") {
            'D'
        } else if line.contains("LVL SYS") {
            'H'
        } else if line.contains("│ Block ") {
            'r'
        } else {
            '-'
        }
    }

    /// A pretty console's table header goes out under its date rows' lock,
    /// right before the row that brought it, and again after each new day's
    /// row; other lines between rows do not bring it back.
    #[test]
    fn table_headers_go_out_before_their_rows_and_after_each_date_row() {
        let console = Console::default();
        let reads = AtomicU64::new(0);
        // The first four lines on one day, the rest on the next.
        let clock = move || {
            if reads.fetch_add(1, Ordering::SeqCst) < 4 {
                at("2026-12-16T23:59:59.000Z")
            } else {
                at("2026-12-17T00:00:01.000Z")
            }
        };
        let dispatch = pretty_console(DateDividers::with_clock(to(&console), false, false, clock));
        tracing::dispatcher::with_default(&dispatch, || {
            log_import(1, "beacon");
            log_import(2, "beacon");
            tracing::warn!("Peer slow");
            log_import(3, "beacon");
            log_import(4, "beacon");
            tracing::info!("Tick");
            log_import(5, "beacon");
        });
        let text = console.text();
        let kinds: String = text.lines().map(line_kind).collect();
        assert_eq!(kinds, "DHrr-rDHr-r", "{text}");
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(text.matches(&header).count(), 2, "{text}");
    }

    /// The header comes back once 25 console lines went out since it, every
    /// line the console got counting: rows, other events' lines, a hint's row
    /// and banner art. One line short, it does not.
    #[test]
    fn a_table_header_comes_back_once_twenty_five_console_lines_went_out() {
        assert_eq!(crate::formatters::HEADER_REPEAT_LINES, 25);
        let console = Console::default();
        let clock = || at("2026-12-16T12:00:00.000Z");
        let dispatch = pretty_console(DateDividers::with_clock(to(&console), false, false, clock));
        tracing::dispatcher::with_default(&dispatch, || {
            // The row: one line since the header.
            log_import(1, "beacon");
            for _ in 0..19 {
                tracing::info!("Tick");
            }
            // Two lines each: a line and its hint, and art.
            tracing::info!(hint = "add peers", "Few peers");
            tracing::info!(target: BANNER_TARGET, "art\nart");
            // Twenty-four: no header.
            log_import(2, "beacon");
            // Twenty-five: the header.
            log_import(3, "beacon");
        });
        let text = console.text();
        let kinds: String = text.lines().map(line_kind).collect();
        assert_eq!(kinds, format!("DHr{}rHr", "-".repeat(23)), "{text}");
    }

    /// Many threads logging rows of two tables and other lines at once: the
    /// console's lines, replayed in the order it got them, follow the header
    /// rules exactly, each header right before the row that brought it.
    #[test]
    fn table_headers_follow_their_rules_in_the_consoles_own_order() {
        const THREADS: usize = 8;
        const EVENTS: usize = 300;

        let console = Console::default();
        let clock = || at("2026-12-16T12:00:00.000Z");
        let dispatch = pretty_console(DateDividers::with_clock(to(&console), false, false, clock));
        let start = Barrier::new(THREADS);
        thread::scope(|scope| {
            for thread in 0..THREADS {
                let (dispatch, start) = (&dispatch, &start);
                scope.spawn(move || {
                    tracing::dispatcher::with_default(dispatch, || {
                        start.wait();
                        for event in 0..EVENTS {
                            let slot = event as u64;
                            match (thread + event) % 7 {
                                0 => tracing::warn!("Peer slow"),
                                1 => tracing::info!(hint = "add peers", "Few peers"),
                                2 => log_import(slot, "lean"),
                                _ => log_import(slot, "beacon"),
                            }
                        }
                    })
                });
            }
        });
        let rows = crate::formatters::tests_support::assert_table_headers_follow_their_rules(
            &console.text(),
        );
        let expected = (0..THREADS)
            .flat_map(|thread| (0..EVENTS).map(move |event| (thread + event) % 7))
            .filter(|kind| *kind >= 2)
            .count();
        assert_eq!(rows, expected);
    }

    /// Writes `row` as the writer the fmt layer makes for a row of `kind`
    /// does.
    fn write_row<C: Fn() -> SystemTime>(
        dividers: &DateDividers<C>,
        kind: TableKind,
        row: &str,
    ) -> io::Result<()> {
        let mut writer = dividers.make_writer();
        writer.table = Some(kind);
        writer.write_all(row.as_bytes())
    }

    /// A header the console took before its row failed is the last one it
    /// shows: the next row of the table before it brings its own header
    /// again rather than going out under the other table's.
    #[test]
    fn a_row_that_fails_after_its_header_leaves_the_next_row_its_own_header() {
        /// Refuses the line `refused`, takes every other.
        struct Refuses(Console, &'static str);

        impl Write for Refuses {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if bytes == self.1.as_bytes() {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                self.0.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || Refuses(inner.clone(), "lean\n")),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        write_row(&dividers, TableKind::BeaconImports, "beacon one\n").unwrap();
        assert!(write_row(&dividers, TableKind::LeanImports, "lean\n").is_err());
        write_row(&dividers, TableKind::BeaconImports, "beacon two\n").unwrap();
        let beacon = table_header(TableKind::BeaconImports, false, false);
        let lean = table_header(TableKind::LeanImports, false, false);
        assert_eq!(
            console.text(),
            format!("── 2026-12-16 UTC ──\n{beacon}beacon one\n{lean}{beacon}beacon two\n")
        );
    }

    /// A line that fails partway leaves the lines it got out uncounted: the
    /// next row brings its header again. Here 24 lines went out since the
    /// header, then a two-line banner got its first line out, the 25th,
    /// before the console failed.
    #[test]
    fn a_line_that_fails_partway_brings_the_header_back() {
        /// Takes `cut` up to its first line, then refuses everything.
        struct CutsAfterFirstLine {
            console: Console,
            cut: &'static str,
            cut_off: bool,
        }

        impl Write for CutsAfterFirstLine {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                if self.cut_off {
                    return Err(io::ErrorKind::BrokenPipe.into());
                }
                if bytes == self.cut.as_bytes() {
                    self.cut_off = true;
                    let first_line = bytes
                        .iter()
                        .position(|&byte| byte == b'\n')
                        .map_or(bytes.len(), |end| end + 1);
                    return self.console.write(&bytes[..first_line]);
                }
                self.console.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }

        let console = Console::default();
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || CutsAfterFirstLine {
                console: inner.clone(),
                cut: "art\nart\n",
                cut_off: false,
            }),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        write_row(&dividers, TableKind::BeaconImports, "one\n").unwrap();
        for _ in 0..23 {
            dividers.make_writer().write_all(b"tick\n").unwrap();
        }
        let mut banner = dividers.make_writer();
        banner.dated = false;
        let refused = banner.write_all(b"art\nart\n").unwrap_err();
        assert_eq!(refused.kind(), io::ErrorKind::BrokenPipe);
        write_row(&dividers, TableKind::BeaconImports, "two\n").unwrap();
        let header = table_header(TableKind::BeaconImports, false, false);
        let ticks = "tick\n".repeat(23);
        assert_eq!(
            console.text(),
            format!("── 2026-12-16 UTC ──\n{header}one\n{ticks}art\n{header}two\n")
        );
    }

    /// A write whose console panics under the lock leaves the lines it got
    /// out uncounted: the next row brings its header again. Here a 24-line
    /// banner went out after row `one`, then the console panicked flushing
    /// it, poisoning the lock.
    #[test]
    fn a_write_that_panics_under_the_lock_brings_the_header_back() {
        /// Panics flushing once it took `banner`.
        struct PanicsFlushing {
            console: Console,
            banner: &'static str,
            took_banner: bool,
        }

        impl Write for PanicsFlushing {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                self.took_banner |= bytes == self.banner.as_bytes();
                self.console.write(bytes)
            }

            fn flush(&mut self) -> io::Result<()> {
                assert!(!self.took_banner, "the console's flush panics");
                Ok(())
            }
        }

        let banner: &'static str = "art\n".repeat(24).leak();
        let console = Console::default();
        let inner = console.clone();
        let dividers = DateDividers::with_clock(
            BoxMakeWriter::new(move || PanicsFlushing {
                console: inner.clone(),
                banner,
                took_banner: false,
            }),
            false,
            false,
            || at("2026-12-16T12:00:00.000Z"),
        );
        write_row(&dividers, TableKind::BeaconImports, "one\n").unwrap();
        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut writer = dividers.make_writer();
            writer.dated = false;
            writer.write_all(banner.as_bytes())
        }));
        assert!(panicked.is_err());
        assert!(dividers.state.is_poisoned());
        write_row(&dividers, TableKind::BeaconImports, "two\n").unwrap();
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(
            console.text(),
            format!("── 2026-12-16 UTC ──\n{header}one\n{banner}{header}two\n")
        );
        assert!(!dividers.state.is_poisoned());
    }

    /// What a console's writer calls once, from inside a write.
    type Nested = Arc<Mutex<Option<Box<dyn FnOnce() + Send>>>>;

    /// Calls `nested` right after writing `trigger`.
    struct NestsAfter {
        console: Console,
        trigger: String,
        nested: Nested,
    }

    impl Write for NestsAfter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            let written = self.console.write(bytes)?;
            if bytes == self.trigger.as_bytes() {
                let nested = self.nested.lock().unwrap().take();
                if let Some(nested) = nested {
                    nested();
                }
            }
            Ok(written)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A line written from inside a row's write, its header's or its own,
    /// goes out uncounted, and may be a row of another table: the next row
    /// brings its header again.
    #[test]
    fn a_line_written_inside_a_rows_write_brings_the_header_back() {
        let header = table_header(TableKind::BeaconImports, false, false);
        for (trigger, nested_where) in [
            (header.clone(), format!("{header}nested\none\n")),
            ("one\n".to_string(), format!("{header}one\nnested\n")),
        ] {
            let console = Console::default();
            let nested = Nested::default();
            let writer = {
                let (console, nested) = (console.clone(), Arc::clone(&nested));
                BoxMakeWriter::new(move || NestsAfter {
                    console: console.clone(),
                    trigger: trigger.clone(),
                    nested: Arc::clone(&nested),
                })
            };
            let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
            let dividers = Arc::new(DateDividers::with_clock(writer, false, false, clock));
            let again = Arc::clone(&dividers);
            *nested.lock().unwrap() = Some(Box::new(move || {
                write_row(&again, TableKind::LeanImports, "nested\n").unwrap();
            }));

            // On a thread of its own, so a deadlock fails the test instead of
            // hanging it: the stuck thread is left behind.
            let (done, finished) = mpsc::channel();
            thread::spawn(move || {
                write_row(&dividers, TableKind::BeaconImports, "one\n").unwrap();
                write_row(&dividers, TableKind::BeaconImports, "two\n").unwrap();
                let _ = done.send(());
            });
            finished
                .recv_timeout(Duration::from_secs(10))
                .expect("the nested write returned: no deadlock");
            assert_eq!(
                console.text(),
                format!("── 2026-12-16 UTC ──\n{nested_where}{header}two\n")
            );
        }
    }

    /// A line one console's write writes into another goes out there
    /// uncounted, maybe as a row of another table under the header that
    /// console shows: that console's next row brings its header again. The
    /// console whose write it came from got no line, so its own next row
    /// does not.
    #[test]
    fn a_line_written_into_another_console_brings_that_consoles_header_back() {
        let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
        let (first_console, second_console) = (Console::default(), Console::default());
        let second = Arc::new(DateDividers::with_clock(
            to(&second_console),
            false,
            false,
            clock,
        ));
        let nested = Nested::default();
        let writer = {
            let (console, nested) = (first_console.clone(), Arc::clone(&nested));
            BoxMakeWriter::new(move || NestsAfter {
                console: console.clone(),
                trigger: "first one\n".to_string(),
                nested: Arc::clone(&nested),
            })
        };
        let first = DateDividers::with_clock(writer, false, false, clock);
        let to_second = Arc::clone(&second);
        *nested.lock().unwrap() = Some(Box::new(move || {
            write_row(&to_second, TableKind::LeanImports, "nested\n").unwrap();
        }));

        // On a thread of its own, so a deadlock fails the test instead of
        // hanging it: the stuck thread is left behind.
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            write_row(&second, TableKind::BeaconImports, "second one\n").unwrap();
            write_row(&first, TableKind::BeaconImports, "first one\n").unwrap();
            write_row(&first, TableKind::BeaconImports, "first two\n").unwrap();
            write_row(&second, TableKind::BeaconImports, "second two\n").unwrap();
            let _ = done.send(());
        });
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested write returned: no deadlock");
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(
            first_console.text(),
            format!("── 2026-12-16 UTC ──\n{header}first one\nfirst two\n")
        );
        assert_eq!(
            second_console.text(),
            format!("── 2026-12-16 UTC ──\n{header}second one\nnested\n{header}second two\n")
        );
    }

    /// Waits, before taking `parked_on`, until told to go on. With
    /// `panics_in_flush`, panics flushing once it took `parked_on`; with
    /// `parks_in_flush`, waits there once more until told to go on.
    struct Parks {
        console: Console,
        parked_on: &'static str,
        parked: mpsc::Sender<()>,
        go_on: Arc<Mutex<Receiver<()>>>,
        panics_in_flush: bool,
        parks_in_flush: bool,
        took_parked: bool,
    }

    impl Parks {
        fn park(&self) {
            let _ = self.parked.send(());
            let go_on = self.go_on.lock().unwrap();
            go_on
                .recv_timeout(Duration::from_secs(10))
                .expect("told to go on");
        }
    }

    impl Write for Parks {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if bytes == self.parked_on.as_bytes() {
                self.park();
                self.took_parked = true;
            }
            self.console.write(bytes)
        }

        fn flush(&mut self) -> io::Result<()> {
            assert!(
                !(self.panics_in_flush && self.took_parked),
                "the console's flush panics"
            );
            if self.parks_in_flush && self.took_parked {
                self.took_parked = false;
                self.park();
            }
            Ok(())
        }
    }

    /// Writes Beacon Chain rows `one`, `two` and `three` to a second console,
    /// and a Lean row `nested` into it from inside a first console's write,
    /// which takes no lock. `two` is written while `nested` is parked in the
    /// second console's writer, after `nested` marked it and before `nested`
    /// is out. With `panics_in_flush`, that writer panics flushing `nested`.
    /// Returns what the second console shows.
    fn rows_around_a_parked_nested_line(panics_in_flush: bool) -> String {
        let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
        let second_console = Console::default();
        let (parked, is_parked) = mpsc::channel();
        let (go_on, told) = mpsc::channel();
        let told = Arc::new(Mutex::new(told));
        let second = {
            let console = second_console.clone();
            let writer = BoxMakeWriter::new(move || Parks {
                console: console.clone(),
                parked_on: "nested\n",
                parked: parked.clone(),
                go_on: Arc::clone(&told),
                panics_in_flush,
                parks_in_flush: false,
                took_parked: false,
            });
            Arc::new(DateDividers::with_clock(writer, false, false, clock))
        };
        let nested = Nested::default();
        let writer = {
            let (console, nested) = (Console::default(), Arc::clone(&nested));
            BoxMakeWriter::new(move || NestsAfter {
                console: console.clone(),
                trigger: "first\n".to_string(),
                nested: Arc::clone(&nested),
            })
        };
        let first = DateDividers::with_clock(writer, false, false, clock);
        let to_second = Arc::clone(&second);
        *nested.lock().unwrap() = Some(Box::new(move || {
            write_row(&to_second, TableKind::LeanImports, "nested\n").unwrap();
        }));

        write_row(&second, TableKind::BeaconImports, "one\n").unwrap();
        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            let first_row = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                write_row(&first, TableKind::BeaconImports, "first\n").unwrap();
            }));
            let _ = done.send(first_row.is_err());
        });
        is_parked
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested line is going out");
        // Takes the mark the nested line left before going out.
        write_row(&second, TableKind::BeaconImports, "two\n").unwrap();
        go_on.send(()).unwrap();
        let panicked = finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested write returned");
        assert_eq!(panicked, panics_in_flush);
        write_row(&second, TableKind::BeaconImports, "three\n").unwrap();
        second_console.text()
    }

    /// A write holding a console's lock while a line taking no lock is still
    /// going out there takes the mark that line left, and writes before it:
    /// the line marks the console again once out, so the row after it still
    /// brings its header.
    #[test]
    fn a_line_still_going_out_when_its_mark_is_taken_marks_the_console_again() {
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(
            rows_around_a_parked_nested_line(false),
            format!("── 2026-12-16 UTC ──\n{header}one\n{header}two\nnested\n{header}three\n")
        );
    }

    /// The same when the console's writer panics once the line is out, in
    /// its flush: the line, which went out as a row of another table under
    /// the header the lock's write just brought, still marks the console.
    #[test]
    fn a_line_whose_flush_panics_after_its_mark_is_taken_marks_the_console_again() {
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(
            rows_around_a_parked_nested_line(true),
            format!("── 2026-12-16 UTC ──\n{header}one\n{header}two\nnested\n{header}three\n")
        );
    }

    /// A line taking no lock that is out but still flushing, so has not
    /// marked the console again, when a write holding the lock finished: the
    /// next row still brings its header. Here a 24-line banner written into a
    /// second console from a first console's write, which marks the second,
    /// parks, lets row `one` take the mark, goes out and parks in its flush
    /// while row `two` is written.
    #[test]
    fn a_line_still_flushing_after_a_locked_row_brings_the_header_back() {
        let clock: fn() -> SystemTime = || at("2026-12-16T12:00:00.000Z");
        let banner: &'static str = "art\n".repeat(24).leak();
        let second_console = Console::default();
        let (parked, is_parked) = mpsc::channel();
        let (go_on, told) = mpsc::channel();
        let told = Arc::new(Mutex::new(told));
        let second = {
            let console = second_console.clone();
            let writer = BoxMakeWriter::new(move || Parks {
                console: console.clone(),
                parked_on: banner,
                parked: parked.clone(),
                go_on: Arc::clone(&told),
                panics_in_flush: false,
                parks_in_flush: true,
                took_parked: false,
            });
            Arc::new(DateDividers::with_clock(writer, false, false, clock))
        };
        let nested = Nested::default();
        let writer = {
            let (console, nested) = (Console::default(), Arc::clone(&nested));
            BoxMakeWriter::new(move || NestsAfter {
                console: console.clone(),
                trigger: "first\n".to_string(),
                nested: Arc::clone(&nested),
            })
        };
        let first = DateDividers::with_clock(writer, false, false, clock);
        let to_second = Arc::clone(&second);
        *nested.lock().unwrap() = Some(Box::new(move || {
            let mut writer = to_second.make_writer();
            writer.dated = false;
            writer.write_all(banner.as_bytes()).unwrap();
        }));

        let (done, finished) = mpsc::channel();
        thread::spawn(move || {
            write_row(&first, TableKind::BeaconImports, "first\n").unwrap();
            let _ = done.send(());
        });
        let wait = |what| is_parked.recv_timeout(Duration::from_secs(10)).expect(what);
        wait("the banner marked the console and is going out");
        write_row(&second, TableKind::BeaconImports, "one\n").unwrap();
        go_on.send(()).unwrap();
        wait("the banner is out and flushing");
        write_row(&second, TableKind::BeaconImports, "two\n").unwrap();
        go_on.send(()).unwrap();
        finished
            .recv_timeout(Duration::from_secs(10))
            .expect("the nested write returned");
        let header = table_header(TableKind::BeaconImports, false, false);
        assert_eq!(
            second_console.text(),
            format!("── 2026-12-16 UTC ──\n{header}one\n{banner}{header}two\n")
        );
    }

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
