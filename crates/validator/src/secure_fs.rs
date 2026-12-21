//! Helpers for writing files that hold secrets or decide what a validator
//! signs: the API token, imported keystores and their passwords, and the
//! validator definitions file, and the slashing-protection record.
//!
//! `std::fs::write` and `File::create` land at whatever mode the platform
//! default gives them, `0644` under a standard umask on unix, which makes
//! every one of those files readable by any other local account. Lighthouse's
//! convention here is `0600`; everything in this crate that writes such a
//! file must go through one of these two functions instead, to actually
//! follow that convention rather than only claim to.
//! [`write_private_no_symlink`] is public for the binary's one secret of its
//! own, the node key it stores in `--data-dir` when `--node-key` is absent.
//!
//! Both also flush what they wrote to the device before returning. An
//! imported keystore and its password are named by a definitions entry that
//! is made durable right after them (see [`write_private_durably`]), and an
//! entry that outlived the data it names is a keystore the next start cannot
//! read.

use std::path::Path;

/// Write `contents` to `file` and flush them to the device.
fn write_durably(mut file: std::fs::File, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write as _;
    file.write_all(contents.as_ref())?;
    file.sync_all()
}

/// Write `contents` at mode `0600` on unix, replacing whatever is at `path`.
///
/// For a file this crate is the sole, trusted writer of and is willing to
/// overwrite outright: the API token. It is not named from
/// attacker-influenced input, so there is no symlink concern; see
/// [`write_private_no_symlink`] for the files that are, and
/// [`write_private_durably`] for the ones whose loss would change what a
/// validator signs.
///
/// On unix it goes through [`write_private_durably`] all the same, so a
/// write cut partway leaves the old file or none, never a truncated one. The
/// token is written during startup, which a shutdown signal ends at once.
/// Off unix the file is created or truncated in place.
#[cfg(unix)]
pub(crate) fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_private_durably(path, contents).map_err(|err| err.source)
}

#[cfg(not(unix))]
pub(crate) fn write_private(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_durably(std::fs::File::create(path)?, contents)
}

/// Write `contents` at mode `0600`, refusing to follow an existing symlink at
/// `path`.
///
/// For the imported keystore and password files, whose names are derived
/// from the public key and are therefore predictable: an attacker able to
/// place a symlink at one of these paths ahead of a legitimate import must
/// not be able to redirect the write to an arbitrary target the operator can
/// write to. `O_NOFOLLOW` refuses to open the path at all when its final
/// component is a symlink, but still opens and truncates an existing regular
/// file, so re-importing the same key (the common case: rotating its
/// password, or simply retrying) overwrites its files exactly as before
/// rather than failing.
///
/// Also for the `.tmp` sibling of the binary's stored node key, which is
/// renamed into place (preserving the mode set here). Its name is fixed, and
/// the RocksDB lock the binary holds while writing it only keeps out another
/// ethlambda process, not any other local writer that could place a symlink
/// there; a leftover regular file from an interrupted start is still
/// truncated and reused.
#[cfg(unix)]
pub fn write_private_no_symlink(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt as _;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    write_durably(file, contents)
}

#[cfg(not(unix))]
pub fn write_private_no_symlink(path: &Path, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    write_durably(std::fs::File::create(path)?, contents)
}

/// Why [`write_private_durably`] failed, and whether the file had already
/// been replaced when it did.
#[derive(Debug)]
pub(crate) struct DurableWriteError {
    pub(crate) source: std::io::Error,
    /// The rename had happened: the new file is at its path, and only the
    /// directory flush that makes the rename survive a power loss failed.
    /// Until the next successful flush the file on disk may be either one.
    pub(crate) after_rename: bool,
}

impl std::fmt::Display for DurableWriteError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.after_rename {
            write!(
                f,
                "written, but the directory could not be flushed, so the write may not survive \
                 a power loss: {}",
                self.source
            )
        } else {
            self.source.fmt(f)
        }
    }
}

impl std::error::Error for DurableWriteError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Replace the file at `path` with `contents` so that a crash or power loss
/// leaves either the old file or the new one, never a mixture, and so that a
/// return of `Ok` means the new one is on disk. An error says whether the
/// file was already replaced when it failed (see [`DurableWriteError`]):
/// before the rename nothing at `path` changed; after it, only the flush that
/// makes the rename durable is missing. Unix only: elsewhere nothing is
/// touched and the write fails up front.
///
/// Written to a sibling `.tmp` created fresh at mode `0600`, flushed, renamed
/// over `path`, and then the directory is flushed so the rename itself
/// survives. For files whose loss or truncation would change what a validator
/// signs: the slashing-protection record and the validator definitions file.
///
/// The temporary is always a new file: whatever is at its path first, a
/// leftover of a write that crashed partway, or something planted there, is
/// removed, never reopened. A mode given at creation applies only at
/// creation, so reopening a leftover would carry its mode, whatever that was,
/// into the renamed record; and `O_EXCL` does not follow a symlink, so the
/// write cannot be redirected through one either. A write that fails before
/// the rename removes its temporary again, best effort.
#[cfg(unix)]
pub(crate) fn write_private_durably(
    path: &Path,
    contents: impl AsRef<[u8]>,
) -> Result<(), DurableWriteError> {
    use std::io::Write as _;
    let before = |source| DurableWriteError {
        source,
        after_rename: false,
    };
    let mut name = path.file_name().unwrap_or_default().to_os_string();
    name.push(".tmp");
    let temporary = path.with_file_name(name);

    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => return Err(before(err)),
    }
    let staged = (|| {
        let mut file = create_private(&temporary)?;
        file.write_all(contents.as_ref())?;
        file.sync_all()
    })()
    .and_then(|()| std::fs::rename(&temporary, path));
    if let Err(source) = staged {
        let _ = std::fs::remove_file(&temporary);
        return Err(before(source));
    }
    // `Path::new("record.json").parent()` is `Some("")`, not `None`, and
    // opening "" fails; the current directory is what it means.
    let directory = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    sync_directory(directory).map_err(|source| DurableWriteError {
        source,
        after_rename: true,
    })
}

/// Off unix the directory flush is not implemented, so the write is refused
/// before anything is touched rather than answer `Ok` for a rename that may
/// not have reached the disk.
#[cfg(not(unix))]
pub(crate) fn write_private_durably(
    _path: &Path,
    _contents: impl AsRef<[u8]>,
) -> Result<(), DurableWriteError> {
    Err(DurableWriteError {
        source: std::io::Error::new(
            std::io::ErrorKind::Unsupported,
            "durable writes are only implemented on unix",
        ),
        after_rename: false,
    })
}

/// Create a new file at `path`, readable by its owner alone, refusing
/// whatever is already there, a symlink included.
#[cfg(unix)]
pub(crate) fn create_private(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

/// Refused off unix, where no mode is set at creation.
#[cfg(not(unix))]
pub(crate) fn create_private(_path: &Path) -> std::io::Result<std::fs::File> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "private files are only implemented on unix",
    ))
}

/// Flush the directory, so a rename into it, or a file created in it, is
/// itself durable.
///
/// `File::sync_all` is `fsync` everywhere but macOS, where it is
/// `F_FULLFSYNC`, the only request there that reaches the disk rather than
/// the drive's cache, and the one the file's own flush above already relies
/// on. Some macOS filesystems refuse that request for a directory, so there a
/// plain `fsync` is tried next: it is the best those offer, and the original
/// error is kept if even that fails. Only there: on Linux the two are the
/// same call, and a second `fsync` after a failed one can answer success
/// while the kernel has already dropped the writeback error with the data,
/// which would make a flush that did not happen look durable.
#[cfg(unix)]
pub(crate) fn sync_directory(directory: &Path) -> std::io::Result<()> {
    let directory = std::fs::File::open(directory)?;
    let result = directory.sync_all();
    #[cfg(target_os = "macos")]
    let result = result.or_else(|full_sync| {
        use std::os::fd::AsRawFd as _;
        // SAFETY: the descriptor is owned by `directory`, which outlives the call.
        if unsafe { libc::fsync(directory.as_raw_fd()) } == 0 {
            Ok(())
        } else {
            Err(full_sync)
        }
    });
    result
}

/// Makes sure `directory` exists, creating it and any missing parent at mode
/// 0700, for a directory that will hold secrets, and that its place in the
/// tree is durable: the directory above it is flushed, and so is each one
/// above that this process may have created an entry in
/// ([`holders_of_entries`]). So neither the new directory nor a parent
/// created with it is lost with a file written into it next.
///
/// That holds for a directory that was already there too. A client killed
/// between creating directories and flushing them leaves them looking, to
/// the next call, like directories that were always there, and no later
/// write would flush their entries: an import would succeed, and a power cut
/// after it could take the whole secrets path while keeping the definitions
/// entry that names a password in it. A directory whose chain this process
/// has flushed once is not flushed again.
///
/// A failure, creating one of them or flushing, takes the directories
/// created here away again, so the retry starts from what was there before.
#[cfg(unix)]
pub(crate) fn create_private_dir_all(directory: &Path) -> std::io::Result<()> {
    /// The directories this process has made durable.
    static DURABLE: std::sync::LazyLock<DurableDirectories> =
        std::sync::LazyLock::new(DurableDirectories::default);
    create_private_dir_all_once(directory, &DURABLE, make_private_dir, sync_directory)
}

/// Directories, by their real paths, whose place in the tree was flushed.
#[cfg(unix)]
type DurableDirectories = std::sync::Mutex<std::collections::HashSet<std::path::PathBuf>>;

/// [`create_private_dir_all`], leaving a directory `durable` already holds
/// as it is and adding the one made durable here.
#[cfg(unix)]
fn create_private_dir_all_once(
    directory: &Path,
    durable: &DurableDirectories,
    make: impl Fn(&Path) -> std::io::Result<()>,
    flush: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::sync::PoisonError;
    // A directory removed since is not found by its real path, and is
    // created and flushed again.
    if let Ok(real) = directory.canonicalize()
        && real.is_dir()
        && durable
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .contains(&real)
    {
        return Ok(());
    }
    create_private_dir_all_with(directory, make, flush)?;
    let real = directory.canonicalize()?;
    durable
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .insert(real);
    Ok(())
}

/// One directory at mode 0700, in a parent that exists.
#[cfg(unix)]
fn make_private_dir(directory: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt as _;
    std::fs::DirBuilder::new().mode(0o700).create(directory)
}

/// [`create_private_dir_all`] without its memory of what is durable,
/// creating each directory with `make` and flushing each with `flush`.
///
/// The directories are created one at a time, not by one recursive call:
/// that call can fail having created some of them, and does not say which.
#[cfg(unix)]
fn create_private_dir_all_with(
    directory: &Path,
    make: impl Fn(&Path) -> std::io::Result<()>,
    flush: impl Fn(&Path) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let mut created = Vec::new();
    let made = if directory.is_dir() {
        Ok(())
    } else {
        // What is missing, deepest first: the last of these parents is the
        // one that already existed.
        let parents = parents_of_missing(directory);
        let missing_parents = &parents[..parents.len().saturating_sub(1)];
        let missing: Vec<std::path::PathBuf> = std::iter::once(directory.to_path_buf())
            .chain(missing_parents.iter().cloned())
            .collect();
        missing.into_iter().rev().try_for_each(|path| {
            match make(&path) {
                Ok(()) => created.push(path),
                // Something else created it since the look above. It is not
                // this call's to take away, and its entry is flushed below
                // all the same.
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists && path.is_dir() => {}
                Err(err) => return Err(err),
            }
            Ok(())
        })
    };
    let done = made
        .and_then(|()| holders_of_entries(directory))
        .and_then(|holders| holders.iter().try_for_each(|holder| flush(holder)));
    if done.is_err() {
        // Deepest first, and only what this call created. Each is empty, so
        // a directory something else has since written into stays.
        for path in created.iter().rev() {
            let _ = std::fs::remove_dir(path);
        }
    }
    done
}

/// The directories to flush for `directory`, which exists, to be durable,
/// deepest first: the one holding its entry, the one holding that one's, and
/// so on up, by their real paths.
///
/// Which of them an earlier call created and never flushed is not recorded
/// anywhere, so the walk goes as far as this process could have created
/// anything: it stops at the first directory the process may not write to,
/// where it can have added no entry, and at the top of the filesystem
/// `directory` is on, since a directory is created on its parent's. Flushing
/// a directory whose entries are durable already costs little; one further
/// up, on a filesystem of another kind, is not this function's to touch.
#[cfg(unix)]
fn holders_of_entries(directory: &Path) -> std::io::Result<Vec<std::path::PathBuf>> {
    use std::os::unix::fs::MetadataExt as _;
    let real = directory.canonicalize()?;
    let device = std::fs::metadata(&real)?.dev();
    let mut holders = Vec::new();
    for holder in real.ancestors().skip(1) {
        let same_filesystem =
            std::fs::metadata(holder).is_ok_and(|metadata| metadata.dev() == device);
        if !same_filesystem || !may_write(holder) {
            break;
        }
        holders.push(holder.to_path_buf());
    }
    Ok(holders)
}

/// Whether the process, as the user it runs as, may add an entry to
/// `directory`.
#[cfg(unix)]
fn may_write(directory: &Path) -> bool {
    use std::os::unix::ffi::OsStrExt as _;
    let Ok(path) = std::ffi::CString::new(directory.as_os_str().as_bytes()) else {
        return false;
    };
    // SAFETY: `path` is a NUL-terminated string that outlives the call.
    unsafe { libc::faccessat(libc::AT_FDCWD, path.as_ptr(), libc::W_OK, libc::AT_EACCESS) == 0 }
}

/// The directories that gain an entry when `directory` and its missing
/// parents are created: its ancestors up to and including the first that
/// exists. A bare relative name's parent is the working directory.
#[cfg(unix)]
fn parents_of_missing(directory: &Path) -> Vec<std::path::PathBuf> {
    let mut parents = Vec::new();
    for ancestor in directory.ancestors().skip(1) {
        let ancestor = if ancestor.as_os_str().is_empty() {
            Path::new(".")
        } else {
            ancestor
        };
        parents.push(ancestor.to_path_buf());
        if ancestor.is_dir() {
            break;
        }
    }
    parents
}

#[cfg(not(unix))]
pub(crate) fn create_private_dir_all(directory: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(directory)
}

/// Refused, as [`write_private_durably`] is off unix and for its reason: an
/// `Ok` here would vouch for a flush that did not happen.
#[cfg(not(unix))]
pub(crate) fn sync_directory(_directory: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "flushing a directory is only implemented on unix",
    ))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt as _;

    /// A temporary directory and its real path, which is what the flushes
    /// are given: macOS keeps its temporary directories behind a symlink.
    fn real_temp_dir() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().expect("temp dir");
        let real = dir.path().canonicalize().expect("real path");
        (dir, real)
    }

    /// Makes sure `directory` exists and returns the directories flushed for
    /// it.
    fn flushed_creating(directory: &Path) -> Vec<std::path::PathBuf> {
        let flushed = std::cell::RefCell::new(Vec::new());
        create_private_dir_all_with(directory, make_private_dir, |parent| {
            flushed.borrow_mut().push(parent.to_path_buf());
            sync_directory(parent)
        })
        .expect("creates and flushes");
        assert!(directory.is_dir());
        flushed.into_inner()
    }

    /// `flushed` starts with `expected`, deepest first. What follows are the
    /// directories above the test's own, which the walk goes on through.
    #[track_caller]
    fn assert_flushed_first(flushed: &[std::path::PathBuf], expected: &[std::path::PathBuf]) {
        assert!(
            flushed.starts_with(expected),
            "flushed {flushed:?}, expected first {expected:?}"
        );
    }

    /// Each directory created has its entry in the one above it, so every
    /// one of those is flushed, down from the first that already existed.
    #[test]
    fn every_directory_gaining_an_entry_is_flushed() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("b").join("secrets");
        let gaining = [root.join("a").join("b"), root.join("a"), root.clone()];
        assert_eq!(parents_of_missing(&nested), gaining);
        assert_flushed_first(&flushed_creating(&nested), &gaining);
        // A bare relative name is created in the working directory.
        assert_eq!(
            parents_of_missing(Path::new("no-such-directory-here")),
            [Path::new(".")]
        );
    }

    /// A client killed between creating the directories and flushing them
    /// leaves them in place with nothing to say their entries were never
    /// flushed. The next call finds the directory there and flushes the
    /// entries above it all the same.
    #[test]
    fn a_directory_already_there_has_the_entries_above_it_flushed() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("b").join("secrets");
        // What the killed call left: every directory, and no flush.
        for created in [root.join("a"), root.join("a").join("b"), nested.clone()] {
            make_private_dir(&created).expect("creates");
        }
        let gaining = [root.join("a").join("b"), root.join("a"), root.clone()];
        assert_flushed_first(&flushed_creating(&nested), &gaining);

        // And when only a parent outlived the call, its entry is flushed
        // with the ones created now.
        let (_dir, root) = real_temp_dir();
        make_private_dir(&root.join("a")).expect("creates");
        let nested = root.join("a").join("secrets");
        assert_flushed_first(&flushed_creating(&nested), &[root.join("a"), root.clone()]);
    }

    /// A flush that fails for a directory that was already there is the
    /// call's failure, and the directory stays: it was not this call's.
    #[test]
    fn a_failed_flush_above_a_directory_already_there_fails_the_call() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("secrets");
        std::fs::create_dir_all(&nested).expect("creates");
        let failed = create_private_dir_all_with(&nested, make_private_dir, |parent| {
            if parent == root {
                return Err(std::io::Error::other("the flush failed"));
            }
            sync_directory(parent)
        });
        assert_eq!(failed.expect_err("fails").to_string(), "the flush failed");
        assert!(nested.is_dir());
    }

    /// The walk up stops at a directory the process may not write to: it can
    /// have created nothing there, and nothing above it.
    #[test]
    fn the_flushes_stop_where_the_process_could_have_created_nothing() {
        // SAFETY: no arguments, no failure.
        if unsafe { libc::geteuid() } == 0 {
            // Root may write anywhere, so nothing stops its walk.
            return;
        }
        let (_dir, root) = real_temp_dir();
        let (locked, inner) = (root.join("locked"), root.join("locked").join("inner"));
        let nested = inner.join("secrets");
        std::fs::create_dir_all(&nested).expect("creates");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o500)).expect("chmod");
        let holders = holders_of_entries(&nested);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        assert_eq!(holders.expect("walks"), [inner]);
    }

    /// A directory this process made durable once is not flushed again by
    /// the imports that follow, and one removed since is.
    #[test]
    fn a_directory_made_durable_is_flushed_once() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("secrets");
        let durable = DurableDirectories::default();
        let flushes = std::cell::Cell::new(0);
        let ensure = || {
            create_private_dir_all_once(&nested, &durable, make_private_dir, |parent| {
                flushes.set(flushes.get() + 1);
                sync_directory(parent)
            })
        };
        ensure().expect("creates and flushes");
        let first = flushes.replace(0);
        assert!(first >= 2, "flushed {first}");
        ensure().expect("is there");
        assert_eq!(flushes.get(), 0, "nothing more to flush");

        std::fs::remove_dir(&nested).expect("removes");
        ensure().expect("creates and flushes again");
        assert_eq!(flushes.get(), first);
    }

    /// A flush that fails is not recorded as made, so the retry flushes.
    #[test]
    fn a_failed_flush_is_not_remembered_as_durable() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("secrets");
        std::fs::create_dir(&nested).expect("creates");
        let durable = DurableDirectories::default();
        let failed = create_private_dir_all_once(&nested, &durable, make_private_dir, |_| {
            Err(std::io::Error::other("the flush failed"))
        });
        assert_eq!(failed.expect_err("fails").to_string(), "the flush failed");
        let flushes = std::cell::Cell::new(0);
        create_private_dir_all_once(&nested, &durable, make_private_dir, |parent| {
            flushes.set(flushes.get() + 1);
            sync_directory(parent)
        })
        .expect("flushes");
        assert!(flushes.get() >= 1);
    }

    /// A flush that fails leaves none of the directories it was for behind,
    /// so the call that retries creates them again and flushes every one.
    #[test]
    fn a_failed_flush_is_not_forgotten_by_the_retry() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("b").join("secrets");
        let failing = root.join("a");
        let failed = create_private_dir_all_with(&nested, make_private_dir, |parent| {
            if parent == failing {
                return Err(std::io::Error::other("the flush failed"));
            }
            sync_directory(parent)
        });
        assert_eq!(failed.expect_err("fails").to_string(), "the flush failed");
        assert!(!failing.exists(), "nothing created is left behind");
        assert!(root.is_dir(), "what was there before stays");

        let gaining = [root.join("a").join("b"), root.join("a"), root.clone()];
        assert_flushed_first(&flushed_creating(&nested), &gaining);
    }

    /// Creating the directories can fail part way, with the disk full after
    /// the first of them. The ones already created are taken away with the
    /// error, so the retry starts from what was there before.
    #[test]
    fn a_creation_that_fails_part_way_is_not_forgotten_by_the_retry() {
        let (_dir, root) = real_temp_dir();
        let nested = root.join("a").join("b").join("secrets");
        let made = std::cell::RefCell::new(Vec::new());
        let failed = create_private_dir_all_with(
            &nested,
            |directory| {
                if directory == nested {
                    return Err(std::io::Error::other("no space left"));
                }
                made.borrow_mut().push(directory.to_path_buf());
                make_private_dir(directory)
            },
            |_| panic!("nothing is flushed for a creation that failed"),
        );
        assert_eq!(failed.expect_err("fails").to_string(), "no space left");
        let (first, second) = (root.join("a"), root.join("a").join("b"));
        assert_eq!(made.into_inner(), [first.clone(), second.clone()]);
        assert!(!first.exists(), "nothing created is left behind");
        assert!(root.is_dir(), "what was there before stays");

        assert_flushed_first(&flushed_creating(&nested), &[second, first, root.clone()]);
    }

    /// A directory something else creates between the look and the creation
    /// is not an error, is not taken away when a later step fails, and has
    /// its entry flushed like the others.
    #[test]
    fn a_directory_created_meanwhile_is_kept_and_its_entry_flushed() {
        let (_dir, root) = real_temp_dir();
        let (first, nested) = (root.join("a"), root.join("a").join("secrets"));
        let racing = |directory: &Path| {
            if directory == first {
                make_private_dir(directory)?;
                return Err(std::io::ErrorKind::AlreadyExists.into());
            }
            make_private_dir(directory)
        };
        let failed = create_private_dir_all_with(&nested, racing, |parent| {
            if parent == root {
                return Err(std::io::Error::other("the flush failed"));
            }
            sync_directory(parent)
        });
        assert_eq!(failed.expect_err("fails").to_string(), "the flush failed");
        assert!(first.is_dir(), "another's directory stays");
        assert!(!nested.exists(), "this call's own does not");

        assert_flushed_first(&flushed_creating(&nested), &[first.clone(), root.clone()]);
    }

    #[test]
    fn create_private_dir_all_creates_missing_directories_at_mode_0700() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("a").join("secrets");
        create_private_dir_all(&path).expect("creates");
        for created in [&path, &dir.path().join("a")] {
            let mode = std::fs::metadata(created)
                .expect("stat")
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o700);
        }
        // One that is already there is left as it is.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o750)).expect("chmod");
        create_private_dir_all(&path).expect("exists");
        let mode = std::fs::metadata(&path).expect("stat").permissions().mode();
        assert_eq!(mode & 0o777, 0o750);
    }

    #[test]
    fn write_private_creates_a_mode_0600_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("secret");
        write_private(&path, "shh").expect("writes");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
        assert_eq!(std::fs::read_to_string(&path).expect("reads"), "shh");
    }

    /// An import flushes the directory its password file was created in
    /// before the definitions entry naming that file is made durable, and
    /// fails if it cannot. A platform that refused to flush a directory
    /// would therefore fail every import, and this is where that would show.
    #[test]
    fn sync_directory_flushes_a_directory_a_file_was_created_in() {
        let dir = tempfile::tempdir().expect("temp dir");
        write_private_no_symlink(&dir.path().join("secret"), "shh").expect("writes");
        sync_directory(dir.path()).expect("a directory can be flushed");
    }

    #[test]
    fn write_private_durably_replaces_the_file_at_mode_0600() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("record");
        write_private_durably(&path, "first").expect("writes");
        write_private_durably(&path, "second").expect("replaces");

        assert_eq!(std::fs::read_to_string(&path).expect("reads"), "second");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
        assert!(
            !dir.path().join("record.tmp").exists(),
            "the temporary file is renamed away"
        );
    }

    #[test]
    fn write_private_durably_never_inherits_a_leftover_temporary_file_mode() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("record");
        // A write that crashed partway, under a permissive umask.
        let leftover = dir.path().join("record.tmp");
        std::fs::write(&leftover, "half").expect("writes leftover");
        std::fs::set_permissions(&leftover, std::fs::Permissions::from_mode(0o644)).expect("chmod");

        write_private_durably(&path, "whole").expect("writes");

        assert_eq!(std::fs::read_to_string(&path).expect("reads"), "whole");
        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
    }

    #[test]
    fn write_private_durably_does_not_write_through_a_symlink_at_the_temporary_path() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("target");
        std::fs::write(&target, "untouched").expect("writes target");
        let path = dir.path().join("record");
        std::os::unix::fs::symlink(&target, dir.path().join("record.tmp")).expect("symlinks");

        write_private_durably(&path, "whole").expect("writes");

        assert_eq!(std::fs::read_to_string(&path).expect("reads"), "whole");
        assert_eq!(
            std::fs::read_to_string(&target).expect("reads"),
            "untouched",
            "the symlink target must be untouched"
        );
    }

    /// A write that fails before the rename takes its temporary with it, and
    /// says the file was not replaced.
    #[test]
    fn a_write_that_fails_before_the_rename_leaves_no_temporary() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("record");
        std::fs::create_dir(&path).expect("a directory in the file's place");

        let err = write_private_durably(&path, "x").expect_err("cannot rename over a directory");

        assert!(!err.after_rename, "{err}");
        assert!(!path.with_file_name("record.tmp").exists());
        assert!(path.is_dir(), "the directory is untouched");
    }

    #[test]
    fn write_private_no_symlink_creates_a_mode_0600_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("secret");
        write_private_no_symlink(&path, "shh").expect("writes");

        let mode = std::fs::metadata(&path)
            .expect("metadata")
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600, "got {mode:o}");
    }

    #[test]
    fn write_private_no_symlink_overwrites_an_existing_regular_file() {
        let dir = tempfile::tempdir().expect("temp dir");
        let path = dir.path().join("secret");
        write_private_no_symlink(&path, "first").expect("writes");
        write_private_no_symlink(&path, "second").expect("overwrites");

        assert_eq!(std::fs::read_to_string(&path).expect("reads"), "second");
    }

    #[test]
    fn write_private_no_symlink_refuses_to_follow_a_symlink() {
        let dir = tempfile::tempdir().expect("temp dir");
        let target = dir.path().join("target");
        std::fs::write(&target, "untouched").expect("writes target");
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).expect("symlinks");

        let err = write_private_no_symlink(&link, "attacker-controlled")
            .expect_err("must refuse to follow the symlink");
        // `ErrorKind::FilesystemLoop` (the natural match for `O_NOFOLLOW`'s
        // `ELOOP`) is still unstable as of this toolchain, so match the raw
        // OS error instead.
        assert_eq!(err.raw_os_error(), Some(libc::ELOOP));
        assert_eq!(
            std::fs::read_to_string(&target).expect("reads"),
            "untouched",
            "the symlink target must be untouched"
        );
    }
}
