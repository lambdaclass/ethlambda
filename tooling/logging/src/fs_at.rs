//! Descriptor-relative file operations. A directory is opened once and every
//! entry is then reached through that open handle (`openat`, `renameat`,
//! `linkat`, `unlinkat`, `mkdirat`), so a directory renamed, replaced or
//! turned into a symbolic link after it was opened is never followed, and no
//! entry is ever looked up by a path another process can change in between.
//!
//! Entry names are single path components, checked before any system call.
//! On Unix a name only ever reaches `openat` and its kin, never a path join,
//! so [`check_component`] refuses what `openat` would read as more than one
//! entry: empty names, `.`, `..`, a `/` and a NUL byte (a `:` or a `\` there
//! is an ordinary character, as in an operator's `--log.dir`). Every name
//! that is joined to a path (every operation on other platforms) and every
//! relative path from outside the node (`log_parser`'s confined reads, on
//! every platform) goes through the stricter [`check_name`], which also
//! refuses `\` and `:`, so a name can never turn into a root, a drive
//! (`C:foo`) or a second component once joined. Every entry open adds
//! `O_NOFOLLOW`, so a symbolic link is refused whatever it points to.
//!
//! The log directory itself ([`LogDir`]) is reached the same way: one
//! component at a time, never through a link, opened once at startup and
//! shared by every writer, so nothing ever looks it up by path again.
//! Publication goes through a private staging directory ([`Dir::create_staging`])
//! no other user can enter, and deletion only removes an entry that is still
//! the file this process opened and locked ([`Dir::claim_for_deletion`]), and
//! only in a directory no other user can add, rename or remove entries in
//! ([`Dir::is_replacement_controlled`]). On macOS both checks also refuse a
//! directory carrying an access control list, which can grant what
//! the mode bits withhold.
//!
//! Where there is no descriptor-relative API (non-Unix targets) the same
//! operations go through paths, with the link checks done by `lstat` first
//! and every name checked before it is joined. That is a platform boundary:
//! a directory there is not pinned once opened, and there are no owner or
//! mode bits to read, so nothing verifies that a staging directory is
//! private to this user or that no other user can replace an entry; only
//! that each one is a real directory and not a link.

use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::{Path, PathBuf},
    sync::Arc,
};

/// Attempts [`Dir::create_temp`] makes before giving up when every name it
/// tried was taken.
const TEMP_NAME_ATTEMPTS: u32 = 64;

fn invalid_name(why: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// Refuses what `openat` would not read as one entry of the directory:
/// empty, `.`, `..`, a `/` or a NUL byte. Enough where a name is never joined
/// to a path (the Unix descriptor-relative calls); see [`check_name`] for
/// every other use.
fn check_component(name: &OsStr) -> io::Result<()> {
    let text = name.as_encoded_bytes();
    if text.is_empty() || text == b"." || text == b".." {
        return Err(invalid_name("not a single path component"));
    }
    if text.contains(&0) {
        return Err(invalid_name("path contains a NUL byte"));
    }
    if text.contains(&b'/') {
        return Err(invalid_name("not a single path component"));
    }
    Ok(())
}

/// Refuses anything but one ordinary path component, for a name that is
/// joined to a path or comes from outside the node: what [`check_component`]
/// refuses, and any `\` or `:`, on every platform. On Windows each gives a
/// name on its own a meaning `PathBuf::join` acts on (a second component, a
/// root, a drive such as `C:foo`, or an alternate data stream), and a joined
/// name that has one replaces the directory it was meant to sit in. What is
/// left must still read as one `Component::Normal` on its own.
pub(crate) fn check_name(name: &OsStr) -> io::Result<()> {
    use std::path::Component;

    check_component(name)?;
    let text = name.as_encoded_bytes();
    if text.iter().any(|byte| matches!(byte, b'\\' | b':')) {
        return Err(invalid_name(
            "not a single path component: '/', '\\' and ':' are refused",
        ));
    }
    let mut components = Path::new(name).components();
    match (components.next(), components.next()) {
        (Some(Component::Normal(_)), None) => Ok(()),
        _ => Err(invalid_name("not a single path component")),
    }
}

/// A name no other call in this process uses: `<prefix>.<pid>.<n>.tmp`.
fn temp_name(prefix: &str) -> OsString {
    OsString::from(format!(
        "{prefix}.{}.{}.tmp",
        std::process::id(),
        next_unique()
    ))
}

/// A number no other call in this process gets.
fn next_unique() -> u64 {
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// The name of a staging directory: `.staging.<pid>.<n>`.
fn staging_name() -> OsString {
    OsString::from(format!(".staging.{}.{}", std::process::id(), next_unique()))
}

/// The error for a symbolic link met while walking the operator's `path`.
fn link_refused(path: &Path, name: &OsStr) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!(
            "{} holds a symbolic link ({}); the directory is opened without \
             following links, so pass its resolved path",
            path.display(),
            Path::new(name).display()
        ),
    )
}

fn parent_dir_refused(path: &Path) -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidInput,
        format!("{} holds a `..` component", path.display()),
    )
}

#[cfg(unix)]
mod imp {
    use std::{
        ffi::{CStr, CString, OsStr, OsString},
        fs::File,
        io,
        os::unix::{
            ffi::{OsStrExt, OsStringExt},
            io::{AsRawFd, FromRawFd},
        },
        path::Path,
    };

    use super::{
        TEMP_NAME_ATTEMPTS, check_component, invalid_name, link_refused, parent_dir_refused,
        temp_name,
    };

    /// How a walk opens the components above its last one: only to search
    /// them. On Linux `O_PATH` needs no read permission on the directory
    /// (search permission, as a path lookup needs, is enough), so a walk
    /// reaches every directory a path lookup reaches; elsewhere `O_RDONLY`.
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const SEARCH_ONLY: libc::c_int = libc::O_PATH;
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    const SEARCH_ONLY: libc::c_int = libc::O_RDONLY;

    /// `name` for a descriptor-relative call: never joined to a path, so
    /// [`check_component`] is the check.
    fn c_name(name: &OsStr) -> io::Result<CString> {
        check_component(name)?;
        CString::new(name.as_bytes()).map_err(|_| invalid_name("path contains a NUL byte"))
    }

    /// Runs `call` until it stops failing with `EINTR`.
    fn retry<T>(mut call: impl FnMut() -> io::Result<T>) -> io::Result<T> {
        loop {
            match call() {
                Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                other => return other,
            }
        }
    }

    /// `openat(dir, name, flags, mode)` as an owned `File`.
    fn raw_openat(
        dir: libc::c_int,
        name: &CStr,
        flags: libc::c_int,
        mode: u32,
    ) -> io::Result<File> {
        retry(|| {
            // SAFETY: `name` is NUL-terminated and outlives the call; `dir`
            // is a descriptor the caller keeps open for the call. The mode is
            // passed as `c_uint`, the promoted type of the variadic argument
            // on every Unix (`mode_t` is 16 bits on macOS). A non-negative
            // result is a new descriptor nothing else owns, so the `File`
            // takes sole ownership and closes it on drop.
            let fd = unsafe { libc::openat(dir, name.as_ptr(), flags, mode as libc::c_uint) };
            if fd >= 0 {
                Ok(unsafe { File::from_raw_fd(fd) })
            } else {
                Err(io::Error::last_os_error())
            }
        })
    }

    fn check(result: libc::c_int) -> io::Result<()> {
        if result == 0 {
            Ok(())
        } else {
            Err(io::Error::last_os_error())
        }
    }

    /// Clears `errno`, so a `NULL` from `readdir` can be told apart from an
    /// error.
    fn clear_errno() {
        // SAFETY: each function returns this thread's `errno` location. The
        // accessor per target is the locked `libc`'s (0.2.186): DragonFly
        // declares `__errno_location`, Android `__errno`.
        #[cfg(any(target_os = "linux", target_os = "emscripten", target_os = "dragonfly"))]
        unsafe {
            *libc::__errno_location() = 0;
        }
        #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
        unsafe {
            *libc::__error() = 0;
        }
        #[cfg(any(target_os = "netbsd", target_os = "openbsd", target_os = "android"))]
        unsafe {
            *libc::__errno() = 0;
        }
    }

    /// Whether the open directory `file` carries an extended access control
    /// list, read from the descriptor (`acl_get_fd_np`), never by path. On
    /// macOS an entry can let another user add, rename or remove entries
    /// whatever the mode bits say, and a directory made inside one can
    /// inherit it, so any list counts, deny-only ones included. Only a `NULL`
    /// list with `ENOENT` means none: any list read is a list (Darwin answers
    /// `NULL` and `ENOENT` once its last entry is removed), and is never
    /// looked into for entries. `Err` when the answer cannot be read, which
    /// callers take as a refusal.
    #[cfg(target_os = "macos")]
    fn has_extended_acl(file: &File) -> io::Result<bool> {
        use std::ffi::c_void;

        // From <sys/acl.h>: `acl_type_t` is a C enum (an `int`), `acl_t` an
        // opaque pointer, both in libSystem.
        const ACL_TYPE_EXTENDED: libc::c_int = 0x0000_0100;
        unsafe extern "C" {
            fn acl_get_fd_np(fd: libc::c_int, acl_type: libc::c_int) -> *mut c_void;
            fn acl_free(object: *mut c_void) -> libc::c_int;
        }

        // Cleared first, so a `NULL` that set no `errno` is an error, never
        // a stale `ENOENT` read as "no list".
        clear_errno();
        // SAFETY: the descriptor stays open for the call. A non-null result
        // is a list this call owns, freed below.
        let acl = unsafe { acl_get_fd_np(file.as_raw_fd(), ACL_TYPE_EXTENDED) };
        if acl.is_null() {
            let error = io::Error::last_os_error();
            // No extended list at all: what nearly every directory has.
            return match error.raw_os_error() {
                Some(libc::ENOENT) => Ok(false),
                _ => Err(error),
            };
        }
        // SAFETY: `acl` came from `acl_get_fd_np` and is freed once, here.
        unsafe { acl_free(acl) };
        Ok(true)
    }

    /// An open directory every operation goes through.
    #[derive(Debug)]
    pub(crate) struct Dir {
        file: File,
    }

    impl Dir {
        /// The directory at `path`, the operator's own (links in it are
        /// followed), opened as it is now: `O_RDONLY | O_DIRECTORY |
        /// O_CLOEXEC`.
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            let path = CString::new(path.as_os_str().as_bytes())
                .map_err(|_| invalid_name("path contains a NUL byte"))?;
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
            let file = raw_openat(libc::AT_FDCWD, &path, flags, 0)?;
            Self::from_directory(file)
        }

        fn from_directory(file: File) -> io::Result<Self> {
            if file.metadata()?.is_dir() {
                Ok(Self { file })
            } else {
                Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "not a directory",
                ))
            }
        }

        /// The operator's directory `path`, reached one component at a time
        /// from `/` (an absolute path) or the working directory, each opened
        /// through its parent's handle with `O_DIRECTORY | O_NOFOLLOW`: a
        /// symbolic link at any component, the last one included, is
        /// refused wherever it points, and so is `..`. With `create`, a
        /// missing component is made (`mkdirat`, mode `0o755` less the
        /// umask) through its parent's handle before it is opened: never
        /// writable by the group or anyone else, whatever the umask, so a
        /// directory this makes is one retention runs in
        /// ([`Dir::is_replacement_controlled`]).
        pub(crate) fn open_confined(path: &Path, create: bool) -> io::Result<Self> {
            use std::path::Component;

            if path.as_os_str().is_empty() {
                return Err(invalid_name("empty path"));
            }
            let names: Vec<&OsStr> = path
                .components()
                .filter_map(|component| match component {
                    Component::Normal(name) => Some(Ok(name)),
                    Component::ParentDir => Some(Err(parent_dir_refused(path))),
                    Component::RootDir | Component::CurDir | Component::Prefix(_) => None,
                })
                .collect::<io::Result<_>>()?;
            let start = if path.has_root() { c"/" } else { c"." };
            let search = SEARCH_ONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
            let flags = if names.is_empty() {
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC
            } else {
                search
            };
            let mut dir = Self::from_directory(raw_openat(libc::AT_FDCWD, start, flags, 0)?)?;
            for (index, name) in names.iter().enumerate() {
                let last = index + 1 == names.len();
                let flags = if last {
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC
                } else {
                    search | libc::O_NOFOLLOW
                };
                let c_name = c_name(name)?;
                let mut opened = raw_openat(dir.file.as_raw_fd(), &c_name, flags, 0);
                if create
                    && let Err(error) = &opened
                    && error.kind() == io::ErrorKind::NotFound
                {
                    match dir.mkdir(name, 0o755) {
                        Ok(()) => {}
                        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                        Err(error) => return Err(error),
                    }
                    opened = raw_openat(dir.file.as_raw_fd(), &c_name, flags, 0);
                }
                let file = opened.map_err(|error| {
                    if dir.is_symlink(name) {
                        link_refused(path, name)
                    } else {
                        error
                    }
                })?;
                dir = Self::from_directory(file)?;
            }
            Ok(dir)
        }

        /// Entry `name` opened `O_RDONLY | O_NOFOLLOW | O_CLOEXEC | flags`.
        /// Callers that may meet a FIFO pass `O_NONBLOCK` and read the type
        /// from the open handle.
        pub(crate) fn open_at(&self, name: &OsStr, flags: libc::c_int) -> io::Result<File> {
            let name = c_name(name)?;
            let flags = libc::O_RDONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | flags;
            raw_openat(self.file.as_raw_fd(), &name, flags, 0)
        }

        /// Entry `name`, which must be a directory: `O_DIRECTORY |
        /// O_NOFOLLOW | O_NONBLOCK`.
        pub(crate) fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
            let file = self.open_at(name, libc::O_DIRECTORY | libc::O_NONBLOCK)?;
            Self::from_directory(file)
        }

        /// A new file `name`, created here and nowhere else: `O_WRONLY |
        /// O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC` with `mode`. Fails with
        /// `AlreadyExists` when anything, a symbolic link included, has the
        /// name.
        pub(crate) fn create_new(&self, name: &OsStr, mode: u32) -> io::Result<File> {
            let name = c_name(name)?;
            let flags =
                libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC;
            raw_openat(self.file.as_raw_fd(), &name, flags, mode)
        }

        /// A new file with a name no other call uses (`<prefix>.<pid>.<n>.tmp`),
        /// created as [`Dir::create_new`] creates one, mode `0o600`; a name
        /// someone else took is skipped for the next.
        pub(crate) fn create_temp(&self, prefix: &str) -> io::Result<(File, OsString)> {
            let mut last = None;
            for _ in 0..TEMP_NAME_ATTEMPTS {
                let name = temp_name(prefix);
                match self.create_new(&name, 0o600) {
                    Ok(file) => return Ok((file, name)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        last = Some(error);
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::other("no free temporary name")))
        }

        /// Removes entry `name`, which must not be a directory (`unlinkat`,
        /// no flags). A symbolic link is removed itself, never its target.
        pub(crate) fn unlink(&self, name: &OsStr) -> io::Result<()> {
            let name = c_name(name)?;
            // SAFETY: as in `rename`.
            retry(|| check(unsafe { libc::unlinkat(self.file.as_raw_fd(), name.as_ptr(), 0) }))
        }

        /// Creates directory `name` with `mode` (`mkdirat`).
        pub(crate) fn mkdir(&self, name: &OsStr, mode: u32) -> io::Result<()> {
            let name = c_name(name)?;
            // SAFETY: as in `rename`. `mkdirat` is not variadic: its mode is
            // a plain `mode_t`, and every mode passed here fits one.
            retry(|| {
                check(unsafe {
                    libc::mkdirat(self.file.as_raw_fd(), name.as_ptr(), mode as libc::mode_t)
                })
            })
        }

        /// Renames entry `from` of this directory to `to` in `target`,
        /// replacing whatever `to` names there (`renameat` across the two
        /// handles).
        pub(crate) fn rename_to(&self, from: &OsStr, target: &Dir, to: &OsStr) -> io::Result<()> {
            let (from, to) = (c_name(from)?, c_name(to)?);
            let (from_fd, to_fd) = (self.file.as_raw_fd(), target.file.as_raw_fd());
            // SAFETY: as in `rename`; both descriptors are open for the call.
            retry(|| check(unsafe { libc::renameat(from_fd, from.as_ptr(), to_fd, to.as_ptr()) }))
        }

        /// Links entry `from` of this directory as `to` in `target`, never
        /// following `from` and never replacing `to` (`linkat`, no flags):
        /// `AlreadyExists` when `to` is taken.
        pub(crate) fn link_to(&self, from: &OsStr, target: &Dir, to: &OsStr) -> io::Result<()> {
            let (from, to) = (c_name(from)?, c_name(to)?);
            let (from_fd, to_fd) = (self.file.as_raw_fd(), target.file.as_raw_fd());
            // SAFETY: as in `rename_to`.
            retry(|| check(unsafe { libc::linkat(from_fd, from.as_ptr(), to_fd, to.as_ptr(), 0) }))
        }

        /// Removes entry `name`, which must be an empty directory
        /// (`unlinkat` with `AT_REMOVEDIR`).
        pub(crate) fn rmdir(&self, name: &OsStr) -> io::Result<()> {
            let name = c_name(name)?;
            let fd = self.file.as_raw_fd();
            // SAFETY: as in `rename`.
            retry(|| check(unsafe { libc::unlinkat(fd, name.as_ptr(), libc::AT_REMOVEDIR) }))
        }

        /// Fails unless this directory belongs to this process's effective
        /// user and grants nothing to its group or anyone else, so no other
        /// user can add, rename or remove an entry in it. On macOS it must
        /// also carry no access control list ([`has_extended_acl`]),
        /// and fails when that cannot be read.
        pub(crate) fn check_private(&self) -> io::Result<()> {
            use std::os::unix::fs::MetadataExt;

            let metadata = self.file.metadata()?;
            // SAFETY: `geteuid` cannot fail and touches no memory.
            let euid = unsafe { libc::geteuid() };
            if metadata.uid() != euid || metadata.mode() & 0o077 != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "staging directory is not private to this user",
                ));
            }
            #[cfg(target_os = "macos")]
            if has_extended_acl(&self.file)? {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "staging directory carries an access control list",
                ));
            }
            Ok(())
        }

        /// Whether only this process's effective user can add, rename or
        /// remove entries here: the directory is that user's and grants no
        /// write to its group or anyone else (`mode & 0o022 == 0`, so `0o755`
        /// and `0o700` qualify), and, on macOS, carries no access control
        /// list ([`has_extended_acl`]). Destructive retention checks an
        /// entry and then removes it by name, two steps another user able to
        /// write here could slip a different entry between, so it runs only
        /// where this holds. `false` when the directory, or its list, cannot
        /// be read.
        pub(crate) fn is_replacement_controlled(&self) -> bool {
            use std::os::unix::fs::MetadataExt;

            let Ok(metadata) = self.file.metadata() else {
                return false;
            };
            // SAFETY: `geteuid` cannot fail and touches no memory.
            let euid = unsafe { libc::geteuid() };
            if metadata.uid() != euid || metadata.mode() & 0o022 != 0 {
                return false;
            }
            #[cfg(target_os = "macos")]
            if !matches!(has_extended_acl(&self.file), Ok(false)) {
                return false;
            }
            true
        }

        /// Whether entry `name` is still the file `file` holds open: the same
        /// device and inode, read without following a link (`fstatat` with
        /// `AT_SYMLINK_NOFOLLOW`). `false` when it cannot be read.
        pub(crate) fn is_same_entry(&self, name: &OsStr, file: &File) -> bool {
            use std::os::unix::fs::MetadataExt;

            let (Ok(c_name), Ok(held)) = (c_name(name), file.metadata()) else {
                return false;
            };
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: as in `is_symlink`.
            let found = unsafe {
                libc::fstatat(
                    self.file.as_raw_fd(),
                    c_name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if found != 0 {
                return false;
            }
            // SAFETY: `fstatat` returned 0, so it filled `stat`.
            let stat = unsafe { stat.assume_init() };
            // `st_dev` and `st_ino` are `u64` on Linux but narrower or signed
            // elsewhere (`st_dev` is an `i32` on macOS): the casts are what
            // compare them with the `u64`s `MetadataExt` gives everywhere.
            #[allow(clippy::unnecessary_cast)]
            let same = stat.st_dev as u64 == held.dev() && stat.st_ino as u64 == held.ino();
            same
        }

        /// Whether entry `name` is still the directory `dir` holds open.
        pub(crate) fn is_same_dir(&self, name: &OsStr, dir: &Dir) -> bool {
            self.is_same_entry(name, &dir.file)
        }

        /// Names in this directory, `.` and `..` left out, read from the open
        /// directory itself rather than from any path, in the order the
        /// system returns them. Stops after `max_entries` entries; `Ok(true)`
        /// when the whole directory was read.
        ///
        /// The listing reads a descriptor of its own, `openat(dir, ".")`: the
        /// same directory, never looked up by path, but with a read position
        /// of its own. A `dup` would share this handle's position, so a
        /// second listing, or two at once, would skip entries.
        pub(crate) fn list(
            &self,
            max_entries: usize,
            mut visit: impl FnMut(OsString),
        ) -> io::Result<bool> {
            let dot = c".";
            let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC;
            let listing = raw_openat(self.file.as_raw_fd(), dot, flags, 0)?;
            let fd = std::os::unix::io::IntoRawFd::into_raw_fd(listing);
            // SAFETY: `fd` is an open directory descriptor this function owns.
            // On success `fdopendir` takes it over and `closedir` below closes
            // both; on failure it stays ours and is closed here.
            let stream = unsafe { libc::fdopendir(fd) };
            if stream.is_null() {
                let error = io::Error::last_os_error();
                // SAFETY: `fd` is still ours: `fdopendir` failed.
                unsafe { libc::close(fd) };
                return Err(error);
            }
            /// Closes the stream, and with it `fd`, exactly once.
            struct Stream(*mut libc::DIR);
            impl Drop for Stream {
                fn drop(&mut self) {
                    // SAFETY: the pointer came from a successful `fdopendir`
                    // and is closed only here.
                    unsafe { libc::closedir(self.0) };
                }
            }
            let stream = Stream(stream);

            let mut seen = 0usize;
            loop {
                clear_errno();
                // SAFETY: the stream is open until `Stream` drops; the entry
                // `readdir` returns stays valid until the next call on the
                // same stream, and its name is copied out before that.
                let entry = unsafe { libc::readdir(stream.0) };
                if entry.is_null() {
                    let error = io::Error::last_os_error();
                    return match error.raw_os_error() {
                        None | Some(0) => Ok(true),
                        Some(_) => Err(error),
                    };
                }
                let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
                if name == b"." || name == b".." {
                    continue;
                }
                if seen == max_entries {
                    return Ok(false);
                }
                seen += 1;
                visit(OsString::from_vec(name.to_vec()));
            }
        }
    }

    use super::Opened;

    impl Dir {
        /// Entry `name`, opened no-follow and non-blocking and judged by
        /// `fstat` on the open handle: a directory, a regular file, or
        /// anything else (a FIFO, socket or device), which is closed at once.
        pub(crate) fn open_entry(&self, name: &OsStr) -> io::Result<Opened> {
            let file = self.open_at(name, libc::O_NONBLOCK)?;
            let metadata = file.metadata()?;
            Ok(if metadata.is_dir() {
                Opened::Dir(Self { file })
            } else if metadata.is_file() {
                Opened::File(file, metadata)
            } else {
                Opened::Other
            })
        }

        /// Whether entry `name` is itself a symbolic link (`fstatat` with
        /// `AT_SYMLINK_NOFOLLOW`, relative to this directory); `false` when
        /// it cannot be read. Says why an open was refused, whatever errno
        /// the system gave for it.
        pub(crate) fn is_symlink(&self, name: &OsStr) -> bool {
            let Ok(name) = c_name(name) else {
                return false;
            };
            let mut stat = std::mem::MaybeUninit::<libc::stat>::uninit();
            // SAFETY: `name` is NUL-terminated and outlives the call, the
            // descriptor is open for it, and `stat` is valid for writes of
            // one `struct stat`, which `fstatat` fills on success.
            let found = unsafe {
                libc::fstatat(
                    self.file.as_raw_fd(),
                    name.as_ptr(),
                    stat.as_mut_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            // SAFETY: `fstatat` returned 0, so it filled `stat`.
            found == 0 && unsafe { stat.assume_init() }.st_mode & libc::S_IFMT == libc::S_IFLNK
        }
    }
}

#[cfg(not(unix))]
mod imp {
    use std::{
        ffi::{OsStr, OsString},
        fs::{self, File},
        io,
        path::{Path, PathBuf},
    };

    use super::{TEMP_NAME_ATTEMPTS, check_name, link_refused, parent_dir_refused, temp_name};

    /// A directory by path: there is no descriptor-relative API here, so
    /// links are refused by an `lstat` before each open instead.
    #[derive(Debug)]
    pub(crate) struct Dir {
        path: PathBuf,
    }

    fn refuse_link(path: &Path) -> io::Result<fs::Metadata> {
        let metadata = fs::symlink_metadata(path)?;
        if metadata.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "symbolic link refused",
            ));
        }
        Ok(metadata)
    }

    impl Dir {
        pub(crate) fn open(path: &Path) -> io::Result<Self> {
            if !fs::metadata(path)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "not a directory",
                ));
            }
            Ok(Self {
                path: path.to_path_buf(),
            })
        }

        /// The operator's directory `path`, walked one component at a time
        /// from its root (a drive prefix included) or the working directory,
        /// each checked with `lstat` before it is used: a symbolic link at
        /// any component is refused, and so is `..`. With `create`, a
        /// missing component is made first.
        pub(crate) fn open_confined(path: &Path, create: bool) -> io::Result<Self> {
            use std::path::Component;

            if path.as_os_str().is_empty() {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "empty path"));
            }
            let mut walked = PathBuf::new();
            for component in path.components() {
                match component {
                    Component::Prefix(prefix) => walked.push(prefix.as_os_str()),
                    Component::RootDir => walked.push(component.as_os_str()),
                    Component::CurDir => {}
                    Component::ParentDir => return Err(parent_dir_refused(path)),
                    Component::Normal(name) => {
                        // Joined to a path here: the strict check, so no
                        // component can replace what was walked so far.
                        check_name(name)?;
                        walked.push(name);
                        if create && fs::symlink_metadata(&walked).is_err() {
                            match fs::create_dir(&walked) {
                                Ok(()) => {}
                                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                                Err(error) => return Err(error),
                            }
                        }
                        let metadata = fs::symlink_metadata(&walked)?;
                        if metadata.file_type().is_symlink() {
                            return Err(link_refused(path, name));
                        }
                        if !metadata.is_dir() {
                            return Err(io::Error::new(
                                io::ErrorKind::NotADirectory,
                                "not a directory",
                            ));
                        }
                    }
                }
            }
            if walked.as_os_str().is_empty() {
                walked.push(".");
            }
            Self::open(&walked)
        }

        fn entry(&self, name: &OsStr) -> io::Result<PathBuf> {
            check_name(name)?;
            Ok(self.path.join(name))
        }

        pub(crate) fn open_dir(&self, name: &OsStr) -> io::Result<Self> {
            let path = self.entry(name)?;
            if !refuse_link(&path)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "not a directory",
                ));
            }
            Self::open(&path)
        }

        pub(crate) fn open_regular(&self, name: &OsStr) -> io::Result<(File, fs::Metadata)> {
            let path = self.entry(name)?;
            if !refuse_link(&path)?.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            let file = File::open(&path)?;
            let metadata = file.metadata()?;
            if !metadata.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "not a regular file",
                ));
            }
            Ok((file, metadata))
        }

        pub(crate) fn create_new(&self, name: &OsStr, _mode: u32) -> io::Result<File> {
            let path = self.entry(name)?;
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(path)
        }

        pub(crate) fn create_temp(&self, prefix: &str) -> io::Result<(File, OsString)> {
            let mut last = None;
            for _ in 0..TEMP_NAME_ATTEMPTS {
                let name = temp_name(prefix);
                match self.create_new(&name, 0o600) {
                    Ok(file) => return Ok((file, name)),
                    Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                        last = Some(error);
                    }
                    Err(error) => return Err(error),
                }
            }
            Err(last.unwrap_or_else(|| io::Error::other("no free temporary name")))
        }

        pub(crate) fn unlink(&self, name: &OsStr) -> io::Result<()> {
            fs::remove_file(self.entry(name)?)
        }

        pub(crate) fn mkdir(&self, name: &OsStr, _mode: u32) -> io::Result<()> {
            fs::create_dir(self.entry(name)?)
        }

        pub(crate) fn rename_to(&self, from: &OsStr, target: &Dir, to: &OsStr) -> io::Result<()> {
            fs::rename(self.entry(from)?, target.entry(to)?)
        }

        pub(crate) fn link_to(&self, from: &OsStr, target: &Dir, to: &OsStr) -> io::Result<()> {
            fs::hard_link(self.entry(from)?, target.entry(to)?)
        }

        pub(crate) fn rmdir(&self, name: &OsStr) -> io::Result<()> {
            fs::remove_dir(self.entry(name)?)
        }

        /// What can be checked here, which is not privacy: there are no
        /// owner or mode bits to read, so whether another user can enter the
        /// directory is not verified (the platform boundary the module docs
        /// state). Fails unless the entry is still a real directory, not a
        /// link.
        pub(crate) fn check_private(&self) -> io::Result<()> {
            if refuse_link(&self.path)?.is_dir() {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    "not a directory",
                ))
            }
        }

        /// Whether retention may delete here. There are no owner or mode bits
        /// to read, so who else can replace an entry is not verified (the
        /// platform boundary the module docs state): only that the directory
        /// is still a real directory, not a link.
        pub(crate) fn is_replacement_controlled(&self) -> bool {
            refuse_link(&self.path).is_ok_and(|metadata| metadata.is_dir())
        }

        /// No inode to compare here: whether `name` is still a regular file,
        /// not a link.
        pub(crate) fn is_same_entry(&self, name: &OsStr, _file: &File) -> bool {
            self.entry(name)
                .and_then(|path| fs::symlink_metadata(path))
                .is_ok_and(|metadata| metadata.is_file())
        }

        /// Whether entry `name` is still a directory, not a link.
        pub(crate) fn is_same_dir(&self, name: &OsStr, _dir: &Dir) -> bool {
            self.entry(name)
                .and_then(|path| fs::symlink_metadata(path))
                .is_ok_and(|metadata| metadata.is_dir())
        }

        pub(crate) fn list(
            &self,
            max_entries: usize,
            mut visit: impl FnMut(OsString),
        ) -> io::Result<bool> {
            let mut seen = 0usize;
            for entry in fs::read_dir(&self.path)? {
                if seen == max_entries {
                    return Ok(false);
                }
                seen += 1;
                visit(entry?.file_name());
            }
            Ok(true)
        }
    }

    use super::Opened;

    impl Dir {
        pub(crate) fn open_entry(&self, name: &OsStr) -> io::Result<Opened> {
            let path = self.entry(name)?;
            let metadata = refuse_link(&path)?;
            if metadata.is_dir() {
                Ok(Opened::Dir(Self::open(&path)?))
            } else if metadata.is_file() {
                let (file, metadata) = self.open_regular(name)?;
                Ok(Opened::File(file, metadata))
            } else {
                Ok(Opened::Other)
            }
        }

        pub(crate) fn is_symlink(&self, name: &OsStr) -> bool {
            self.entry(name).is_ok_and(|path| {
                fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_symlink())
            })
        }
    }
}

pub(crate) use imp::Dir;

/// An entry [`Dir::open_entry`] opened, by what it turned out to be.
#[derive(Debug)]
pub(crate) enum Opened {
    Dir(Dir),
    File(std::fs::File, std::fs::Metadata),
    /// A FIFO, socket or device: refused, its handle already closed.
    Other,
}

/// The `--log.dir` directory, opened once ([`Dir::open_confined`]: one
/// component at a time, no link followed, missing components made) and then
/// shared, by cloning, with everything that writes there: the log file sink,
/// the node state and the flight recorder. None of them looks the directory
/// up by path again, so renaming or replacing it, or any directory above it,
/// after startup never moves where they write.
#[derive(Clone, Debug)]
pub struct LogDir {
    dir: Arc<Dir>,
    path: PathBuf,
}

impl LogDir {
    /// Opens (and creates when missing) the operator's directory `path`.
    pub fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            dir: Arc::new(Dir::open_confined(path, true)?),
            path: path.to_path_buf(),
        })
    }

    /// Opens the operator's directory `path`, which must already exist.
    pub fn open_existing(path: &Path) -> io::Result<Self> {
        Ok(Self {
            dir: Arc::new(Dir::open_confined(path, false)?),
            path: path.to_path_buf(),
        })
    }

    /// The path it was opened at, for messages only.
    pub fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn dir(&self) -> &Dir {
        &self.dir
    }
}

/// A directory private to this process's user, made in `parent` for one
/// publication (`.staging.<pid>.<n>`, mode `0o700`, checked to be this user's
/// and closed to everyone else once opened, no link followed): what is
/// written in it cannot be replaced, renamed or removed by another user
/// before it is published. Removed, when empty and still this directory, on
/// drop.
pub(crate) struct Staging<'a> {
    parent: &'a Dir,
    name: OsString,
    dir: Dir,
}

/// A staging directory made but not opened yet: removed on drop while an
/// empty directory unless disarmed, so a directory made by
/// [`Dir::create_staging`] whose open fails (out of descriptors, say) is not
/// left behind. The name is this process's own ([`staging_name`]), and
/// `rmdir` follows no link. Never opened, it is known by that name alone, so
/// it is removed only where no other user can replace an entry
/// ([`Dir::is_replacement_controlled`]): in a shared parent another user's
/// empty directory put under that name would be removed in its place, so
/// there a failed open leaves the empty staging directory behind.
struct MadeStaging<'a> {
    parent: &'a Dir,
    name: OsString,
    armed: bool,
}

impl Drop for MadeStaging<'_> {
    fn drop(&mut self) {
        if self.armed && self.parent.is_replacement_controlled() {
            let _ = self.parent.rmdir(&self.name);
        }
    }
}

impl Dir {
    /// A new [`Staging`] directory in this one.
    pub(crate) fn create_staging(&self) -> io::Result<Staging<'_>> {
        self.create_staging_with(Dir::open_dir)
    }

    /// [`Self::create_staging`], opening the directory it made with `open`,
    /// so a test can make that open fail.
    fn create_staging_with(
        &self,
        open: impl Fn(&Dir, &OsStr) -> io::Result<Dir>,
    ) -> io::Result<Staging<'_>> {
        let mut last = None;
        for _ in 0..TEMP_NAME_ATTEMPTS {
            let name = staging_name();
            match self.mkdir(&name, 0o700) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                    last = Some(error);
                    continue;
                }
                Err(error) => return Err(error),
            }
            // Guarded from here until the open succeeds, when `Staging`
            // takes the directory over.
            let mut made = MadeStaging {
                parent: self,
                name,
                armed: true,
            };
            let dir = open(self, &made.name)?;
            made.armed = false;
            // Made here a moment ago, but opened again by name: whatever has
            // that name now must be a directory (no link), this user's, and
            // closed to everyone else, or nothing is written in it. Refused,
            // it is dropped, which removes it while empty and still the
            // directory opened, so a directory made unusable here (one that
            // inherited an access control list, say) is not left behind.
            let staging = Staging {
                parent: self,
                name: std::mem::take(&mut made.name),
                dir,
            };
            staging.dir.check_private()?;
            return Ok(staging);
        }
        Err(last.unwrap_or_else(|| io::Error::other("no free staging directory name")))
    }
}

impl Staging<'_> {
    pub(crate) fn dir(&self) -> &Dir {
        &self.dir
    }
}

impl Drop for Staging<'_> {
    fn drop(&mut self) {
        if self.parent.is_same_dir(&self.name, &self.dir) {
            let _ = self.parent.rmdir(&self.name);
        }
    }
}

/// A file opened for deletion: a regular file, opened through its
/// directory's handle without following a link or blocking on a FIFO, whose
/// lock (`flock(LOCK_EX | LOCK_NB)`) this process holds. Keep it until the
/// entry is gone: releasing the lock first would let another process take
/// the file in between.
pub(crate) struct DeletionClaim {
    file: File,
}

impl Dir {
    /// Claims entry `name` for deletion, or `None`: a link, a FIFO, a socket,
    /// a device, a file another process holds locked, one already gone, one
    /// that cannot be opened, and one whose lock cannot be taken at all are
    /// all left alone.
    pub(crate) fn claim_for_deletion(&self, name: &OsStr) -> Option<DeletionClaim> {
        let Opened::File(file, _) = self.open_entry(name).ok()? else {
            return None;
        };
        file.try_lock().ok()?;
        Some(DeletionClaim { file })
    }

    /// Removes entry `name` if it is still the file `claim` holds open and
    /// locked; `Ok(false)` when the entry was replaced since (or is gone),
    /// which leaves it alone.
    pub(crate) fn unlink_claimed(&self, name: &OsStr, claim: &DeletionClaim) -> io::Result<bool> {
        if !self.is_same_entry(name, &claim.file) {
            return Ok(false);
        }
        self.unlink(name).map(|()| true)
    }
}

/// Writes `bytes` to a new temporary file in a private staging directory
/// ([`Dir::create_staging`]) and renames it from there over `name` in `dir`,
/// so a reader sees the old file or the new one, never part of one, and no
/// other user can swap the temporary file before it is renamed. The
/// temporary file is created exclusively and never through a link, and stays
/// open until it is renamed; on failure only that file, the one this call
/// created, is removed.
pub(crate) fn replace_file(dir: &Dir, name: &OsStr, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;

    let prefix = format!(".{}", name.to_string_lossy());
    let staging = dir.create_staging()?;
    let (mut file, temporary) = staging.dir().create_temp(&prefix)?;
    let mut written = file.write_all(bytes);
    if written.is_ok() {
        written = staging.dir().rename_to(&temporary, dir, name);
    }
    drop(file);
    if written.is_err() {
        let _ = staging.dir().unlink(&temporary);
    }
    written
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        ffi::OsStr,
        fs,
        io::Read,
        os::unix::fs::symlink,
        path::{Path, PathBuf},
    };

    use super::*;

    /// A temporary directory by its real path: on macOS `tempdir()` names a
    /// path under `/var`, itself a symbolic link to `/private/var`, which
    /// the no-follow walk refuses like any other link.
    fn real_tempdir() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = fs::canonicalize(dir.path()).unwrap();
        (dir, path)
    }

    fn mkfifo(path: &Path) {
        use std::{ffi::CString, os::unix::ffi::OsStrExt};
        let name = CString::new(path.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is NUL-terminated and outlives the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
    }

    /// An operator's directory may hold a `:` or a `\` on Unix: its names
    /// only ever reach `openat`, never a path join, so there they are
    /// ordinary characters.
    #[test]
    fn an_operator_path_with_a_colon_or_backslash_opens_on_unix() {
        let (_guard, root) = real_tempdir();
        let path = root.join("logs:2026").join("a\\b");
        let log_dir = LogDir::open(&path).unwrap();
        replace_file(log_dir.dir(), OsStr::new("state.json"), b"x\n").unwrap();
        assert_eq!(fs::read(path.join("state.json")).unwrap(), b"x\n");
        assert!(LogDir::open_existing(&path).is_ok());
        assert!(crate::log_parser::ConfinedDir::open(&path).is_ok());
        // A name joined to nothing still cannot be two entries.
        let dir = Dir::open(&root).unwrap();
        assert!(dir.create_new(OsStr::new("x:y"), 0o600).is_ok());
        assert!(dir.create_new(OsStr::new("x/y"), 0o600).is_err());
    }

    #[test]
    fn names_must_be_one_component() {
        let (_guard, root) = real_tempdir();
        let dir = Dir::open(&root).unwrap();
        for name in ["", ".", "..", "a/b", "a\0b"] {
            assert!(dir.create_new(OsStr::new(name), 0o600).is_err(), "{name:?}");
            assert!(dir.unlink(OsStr::new(name)).is_err(), "{name:?}");
        }
    }

    #[test]
    fn entry_opens_refuse_links_and_never_block_on_a_fifo() {
        let (_guard, root) = real_tempdir();
        fs::write(root.join("target"), b"secret").unwrap();
        symlink(root.join("target"), root.join("link")).unwrap();
        mkfifo(&root.join("fifo"));
        let dir = Dir::open(&root).unwrap();

        assert!(dir.open_entry(OsStr::new("link")).is_err());
        assert!(dir.is_symlink(OsStr::new("link")));
        assert!(matches!(
            dir.open_entry(OsStr::new("fifo")),
            Ok(Opened::Other)
        ));
        assert!(!dir.is_symlink(OsStr::new("fifo")));
        assert!(dir.open_dir(OsStr::new("link")).is_err());
        let Ok(Opened::File(mut file, _)) = dir.open_entry(OsStr::new("target")) else {
            panic!("a regular file");
        };
        let mut text = String::new();
        file.read_to_string(&mut text).unwrap();
        assert_eq!(text, "secret");
    }

    #[test]
    fn create_new_never_writes_through_a_link_or_over_an_entry() {
        let (_guard, root) = real_tempdir();
        let outside = root.join("outside");
        fs::write(&outside, b"keep").unwrap();
        symlink(&outside, root.join("link")).unwrap();
        let dir = Dir::open(&root).unwrap();

        assert!(dir.create_new(OsStr::new("link"), 0o600).is_err());
        assert!(dir.create_new(OsStr::new("outside"), 0o600).is_err());
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
    }

    #[test]
    fn replace_file_publishes_whole_and_leaves_no_temporary() {
        let (_guard, root) = real_tempdir();
        let dir = Dir::open(&root).unwrap();
        replace_file(&dir, OsStr::new("state.json"), b"one\n").unwrap();
        replace_file(&dir, OsStr::new("state.json"), b"two\n").unwrap();
        assert_eq!(fs::read(root.join("state.json")).unwrap(), b"two\n");
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["state.json"]);
    }

    #[test]
    fn replace_file_over_a_link_replaces_the_link_not_its_target() {
        let (_guard, root) = real_tempdir();
        let outside = root.join("outside");
        fs::write(&outside, b"keep").unwrap();
        symlink(&outside, root.join("state.json")).unwrap();
        let dir = Dir::open(&root).unwrap();
        replace_file(&dir, OsStr::new("state.json"), b"new\n").unwrap();
        assert_eq!(fs::read(&outside).unwrap(), b"keep");
        let published = fs::symlink_metadata(root.join("state.json")).unwrap();
        assert!(published.is_file());
    }

    #[test]
    fn listing_reads_the_open_directory_not_its_old_path() {
        let (_guard, root) = real_tempdir();
        fs::create_dir(root.join("logs")).unwrap();
        fs::write(root.join("logs/pinned"), b"").unwrap();
        let dir = Dir::open(&root.join("logs")).unwrap();

        // Swap the path for another directory after the open.
        fs::rename(root.join("logs"), root.join("moved")).unwrap();
        fs::create_dir(root.join("logs")).unwrap();
        fs::write(root.join("logs/swapped"), b"").unwrap();

        for _ in 0..2 {
            let mut names = Vec::new();
            assert!(dir.list(100, |name| names.push(name)).unwrap());
            assert_eq!(
                names,
                ["pinned"],
                "every listing reads the whole pinned directory"
            );
        }
    }

    #[test]
    fn listing_stops_at_its_bound() {
        let (_guard, root) = real_tempdir();
        for i in 0..5 {
            fs::write(root.join(format!("f{i}")), b"").unwrap();
        }
        let dir = Dir::open(&root).unwrap();
        let mut names = Vec::new();
        assert!(!dir.list(3, |name| names.push(name)).unwrap());
        assert_eq!(names.len(), 3);
        names.clear();
        assert!(dir.list(5, |name| names.push(name)).unwrap());
        assert_eq!(names.len(), 5);
    }

    #[test]
    fn link_and_unlink_stay_in_the_directory() {
        let (_guard, root) = real_tempdir();
        let dir = Dir::open(&root).unwrap();
        drop(dir.create_new(OsStr::new("a"), 0o600).unwrap());
        dir.link_to(OsStr::new("a"), &dir, OsStr::new("b")).unwrap();
        assert!(
            dir.link_to(OsStr::new("a"), &dir, OsStr::new("b")).is_err(),
            "never replaces"
        );
        dir.unlink(OsStr::new("a")).unwrap();
        assert!(root.join("b").is_file());
        dir.mkdir(OsStr::new("sub"), 0o700).unwrap();
        assert!(dir.open_dir(OsStr::new("sub")).is_ok());
        assert!(dir.mkdir(OsStr::new("sub"), 0o700).is_err());
    }

    #[test]
    fn the_confined_walk_refuses_links_at_every_component_and_parent_dirs() {
        let (_guard, root) = real_tempdir();
        fs::create_dir_all(root.join("real/logs")).unwrap();
        symlink(root.join("real"), root.join("up")).unwrap();
        symlink(root.join("real/logs"), root.join("real/last")).unwrap();

        assert!(Dir::open_confined(&root.join("real/logs"), false).is_ok());
        for path in [root.join("up/logs"), root.join("real/last")] {
            let error = Dir::open_confined(&path, true).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{path:?}");
            assert!(error.to_string().contains("symbolic link"), "{error}");
        }
        // Nothing was created behind the links.
        assert!(!root.join("real/logs/logs").exists());
        let error = Dir::open_confined(&root.join("real/../real/logs"), true).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(Dir::open_confined(Path::new(""), true).is_err());
    }

    #[test]
    fn the_confined_walk_creates_missing_components_only_when_asked() {
        let (_guard, root) = real_tempdir();
        let path = root.join("a/b/c");
        assert_eq!(
            Dir::open_confined(&path, false).unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
        assert!(!root.join("a").exists());
        let dir = Dir::open_confined(&path, true).unwrap();
        assert!(path.is_dir());
        drop(dir.create_new(OsStr::new("inside"), 0o600).unwrap());
        assert!(path.join("inside").is_file());
        // A file where a directory must be is refused, not replaced.
        fs::write(root.join("file"), b"").unwrap();
        assert!(Dir::open_confined(&root.join("file/sub"), true).is_err());
    }

    #[test]
    fn a_log_dir_keeps_writing_where_it_was_opened_after_its_path_is_replaced() {
        let (_guard, root) = real_tempdir();
        let log_dir = LogDir::open(&root.join("logs")).unwrap();
        fs::rename(root.join("logs"), root.join("moved")).unwrap();
        fs::create_dir(root.join("elsewhere")).unwrap();
        symlink(root.join("elsewhere"), root.join("logs")).unwrap();

        replace_file(log_dir.dir(), OsStr::new("state.json"), b"pinned\n").unwrap();
        assert_eq!(
            fs::read(root.join("moved/state.json")).unwrap(),
            b"pinned\n"
        );
        assert!(
            fs::read_dir(root.join("elsewhere"))
                .unwrap()
                .next()
                .is_none()
        );
        // Opening the path again now refuses the link it became.
        assert!(LogDir::open(&root.join("logs")).is_err());
    }

    #[test]
    fn staging_directories_are_private_and_removed_once_done() {
        use std::os::unix::fs::PermissionsExt;

        let (_guard, root) = real_tempdir();
        let dir = Dir::open(&root).unwrap();
        let staging = dir.create_staging().unwrap();
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        assert_eq!(names.len(), 1);
        let mode = fs::metadata(&names[0]).unwrap().permissions().mode();
        assert_eq!(mode & 0o077, 0, "{mode:o}");
        drop(staging.dir().create_new(OsStr::new("x"), 0o600).unwrap());
        staging
            .dir()
            .rename_to(OsStr::new("x"), &dir, OsStr::new("published"))
            .unwrap();
        drop(staging);
        let names: Vec<_> = fs::read_dir(&root)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names, ["published"], "the staging directory is gone");
    }

    /// A staging directory made but never opened (the open failing, as out
    /// of descriptors) is removed all the same, in a parent only this user
    /// can replace entries in (`0o700`, `0o755`).
    #[test]
    fn a_staging_directory_that_cannot_be_opened_is_removed() {
        use std::os::unix::fs::PermissionsExt;

        let (_guard, root) = real_tempdir();
        for mode in [0o700, 0o755] {
            let parent = root.join(format!("{mode:o}"));
            fs::create_dir(&parent).unwrap();
            fs::set_permissions(&parent, fs::Permissions::from_mode(mode)).unwrap();
            let dir = Dir::open(&parent).unwrap();
            assert!(dir.is_replacement_controlled(), "{mode:o}");
            let refused = dir
                .create_staging_with(|_, name| {
                    assert!(parent.join(name).is_dir(), "made before it is opened");
                    Err(io::Error::other("out of descriptors"))
                })
                .err()
                .expect("the open failed");
            assert_eq!(refused.to_string(), "out of descriptors");
            assert_eq!(
                fs::read_dir(&parent).unwrap().count(),
                0,
                "nothing left behind in {mode:o}"
            );
        }
    }

    /// In a parent other users can write in (`0o777`), a staging directory
    /// whose open failed is known by its name alone, which by then may be
    /// another user's empty directory put in its place: that directory is
    /// left alone, and so is the staging directory where nothing replaced it.
    #[test]
    fn a_failed_open_in_a_shared_parent_removes_nothing_by_name() {
        use std::{cell::Cell, os::unix::fs::MetadataExt, os::unix::fs::PermissionsExt};

        let (_guard, root) = real_tempdir();
        let parent = root.join("shared");
        fs::create_dir(&parent).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        let dir = Dir::open(&parent).unwrap();
        assert!(!dir.is_replacement_controlled());

        // Replaced between `mkdir` and the open: an empty directory, which
        // `rmdir` by name would remove.
        let replacement = Cell::new(None);
        let refused = dir
            .create_staging_with(|_, name| {
                let path = parent.join(name);
                fs::remove_dir(&path).unwrap();
                fs::create_dir(&path).unwrap();
                replacement.set(Some((path.clone(), fs::metadata(&path).unwrap().ino())));
                Err(io::Error::other("out of descriptors"))
            })
            .err()
            .expect("the open failed");
        assert_eq!(refused.to_string(), "out of descriptors");
        let (path, inode) = replacement.take().expect("the open ran");
        let left = fs::symlink_metadata(&path).expect("the replacement is still there");
        assert!(left.is_dir());
        assert_eq!(left.ino(), inode, "the same directory");
        fs::remove_dir(&path).unwrap();

        // Not replaced: the staging directory itself is left behind.
        dir.create_staging_with(|_, _| Err(io::Error::other("out of descriptors")))
            .err()
            .expect("the open failed");
        assert_eq!(fs::read_dir(&parent).unwrap().count(), 1);
    }

    #[test]
    fn a_staging_directory_someone_else_opened_up_is_refused() {
        use std::os::unix::fs::PermissionsExt;

        let (_guard, root) = real_tempdir();
        fs::create_dir(root.join("open")).unwrap();
        fs::set_permissions(root.join("open"), fs::Permissions::from_mode(0o777)).unwrap();
        let open = Dir::open(&root.join("open")).unwrap();
        assert_eq!(
            open.check_private().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        fs::set_permissions(root.join("open"), fs::Permissions::from_mode(0o700)).unwrap();
        assert!(
            Dir::open(&root.join("open"))
                .unwrap()
                .check_private()
                .is_ok()
        );
    }

    /// `/bin/chmod` with `args` on `path`: on macOS `+a` adds an access
    /// control entry and `-N` removes the whole list.
    #[cfg(target_os = "macos")]
    fn chmod(args: &[&str], path: &Path) {
        let status = std::process::Command::new("/bin/chmod")
            .args(args)
            .arg(path)
            .status()
            .unwrap();
        assert!(status.success(), "chmod {args:?} {}", path.display());
    }

    /// An access control list can grant another user what the mode bits
    /// withhold: a `0o700` directory of this user's passes both checks
    /// until an entry is added, then fails both, read through the same open
    /// handle, and passes again once the list is removed.
    #[cfg(target_os = "macos")]
    #[test]
    fn an_access_control_list_fails_the_privacy_and_retention_checks() {
        use std::os::unix::fs::PermissionsExt;

        let (_guard, root) = real_tempdir();
        let path = root.join("private");
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let dir = Dir::open(&path).unwrap();
        assert!(dir.check_private().is_ok());
        assert!(dir.is_replacement_controlled());

        chmod(&["+a", "everyone allow list"], &path);
        assert_eq!(
            dir.check_private().unwrap_err().kind(),
            io::ErrorKind::PermissionDenied
        );
        assert!(!dir.is_replacement_controlled());

        chmod(&["-N"], &path);
        assert!(dir.check_private().is_ok());
        assert!(dir.is_replacement_controlled());
    }

    /// A directory made under an inheritable list inherits it, so a staging
    /// directory there is refused, and removed rather than left behind.
    #[cfg(target_os = "macos")]
    #[test]
    fn staging_under_an_inherited_access_control_list_is_refused_and_removed() {
        let (_guard, root) = real_tempdir();
        chmod(
            &[
                "+a",
                "everyone allow add_file,add_subdirectory,delete_child,file_inherit,directory_inherit",
            ],
            &root,
        );
        let dir = Dir::open(&root).unwrap();
        assert!(!dir.is_replacement_controlled());
        let refused = dir.create_staging().err().expect("refused");
        assert_eq!(refused.kind(), io::ErrorKind::PermissionDenied);
        assert!(replace_file(&dir, OsStr::new("node_state.json"), b"{}").is_err());
        assert_eq!(
            fs::read_dir(&root).unwrap().count(),
            0,
            "nothing left behind"
        );
    }

    #[test]
    fn a_claimed_file_replaced_before_its_deletion_is_left_alone() {
        let (_guard, root) = real_tempdir();
        fs::write(root.join("old.log"), b"old").unwrap();
        let dir = Dir::open(&root).unwrap();
        let claim = dir.claim_for_deletion(OsStr::new("old.log")).unwrap();
        // The name now holds another file than the one claimed.
        fs::rename(root.join("old.log"), root.join("kept.log")).unwrap();
        fs::write(root.join("old.log"), b"new").unwrap();
        assert!(!dir.unlink_claimed(OsStr::new("old.log"), &claim).unwrap());
        assert_eq!(fs::read(root.join("old.log")).unwrap(), b"new");
        drop(claim);

        let claim = dir.claim_for_deletion(OsStr::new("old.log")).unwrap();
        assert!(dir.unlink_claimed(OsStr::new("old.log"), &claim).unwrap());
        assert!(!root.join("old.log").exists());
        // A file another handle holds locked is never claimed.
        let held = fs::File::open(root.join("kept.log")).unwrap();
        held.try_lock().unwrap();
        assert!(dir.claim_for_deletion(OsStr::new("kept.log")).is_none());
    }
}

/// Name checks every platform shares, so they run (and compile) on Windows
/// too.
#[cfg(test)]
mod portable_tests {
    use std::ffi::OsStr;

    use super::check_name;

    #[test]
    fn drive_prefixes_streams_and_separators_are_never_names() {
        for name in [
            "C:foo",
            "a/C:bar",
            "C:",
            "C:\\",
            "\\\\server\\share",
            "a\\b",
            "log.json:stream",
            "/abs",
            "",
            ".",
            "..",
            "a\0b",
        ] {
            assert!(check_name(OsStr::new(name)).is_err(), "{name:?}");
        }
        for name in [
            "ethlambda_beacon_1765735200.log",
            ".staging.42.7",
            "ERROR_20261212T153045.123Z.json",
            "node_state.json",
        ] {
            assert!(check_name(OsStr::new(name)).is_ok(), "{name:?}");
        }
    }
}
