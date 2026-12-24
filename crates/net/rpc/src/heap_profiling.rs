//! Heap profile endpoint backed by jemalloc's built-in profiler.
//!
//! `GET /debug/jemalloc/heap` answers jemalloc's own heap dump (`prof.dump`):
//! the `heap_v2` format `jeprof` reads, sampled stacks of raw return addresses
//! followed by the process's memory map (`MAPPED_LIBRARIES:`). It is served as
//! `application/octet-stream`, since the map's paths need not be UTF-8. The
//! node converts nothing. `tooling/heap-profile` turns a dump into pprof or a
//! flamegraph offline, symbolized against the same `ethlambda` binary; see its
//! README. Converting in process would need a pprof encoder in the node's
//! dependency graph, and the one `jemalloc_pprof` brings changes prost's
//! decoding limits for every crate in it (`make prost-limit-check`).
//!
//! Served only when the operator asks for it (`RpcConfig::heap_profiling`): the
//! metrics port takes no authentication, and a dump names the process's memory
//! map and costs a walk of every sampled allocation.
//!
//! One dump runs at a time. A request while one is being written is answered
//! `503` at once rather than queued, and a dump keeps its slot until it ends,
//! not until its client goes away, so dropped requests cannot pile dumps up on
//! the blocking pool. The slot then stays with the dump's bytes until they
//! have been sent, so clients that read slowly cannot pile those up either.
//!
//! The dump names no build, so the response carries the running binary's GNU
//! build ID as `X-Ethlambda-Build-Id` when it has one, and
//! `tooling/heap-profile`'s `--build-id` checks the binary it is given
//! against it.
//!
//! Only functional on Linux; other platforms answer 501 Not Implemented.

#[cfg(any(target_os = "linux", test))]
use std::{
    io::{self, Read, Seek, SeekFrom},
    sync::Arc,
};

#[cfg(any(target_os = "linux", test))]
use axum::{
    http::{HeaderName, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
#[cfg(any(target_os = "linux", test))]
use tokio::sync::Semaphore;

#[cfg(any(target_os = "linux", test))]
use crate::beacon::admission::permit_body;

/// The response header carrying the running binary's GNU build ID, in hex.
#[cfg(any(target_os = "linux", test))]
const BUILD_ID_HEADER: &str = "x-ethlambda-build-id";

#[cfg(target_os = "linux")]
mod inner {
    use std::{
        ffi::CString,
        fs::File,
        io,
        sync::{Arc, LazyLock, OnceLock},
    };

    use axum::response::Response;
    use tikv_jemalloc_ctl::raw;
    use tokio::sync::Semaphore;

    use super::{Dump, gnu_build_id, serve_one_dump};

    /// The one dump allowed to run: each walks every sampled allocation and
    /// writes a file, on the blocking pool.
    static HEAP_DUMP_GATE: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(1)));

    pub async fn handle_get_heap() -> Response {
        serve_one_dump(&HEAP_DUMP_GATE, dump_heap).await
    }

    /// jemalloc's heap dump, or `None` when the process did not start with
    /// profiling on (`prof:true` in `malloc_conf`, which the binary's default
    /// `jemalloc` feature sets). A jemalloc built without profiling support
    /// has no `opt.prof` at all, which reads the same as off.
    fn dump_heap() -> io::Result<Option<Dump>> {
        // SAFETY: `opt.prof` is a read-only `bool`, the type read here.
        let enabled = unsafe { raw::read::<bool>(b"opt.prof\0") }.unwrap_or(false);
        if !enabled {
            return Ok(None);
        }

        // jemalloc only dumps to a path. The file is removed on drop.
        let file = tempfile::NamedTempFile::new()?;
        let path =
            CString::new(file.path().as_os_str().as_encoded_bytes()).map_err(io::Error::other)?;
        // SAFETY: `prof.dump` takes a `const char *`, NUL-terminated and alive
        // for the duration of the call.
        unsafe { raw::write(b"prof.dump\0", path.as_ptr()) }
            .map_err(|err| io::Error::other(err.to_string()))?;
        Ok(Some(Dump {
            body: std::fs::read(file.path())?,
            build_id: running_build_id(),
        }))
    }

    /// The running binary's GNU build ID in hex, read from its file once.
    /// Blocking: called from the dump job, never from the async handler.
    fn running_build_id() -> Option<&'static str> {
        static BUILD_ID: OnceLock<Option<String>> = OnceLock::new();
        BUILD_ID
            .get_or_init(|| {
                let mut exe = File::open("/proc/self/exe").ok()?;
                gnu_build_id(&mut exe).map(hex::encode)
            })
            .as_deref()
    }
}

#[cfg(not(target_os = "linux"))]
mod inner {
    use axum::{http::StatusCode, response::IntoResponse};

    pub async fn handle_get_heap() -> impl IntoResponse {
        (
            StatusCode::NOT_IMPLEMENTED,
            "Heap profiling is only available on Linux",
        )
    }
}

pub use inner::handle_get_heap;

/// A heap dump and the build that wrote it.
#[cfg(any(target_os = "linux", test))]
struct Dump {
    body: Vec<u8>,
    /// The running binary's GNU build ID in hex, when it has one.
    build_id: Option<&'static str>,
}

/// Runs `dump` on the blocking pool, unless another dump holds `gate`: then
/// the answer is `503` at once. The permit moves into the blocking job, so a
/// client that goes away mid-dump frees nothing for a second one to start
/// beside it, and on into the body ([`permit_body`]), which releases it once it
/// has been sent. A failure is logged and answered without its cause, which
/// can name paths on this host.
#[cfg(any(target_os = "linux", test))]
async fn serve_one_dump<F>(gate: &Arc<Semaphore>, dump: F) -> Response
where
    F: FnOnce() -> io::Result<Option<Dump>> + Send + 'static,
{
    let Ok(permit) = Arc::clone(gate).try_acquire_owned() else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            "Heap dump already in progress",
        )
            .into_response();
    };
    let failed = || {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Failed to dump heap profile",
        )
            .into_response()
    };
    let job = move || dump().map(|dump| dump.map(|dump| (dump, permit)));
    match tokio::task::spawn_blocking(job).await {
        Ok(Ok(Some((dump, permit)))) => {
            // Raw bytes, not text: the memory map's paths need not be UTF-8.
            let mut response = (
                StatusCode::OK,
                [("content-type", crate::SSZ_CONTENT_TYPE)],
                permit_body(dump.body, permit),
            )
                .into_response();
            if let Some(value) = dump.build_id.and_then(|id| HeaderValue::from_str(id).ok()) {
                let name = HeaderName::from_static(BUILD_ID_HEADER);
                response.headers_mut().insert(name, value);
            }
            response
        }
        Ok(Ok(None)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Heap profiling not enabled",
        )
            .into_response(),
        Ok(Err(err)) => {
            tracing::error!(%err, "Dumping the heap profile failed");
            failed()
        }
        Err(err) => {
            tracing::error!(%err, "The heap profile task failed");
            failed()
        }
    }
}

/// The GNU build ID (`NT_GNU_BUILD_ID`) of the ELF64 file `elf` reads, from
/// its `PT_NOTE` segments. `None` for anything else, a truncated or malformed
/// file included. Reads the headers and the notes only, never the whole file.
#[cfg(any(target_os = "linux", test))]
fn gnu_build_id(elf: &mut (impl Read + Seek)) -> Option<Vec<u8>> {
    const PT_NOTE: u32 = 4;
    const PHDR_LEN: usize = 56;
    // A real binary has a few dozen program headers and a few small notes;
    // anything larger is not read.
    const MAX_PHDRS_LEN: usize = 1 << 16;
    const MAX_NOTES_LEN: u64 = 1 << 16;

    let mut header = [0; 64];
    elf.read_exact(&mut header).ok()?;
    // `ELFCLASS64`, then `ELFDATA2LSB` or `ELFDATA2MSB`.
    if header[..4] != *b"\x7fELF" || header[4] != 2 {
        return None;
    }
    let little_endian = match header[5] {
        1 => true,
        2 => false,
        _ => return None,
    };
    let u16_at = |bytes: &[u8], at| field(bytes, at, little_endian).map(u16::from_le_bytes);
    let u32_at = |bytes: &[u8], at| field(bytes, at, little_endian).map(u32::from_le_bytes);
    let u64_at = |bytes: &[u8], at| field(bytes, at, little_endian).map(u64::from_le_bytes);

    let phoff = u64_at(&header, 0x20)?;
    let phentsize = usize::from(u16_at(&header, 0x36)?);
    let phnum = usize::from(u16_at(&header, 0x38)?);
    let phdrs_len = phentsize.checked_mul(phnum)?;
    if phentsize < PHDR_LEN || phdrs_len > MAX_PHDRS_LEN {
        return None;
    }
    let mut phdrs = vec![0; phdrs_len];
    elf.seek(SeekFrom::Start(phoff)).ok()?;
    elf.read_exact(&mut phdrs).ok()?;

    for phdr in phdrs.chunks_exact(phentsize) {
        if u32_at(phdr, 0)? != PT_NOTE {
            continue;
        }
        let offset = u64_at(phdr, 0x08)?;
        let len = u64_at(phdr, 0x20)?;
        // Notes are padded to their segment's alignment, 4 or 8 bytes.
        let align = if u64_at(phdr, 0x30)? == 8 { 8 } else { 4 };
        if len > MAX_NOTES_LEN {
            continue;
        }
        let mut notes = vec![0; usize::try_from(len).ok()?];
        if elf.seek(SeekFrom::Start(offset)).is_err() || elf.read_exact(&mut notes).is_err() {
            continue;
        }
        if let Some(build_id) = gnu_build_id_note(&notes, align, little_endian) {
            return Some(build_id);
        }
    }
    None
}

/// The descriptor of the `NT_GNU_BUILD_ID` note among `notes`, a `PT_NOTE`
/// segment's contents.
#[cfg(any(target_os = "linux", test))]
fn gnu_build_id_note(mut notes: &[u8], align: usize, little_endian: bool) -> Option<Vec<u8>> {
    const NT_GNU_BUILD_ID: u32 = 3;
    let u32_at = |bytes: &[u8], at| field(bytes, at, little_endian).map(u32::from_le_bytes);
    let align_up = |value: usize| Some(value.checked_add(align - 1)? & !(align - 1));

    // Each note: name size, descriptor size, type, then the name and the
    // descriptor, each padded to `align`.
    while notes.len() >= 12 {
        let name_len = usize::try_from(u32_at(notes, 0)?).ok()?;
        let desc_len = usize::try_from(u32_at(notes, 4)?).ok()?;
        let kind = u32_at(notes, 8)?;
        let name_end = 12usize.checked_add(name_len)?;
        let desc_start = align_up(name_end)?;
        let desc_end = desc_start.checked_add(desc_len)?;
        let name = notes.get(12..name_end)?;
        let desc = notes.get(desc_start..desc_end)?;
        if kind == NT_GNU_BUILD_ID && name == b"GNU\0" && !desc.is_empty() {
            return Some(desc.to_vec());
        }
        notes = notes.get(align_up(desc_end)?..).unwrap_or_default();
    }
    None
}

/// The `N` bytes of `bytes` at `at`, in little-endian order.
#[cfg(any(target_os = "linux", test))]
fn field<const N: usize>(bytes: &[u8], at: usize, little_endian: bool) -> Option<[u8; N]> {
    let mut field: [u8; N] = bytes.get(at..at.checked_add(N)?)?.try_into().ok()?;
    if !little_endian {
        field.reverse();
    }
    Some(field)
}

#[cfg(test)]
mod tests {
    use std::{io::Cursor, sync::mpsc, time::Duration};

    use http_body_util::BodyExt;
    use tokio::sync::oneshot;

    use super::*;

    const BUILD_ID: [u8; 20] = [
        0x27, 0x2c, 0xaa, 0xa9, 0x3d, 0x36, 0x33, 0x0b, 0xd3, 0x01, 0xd9, 0x8f, 0x09, 0x4d, 0xca,
        0x0e, 0x40, 0xef, 0x93, 0xb3,
    ];

    /// A dump job that starts, says so, and runs until told to finish.
    fn held_dump() -> (
        impl FnOnce() -> io::Result<Option<Dump>> + Send + 'static,
        oneshot::Receiver<()>,
        mpsc::Sender<()>,
    ) {
        let (started_tx, started_rx) = oneshot::channel();
        let (finish_tx, finish_rx) = mpsc::channel();
        let job = move || {
            started_tx.send(()).unwrap();
            finish_rx.recv().unwrap();
            Ok(Some(Dump {
                body: b"heap_v2/524288\n".to_vec(),
                build_id: Some("272caaa9"),
            }))
        };
        (job, started_rx, finish_tx)
    }

    fn quick_dump() -> io::Result<Option<Dump>> {
        Ok(Some(Dump {
            body: b"heap_v2/524288\n".to_vec(),
            build_id: None,
        }))
    }

    #[tokio::test]
    async fn a_second_dump_is_refused_while_one_runs() {
        let gate = Arc::new(Semaphore::new(1));
        let (job, started, finish) = held_dump();
        let first = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move { serve_one_dump(&gate, job).await }
        });
        started.await.unwrap();

        let busy = serve_one_dump(&gate, quick_dump).await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);

        finish.send(()).unwrap();
        let first = first.await.unwrap();
        assert_eq!(first.status(), StatusCode::OK);
        assert_eq!(first.headers()["content-type"], "application/octet-stream");
        assert_eq!(first.headers()[BUILD_ID_HEADER], "272caaa9");

        // The dump has ended, but its bytes are still this client's to read.
        let unread = serve_one_dump(&gate, quick_dump).await;
        assert_eq!(unread.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = first.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"heap_v2/524288\n");
        // The slot goes with the last of its bytes.
        drop(body);

        let next = serve_one_dump(&gate, quick_dump).await;
        assert_eq!(next.status(), StatusCode::OK);
        assert_eq!(next.headers()["content-type"], "application/octet-stream");
        assert!(next.headers().get(BUILD_ID_HEADER).is_none());
    }

    #[tokio::test]
    async fn a_dropped_request_holds_the_gate_until_its_dump_ends() {
        let gate = Arc::new(Semaphore::new(1));
        let (job, started, finish) = held_dump();
        let first = tokio::spawn({
            let gate = Arc::clone(&gate);
            async move { serve_one_dump(&gate, job).await }
        });
        started.await.unwrap();

        // The client goes away: its handler future is dropped mid-dump.
        first.abort();
        assert!(first.await.unwrap_err().is_cancelled());
        let busy = serve_one_dump(&gate, quick_dump).await;
        assert_eq!(busy.status(), StatusCode::SERVICE_UNAVAILABLE);

        // The slot frees when the dump itself ends.
        finish.send(()).unwrap();
        let freed = tokio::time::timeout(Duration::from_secs(10), gate.acquire())
            .await
            .expect("the dump job releases its permit when it ends");
        drop(freed);
        let next = serve_one_dump(&gate, quick_dump).await;
        assert_eq!(next.status(), StatusCode::OK);
    }

    #[tokio::test]
    async fn a_dump_that_fails_frees_the_gate() {
        let gate = Arc::new(Semaphore::new(1));
        let failed = serve_one_dump(&gate, || Err(io::Error::other("/tmp/secret"))).await;
        assert_eq!(failed.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let body = failed.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(&body[..], b"Failed to dump heap profile", "names no cause");
        let off = serve_one_dump(&gate, || Ok(None)).await;
        assert_eq!(off.status(), StatusCode::INTERNAL_SERVER_ERROR);
        let panics = || -> io::Result<Option<Dump>> { panic!("the dump job panics") };
        let panicked = serve_one_dump(&gate, panics).await;
        assert_eq!(panicked.status(), StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(gate.available_permits(), 1);
    }

    /// A note: sizes and type, then the name and descriptor padded to `align`.
    fn note(name: &[u8], kind: u32, desc: &[u8], align: usize, le: bool) -> Vec<u8> {
        let word = |value: u32| {
            if le {
                value.to_le_bytes()
            } else {
                value.to_be_bytes()
            }
        };
        let mut note = Vec::new();
        note.extend(word(name.len() as u32));
        note.extend(word(desc.len() as u32));
        note.extend(word(kind));
        note.extend(name);
        note.resize(note.len().next_multiple_of(align), 0);
        note.extend(desc);
        note.resize(note.len().next_multiple_of(align), 0);
        note
    }

    /// An ELF64 file with one program header per `(type, align, contents)`,
    /// the contents laid out after the headers in order.
    fn elf(segments: &[(u32, u64, Vec<u8>)], le: bool) -> Vec<u8> {
        let put = |bytes: &mut Vec<u8>, at: usize, value: &[u8]| {
            let mut value = value.to_vec();
            if !le {
                value.reverse();
            }
            bytes[at..at + value.len()].copy_from_slice(&value);
        };
        let mut file = vec![0; 64 + 56 * segments.len()];
        file[..6].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, if le { 1 } else { 2 }]);
        put(&mut file, 0x20, &64u64.to_le_bytes());
        put(&mut file, 0x36, &56u16.to_le_bytes());
        put(&mut file, 0x38, &(segments.len() as u16).to_le_bytes());
        for (index, (kind, align, contents)) in segments.iter().enumerate() {
            let phdr = 64 + 56 * index;
            let offset = file.len() as u64;
            put(&mut file, phdr, &kind.to_le_bytes());
            put(&mut file, phdr + 0x08, &offset.to_le_bytes());
            put(
                &mut file,
                phdr + 0x20,
                &(contents.len() as u64).to_le_bytes(),
            );
            put(&mut file, phdr + 0x30, &align.to_le_bytes());
            file.extend(contents);
        }
        file
    }

    /// A load segment, an 8-aligned `.note.gnu.property`, then the build ID:
    /// the layout of a binary linked on x86-64.
    fn binary(le: bool) -> Vec<u8> {
        let property = note(b"GNU\0", 5, &[0xaa; 16], 8, le);
        let other = note(b"Go\0\0", 4, &[0xbb; 8], 4, le);
        let mut build_id = other;
        build_id.extend(note(b"GNU\0", 3, &BUILD_ID, 4, le));
        elf(
            &[(1, 0x1000, vec![0; 32]), (4, 8, property), (4, 4, build_id)],
            le,
        )
    }

    #[test]
    fn a_build_id_is_read_from_its_note() {
        for le in [true, false] {
            let id = gnu_build_id(&mut Cursor::new(binary(le)));
            assert_eq!(id.as_deref(), Some(&BUILD_ID[..]), "little endian: {le}");
        }
    }

    #[test]
    fn a_file_without_a_build_id_has_none() {
        let property = note(b"GNU\0", 5, &[0xaa; 16], 8, true);
        let named_otherwise = note(b"GNV\0", 3, &BUILD_ID, 4, true);
        let elf = elf(&[(4, 8, property), (4, 4, named_otherwise)], true);
        assert_eq!(gnu_build_id(&mut Cursor::new(elf)), None);

        assert_eq!(
            gnu_build_id(&mut Cursor::new(b"#!/bin/sh\n".repeat(16))),
            None
        );
        let mut elf32 = binary(true);
        elf32[4] = 1;
        assert_eq!(gnu_build_id(&mut Cursor::new(elf32)), None);
    }

    #[test]
    fn a_truncated_or_malformed_file_has_none() {
        // The build ID note is last, so every shorter file lacks it.
        let whole = binary(true);
        for len in 0..whole.len() {
            assert_eq!(gnu_build_id(&mut Cursor::new(&whole[..len])), None, "{len}");
        }

        // A descriptor claiming more bytes than the segment holds.
        let mut overlong = note(b"GNU\0", 3, &BUILD_ID, 4, true);
        overlong[4..8].copy_from_slice(&u32::MAX.to_le_bytes());
        let elf_file = elf(&[(4, 4, overlong)], true);
        assert_eq!(gnu_build_id(&mut Cursor::new(elf_file)), None);

        // A program header table too large to be real is not read.
        let mut huge = binary(true);
        huge[0x36..0x38].copy_from_slice(&u16::MAX.to_le_bytes());
        huge[0x38..0x3a].copy_from_slice(&u16::MAX.to_le_bytes());
        assert_eq!(gnu_build_id(&mut Cursor::new(huge)), None);
    }

    /// The node's own binary, as the endpoint reads it.
    #[cfg(target_os = "linux")]
    #[test]
    fn the_running_binary_has_a_build_id() {
        let mut exe = std::fs::File::open("/proc/self/exe").unwrap();
        let id = gnu_build_id(&mut exe).expect("Linux toolchains link with a GNU build ID");
        assert!(id.len() >= 8, "{id:?}");
    }
}
