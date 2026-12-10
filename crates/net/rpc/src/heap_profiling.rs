//! Heap profile endpoint backed by jemalloc's built-in profiler.
//!
//! `GET /debug/jemalloc/heap` answers jemalloc's own heap dump (`prof.dump`):
//! the `heap_v2` text format `jeprof` reads, sampled stacks of raw return
//! addresses followed by the process's memory map (`MAPPED_LIBRARIES:`). The
//! node converts nothing. `tooling/heap-profile` turns a dump into pprof or a
//! flamegraph offline, symbolized against the same `ethlambda` binary; see its
//! README. Converting in process would need a pprof encoder in the node's
//! dependency graph, and the one `jemalloc_pprof` brings changes prost's
//! decoding limits for every crate in it (`make prost-limit-check`).
//!
//! Only functional on Linux; other platforms answer 501 Not Implemented.

#[cfg(target_os = "linux")]
mod inner {
    use std::{ffi::CString, io};

    use axum::{
        http::StatusCode,
        response::{IntoResponse, Response},
    };
    use tikv_jemalloc_ctl::raw;

    pub async fn handle_get_heap() -> Response {
        // A dump walks every sampled allocation and writes a file: blocking.
        match tokio::task::spawn_blocking(dump_heap).await {
            Ok(Ok(Some(dump))) => (
                StatusCode::OK,
                [("content-type", "text/plain; charset=utf-8")],
                dump,
            )
                .into_response(),
            Ok(Ok(None)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "Heap profiling not enabled",
            )
                .into_response(),
            Ok(Err(err)) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Failed to dump heap profile: {err}"),
            )
                .into_response(),
            Err(err) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Heap profile task failed: {err}"),
            )
                .into_response(),
        }
    }

    /// jemalloc's heap dump, or `None` when the process did not start with
    /// profiling on (`prof:true` in `malloc_conf`, which the binary's default
    /// `jemalloc` feature sets). A jemalloc built without profiling support
    /// has no `opt.prof` at all, which reads the same as off.
    fn dump_heap() -> io::Result<Option<Vec<u8>>> {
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
        std::fs::read(file.path()).map(Some)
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
