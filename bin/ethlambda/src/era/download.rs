//! Finding era files on disk and fetching the missing ones.
//!
//! Files come from `https://<network>.era.nimbus.team/`, an autoindex page
//! whose links are the file names. A file is named
//! `<config-name>-<NNNNN>-<8 hex>.era`; the trailing root is not predictable
//! from the era number, so the index is the only way to learn it.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{Seek as _, Write as _};
use std::path::{Path, PathBuf};
use std::time::Duration;

use eyre::{WrapErr as _, ensure};
use reqwest::StatusCode;
use reqwest::header::{CONTENT_RANGE, ETAG, HeaderValue, IF_RANGE, RANGE};
use tracing::{info, warn};

use crate::checkpoint_sync::{BodyError, build_client, read_body};

/// Log a download's progress this often, in bytes.
const PROGRESS_EVERY: u64 = 200 * 1024 * 1024;

/// The most bytes read of an index page. Mainnet's is about 256 KiB, some 150
/// bytes per era.
const MAX_LISTING_BYTES: usize = 16 * 1024 * 1024;

/// Attempts per file (or listing) before giving up. With the client's 15 s
/// read timeout and the delay below this rides out about four minutes of the
/// host sending nothing.
const MAX_ATTEMPTS: u32 = 10;
const RETRY_DELAY: Duration = Duration::from_secs(10);

pub(super) fn host(network: &str) -> String {
    format!("https://{network}.era.nimbus.team/")
}

/// Parse `<network>-<NNNNN>-<8 hex>.era` into its era number.
fn parse_era_name(name: &str, network: &str) -> Option<u64> {
    let rest = name.strip_prefix(network)?.strip_prefix('-')?;
    let rest = rest.strip_suffix(".era")?;
    let (era, root) = rest.split_once('-')?;
    let well_formed = era.len() == 5
        && era.bytes().all(|b| b.is_ascii_digit())
        && root.len() == 8
        && root.bytes().all(|b| b.is_ascii_hexdigit());
    well_formed.then(|| era.parse().expect("five digits"))
}

/// The era files an index page lists, by era number.
///
/// A name appears in the page twice (the link and its text), so the map also
/// dedups.
pub(super) fn parse_listing(page: &str, network: &str) -> BTreeMap<u64, String> {
    let prefix = format!("{network}-");
    let mut found = BTreeMap::new();
    for (start, _) in page.match_indices(&prefix) {
        // `<network>-NNNNN-xxxxxxxx.era`
        let len = prefix.len() + 5 + 1 + 8 + ".era".len();
        let Some(candidate) = page.get(start..start + len) else {
            continue;
        };
        if let Some(era) = parse_era_name(candidate, network) {
            found.insert(era, candidate.to_string());
        }
    }
    found
}

/// Whether another attempt could succeed: a transport failure (timeout, reset,
/// truncated body) or a server-side status, but not a 404 or a full disk.
fn is_transient(err: &eyre::Report) -> bool {
    let failed = match err.downcast_ref() {
        Some(BodyError::Read(err)) => Some(err),
        Some(BodyError::TooLarge { .. }) => None,
        None => err.downcast_ref::<reqwest::Error>(),
    };
    failed.is_some_and(|err| {
        // A malformed URL or a redirect loop is the same next time.
        if err.is_builder() || err.is_redirect() {
            return false;
        }
        err.status().is_none_or(|status| {
            status.is_server_error()
                || status == StatusCode::TOO_MANY_REQUESTS
                || status == StatusCode::REQUEST_TIMEOUT
                // The next attempt asks for the whole file.
                || status == StatusCode::RANGE_NOT_SATISFIABLE
        })
    })
}

/// Run `attempt` until it succeeds, fails for good or runs out of attempts.
///
/// Every attempt should build its own client: a pooled HTTP/2 connection
/// outlives a stalled response, so a retry could land on the same dead one.
async fn with_retries<T>(
    delay: Duration,
    mut attempt: impl AsyncFnMut() -> eyre::Result<T>,
) -> eyre::Result<T> {
    let mut number = 1;
    loop {
        match attempt().await {
            Err(err) if number < MAX_ATTEMPTS && is_transient(&err) => {
                warn!(attempt = number, err = %format!("{err:#}"), "Era host request failed; retrying");
                number += 1;
                tokio::time::sleep(delay).await;
            }
            result => return result,
        }
    }
}

pub(super) async fn list_remote(network: &str) -> eyre::Result<BTreeMap<u64, String>> {
    let url = host(network);
    let page = with_retries(RETRY_DELAY, async || fetch_listing(&url).await).await?;
    let listing = parse_listing(&page, network);
    ensure!(!listing.is_empty(), "{url} lists no {network} era files");
    Ok(listing)
}

/// One attempt at the index page at `url`, of at most [`MAX_LISTING_BYTES`].
async fn fetch_listing(url: &str) -> eyre::Result<String> {
    let response = build_client()?
        .get(url)
        .send()
        .await
        .and_then(|response| response.error_for_status())
        .wrap_err_with(|| format!("listing {url}"))?;
    let page = read_body(response, MAX_LISTING_BYTES)
        .await
        .wrap_err_with(|| format!("reading the listing at {url}"))?;
    Ok(String::from_utf8_lossy(&page).into_owned())
}

/// The file for `era` already in `dir`, if any.
pub(super) fn find_local(dir: &Path, network: &str, era: u64) -> eyre::Result<Option<PathBuf>> {
    let entries = std::fs::read_dir(dir).wrap_err_with(|| format!("reading {}", dir.display()))?;
    for entry in entries {
        let entry = entry?;
        if let Some(name) = entry.file_name().to_str()
            && parse_era_name(name, network) == Some(era)
        {
            return Ok(Some(entry.path()));
        }
    }
    Ok(None)
}

/// Download `file_name` into `dir`, through a `.part` file renamed on success
/// so an interrupted run never leaves something that looks complete.
pub(super) async fn fetch(network: &str, file_name: &str, dir: &Path) -> eyre::Result<PathBuf> {
    let url = format!("{}{file_name}", host(network));
    let destination = dir.join(file_name);
    let partial = dir.join(format!("{file_name}.part"));

    let file =
        File::create(&partial).wrap_err_with(|| format!("creating {}", partial.display()))?;
    let mut download = Download {
        url,
        file,
        written: 0,
        etag: None,
    };
    with_retries(RETRY_DELAY, async || download.attempt().await).await?;
    drop(download);
    std::fs::rename(&partial, &destination)
        .wrap_err_with(|| format!("renaming {} into place", partial.display()))?;
    Ok(destination)
}

/// The size of the whole file, if `range` (a `Content-Range`) runs from byte
/// `start` to the file's end.
fn size_if_rest(range: &HeaderValue, start: u64) -> Option<u64> {
    let range = range.to_str().ok()?.strip_prefix("bytes ")?;
    let (bytes, size) = range.split_once('/')?;
    let (first, last) = bytes.split_once('-')?;
    let size: u64 = size.parse().ok()?;
    (first.parse() == Ok(start) && last.parse::<u64>().ok()?.checked_add(1) == Some(size))
        .then_some(size)
}

/// A download that keeps what it has across attempts.
struct Download {
    url: String,
    file: File,
    written: u64,
    /// The `ETag` of the file `written` counts bytes of.
    etag: Option<HeaderValue>,
}

impl Download {
    /// Fetch the rest of the file, or all of it when it cannot be resumed.
    async fn attempt(&mut self) -> eyre::Result<()> {
        let url = &self.url;
        let mut request = build_client()?.get(url);
        // `If-Range` makes the host send the whole file, as a 200, if it is no
        // longer the one the first bytes came from.
        if let Some(etag) = &self.etag
            && self.written > 0
        {
            request = request
                .header(RANGE, format!("bytes={}-", self.written))
                .header(IF_RANGE, etag);
        }
        let response = request.send().await;
        // Cut off after its last byte, a file has no rest to ask for.
        if let Ok(response) = &response
            && response.status() == StatusCode::RANGE_NOT_SATISFIABLE
        {
            self.etag = None;
        }
        let mut response = response
            .and_then(|response| response.error_for_status())
            .wrap_err_with(|| format!("downloading {url}"))?;
        let total = if response.status() == StatusCode::PARTIAL_CONTENT {
            // Any other part of the file would be appended in the wrong place.
            let range = response.headers().get(CONTENT_RANGE);
            let size = range.and_then(|range| size_if_rest(range, self.written));
            ensure!(
                size.is_some(),
                "{url} answered {range:?} to a request for everything from byte {}",
                self.written
            );
            size
        } else {
            self.file.set_len(0)?;
            self.file.rewind()?;
            self.written = 0;
            // `If-Range` takes no weak `ETag`: two files can share one.
            let etag = response.headers().get(ETAG);
            self.etag = etag
                .filter(|etag| !etag.as_bytes().starts_with(b"W/"))
                .cloned();
            response.content_length()
        };
        info!(%url, resumed_at = self.written, total_bytes = total, "Downloading era file");

        let mut next_report = self.written + PROGRESS_EVERY;
        while let Some(chunk) = response
            .chunk()
            .await
            .wrap_err_with(|| format!("downloading {url}"))?
        {
            self.file.write_all(&chunk)?;
            self.written += chunk.len() as u64;
            if self.written >= next_report {
                info!(%url, downloaded_bytes = self.written, "Download progress");
                next_report += PROGRESS_EVERY;
            }
        }
        if let Some(total) = total {
            ensure!(
                self.written == total,
                "{url} ended after {} of {total} bytes",
                self.written
            );
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint_sync::anchor_envelope_tests::serve;
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    use tokio::net::TcpListener;

    const PAGE: &str = r#"<html><body><pre>
<a href="mainnet-00289-0a1b2c3d.era">mainnet-00289-0a1b2c3d.era</a>     20-Oct-2026 10:00  812345678
<a href="mainnet-00290-deadbeef.era">mainnet-00290-deadbeef.era</a>     20-Oct-2026 10:00  712345678
<a href="mainnet-00290-deadbeef.era.part">junk</a>
<a href="sepolia-00001-0a1b2c3d.era">sepolia-00001-0a1b2c3d.era</a>
</pre></body></html>"#;

    #[test]
    fn the_listing_yields_one_file_per_era_of_this_network() {
        let listing = parse_listing(PAGE, "mainnet");
        assert_eq!(listing.len(), 2);
        assert_eq!(listing[&290], "mainnet-00290-deadbeef.era");
        assert!(!listing.contains_key(&1));
    }

    /// An index page past the cap is refused for good, one at the cap is read,
    /// and one cut off on its way is asked for again.
    #[tokio::test]
    async fn an_index_page_is_read_up_to_its_cap() {
        let (url, _) = serve("200 OK", vec![b' '; MAX_LISTING_BYTES + 1]).await;
        let refused = fetch_listing(&url).await.map(|page| page.len());
        let refused = refused.expect_err("past the cap");
        assert!(matches!(
            refused.downcast_ref(),
            Some(BodyError::TooLarge {
                max: MAX_LISTING_BYTES
            })
        ));
        assert!(!is_transient(&refused));

        let (url, _) = serve("200 OK", vec![b' '; MAX_LISTING_BYTES]).await;
        assert_eq!(fetch_listing(&url).await.unwrap().len(), MAX_LISTING_BYTES);

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let _ = socket.read(&mut [0u8; 4096]).await;
            let cut = b"HTTP/1.1 200 OK\r\ncontent-length: 10\r\n\r\n0123";
            socket.write_all(cut).await.unwrap();
            socket.shutdown().await.unwrap();
        });
        let cut_off = fetch_listing(&url).await.expect_err("cut off");
        assert!(is_transient(&cut_off), "{cut_off:#}");
    }

    #[test]
    fn local_files_are_matched_by_network_and_era() {
        let dir = tempfile::tempdir().unwrap();
        for name in [
            "mainnet-00290-deadbeef.era",
            "mainnet-00291-deadbeef.era.part",
            "hoodi-00290-deadbeef.era",
        ] {
            std::fs::write(dir.path().join(name), b"").unwrap();
        }
        let found = find_local(dir.path(), "mainnet", 290).unwrap().unwrap();
        assert!(found.ends_with("mainnet-00290-deadbeef.era"));
        assert!(find_local(dir.path(), "mainnet", 291).unwrap().is_none());
    }

    /// Download from a server that answers the n-th connection with the n-th
    /// response and closes it. Returns the outcome, the bytes on disk and the
    /// requests, lowercased.
    async fn download_from(
        responses: &'static [&'static str],
    ) -> (eyre::Result<()>, Vec<u8>, Vec<String>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}/file.era", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            let mut requests = Vec::new();
            for response in responses {
                let (mut socket, _) = listener.accept().await.unwrap();
                let mut buffer = vec![0u8; 4096];
                let read = socket.read(&mut buffer).await.unwrap();
                requests.push(String::from_utf8_lossy(&buffer[..read]).to_lowercase());
                socket.write_all(response.as_bytes()).await.unwrap();
                socket.shutdown().await.unwrap();
            }
            requests
        });
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("file.era.part");
        let mut download = Download {
            url,
            file: File::create(&path).unwrap(),
            written: 0,
            etag: None,
        };
        let result = with_retries(Duration::ZERO, async || download.attempt().await).await;
        (result, std::fs::read(&path).unwrap(), server.await.unwrap())
    }

    #[tokio::test]
    async fn an_interrupted_download_resumes_where_it_stopped() {
        let (result, bytes, requests) = download_from(&[
            "HTTP/1.1 200 OK\r\netag: \"a\"\r\ncontent-length: 10\r\n\r\n0123",
            "HTTP/1.1 503 Service Unavailable\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 4-9/10\r\ncontent-length: 6\r\n\r\n456789",
        ])
        .await;
        result.unwrap();
        assert_eq!(bytes, b"0123456789");
        assert!(!requests[0].contains("range:"));
        for request in &requests[1..] {
            assert!(request.contains("\r\nrange: bytes=4-\r\n"), "{request}");
            assert!(request.contains("\r\nif-range: \"a\"\r\n"), "{request}");
        }
    }

    #[tokio::test]
    async fn a_file_that_changed_meanwhile_starts_over() {
        let (result, bytes, _) = download_from(&[
            "HTTP/1.1 200 OK\r\netag: \"a\"\r\ncontent-length: 10\r\n\r\n012345",
            "HTTP/1.1 200 OK\r\netag: \"b\"\r\ncontent-length: 3\r\n\r\nxyz",
        ])
        .await;
        result.unwrap();
        assert_eq!(bytes, b"xyz");
    }

    /// Bytes from anywhere but where the file stops, or short of its end, are
    /// refused before any is written.
    #[tokio::test]
    async fn a_part_other_than_the_rest_is_refused() {
        const CUT: &str = "HTTP/1.1 200 OK\r\netag: \"a\"\r\ncontent-length: 10\r\n\r\n0123";
        for responses in [
            &[
                CUT,
                "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 3-8/10\r\ncontent-length: 6\r\n\r\n345678",
            ],
            &[
                CUT,
                "HTTP/1.1 206 Partial Content\r\ncontent-range: bytes 4-7/10\r\ncontent-length: 4\r\n\r\n4567",
            ],
            &[
                CUT,
                "HTTP/1.1 206 Partial Content\r\ncontent-length: 6\r\n\r\n456789",
            ],
        ] {
            let (result, bytes, _) = download_from(responses).await;
            assert!(result.is_err());
            assert_eq!(bytes, b"0123");
        }
    }

    #[tokio::test]
    async fn a_file_with_a_weak_etag_starts_over() {
        let (result, bytes, requests) = download_from(&[
            "HTTP/1.1 200 OK\r\netag: W/\"a\"\r\ncontent-length: 10\r\n\r\n0123",
            "HTTP/1.1 200 OK\r\netag: W/\"a\"\r\ncontent-length: 10\r\n\r\nabcdefghij",
        ])
        .await;
        result.unwrap();
        assert_eq!(bytes, b"abcdefghij");
        assert!(!requests[1].contains("range:"));
    }

    #[tokio::test]
    async fn a_malformed_url_is_not_retried() {
        let mut attempts = 0;
        let result = with_retries(Duration::ZERO, async || {
            attempts += 1;
            build_client()?.get("http://").send().await?;
            Ok(())
        })
        .await;
        assert!(result.is_err());
        assert_eq!(attempts, 1);
    }

    /// Cut off between its last byte and the end of its chunked framing, a
    /// file has all its bytes here and no rest to ask for.
    #[tokio::test]
    async fn a_download_cut_off_after_its_last_byte_starts_over() {
        let (result, bytes, requests) = download_from(&[
            "HTTP/1.1 200 OK\r\netag: \"a\"\r\ntransfer-encoding: chunked\r\n\r\n4\r\n0123\r\n",
            "HTTP/1.1 416 Range Not Satisfiable\r\ncontent-length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\netag: \"a\"\r\ncontent-length: 4\r\n\r\n0123",
        ])
        .await;
        result.unwrap();
        assert_eq!(bytes, b"0123");
        assert!(requests[1].contains("\r\nrange: bytes=4-\r\n"));
        assert!(!requests[2].contains("range:"));
    }

    #[tokio::test]
    async fn a_missing_file_is_not_retried() {
        let (result, _, _) =
            download_from(&["HTTP/1.1 404 Not Found\r\ncontent-length: 0\r\n\r\n"]).await;
        // A second attempt would find the server gone and fail with that instead.
        let err = result.unwrap_err();
        let status = err.downcast_ref::<reqwest::Error>().unwrap().status();
        assert_eq!(status, Some(StatusCode::NOT_FOUND));
    }
}
