//! ethereum-package's precomputed cache files, read by account for keys whose
//! own key files carry no cache: `xmss_cache_url` (`--xmss-cache-url`) holds
//! eth2-val-tools' `.xmss` records and `vrf_state_url` (`--vrf-state-url`) its
//! `.vrf` records, for every account of one seed and chain. The package's
//! `pq-keys` run writes keystores, parameters and public keys only
//! (`--xmss-cache=false --vrf=false`), so without these files every leanXMSS
//! tree is built from its seed, and the VRF tree's range is not known at all:
//! its parameters file names no VRF slots.
//!
//! A file is a URL, read one record at a time by an HTTP range request, or a
//! path. Its records are those of [`super::key_files`], in the same layout:
//! record `account` at `account * size`, a record that is all zero or past the
//! end never written. Every record of a file is over one range, which the
//! first record's header names; that is how a file whose keys were built over
//! another range than the key files name is told apart without reading a
//! record per key, and how a VRF range the key files do not name is learned.
//!
//! Nothing read here is trusted: the records go through the same checks
//! against the seed and the keystore's public key as the key files' own
//! ([`super::keys`]), so a record of another seed is built around, never
//! signed with.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::ops::RangeInclusive;
use std::path::PathBuf;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use ethlambda_types::beacon::constants::VRF_ROOT_SIZE;
use ethlambda_types::beacon::primitives::VrfRoot;
use tracing::{info, warn};

use super::erc8517::AccountPath;
use super::key_files::{vrf_cache_size, xmss_cache_size};
use crate::error::{Error, Result};

/// The bytes of a cache's header: the first and last index of its range, four
/// bytes little endian each.
const HEADER_SIZE: usize = 8;
/// How long one record's request may take. A record is 20 to 41 KB.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// Attempts per record before the key is loaded without it.
const ATTEMPTS: u32 = 3;
/// The wait before the second attempt, doubled before each later one.
const FIRST_RETRY_DELAY: Duration = Duration::from_millis(500);

/// Which of the two caches a file holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheKind {
    /// leanXMSS tree caches: the header, then the nodes of level 10.
    Xmss,
    /// VRF roots and caches: the 40-byte root, then the header and the
    /// cached layer.
    Vrf,
}

impl CacheKind {
    /// Where the header starts in a record.
    fn header_offset(self) -> usize {
        match self {
            Self::Xmss => 0,
            Self::Vrf => VRF_ROOT_SIZE,
        }
    }

    /// The bytes of a record of a key over `range`.
    fn record_size(self, range: &RangeInclusive<u32>) -> usize {
        match self {
            Self::Xmss => xmss_cache_size(range),
            Self::Vrf => VRF_ROOT_SIZE + vrf_cache_size(range),
        }
    }

    fn what(self) -> &'static str {
        match self {
            Self::Xmss => "leanXMSS tree cache",
            Self::Vrf => "VRF state",
        }
    }

    fn unit(self) -> &'static str {
        match self {
            Self::Xmss => "leaves",
            Self::Vrf => "slots",
        }
    }
}

#[derive(Debug)]
enum Location {
    Remote {
        client: reqwest::Client,
        url: String,
        /// The runtime requests are made on, from the key loader's threads.
        runtime: tokio::runtime::Handle,
    },
    Local(PathBuf),
}

/// One cache file, read by account.
#[derive(Debug)]
pub struct CacheFile {
    kind: CacheKind,
    location: Location,
    /// The range of the file's keys, from its first record's header: read
    /// once, `None` when it could not be read.
    range: OnceLock<Option<RangeInclusive<u32>>>,
    /// Whether the file's range was found to differ from the key files', so
    /// that is said once rather than per key.
    told_other_range: AtomicBool,
}

impl CacheFile {
    /// The file `source` names: an `http://` or `https://` URL, read on
    /// `runtime`, or a path.
    pub fn new(kind: CacheKind, source: &str, runtime: tokio::runtime::Handle) -> Result<Self> {
        let location = if source.starts_with("http://") || source.starts_with("https://") {
            reqwest::Url::parse(source).map_err(|err| Error::PqKeys {
                path: source.to_string(),
                reason: format!("not a URL the {} file can be read from: {err}", kind.what()),
            })?;
            let client = reqwest::Client::builder()
                .timeout(REQUEST_TIMEOUT)
                .build()
                .map_err(|err| Error::PqKeys {
                    path: source.to_string(),
                    reason: format!("no HTTP client: {err}"),
                })?;
            Location::Remote {
                client,
                url: source.to_string(),
                runtime,
            }
        } else {
            Location::Local(PathBuf::from(source))
        };
        Ok(Self {
            kind,
            location,
            range: OnceLock::new(),
            told_other_range: AtomicBool::new(false),
        })
    }

    fn source(&self) -> String {
        match &self.location {
            Location::Remote { url, .. } => url.clone(),
            Location::Local(path) => path.display().to_string(),
        }
    }

    /// The range of the file's keys, read from the first record the first
    /// time it is asked for.
    pub fn range(&self) -> Option<RangeInclusive<u32>> {
        self.range
            .get_or_init(|| {
                let offset = self.kind.header_offset() as u64;
                let header = match self.read(offset, HEADER_SIZE) {
                    Ok(Some(header)) => header,
                    Ok(None) => {
                        warn!(
                            source = %self.source(),
                            "The {} file's first record is empty, so its range is not known: not \
                             read",
                            self.kind.what()
                        );
                        return None;
                    }
                    Err(err) => {
                        warn!(
                            source = %self.source(),
                            %err,
                            "The {} file could not be read: the keys load without it",
                            self.kind.what()
                        );
                        return None;
                    }
                };
                let first = u32::from_le_bytes(header[..4].try_into().expect("4 bytes"));
                let last = u32::from_le_bytes(header[4..].try_into().expect("4 bytes"));
                if last < first {
                    warn!(
                        source = %self.source(),
                        first,
                        last,
                        "The {} file's first record names no range: not read",
                        self.kind.what()
                    );
                    return None;
                }
                info!(
                    source = %self.source(),
                    first,
                    last,
                    "Reading precomputed {}s by account, over {} {first}..={last}",
                    self.kind.what(),
                    self.kind.unit()
                );
                Some(first..=last)
            })
            .clone()
    }

    /// `path`'s record, if the file holds one over `expected` (or over its
    /// own range when `expected` is `None`): `None` when the file is
    /// unreadable, over another range, or holds no record for the account.
    /// Failures are logged; the key then loads without the record.
    pub fn record(
        &self,
        path: &AccountPath,
        expected: Option<&RangeInclusive<u32>>,
    ) -> Option<Vec<u8>> {
        let range = self.range()?;
        if let Some(expected) = expected
            && *expected != range
        {
            if !self.told_other_range.swap(true, Ordering::Relaxed) {
                warn!(
                    source = %self.source(),
                    "The {} file is over {} {}..={}, the key files name {}..={}: these are other \
                     keys, so it is not read",
                    self.kind.what(),
                    self.kind.unit(),
                    range.start(),
                    range.end(),
                    expected.start(),
                    expected.end()
                );
            }
            return None;
        }
        let size = self.kind.record_size(&range);
        let offset = path.account.checked_mul(size as u64)?;
        let record = match self.read(offset, size) {
            Ok(record) => record?,
            Err(err) => {
                warn!(
                    %path,
                    source = %self.source(),
                    %err,
                    "The account's {} could not be read: the key loads without it",
                    self.kind.what()
                );
                return None;
            }
        };
        // Every record of the file is over the first one's range; one that
        // says otherwise is damaged, and would be refused as of other keys.
        let header = self.kind.header_offset();
        let first = u32::from_le_bytes(record[header..header + 4].try_into().expect("4 bytes"));
        let last = u32::from_le_bytes(record[header + 4..header + 8].try_into().expect("4 bytes"));
        if (first..=last) != range {
            warn!(
                %path,
                source = %self.source(),
                first,
                last,
                "The account's {} is over another range than its file's first record: damaged, \
                 the key loads without it",
                self.kind.what()
            );
            return None;
        }
        Some(record)
    }

    /// `path`'s VRF root and cache, as [`Self::record`] reads them.
    pub fn vrf_record(
        &self,
        path: &AccountPath,
        expected: Option<&RangeInclusive<u32>>,
    ) -> Option<(VrfRoot, Vec<u8>)> {
        debug_assert_eq!(self.kind, CacheKind::Vrf);
        let record = self.record(path, expected)?;
        let (root, cache) = record.split_at(VRF_ROOT_SIZE);
        Some((VrfRoot(root.try_into().expect("40 bytes")), cache.to_vec()))
    }

    /// `size` bytes at `offset`: `None` when the file ends before them or
    /// they are all zero.
    fn read(&self, offset: u64, size: usize) -> std::result::Result<Option<Vec<u8>>, String> {
        let bytes = match &self.location {
            Location::Local(path) => read_local(path, offset, size)?,
            Location::Remote {
                client,
                url,
                runtime,
            } => {
                let mut delay = FIRST_RETRY_DELAY;
                let mut attempt = 1;
                loop {
                    let fetched = runtime.block_on(read_remote(client, url, offset, size));
                    match fetched {
                        Ok(bytes) => break bytes,
                        Err(err) if attempt >= ATTEMPTS => return Err(err),
                        Err(_) => {
                            std::thread::sleep(delay);
                            delay *= 2;
                            attempt += 1;
                        }
                    }
                }
            }
        };
        Ok(bytes.filter(|bytes| bytes.iter().any(|byte| *byte != 0)))
    }
}

fn read_local(
    path: &std::path::Path,
    offset: u64,
    size: usize,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let io = |err: std::io::Error| format!("{}: {err}", path.display());
    let mut file = std::fs::File::open(path).map_err(io)?;
    file.seek(SeekFrom::Start(offset)).map_err(io)?;
    let mut bytes = vec![0u8; size];
    match file.read_exact(&mut bytes) {
        Ok(()) => Ok(Some(bytes)),
        Err(err) if err.kind() == std::io::ErrorKind::UnexpectedEof => Ok(None),
        Err(err) => Err(io(err)),
    }
}

/// `size` bytes at `offset` of the file at `url`, by a range request. A
/// server that ignores the range is refused rather than read: the whole file
/// is gigabytes.
async fn read_remote(
    client: &reqwest::Client,
    url: &str,
    offset: u64,
    size: usize,
) -> std::result::Result<Option<Vec<u8>>, String> {
    let last = offset + size as u64 - 1;
    let response = client
        .get(url)
        .header(reqwest::header::RANGE, format!("bytes={offset}-{last}"))
        .send()
        .await
        .map_err(|err| format!("{url}: {err}"))?;
    let status = response.status();
    if status == reqwest::StatusCode::RANGE_NOT_SATISFIABLE {
        return Ok(None);
    }
    if status != reqwest::StatusCode::PARTIAL_CONTENT {
        return Err(format!(
            "{url} answered {status} to a range request, not 206 Partial Content"
        ));
    }
    let body = response
        .bytes()
        .await
        .map_err(|err| format!("{url}: {err}"))?;
    Ok(body.get(..size).map(<[u8]>::to_vec))
}

/// Error for a key whose key files name no VRF slots (`pq-keys --vrf=false`)
/// and for which no VRF state was found: the root the registry holds is over
/// a range nothing here names.
pub fn unknown_vrf_range() -> String {
    "the key files name no VRF slots (pq-keys ran with --vrf=false) and no VRF state was found \
     for the account, so the range the registry's VRF root is over is not known: pass \
     --vrf-state-url, or make the key files with pq-keys --vrf-slots"
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    #[test]
    fn record_sizes_are_ethereum_packages() {
        // The package's README: 20488 bytes per validator for leaves
        // 0:1048575, 41008 for slots 0:1048575.
        assert_eq!(CacheKind::Xmss.record_size(&(0..=1_048_575)), 20_488);
        assert_eq!(CacheKind::Vrf.record_size(&(0..=1_048_575)), 41_008);
    }

    #[test]
    fn a_local_file_is_read_by_account_over_its_own_range() {
        let runtime = runtime();
        let dir = tempfile::tempdir().unwrap();
        let range = 0..=63u32;
        let size = CacheKind::Vrf.record_size(&range);
        let mut file = vec![0u8; 3 * size];
        for account in [0usize, 2] {
            let record = &mut file[account * size..(account + 1) * size];
            record[..VRF_ROOT_SIZE].fill(account as u8 + 1);
            record[VRF_ROOT_SIZE..VRF_ROOT_SIZE + 4].copy_from_slice(&0u32.to_le_bytes());
            record[VRF_ROOT_SIZE + 4..VRF_ROOT_SIZE + 8].copy_from_slice(&63u32.to_le_bytes());
        }
        let path = dir.path().join("states.vrf");
        std::fs::write(&path, file).unwrap();
        let states = CacheFile::new(
            CacheKind::Vrf,
            path.to_str().unwrap(),
            runtime.handle().clone(),
        )
        .unwrap();
        assert_eq!(states.range(), Some(range.clone()));

        let account = |account| AccountPath {
            chain_id: 1,
            role: super::super::erc8517::Role::Validator,
            account,
            generation: None,
        };
        let (root, cache) = states.vrf_record(&account(2), None).expect("account 2");
        assert_eq!(root, VrfRoot([3; 40]));
        assert_eq!(cache.len(), vrf_cache_size(&range));
        assert!(states.vrf_record(&account(2), Some(&range)).is_some());
        // Never written, past the end, or over another range than asked.
        assert!(states.vrf_record(&account(1), None).is_none());
        assert!(states.vrf_record(&account(3), None).is_none());
        assert!(states.vrf_record(&account(2), Some(&(0..=127))).is_none());
    }

    #[test]
    fn a_missing_file_is_not_read() {
        let runtime = runtime();
        let states = CacheFile::new(
            CacheKind::Xmss,
            "/nonexistent/caches.xmss",
            runtime.handle().clone(),
        )
        .unwrap();
        assert_eq!(states.range(), None);
    }
}
