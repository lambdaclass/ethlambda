//! The files eth2-val-tools' `pq-keys` writes beside its keystores, for one
//! seed, chain and role, named `<fingerprint>-<chain_id>-<role>` with:
//!
//! - `.json`, the parameters: `{"leanvm":"0.25","xmss_leaves":…,"vrf_slots":…}`,
//!   the leanVM release and the ranges the keys were built over (`first:last`,
//!   both included, or `full`). A key is only the same key over the same range.
//! - `.bin`, 80 bytes per account at `80 * account`: the 40-byte leanXMSS
//!   public key, then the 40-byte VRF root.
//! - `.xmss`, one record per account: leanVM's leanXMSS tree cache, from which
//!   the key loads without building its tree.
//! - `.vrf`, one record per account: the VRF root, then leanVM's VRF cache.
//!
//! A record that is all zero, or not within its file, was never written: the
//! files are sparse below the accounts a run made. The fingerprint hashes the
//! BIP-39 seed, which this client never holds, so the files are found by their
//! chain and role and confirmed by the account's public key in `.bin`.
//!
//! Nothing read here is trusted on its own. The keys load from the records
//! only through leanVM's checks against the seed and the keystore's public
//! key ([`super::keys`]), so a damaged or foreign record is refused there.

use std::io::{Read as _, Seek as _, SeekFrom};
use std::ops::RangeInclusive;
use std::path::{Path, PathBuf};

use ethlambda_types::beacon::constants::{VRF_ROOT_SIZE, XMSS_PUBLIC_KEY_SIZE};
use ethlambda_types::beacon::primitives::{VrfRoot, XmssPubkey};
use serde::Deserialize;

use super::erc8517::AccountPath;
use crate::error::{Error, Result};

/// The leanVM release whose keys this client signs with, as the parameters
/// file names it.
pub const LEANVM_RELEASE: &str = "0.25";
/// The release of keys whose parameters file names none.
const LEANVM_UNNAMED: &str = "0.23";

const PARAMS_EXT: &str = "json";
const KEYS_EXT: &str = "bin";
const XMSS_CACHE_EXT: &str = "xmss";
const VRF_EXT: &str = "vrf";

/// A key record: the public key, then the VRF root.
pub const KEY_RECORD_SIZE: usize = XMSS_PUBLIC_KEY_SIZE + VRF_ROOT_SIZE;

/// The level of the leanXMSS tree its cache holds: `2^10` leaves under a node.
const XMSS_CACHE_LEVEL: u32 = 10;
/// The bytes of a leanXMSS tree node.
const XMSS_NODE_SIZE: usize = 20;
/// The range both caches start with: the first and last index, four bytes
/// little endian each.
const CACHE_HEADER_SIZE: usize = 8;

/// The bytes of the leanXMSS tree cache of a key over `leaves`: the range,
/// then the nodes of level 10 with a leaf of the range below them.
pub fn xmss_cache_size(leaves: &RangeInclusive<u32>) -> usize {
    let nodes = (leaves.end() >> XMSS_CACHE_LEVEL) - (leaves.start() >> XMSS_CACHE_LEVEL) + 1;
    CACHE_HEADER_SIZE + XMSS_NODE_SIZE * nodes as usize
}

/// The bytes of the VRF cache of a key over `slots`: the range, then the
/// layer at half the height of the smallest subtree holding the range,
/// rounded up.
pub fn vrf_cache_size(slots: &RangeInclusive<u32>) -> usize {
    let size = u64::from(*slots.end()) - u64::from(*slots.start()) + 1;
    let bits = u64::BITS - (size - 1).leading_zeros();
    let height = bits.div_ceil(2);
    let nodes = (slots.end() >> height) - (slots.start() >> height) + 1;
    CACHE_HEADER_SIZE + VRF_ROOT_SIZE * nodes as usize
}

/// `first:last` or `full`, as the parameters file writes a range.
pub fn parse_range(text: &str) -> std::result::Result<RangeInclusive<u32>, String> {
    if text.trim().eq_ignore_ascii_case("full") {
        return Ok(0..=u32::MAX);
    }
    let bad = || format!("bad range {text:?}: want first:last or full");
    let (first, last) = text.split_once(':').ok_or_else(bad)?;
    let first: u32 = first.trim().parse().map_err(|_| bad())?;
    let last: u32 = last.trim().parse().map_err(|_| bad())?;
    if last < first {
        return Err(format!(
            "bad range {text:?}: the last index is before the first"
        ));
    }
    Ok(first..=last)
}

#[derive(Debug, Deserialize)]
struct Params {
    #[serde(default)]
    leanvm: String,
    xmss_leaves: String,
    #[serde(default)]
    vrf_slots: String,
}

/// The files of one `pq-keys` run: one seed's accounts on one chain in one
/// role.
#[derive(Debug, Clone)]
pub struct KeyFiles {
    /// The path without its extension: `<dir>/<fingerprint>-<chain>-<role>`.
    base: PathBuf,
    leaves: RangeInclusive<u32>,
    slots: Option<RangeInclusive<u32>>,
}

impl KeyFiles {
    /// The files whose parameters file is `params`, refusing keys of another
    /// leanVM release.
    pub fn open(params: &Path) -> Result<Self> {
        let refuse = |reason: String| Error::PqKeys {
            path: params.display().to_string(),
            reason,
        };
        let text = std::fs::read_to_string(params).map_err(|source| Error::Io {
            path: params.display().to_string(),
            source,
        })?;
        let parsed: Params =
            serde_json::from_str(&text).map_err(|err| refuse(format!("unreadable: {err}")))?;
        if parsed.leanvm != LEANVM_RELEASE {
            let release = if parsed.leanvm.is_empty() {
                LEANVM_UNNAMED
            } else {
                parsed.leanvm.as_str()
            };
            return Err(refuse(format!(
                "these are keys of leanVM {release}, not those of leanVM {LEANVM_RELEASE} this \
                 client signs with: make the keys again with a pq-keys of leanVM {LEANVM_RELEASE}"
            )));
        }
        let leaves = parse_range(&parsed.xmss_leaves).map_err(refuse)?;
        let slots = (!parsed.vrf_slots.is_empty())
            .then(|| parse_range(&parsed.vrf_slots))
            .transpose()
            .map_err(refuse)?;
        Ok(Self {
            base: params.with_extension(""),
            leaves,
            slots,
        })
    }

    /// The files of `path`'s chain and role in `dir` whose key record for
    /// `path`'s account is `pubkey`, if there are any.
    ///
    /// Refuses a directory holding a key file of this chain and role with no
    /// parameters file beside it: `pq-keys` before leanVM 0.24 wrote no such
    /// file, and its records are not this client's keys.
    pub fn find(dir: &Path, path: &AccountPath, pubkey: &XmssPubkey) -> Result<Option<Self>> {
        let suffix = format!("-{}-{}", path.chain_id, path.role.name());
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(Error::Io {
                    path: dir.display().to_string(),
                    source,
                });
            }
        };
        let mut candidates = Vec::new();
        for entry in entries.flatten() {
            let file = entry.path();
            let Some(stem) = file.file_stem().and_then(|stem| stem.to_str()) else {
                continue;
            };
            if !stem.ends_with(&suffix) {
                continue;
            }
            match file.extension().and_then(|ext| ext.to_str()) {
                Some(PARAMS_EXT) => candidates.push(file),
                Some(KEYS_EXT) if !file.with_extension(PARAMS_EXT).exists() => {
                    return Err(Error::PqKeys {
                        path: file.display().to_string(),
                        reason: format!(
                            "a key file without its parameters file, which pq-keys has written \
                             since leanVM 0.24: these are keys of an earlier leanVM, make them \
                             again with a pq-keys of leanVM {LEANVM_RELEASE}"
                        ),
                    });
                }
                _ => {}
            }
        }
        candidates.sort();
        for params in candidates {
            let files = Self::open(&params)?;
            if files.key_record(path.account)?.map(|(key, _)| key) == Some(*pubkey) {
                return Ok(Some(files));
            }
        }
        Ok(None)
    }

    /// The range of leaves the leanXMSS keys were built over.
    pub fn leaves(&self) -> RangeInclusive<u32> {
        self.leaves.clone()
    }

    /// The range of slots the VRF keys were built over, if they have any.
    pub fn slots(&self) -> Option<RangeInclusive<u32>> {
        self.slots.clone()
    }

    /// The public key and VRF root of `account`, or `None` if its record was
    /// never written. A builder's root is zero.
    pub fn key_record(&self, account: u64) -> Result<Option<(XmssPubkey, VrfRoot)>> {
        let Some(record) = self.record(KEYS_EXT, account, KEY_RECORD_SIZE)? else {
            return Ok(None);
        };
        let (key, root) = record.split_at(XMSS_PUBLIC_KEY_SIZE);
        Ok(Some((
            XmssPubkey(key.try_into().expect("40 bytes")),
            VrfRoot(root.try_into().expect("40 bytes")),
        )))
    }

    /// `account`'s leanXMSS tree cache, or `None` if the run wrote no caches
    /// or not this account's.
    pub fn xmss_cache(&self, account: u64) -> Result<Option<Vec<u8>>> {
        self.record(XMSS_CACHE_EXT, account, xmss_cache_size(&self.leaves))
    }

    /// `account`'s VRF root and cache, or `None` if there are none.
    pub fn vrf_record(&self, account: u64) -> Result<Option<(VrfRoot, Vec<u8>)>> {
        let Some(slots) = &self.slots else {
            return Ok(None);
        };
        let size = VRF_ROOT_SIZE + vrf_cache_size(slots);
        let Some(record) = self.record(VRF_EXT, account, size)? else {
            return Ok(None);
        };
        let (root, cache) = record.split_at(VRF_ROOT_SIZE);
        Ok(Some((
            VrfRoot(root.try_into().expect("40 bytes")),
            cache.to_vec(),
        )))
    }

    /// The parameters file.
    pub fn params_path(&self) -> PathBuf {
        self.base.with_extension(PARAMS_EXT)
    }

    /// Record `index` of the file with extension `ext`, records `size` bytes
    /// each: `None` when the file is absent, the record is not wholly within
    /// it, or it is all zero.
    fn record(&self, ext: &str, index: u64, size: usize) -> Result<Option<Vec<u8>>> {
        let path = self.base.with_extension(ext);
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(source) => {
                return Err(Error::Io {
                    path: path.display().to_string(),
                    source,
                });
            }
        };
        let Some(offset) = index.checked_mul(size as u64) else {
            return Ok(None);
        };
        let io = |source| Error::Io {
            path: path.display().to_string(),
            source,
        };
        file.seek(SeekFrom::Start(offset)).map_err(io)?;
        let mut record = vec![0u8; size];
        let mut read = 0;
        while read < size {
            match file.read(&mut record[read..]) {
                Ok(0) => return Ok(None),
                Ok(n) => read += n,
                Err(err) if err.kind() == std::io::ErrorKind::Interrupted => {}
                Err(source) => return Err(io(source)),
            }
        }
        Ok(record.iter().any(|byte| *byte != 0).then_some(record))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ethlambda_crypto::{lean_vrf, lean_xmss};

    #[test]
    fn cache_sizes_are_leanvms() {
        for leaves in [0..=0u32, 0..=15, 5..=1023, 1000..=3000, 1024..=2047] {
            let key = lean_xmss::SecretKey::pruned(
                &[3; 32],
                u64::from(*leaves.start())..=u64::from(*leaves.end()),
            )
            .unwrap();
            assert_eq!(
                key.cache_to_bytes().unwrap().len(),
                xmss_cache_size(&leaves),
                "{leaves:?}"
            );
        }
        for slots in [0..=0u32, 0..=1, 0..=63, 7..=200, 100..=1123] {
            let key = lean_vrf::VrfKey::pruned(
                [4; 32],
                u64::from(*slots.start())..=u64::from(*slots.end()),
            )
            .unwrap();
            assert_eq!(
                key.cache_to_bytes().len(),
                vrf_cache_size(&slots),
                "{slots:?}"
            );
        }
        // The full ranges, as eth2-val-tools documents them.
        assert_eq!(xmss_cache_size(&(0..=u32::MAX)), 8 + 20 * (1 << 22));
        assert_eq!(vrf_cache_size(&(0..=u32::MAX)), 8 + 40 * (1 << 16));
    }

    #[test]
    fn ranges_read_as_pq_keys_writes_them() {
        assert_eq!(parse_range("full"), Ok(0..=u32::MAX));
        assert_eq!(parse_range("FULL"), Ok(0..=u32::MAX));
        assert_eq!(parse_range("0:15"), Ok(0..=15));
        assert_eq!(parse_range(" 3 : 3 "), Ok(3..=3));
        for bad in ["", "3", "4:3", "0:4294967296", "a:b", "-1:2"] {
            assert!(parse_range(bad).is_err(), "{bad}");
        }
    }

    fn write(dir: &Path, name: &str, content: &[u8]) {
        std::fs::write(dir.join(name), content).unwrap();
    }

    #[test]
    fn records_are_found_by_account_and_confirmed_by_key() {
        let dir = tempfile::tempdir().unwrap();
        let base = "0123456789abcdef-3151908-validator";
        write(
            dir.path(),
            &format!("{base}.json"),
            br#"{"leanvm":"0.25","xmss_leaves":"0:15","vrf_slots":"0:63"}"#,
        );
        // Account 2 only: the file is zero below it, as pq-keys leaves it.
        let mut keys = vec![0u8; 3 * KEY_RECORD_SIZE];
        keys[2 * KEY_RECORD_SIZE..2 * KEY_RECORD_SIZE + 40].fill(7);
        keys[2 * KEY_RECORD_SIZE + 40..].fill(8);
        write(dir.path(), &format!("{base}.bin"), &keys);
        // Another seed's files for the same chain, which hold another key.
        write(
            dir.path(),
            "fedcba9876543210-3151908-validator.json",
            br#"{"leanvm":"0.25","xmss_leaves":"0:15"}"#,
        );
        write(
            dir.path(),
            "fedcba9876543210-3151908-validator.bin",
            &vec![1u8; 3 * KEY_RECORD_SIZE],
        );

        let path: AccountPath = "m/5326/3600/3151908/0/2".parse().unwrap();
        let files = KeyFiles::find(dir.path(), &path, &XmssPubkey([7; 40]))
            .unwrap()
            .expect("the first seed's files");
        assert_eq!(files.leaves(), 0..=15);
        assert_eq!(files.slots(), Some(0..=63));
        assert_eq!(
            files.key_record(2).unwrap(),
            Some((XmssPubkey([7; 40]), VrfRoot([8; 40])))
        );
        assert_eq!(files.key_record(0).unwrap(), None);
        assert_eq!(files.key_record(3).unwrap(), None);
        // No caches were written.
        assert_eq!(files.xmss_cache(2).unwrap(), None);
        assert_eq!(files.vrf_record(2).unwrap(), None);

        let other = KeyFiles::find(dir.path(), &path, &XmssPubkey([1; 40]))
            .unwrap()
            .expect("the second seed's files");
        assert_eq!(other.slots(), None);
        assert!(
            KeyFiles::find(dir.path(), &path, &XmssPubkey([9; 40]))
                .unwrap()
                .is_none()
        );
        // Another chain finds nothing.
        let elsewhere: AccountPath = "m/5326/3600/1/0/2".parse().unwrap();
        assert!(
            KeyFiles::find(dir.path(), &elsewhere, &XmssPubkey([7; 40]))
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn keys_of_another_leanvm_are_refused() {
        let path: AccountPath = "m/5326/3600/1/0/0".parse().unwrap();
        for (params, release) in [
            (r#"{"xmss_leaves":"0:15"}"#.as_bytes(), "0.23"),
            (br#"{"leanvm":"0.23","xmss_leaves":"0:15"}"#, "0.23"),
            (br#"{"leanvm":"0.24","xmss_leaves":"0:15"}"#, "0.24"),
            (br#"{"leanvm":"0.26","xmss_leaves":"0:15"}"#, "0.26"),
        ] {
            let dir = tempfile::tempdir().unwrap();
            write(dir.path(), "aa-1-validator.json", params);
            write(dir.path(), "aa-1-validator.bin", &[1; KEY_RECORD_SIZE]);
            match KeyFiles::find(dir.path(), &path, &XmssPubkey([1; 40])) {
                Err(Error::PqKeys { reason, .. }) => assert!(
                    reason.starts_with(&format!(
                        "these are keys of leanVM {release}, not those of leanVM 0.25"
                    )),
                    "{reason}"
                ),
                other => panic!("{other:?}"),
            }
        }
        // Record files with no parameters file are an earlier tool's.
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "aa-1-validator.bin", &[1; 72]);
        match KeyFiles::find(dir.path(), &path, &XmssPubkey([1; 40])) {
            Err(Error::PqKeys { reason, .. }) => {
                assert!(reason.contains("without its parameters"), "{reason}")
            }
            other => panic!("{other:?}"),
        }
    }
}
