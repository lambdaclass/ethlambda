//! ERC-8519's cache files: one level of a key's tree beside its keystore,
//! `<keystore>.xmsscache` for the leanXMSS tree and `<keystore>.vrfcache` for
//! the VRF tree. A key over every leaf and slot is hours of hashing without
//! them.
//!
//! A file is a version byte, the level's height, the tree's first and last
//! leaf or slot (four bytes little endian each), then the level's nodes that
//! have one of those below them. It holds no secret and is trusted for
//! nothing: the reader here checks its shape and its range, which must be the
//! keystore's, and [`super::keys`] holds its nodes to the root the
//! password-verified keystore names and to the seed.
//!
//! Files written before the ERC had shortened trees have no first and last,
//! and the same version. Their length tells them apart, and they are read
//! beside a keystore of that time alone.

use std::io::Read as _;
use std::path::Path;

use ethlambda_crypto::{lean_vrf, lean_xmss};

/// The only version there is.
const VERSION: u8 = 1;
/// The height of both trees.
const HEIGHT: usize = 32;
/// The version and the level.
const SHORT_HEADER: u64 = 2;
/// The version, the level, and the first and last index.
const HEADER: u64 = 10;

/// Which of the two trees a file caches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tree {
    Xmss,
    Vrf,
}

impl Tree {
    /// The extensions its file may have, in the order they are looked for.
    /// `.treecache` is what the ERC called the leanXMSS one until
    /// ethereum/ERCs #2446.
    fn extensions(self) -> &'static [&'static str] {
        match self {
            Self::Xmss => &["xmsscache", "treecache"],
            Self::Vrf => &["vrfcache"],
        }
    }

    fn node_size(self) -> u64 {
        match self {
            Self::Xmss => 20,
            Self::Vrf => 40,
        }
    }

    fn reads(self, level: usize, log_lifetime: u8) -> bool {
        match self {
            Self::Xmss => lean_xmss::CACHE_LEVELS.contains(&level),
            Self::Vrf => level == lean_vrf::cache_level(log_lifetime),
        }
    }
}

/// One level of a tree, as its file holds it.
#[derive(Debug, PartialEq, Eq)]
pub struct LevelCache {
    pub level: usize,
    pub nodes: Vec<u8>,
}

/// The cache of `tree`, one over the first `2^log_lifetime` leaves or slots,
/// beside `keystore`, or `None` when there is no file. `short_header` says the
/// keystore is of a format whose caches named no range, so such a file is read
/// too.
///
/// The error names the file and why it is refused: an unknown version, a level
/// this client cannot load, another range, or a length that is not its
/// level's. All of it is checked before the nodes are read.
pub fn read(
    keystore: &Path,
    tree: Tree,
    log_lifetime: u8,
    short_header: bool,
) -> Result<Option<LevelCache>, String> {
    for extension in tree.extensions() {
        let path = keystore.with_extension(extension);
        let refuse = |reason: String| format!("{}: {reason}", path.display());
        let mut file = match std::fs::File::open(&path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(refuse(err.to_string())),
        };
        let length = file
            .metadata()
            .map_err(|err| refuse(err.to_string()))?
            .len();
        let mut header = [0; 2];
        file.read_exact(&mut header)
            .map_err(|err| refuse(format!("no version and level: {err}")))?;
        let [version, level] = header;
        if version != VERSION {
            return Err(refuse(format!("unknown cache version {version}")));
        }
        let level = usize::from(level);
        if level > HEIGHT {
            return Err(refuse(format!("the tree has no level {level}")));
        }
        let size = tree.node_size() << usize::from(log_lifetime).saturating_sub(level);
        // No level has both lengths: a node is over the difference.
        let short = short_header && length == SHORT_HEADER + size;
        if !short && length != HEADER + size {
            return Err(refuse(format!(
                "{length} bytes long, a cache of level {level} is {}",
                HEADER + size
            )));
        }
        if !tree.reads(level, log_lifetime) {
            return Err(refuse(format!(
                "level {level} is not one this client loads"
            )));
        }
        if !short {
            let mut range = [0; 8];
            file.read_exact(&mut range)
                .map_err(|err| refuse(err.to_string()))?;
            let range = u64::from_le_bytes(range);
            let (first, last) = (range as u32, (range >> 32) as u32);
            let expected = last_index(log_lifetime);
            if (first, last) != (0, expected) {
                return Err(refuse(format!(
                    "over {first}..={last}, the keystore's tree is over 0..={expected}"
                )));
            }
        }
        let mut nodes = Vec::with_capacity(size as usize);
        file.take(size)
            .read_to_end(&mut nodes)
            .map_err(|err| refuse(err.to_string()))?;
        return Ok(Some(LevelCache { level, nodes }));
    }
    Ok(None)
}

/// The last of `2^log_lifetime` leaves or slots, for a lifetime of at most 32.
pub fn last_index(log_lifetime: u8) -> u32 {
    ((1u64 << log_lifetime) - 1) as u32
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A full tree's cache beside a keystore of the current format.
    fn read_full(keystore: &Path, tree: Tree) -> Result<Option<LevelCache>, String> {
        read(keystore, tree, 32, false)
    }

    #[test]
    fn a_cache_is_read_only_when_its_version_level_and_length_agree() {
        let read = read_full;
        let dir = tempfile::tempdir().unwrap();
        let keystore = dir.path().join("0xab.json");
        let vrf = dir.path().join("0xab.vrfcache");
        let xmss = dir.path().join("0xab.xmsscache");
        let write = |path: &Path, version: u8, level: u8, nodes: usize| {
            let mut bytes = vec![version, level, 0, 0, 0, 0, 255, 255, 255, 255];
            bytes.resize(10 + nodes, 7);
            std::fs::write(path, bytes).unwrap();
        };
        assert_eq!(read(&keystore, Tree::Vrf), Ok(None));
        assert_eq!(read(&keystore, Tree::Xmss), Ok(None));

        let level_16 = 40 << 16;
        write(&vrf, 1, 16, level_16);
        let cache = read(&keystore, Tree::Vrf).unwrap().unwrap();
        assert_eq!((cache.level, cache.nodes.len()), (16, level_16));

        for (version, level, nodes, reason) in [
            (2, 16, level_16, "unknown cache version 2"),
            (1, 33, level_16, "no level 33"),
            (1, 16, level_16 - 1, "bytes long"),
            (1, 16, level_16 + 40, "bytes long"),
            (1, 17, level_16 / 2, "not one this client loads"),
        ] {
            write(&vrf, version, level, nodes);
            let refused = read(&keystore, Tree::Vrf).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
            assert!(refused.contains("0xab.vrfcache"), "{refused}");
        }
        std::fs::write(&vrf, [1]).unwrap();
        assert!(read(&keystore, Tree::Vrf).is_err());

        // The leanXMSS cache under its earlier name, then its own, which is
        // read first.
        write(&dir.path().join("0xab.treecache"), 1, 13, 20 << 19);
        assert_eq!(read(&keystore, Tree::Xmss).unwrap().unwrap().level, 13);
        write(&xmss, 1, 16, 20 << 16);
        assert_eq!(read(&keystore, Tree::Xmss).unwrap().unwrap().level, 16);
    }

    /// Caches of a shortened tree, and ERC-8519's changes to their ranges,
    /// each of which leaves the length its changed header asks for.
    #[test]
    fn a_shortened_trees_cache_must_name_the_keystores_range() {
        let dir = tempfile::tempdir().unwrap();
        let keystore = dir.path().join("0xab.json");
        let xmss = dir.path().join("0xab.xmsscache");
        let vrf = dir.path().join("0xab.vrfcache");
        let file = |header: &str, nodes: usize| {
            let mut bytes = hex::decode(header).unwrap();
            bytes.resize(10 + nodes, 7);
            bytes
        };
        std::fs::write(&xmss, file("010d0000000003000000", 20)).unwrap();
        let cache = read(&keystore, Tree::Xmss, 2, false).unwrap().unwrap();
        assert_eq!((cache.level, cache.nodes), (13, vec![7; 20]));
        std::fs::write(&vrf, file("01020000000007000000", 80)).unwrap();
        let cache = read(&keystore, Tree::Vrf, 3, false).unwrap().unwrap();
        assert_eq!((cache.level, cache.nodes), (2, vec![7; 80]));
        // The same files beside keystores of other lifetimes.
        assert!(read(&keystore, Tree::Xmss, 3, false).is_err());
        assert!(read(&keystore, Tree::Vrf, 4, false).is_err());

        for (path, tree, log_lifetime, header, nodes, reason) in [
            (
                &xmss,
                Tree::Xmss,
                2,
                "010d0100000003000000",
                20,
                "over 1..=3",
            ),
            (
                &xmss,
                Tree::Xmss,
                2,
                "010d0000000007000000",
                20,
                "over 0..=7",
            ),
            (&vrf, Tree::Vrf, 3, "01020100000007000000", 80, "over 1..=7"),
            (&vrf, Tree::Vrf, 3, "01010000000003000000", 80, "bytes long"),
        ] {
            std::fs::write(path, file(header, nodes)).unwrap();
            let refused = read(&keystore, tree, log_lifetime, false).unwrap_err();
            assert!(refused.contains(reason), "{refused}");
        }
        std::fs::write(&vrf, file("01000000000000000000", 40)).unwrap();
        let cache = read(&keystore, Tree::Vrf, 0, false).unwrap().unwrap();
        assert_eq!((cache.level, cache.nodes), (0, vec![7; 40]));
    }

    /// A file with no range is read beside an earlier keystore alone, and one
    /// with its range beside either.
    #[test]
    fn a_cache_of_the_earlier_header_is_read_beside_an_earlier_keystore() {
        let dir = tempfile::tempdir().unwrap();
        let keystore = dir.path().join("0xab.json");
        let path = dir.path().join("0xab.vrfcache");
        let nodes = vec![7; 40 << 16];
        std::fs::write(&path, [&[1, 16], &nodes[..]].concat()).unwrap();
        assert!(read_full(&keystore, Tree::Vrf).is_err());
        let cache = LevelCache { level: 16, nodes };
        assert_eq!(read(&keystore, Tree::Vrf, 32, true), Ok(Some(cache)));
        let header = hex::decode("011000000000ffffffff").unwrap();
        std::fs::write(&path, [&header[..], &[7; 40 << 16]].concat()).unwrap();
        for short_header in [false, true] {
            assert!(
                read(&keystore, Tree::Vrf, 32, short_header)
                    .unwrap()
                    .is_some()
            );
        }
    }
}
