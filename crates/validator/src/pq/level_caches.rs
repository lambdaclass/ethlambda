//! ERC-8519's cache files: one level of a key's full tree beside its
//! keystore, `<keystore>.xmsscache` for the leanXMSS tree and
//! `<keystore>.vrfcache` for the VRF tree. A key over every leaf and slot is
//! hours of hashing without them.
//!
//! A file is a version byte, the level's height, then the level's nodes. It
//! holds no secret and is trusted for nothing: the reader here checks its
//! shape, and [`super::keys`] holds its nodes to the root the password-verified
//! keystore names and to the seed.

use std::io::Read as _;
use std::path::Path;

use ethlambda_crypto::{lean_vrf, lean_xmss};

/// The only version there is.
const VERSION: u8 = 1;
/// The height of both trees.
const HEIGHT: usize = 32;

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

    fn reads(self, level: usize) -> bool {
        match self {
            Self::Xmss => lean_xmss::CACHE_LEVELS.contains(&level),
            Self::Vrf => level == lean_vrf::CACHE_LEVEL,
        }
    }
}

/// One level of a tree, as its file holds it.
#[derive(Debug, PartialEq, Eq)]
pub struct LevelCache {
    pub level: usize,
    pub nodes: Vec<u8>,
}

/// The cache of `tree` beside `keystore`, or `None` when there is no file.
/// The error names the file and why it is refused: an unknown version, a level
/// this client cannot load, or a length that is not its level's. The length is
/// checked before the nodes are read.
pub fn read(keystore: &Path, tree: Tree) -> Result<Option<LevelCache>, String> {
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
        let expected = 2 + (tree.node_size() << (HEIGHT - level));
        if length != expected {
            return Err(refuse(format!(
                "{length} bytes long, a cache of level {level} is {expected}"
            )));
        }
        if !tree.reads(level) {
            return Err(refuse(format!(
                "level {level} is not one this client loads"
            )));
        }
        let mut nodes = Vec::with_capacity((length - 2) as usize);
        file.take(length - 2)
            .read_to_end(&mut nodes)
            .map_err(|err| refuse(err.to_string()))?;
        return Ok(Some(LevelCache { level, nodes }));
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_cache_is_read_only_when_its_version_level_and_length_agree() {
        let dir = tempfile::tempdir().unwrap();
        let keystore = dir.path().join("0xab.json");
        let vrf = dir.path().join("0xab.vrfcache");
        let xmss = dir.path().join("0xab.xmsscache");
        let write = |path: &Path, version: u8, level: u8, nodes: usize| {
            let mut bytes = vec![version, level];
            bytes.resize(2 + nodes, 7);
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
}
