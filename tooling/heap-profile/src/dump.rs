//! Reading jemalloc's `heap_v2` dump.

use std::io::Cursor;

use anyhow::{Context, Result, bail};

/// Where jemalloc starts the copy of `/proc/self/maps` it appends to a dump.
const MAPS_MARKER: &str = "MAPPED_LIBRARIES:";

/// One sampled stack.
#[derive(Clone, Debug, PartialEq)]
pub struct Stack {
    /// Return addresses, outermost frame first.
    pub addrs: Vec<u64>,
    /// jemalloc's estimate of the bytes live under this stack, corrected for
    /// sampling the way `jeprof` does.
    pub bytes: f64,
}

/// One line of the dumped process's `/proc/self/maps`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MapEntry {
    pub start: u64,
    pub end: u64,
    /// Offset in the mapped file of `start`.
    pub offset: u64,
    /// The mapped file, or a pseudo-path such as `[heap]`; `None` when
    /// anonymous.
    pub path: Option<String>,
}

impl MapEntry {
    /// `start-end perms offset dev inode [path]`. The path, last, may itself
    /// contain spaces.
    fn parse(line: &str) -> Result<Self> {
        let fields: Vec<&str> = line.split_ascii_whitespace().collect();
        let [range, _perms, offset, _dev, _inode, path @ ..] = fields.as_slice() else {
            bail!("malformed memory map line: {line:?}");
        };
        let (start, end) = range
            .split_once('-')
            .with_context(|| format!("malformed address range: {line:?}"))?;
        let hex = |field: &str| {
            u64::from_str_radix(field, 16).with_context(|| format!("not hex: {field:?}"))
        };
        let path = (!path.is_empty()).then(|| path.join(" "));
        Ok(Self {
            start: hex(start)?,
            end: hex(end)?,
            offset: hex(offset)?,
            path,
        })
    }

    /// Whether `path` names a file rather than `[heap]`, `[vdso]` and the
    /// like.
    pub fn file(&self) -> Option<&str> {
        self.path.as_deref().filter(|path| !path.starts_with('['))
    }
}

/// A parsed dump.
#[derive(Debug)]
pub struct HeapDump {
    pub stacks: Vec<Stack>,
    pub maps: Vec<MapEntry>,
}

impl HeapDump {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let profile = pprof_util::parse_jeheap(Cursor::new(bytes), None)
            .context("not a jemalloc heap_v2 dump")?;
        let stacks = profile
            .stacks
            .into_iter()
            .map(|(stack, _annotation)| Stack {
                addrs: stack.addrs.into_iter().map(|addr| addr as u64).collect(),
                bytes: stack.weight,
            })
            .collect();

        // Paths in the map are bytes, not necessarily UTF-8.
        let text = String::from_utf8_lossy(bytes);
        let Some((_, maps)) = text.split_once(MAPS_MARKER) else {
            bail!("the dump has no {MAPS_MARKER} section; jemalloc writes it on Linux only");
        };
        let maps = maps
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(MapEntry::parse)
            .collect::<Result<_>>()?;

        Ok(Self { stacks, maps })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const DUMP: &str = "heap_v2/524288
  t*: 3: 1572864 [0: 0]
  t0: 3: 1572864 [0: 0]
@ 0x5600000011a4 0x560000001fff 0x7f0000000500
  t*: 2: 1048576 [0: 0]
  t0: 2: 1048576 [0: 0]

MAPPED_LIBRARIES:
560000000000-560000001000 r--p 00000000 08:01 42                         /usr/local/bin/ethlambda
560000001000-560000003000 r-xp 00001000 08:01 42                         /usr/local/bin/ethlambda
561000000000-561000100000 rw-p 00000000 00:00 0                          [heap]
7f0000000000-7f0000001000 r-xp 00028000 08:01 7                          /lib/my lib.so
7f0000002000-7f0000003000 rw-p 00000000 00:00 0
";

    #[test]
    fn a_dump_parses_into_stacks_and_maps() {
        let dump = HeapDump::parse(DUMP.as_bytes()).unwrap();

        assert_eq!(dump.stacks.len(), 1);
        // jemalloc lists the innermost frame first; stacks are outermost first.
        assert_eq!(
            dump.stacks[0].addrs,
            [0x7f0000000500, 0x560000001fff, 0x5600000011a4]
        );
        assert!(dump.stacks[0].bytes >= 1048576.0);

        assert_eq!(dump.maps.len(), 5);
        assert_eq!(
            dump.maps[1],
            MapEntry {
                start: 0x560000001000,
                end: 0x560000003000,
                offset: 0x1000,
                path: Some("/usr/local/bin/ethlambda".into()),
            }
        );
        assert_eq!(dump.maps[2].file(), None);
        assert_eq!(dump.maps[3].file(), Some("/lib/my lib.so"));
        assert_eq!(dump.maps[4].path, None);
    }

    #[test]
    fn a_dump_without_a_memory_map_is_refused() {
        let truncated = DUMP.split(MAPS_MARKER).next().unwrap();
        let err = HeapDump::parse(truncated.as_bytes()).unwrap_err();
        assert!(err.to_string().contains(MAPS_MARKER), "{err}");
    }
}
