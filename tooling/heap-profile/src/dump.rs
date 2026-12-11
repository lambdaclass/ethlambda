//! Reading jemalloc's `heap_v2` dump.

use std::{borrow::Cow, io::Cursor};

use anyhow::{Context, Result, anyhow, bail};

/// Where jemalloc starts the copy of `/proc/self/maps` it appends to a dump.
const MAPS_MARKER: &[u8] = b"MAPPED_LIBRARIES:";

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
    /// Whether the mapping is executable (`x` in its permissions).
    pub executable: bool,
    /// Offset in the mapped file of `start`.
    pub offset: u64,
    /// The mapped file, or a pseudo-path such as `[heap]`, byte for byte as
    /// the kernel lists it: a Linux path need not be UTF-8. `None` when
    /// anonymous.
    pub path: Option<Vec<u8>>,
}

impl MapEntry {
    /// `start-end perms offset dev inode [path]`. The path, last, is kept
    /// exactly: it may contain spaces, runs of them included, and bytes that
    /// are not UTF-8.
    fn parse(line: &[u8]) -> Result<Self> {
        let malformed = || {
            anyhow!(
                "malformed memory map line: {:?}",
                String::from_utf8_lossy(line)
            )
        };
        let mut rest = line;
        let mut fields = [""; 5];
        for field in &mut fields {
            let (word, after) = next_field(rest).ok_or_else(malformed)?;
            *field = std::str::from_utf8(word).map_err(|_| malformed())?;
            rest = after;
        }
        let [range, perms, offset, _dev, _inode] = fields;
        let (start, end) = range
            .split_once('-')
            .with_context(|| format!("malformed address range: {range:?}"))?;
        let [_, _, execute, _] = perms.as_bytes() else {
            bail!("malformed permissions: {perms:?}");
        };
        let hex = |field: &str| {
            u64::from_str_radix(field, 16).with_context(|| format!("not hex: {field:?}"))
        };
        // The kernel pads the inode with spaces up to the path; the path
        // itself starts with `/` or `[`.
        let path = rest.trim_ascii_start();
        Ok(Self {
            start: hex(start)?,
            end: hex(end)?,
            executable: *execute == b'x',
            offset: hex(offset)?,
            path: (!path.is_empty()).then(|| path.to_vec()),
        })
    }

    /// The mapped file's path, unless the mapping is anonymous or a
    /// pseudo-path such as `[heap]` or `[vdso]`.
    pub fn file_bytes(&self) -> Option<&[u8]> {
        self.path.as_deref().filter(|path| !path.starts_with(b"["))
    }

    /// [`Self::file_bytes`] for display, with invalid UTF-8 replaced.
    pub fn file_display(&self) -> Option<Cow<'_, str>> {
        self.file_bytes().map(String::from_utf8_lossy)
    }
}

/// The first whitespace-separated field of `bytes`, and what follows it.
fn next_field(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let bytes = bytes.trim_ascii_start();
    let end = bytes
        .iter()
        .position(u8::is_ascii_whitespace)
        .unwrap_or(bytes.len());
    (end > 0).then(|| bytes.split_at(end))
}

/// A parsed dump.
#[derive(Debug)]
pub struct HeapDump {
    pub stacks: Vec<Stack>,
    pub maps: Vec<MapEntry>,
}

impl HeapDump {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        // The memory map is bytes, not necessarily UTF-8, and `parse_jeheap`
        // reads text lines, failing on the first that is not UTF-8. It is
        // handed the stacks alone.
        let marker = bytes
            .windows(MAPS_MARKER.len())
            .position(|window| window == MAPS_MARKER);
        let (stacks, maps) = match marker {
            Some(at) => (&bytes[..at], Some(&bytes[at + MAPS_MARKER.len()..])),
            None => (bytes, None),
        };
        let profile = pprof_util::parse_jeheap(Cursor::new(stacks), None)
            .context("not a jemalloc heap_v2 dump")?;
        let stacks = profile
            .stacks
            .into_iter()
            .map(|(stack, _annotation)| Stack {
                addrs: stack.addrs.into_iter().map(|addr| addr as u64).collect(),
                bytes: stack.weight,
            })
            .collect();

        let Some(maps) = maps else {
            bail!(
                "the dump has no {} section; jemalloc writes it on Linux only",
                String::from_utf8_lossy(MAPS_MARKER)
            );
        };
        let maps = maps
            .split(|&byte| byte == b'\n')
            .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
            .filter(|line| !line.trim_ascii().is_empty())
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
                executable: true,
                offset: 0x1000,
                path: Some(b"/usr/local/bin/ethlambda".to_vec()),
            }
        );
        assert!(!dump.maps[0].executable);
        assert_eq!(dump.maps[2].file_bytes(), None);
        assert_eq!(
            dump.maps[3].file_display().as_deref(),
            Some("/lib/my lib.so")
        );
        assert_eq!(dump.maps[4].path, None);
    }

    #[test]
    fn map_paths_are_kept_byte_for_byte() {
        // A directory and a file name that are not UTF-8, a path with runs
        // of spaces (one of them trailing), and a line ending in `\r\n`.
        let mut dump = DUMP.as_bytes().to_vec();
        dump.extend_from_slice(
            b"7f0000004000-7f0000005000 r-xp 00000000 08:01 9    /opt/caf\xe9/eth\xfflambda\n\
              7f0000006000-7f0000007000 r--p 00001000 08:01 10   /tmp/a  b   c  \r\n",
        );
        let dump = HeapDump::parse(&dump).unwrap();

        assert_eq!(dump.stacks.len(), 1);
        let [.., non_utf8, spaced] = dump.maps.as_slice() else {
            panic!("{:?}", dump.maps);
        };
        assert_eq!(
            non_utf8.file_bytes(),
            Some(&b"/opt/caf\xe9/eth\xfflambda"[..])
        );
        assert!(non_utf8.executable);
        assert_eq!(
            non_utf8.file_display().as_deref(),
            Some("/opt/caf\u{fffd}/eth\u{fffd}lambda")
        );
        assert_eq!(spaced.file_bytes(), Some(&b"/tmp/a  b   c  "[..]));
        assert_eq!(spaced.offset, 0x1000);
    }

    #[test]
    fn a_dump_without_a_memory_map_is_refused() {
        let truncated = DUMP.split("MAPPED_LIBRARIES:").next().unwrap();
        let err = HeapDump::parse(truncated.as_bytes()).unwrap_err();
        assert!(err.to_string().contains("MAPPED_LIBRARIES:"), "{err}");
    }

    #[test]
    fn a_malformed_map_line_is_refused() {
        for line in [
            "560000000000-560000001000 r--p 00000000 08:01\n",
            "560000000000 r--p 00000000 08:01 42 /bin/x\n",
            "560000000000-560000001000 r-p 00000000 08:01 42 /bin/x\n",
            "560000000000-zz r--p 00000000 08:01 42 /bin/x\n",
        ] {
            let dump = format!("{DUMP}{line}");
            assert!(HeapDump::parse(dump.as_bytes()).is_err(), "{line:?}");
        }
    }
}
