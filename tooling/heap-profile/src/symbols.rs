//! Resolving the dumped process's addresses against the binary file.
//!
//! A return address in the dump is a runtime address. Within the binary it is
//! the ELF virtual address the symbols are keyed by, plus the load bias the
//! kernel chose for that process. The bias follows from the dump's memory map
//! and the binary's loadable segments: a map line saying file offset `o` is at
//! address `a` puts the segment holding `o` at `a`. Every line naming the
//! binary must agree on it, which is also how a binary from another build is
//! caught: its segments sit at other offsets or have other sizes.

use std::{collections::HashMap, path::Path, rc::Rc};

use anyhow::{Context, Result, anyhow, bail};
use object::{Object, ObjectSegment};

use crate::dump::MapEntry;

/// One loadable segment of the binary.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub align: u64,
}

impl Segment {
    fn align_down(&self, value: u64) -> u64 {
        value & !(self.align.max(1) - 1)
    }

    fn align_up(&self, value: u64) -> u64 {
        self.align_down(value + self.align.max(1) - 1)
    }

    /// Whether a mapping starting at file offset `offset` maps this segment.
    /// The kernel maps from the page holding the segment's first byte.
    fn holds_offset(&self, offset: u64) -> bool {
        self.align_down(self.offset) <= offset && offset < self.offset + self.filesz.max(1)
    }
}

/// The load bias the map lines for the binary imply.
pub fn load_bias(entries: &[&MapEntry], segments: &[Segment]) -> Result<u64> {
    let mismatch = || {
        anyhow!(
            "the binary does not match the dump's memory map: \
             use the exact `ethlambda` build (same image) that produced the dump"
        )
    };
    // Adjacent segments can share a file page, so one line may fit more than
    // one segment: keep every bias a line allows and settle on the one all
    // lines allow.
    let mut common: Option<Vec<u64>> = None;
    for entry in entries {
        let allowed: Vec<u64> = segments
            .iter()
            .filter(|segment| segment.holds_offset(entry.offset))
            .filter_map(|segment| {
                // `entry.offset` may be below the segment's own offset (the
                // page start) as well as above it (a later mapping of it).
                let vaddr = segment
                    .vaddr
                    .wrapping_add(entry.offset)
                    .wrapping_sub(segment.offset);
                let bias = entry.start.wrapping_sub(vaddr);
                // A mapping never reaches past its segment's last page.
                let end = entry.end.wrapping_sub(bias);
                (end <= segment.align_up(segment.vaddr + segment.memsz)).then_some(bias)
            })
            .collect();
        common = Some(match common {
            None => allowed,
            Some(common) => common.into_iter().filter(|b| allowed.contains(b)).collect(),
        });
    }
    match common.as_deref() {
        Some([bias]) => Ok(*bias),
        _ => Err(mismatch()),
    }
}

/// One frame of a resolved address; several when calls were inlined,
/// innermost first.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Frame {
    pub function: String,
    pub file: Option<String>,
    pub line: Option<u32>,
}

impl Frame {
    fn named(function: String) -> Self {
        Self {
            function,
            file: None,
            line: None,
        }
    }
}

/// A file the dumped process had mapped.
#[derive(Clone, Debug)]
pub struct MappedObject {
    pub path: String,
    pub build_id: Option<Vec<u8>>,
    /// Whether its addresses resolve to functions (only the binary's do).
    pub symbolized: bool,
}

/// An address resolved to its object and frames.
#[derive(Debug)]
pub struct Resolved {
    /// Index into [`Symbolizer::objects`]; `None` when no file maps it.
    pub object: Option<usize>,
    /// The address within the object: an ELF virtual address for the binary,
    /// a file offset for the rest, the runtime address when unmapped.
    pub address: u64,
    pub frames: Vec<Frame>,
}

struct Region {
    start: u64,
    end: u64,
    object: usize,
    /// Runtime address minus this is the object-relative address.
    base: u64,
}

pub struct Symbolizer {
    loader: addr2line::Loader,
    objects: Vec<MappedObject>,
    regions: Vec<Region>,
    cache: HashMap<u64, Rc<Resolved>>,
}

impl Symbolizer {
    /// `mapped_as` names the binary as the dump's map lists it; by default the
    /// map line whose file name matches `binary`'s.
    pub fn new(maps: &[MapEntry], binary: &Path, mapped_as: Option<&str>) -> Result<Self> {
        let data =
            std::fs::read(binary).with_context(|| format!("reading {}", binary.display()))?;
        let file = object::File::parse(&*data)
            .with_context(|| format!("{} is not an object file", binary.display()))?;
        let segments: Vec<Segment> = file
            .segments()
            .map(|segment| {
                let (offset, filesz) = segment.file_range();
                Segment {
                    vaddr: segment.address(),
                    memsz: segment.size(),
                    offset,
                    filesz,
                    align: segment.align(),
                }
            })
            .collect();
        let build_id = file.build_id().ok().flatten().map(<[u8]>::to_vec);

        let file_name = binary.file_name().and_then(|name| name.to_str());
        let is_binary = |entry: &MapEntry| match (entry.file(), mapped_as) {
            (Some(path), Some(mapped_as)) => path == mapped_as,
            (Some(path), None) => Path::new(path).file_name().and_then(|n| n.to_str()) == file_name,
            (None, _) => false,
        };
        let binary_entries: Vec<&MapEntry> = maps.iter().filter(|entry| is_binary(entry)).collect();
        let Some(first) = binary_entries.first() else {
            let mut mapped: Vec<&str> = maps.iter().filter_map(MapEntry::file).collect();
            mapped.dedup();
            bail!(
                "no file in the dump's memory map is named like {}; pass --mapped-as with one of: {}",
                binary.display(),
                mapped.join(", ")
            );
        };
        let bias = load_bias(&binary_entries, &segments)?;

        let mut objects = vec![MappedObject {
            path: first.file().unwrap_or_default().to_owned(),
            build_id,
            symbolized: true,
        }];
        let mut regions = Vec::new();
        for entry in maps {
            let Some(path) = entry.file() else { continue };
            let (object, base) = if is_binary(entry) {
                (0, bias)
            } else {
                let index = match objects.iter().position(|object| object.path == path) {
                    Some(index) => index,
                    None => {
                        objects.push(MappedObject {
                            path: path.to_owned(),
                            build_id: None,
                            symbolized: false,
                        });
                        objects.len() - 1
                    }
                };
                (index, entry.start.wrapping_sub(entry.offset))
            };
            regions.push(Region {
                start: entry.start,
                end: entry.end,
                object,
                base,
            });
        }

        let loader = addr2line::Loader::new(binary)
            .map_err(|err| anyhow!("loading symbols from {}: {err}", binary.display()))?;
        Ok(Self {
            loader,
            objects,
            regions,
            cache: HashMap::new(),
        })
    }

    pub fn objects(&self) -> &[MappedObject] {
        &self.objects
    }

    /// Resolves a return address from a dumped stack.
    pub fn resolve(&mut self, return_address: u64) -> Rc<Resolved> {
        if let Some(resolved) = self.cache.get(&return_address) {
            return resolved.clone();
        }
        let resolved = Rc::new(self.resolve_uncached(return_address));
        self.cache.insert(return_address, resolved.clone());
        resolved
    }

    fn resolve_uncached(&self, return_address: u64) -> Resolved {
        // A return address is one past the call: step back into it, so the
        // frame names the call site's function and line rather than whatever
        // follows the call.
        let pc = return_address.wrapping_sub(1);
        let Some(region) = self.regions.iter().find(|r| r.start <= pc && pc < r.end) else {
            return Resolved {
                object: None,
                address: pc,
                frames: vec![Frame::named(format!("{pc:#x}"))],
            };
        };
        let address = pc.wrapping_sub(region.base);
        let object = &self.objects[region.object];
        let mut frames = if object.symbolized {
            self.binary_frames(address)
        } else {
            Vec::new()
        };
        if frames.is_empty() {
            let name = Path::new(&object.path)
                .file_name()
                .map_or(object.path.as_str(), |name| name.to_str().unwrap_or("?"));
            frames.push(Frame::named(format!("{name}+{address:#x}")));
        }
        Resolved {
            object: Some(region.object),
            address,
            frames,
        }
    }

    /// Debug info first, for inlined frames and lines; the symbol table when
    /// the binary has none (a release build keeps symbols, not debug info).
    fn binary_frames(&self, vaddr: u64) -> Vec<Frame> {
        let mut frames = Vec::new();
        if let Ok(mut iter) = self.loader.find_frames(vaddr) {
            while let Ok(Some(frame)) = iter.next() {
                let Some(function) = frame.function.as_ref().and_then(|f| f.demangle().ok()) else {
                    continue;
                };
                let location = frame.location.as_ref();
                frames.push(Frame {
                    function: function.into_owned(),
                    file: location.and_then(|l| l.file).map(str::to_owned),
                    line: location.and_then(|l| l.line),
                });
            }
        }
        if frames.is_empty()
            && let Some(symbol) = self.loader.find_symbol(vaddr)
        {
            let name = addr2line::demangle_auto(symbol.into(), None);
            frames.push(Frame::named(name.into_owned()));
        }
        frames
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A PIE's segments as lld lays them out on x86-64: read-only, text,
    /// RELRO + data (one segment, two mappings once RELRO is made read-only).
    const SEGMENTS: [Segment; 3] = [
        Segment {
            vaddr: 0x0,
            memsz: 0x1_2345,
            offset: 0x0,
            filesz: 0x1_2345,
            align: 0x1000,
        },
        Segment {
            vaddr: 0x1_3345,
            memsz: 0x40_0000,
            offset: 0x1_2345,
            filesz: 0x40_0000,
            align: 0x1000,
        },
        Segment {
            vaddr: 0x41_4345,
            memsz: 0x3_0000,
            offset: 0x41_2345,
            filesz: 0x2_0000,
            align: 0x1000,
        },
    ];

    fn entry(start: u64, end: u64, offset: u64) -> MapEntry {
        MapEntry {
            start,
            end,
            offset,
            path: Some("/usr/local/bin/ethlambda".into()),
        }
    }

    #[test]
    fn every_mapping_of_a_matching_binary_implies_one_bias() {
        let bias = 0x5555_5555_4000;
        let entries = [
            entry(bias, bias + 0x1_3000, 0x0),
            entry(bias + 0x1_3000, bias + 0x41_4000, 0x1_2000),
            entry(bias + 0x41_4000, bias + 0x42_4000, 0x41_2000),
            entry(bias + 0x42_4000, bias + 0x43_4000, 0x42_2000),
        ];
        let entries: Vec<&MapEntry> = entries.iter().collect();
        assert_eq!(load_bias(&entries, &SEGMENTS).unwrap(), bias);
    }

    #[test]
    fn a_binary_from_another_build_is_refused() {
        let bias = 0x5555_5555_4000;
        // The text mapping is larger than this binary's text segment.
        let entries = [
            entry(bias, bias + 0x1_3000, 0x0),
            entry(bias + 0x1_3000, bias + 0x51_4000, 0x1_2000),
        ];
        let entries: Vec<&MapEntry> = entries.iter().collect();
        let err = load_bias(&entries, &SEGMENTS).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        // The text mapping's offset implies another bias than the first line.
        let entries = [
            entry(bias, bias + 0x1_3000, 0x0),
            entry(bias + 0x2_3000, bias + 0x41_4000, 0x1_2000),
        ];
        let entries: Vec<&MapEntry> = entries.iter().collect();
        assert!(load_bias(&entries, &SEGMENTS).is_err());
    }

    /// The real thing: this test binary's own memory map and file, resolving
    /// a function's address to its name.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_running_binary_resolves_against_its_own_file() {
        #[inline(never)]
        fn heap_profile_marker_function() -> u64 {
            std::hint::black_box(7)
        }
        std::hint::black_box(heap_profile_marker_function());

        let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        let dump = format!("heap_v2/524288\n\nMAPPED_LIBRARIES:\n{maps}");
        let maps = crate::dump::HeapDump::parse(dump.as_bytes()).unwrap().maps;
        let exe = std::env::current_exe().unwrap();
        let mut symbolizer = Symbolizer::new(&maps, &exe, None).unwrap();

        // `resolve` steps back one byte from a return address.
        let address = heap_profile_marker_function as *const () as usize as u64 + 1;
        let resolved = symbolizer.resolve(address);
        assert_eq!(resolved.object, Some(0));
        let names: Vec<&str> = resolved
            .frames
            .iter()
            .map(|f| f.function.as_str())
            .collect();
        assert!(
            names
                .iter()
                .any(|n| n.contains("heap_profile_marker_function")),
            "{names:?}"
        );
    }
}
