//! Resolving the dumped process's addresses against the binary file.
//!
//! A return address in the dump is a runtime address. Within the binary it is
//! the ELF virtual address the symbols are keyed by, plus the load bias the
//! kernel chose for that process. The bias follows from the dump's memory map
//! and the binary's loadable segments: a map line saying file offset `o` is at
//! address `a` puts the segment holding `o` at `a`. Every executable line
//! naming the binary must imply the same bias, and every other line must map a
//! segment at it, unless it is a copy of the whole file that the process
//! mapped for itself.
//!
//! That checks layout, not identity, and only to the page. jemalloc's
//! `heap_v2` dump names no build, so a binary from another build is caught
//! when its segments fall on other pages, as another version, profile or
//! feature set usually does; a rebuild whose segments land on the same pages,
//! as after a small change, passes. The node sends its GNU build ID beside the
//! dump (`X-Ethlambda-Build-Id`); given that, the binary's own build ID must
//! match it too.

use std::{collections::HashMap, ffi::OsStr, ops::Range, path::Path, rc::Rc};

use anyhow::{Context, Result, anyhow, bail};
use object::{Object, ObjectSegment, SegmentFlags};

use crate::dump::MapEntry;

/// One loadable segment of the binary.
#[derive(Clone, Copy, Debug)]
pub struct Segment {
    pub vaddr: u64,
    pub memsz: u64,
    pub offset: u64,
    pub filesz: u64,
    pub align: u64,
    /// Loaded executable (`PF_X`).
    pub executable: bool,
}

impl Segment {
    fn align_down(&self, value: u64) -> u64 {
        value & !(self.align.max(1) - 1)
    }

    fn align_up(&self, value: u64) -> u64 {
        self.align_down(value.saturating_add(self.align.max(1) - 1))
    }

    /// Whether a mapping starting at file offset `offset` maps this segment.
    /// The kernel maps from the page holding the segment's first byte.
    fn holds_offset(&self, offset: u64) -> bool {
        self.align_down(self.offset) <= offset
            && offset < self.offset.saturating_add(self.filesz.max(1))
    }
}

/// The load biases under which `entry` maps part of one of `segments`, each
/// listed once. Adjacent segments can share a file page, so one line may fit
/// more than one segment, at one bias or at several.
fn biases<'a>(entry: &MapEntry, segments: impl IntoIterator<Item = &'a Segment>) -> Vec<u64> {
    let mut biases: Vec<u64> = segments
        .into_iter()
        .filter(|segment| segment.holds_offset(entry.offset))
        .filter_map(|segment| {
            // `entry.offset` may be below the segment's own offset (the page
            // start) as well as above it (a later mapping of it).
            let vaddr = segment
                .vaddr
                .wrapping_add(entry.offset)
                .wrapping_sub(segment.offset);
            let bias = entry.start.wrapping_sub(vaddr);
            // A mapping never reaches past its segment's last page.
            let end = entry.end.wrapping_sub(bias);
            let segment_end = segment.vaddr.saturating_add(segment.memsz);
            (end <= segment.align_up(segment_end)).then_some(bias)
        })
        .collect();
    // One line fitting two segments at the same bias is one answer, not two:
    // `load_bias` needs exactly one.
    biases.sort_unstable();
    biases.dedup();
    biases
}

/// Whether `entry` maps part of the binary loaded at `bias`. An executable
/// line has to map an executable segment.
fn maps_image(entry: &MapEntry, segments: &[Segment], bias: u64) -> bool {
    let candidates = segments
        .iter()
        .filter(|segment| segment.executable || !entry.executable);
    biases(entry, candidates).contains(&bias)
}

/// The addresses the binary's loadable segments take up when loaded at
/// `bias`, from the first segment's first page to the last one's last.
fn image_span(segments: &[Segment], bias: u64) -> Range<u64> {
    let start = segments
        .iter()
        .map(|segment| segment.align_down(segment.vaddr))
        .min()
        .unwrap_or(0);
    let end = segments
        .iter()
        .map(|segment| segment.align_up(segment.vaddr.saturating_add(segment.memsz)))
        .max()
        .unwrap_or(0);
    bias.wrapping_add(start)..bias.wrapping_add(end)
}

/// Whether `entry` is the process's own copy of the whole binary file rather
/// than part of the loaded image: read-only, from offset 0, and clear of the
/// image. A backtrace maps the executable this way to read its symbols, and
/// keeps it mapped.
fn is_file_copy(entry: &MapEntry, image: &Range<u64>) -> bool {
    !entry.executable && entry.offset == 0 && (entry.end <= image.start || entry.start >= image.end)
}

/// The load bias the map lines for the binary imply.
///
/// The executable lines decide it, against the executable segments, and must
/// all agree on one. Every other line must then map a segment at that bias,
/// unless it is a copy of the file outside the image ([`is_file_copy`]), which
/// says nothing about where the binary was loaded.
pub fn load_bias(entries: &[&MapEntry], segments: &[Segment]) -> Result<u64> {
    let mismatch = || {
        anyhow!(
            "the binary does not match the dump's memory map: \
             use the exact `ethlambda` build (same image) that produced the dump"
        )
    };
    let executable_segments: Vec<&Segment> = segments
        .iter()
        .filter(|segment| segment.executable)
        .collect();
    let mut common: Option<Vec<u64>> = None;
    for entry in entries.iter().filter(|entry| entry.executable) {
        let allowed = biases(entry, executable_segments.iter().copied());
        common = Some(match common {
            None => allowed,
            Some(common) => common.into_iter().filter(|b| allowed.contains(b)).collect(),
        });
    }
    let bias = match common.as_deref() {
        Some([bias]) => *bias,
        Some(_) => return Err(mismatch()),
        None => bail!(
            "the dump's memory map has no executable mapping of the binary: \
             check --binary and --mapped-as"
        ),
    };

    let image = image_span(segments, bias);
    let stray = entries.iter().find(|entry| {
        !entry.executable && !maps_image(entry, segments, bias) && !is_file_copy(entry, &image)
    });
    match stray {
        Some(_) => Err(mismatch()),
        None => Ok(bias),
    }
}

/// A path's bytes, as `/proc/<pid>/maps` lists them.
fn os_bytes(path: &OsStr) -> &[u8] {
    #[cfg(unix)]
    {
        std::os::unix::ffi::OsStrExt::as_bytes(path)
    }
    #[cfg(not(unix))]
    {
        path.as_encoded_bytes()
    }
}

/// Whether `entry` maps the binary: the file `mapped_as` names, or by default
/// any file named `file_name`. Paths are compared as bytes, since they need not
/// be UTF-8.
fn names_binary(entry: &MapEntry, file_name: Option<&[u8]>, mapped_as: Option<&[u8]>) -> bool {
    match (entry.file_bytes(), mapped_as) {
        (Some(path), Some(mapped_as)) => path == mapped_as,
        (Some(path), None) => {
            let base = path.rsplit(|&byte| byte == b'/').next().unwrap_or(path);
            file_name.is_some_and(|name| base == name)
        }
        (None, _) => false,
    }
}

/// A build ID as hex, as the node's `X-Ethlambda-Build-Id` header carries it:
/// either case, with or without `0x`.
pub fn parse_build_id(text: &str) -> Result<Vec<u8>> {
    let trimmed = text.trim();
    let digits = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if digits.is_empty()
        || !digits.len().is_multiple_of(2)
        || !digits.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        bail!("not a build ID: {text:?} (expected an even number of hex digits)");
    }
    (0..digits.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&digits[at..at + 2], 16))
        .collect::<Result<_, _>>()
        .with_context(|| format!("not a build ID: {text:?}"))
}

fn to_hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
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
    /// The path the dump's memory map lists, with invalid UTF-8 replaced.
    pub path: String,
    /// The binary's GNU build ID, only once it matched the one the caller
    /// expected. The dump names no build, so an unchecked ID would name the
    /// file given rather than the build that ran.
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
    /// map line whose file name matches `binary`'s. With `expected_build_id`,
    /// the binary's GNU build ID must equal it, and is then recorded on the
    /// binary's [`MappedObject`].
    pub fn new(
        maps: &[MapEntry],
        binary: &Path,
        mapped_as: Option<&OsStr>,
        expected_build_id: Option<&[u8]>,
    ) -> Result<Self> {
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
                    executable: matches!(
                        segment.flags(),
                        SegmentFlags::Elf { p_flags, .. } if p_flags.contains(object::elf::PF_X)
                    ),
                }
            })
            .collect();
        let build_id = match expected_build_id {
            None => None,
            Some(expected) => match file.build_id() {
                Ok(Some(actual)) if actual == expected => Some(actual.to_vec()),
                Ok(Some(actual)) => bail!(
                    "{} has build ID {}, not {}: it is not the build that produced the dump",
                    binary.display(),
                    to_hex(actual),
                    to_hex(expected)
                ),
                Ok(None) => bail!(
                    "{} has no GNU build ID to check against {}",
                    binary.display(),
                    to_hex(expected)
                ),
                Err(err) => bail!("reading the build ID of {}: {err}", binary.display()),
            },
        };

        let file_name = binary.file_name().map(os_bytes);
        let mapped_as = mapped_as.map(os_bytes);
        let is_binary = |entry: &MapEntry| names_binary(entry, file_name, mapped_as);
        let binary_entries: Vec<&MapEntry> = maps.iter().filter(|entry| is_binary(entry)).collect();
        let Some(first) = binary_entries.first() else {
            let mut mapped: Vec<_> = maps.iter().filter_map(MapEntry::file_display).collect();
            mapped.dedup();
            bail!(
                "no file in the dump's memory map is named like {}; pass --mapped-as with one of: {}",
                binary.display(),
                mapped.join(", ")
            );
        };
        let bias = load_bias(&binary_entries, &segments)?;

        let mut objects = vec![MappedObject {
            path: first.file_display().unwrap_or_default().into_owned(),
            build_id,
            symbolized: true,
        }];
        // Objects are told apart by their path's bytes: two paths that are not
        // UTF-8 can display alike.
        let mut object_files: Vec<&[u8]> = vec![first.file_bytes().unwrap_or_default()];
        let mut regions = Vec::new();
        for entry in maps {
            let Some(path) = entry.file_bytes() else {
                continue;
            };
            let (object, base) = if is_binary(entry) {
                // A copy of the file the process mapped for itself holds no
                // code, and its addresses are not the image's.
                if !maps_image(entry, &segments, bias) {
                    continue;
                }
                (0, bias)
            } else {
                let index = match object_files.iter().position(|file| *file == path) {
                    Some(index) => index,
                    None => {
                        objects.push(MappedObject {
                            path: String::from_utf8_lossy(path).into_owned(),
                            build_id: None,
                            symbolized: false,
                        });
                        object_files.push(path);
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
    /// debug info names no function there (a release build keeps symbols, not
    /// debug info), at the line table's place when it has one.
    fn binary_frames(&self, vaddr: u64) -> Vec<Frame> {
        let mut debug = Vec::new();
        if let Ok(mut iter) = self.loader.find_frames(vaddr) {
            while let Ok(Some(frame)) = iter.next() {
                let function = frame.function.as_ref().and_then(|f| f.demangle().ok());
                let function = function.map(|name| name.into_owned());
                debug.push((function, place(frame.location.as_ref())));
            }
        }
        name_frames(
            debug,
            || {
                let symbol = self.loader.find_symbol(vaddr)?;
                Some(addr2line::demangle_auto(symbol.into(), None).into_owned())
            },
            || place(self.loader.find_location(vaddr).ok().flatten().as_ref()),
        )
    }
}

/// A frame's source file and line, either of which may be unknown.
type Place = (Option<String>, Option<u32>);

/// `None` when debug info gives neither a file nor a line.
fn place(location: Option<&addr2line::Location>) -> Option<Place> {
    let location = location?;
    (location.file.is_some() || location.line.is_some())
        .then(|| (location.file.map(str::to_owned), location.line))
}

/// An address's frames, innermost first, from what debug info gives for each
/// of them: a function name when it has one, and a place.
///
/// A frame debug info leaves unnamed is dropped while another is named: the
/// symbol table names only the outermost function, not an inlined one. When
/// it names none, as when addr2line finds a line-table row and no function
/// entry over the address, `symbol` names the function, at the first place
/// debug info gave, else at `line_table`'s (the same row, asked for again in
/// case reading the frames failed). So a binary whose debug info has lines but
/// no function names keeps its lines; the line can be an inlined callee's,
/// under the outer function's name. With no symbol there is no frame, and the
/// caller names the address by its object.
fn name_frames(
    debug: Vec<(Option<String>, Option<Place>)>,
    symbol: impl FnOnce() -> Option<String>,
    line_table: impl FnOnce() -> Option<Place>,
) -> Vec<Frame> {
    let mut frames = Vec::new();
    let mut unnamed_place = None;
    for (function, place) in debug {
        match function {
            Some(function) => {
                let (file, line) = place.unwrap_or_default();
                frames.push(Frame {
                    function,
                    file,
                    line,
                });
            }
            None => unnamed_place = unnamed_place.or(place),
        }
    }
    if !frames.is_empty() {
        return frames;
    }
    let Some(function) = symbol() else {
        return frames;
    };
    let (file, line) = unnamed_place.or_else(line_table).unwrap_or_default();
    vec![Frame {
        function,
        file,
        line,
    }]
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
            executable: false,
        },
        Segment {
            vaddr: 0x1_3345,
            memsz: 0x40_0000,
            offset: 0x1_2345,
            filesz: 0x40_0000,
            align: 0x1000,
            executable: true,
        },
        Segment {
            vaddr: 0x41_4345,
            memsz: 0x3_0000,
            offset: 0x41_2345,
            filesz: 0x2_0000,
            align: 0x1000,
            executable: false,
        },
    ];

    const BIAS: u64 = 0x5555_5555_4000;

    fn entry(start: u64, end: u64, perms: &str, offset: u64) -> MapEntry {
        MapEntry {
            start,
            end,
            executable: perms.as_bytes()[2] == b'x',
            offset,
            path: Some(b"/usr/local/bin/ethlambda".to_vec()),
        }
    }

    /// How the kernel maps [`SEGMENTS`] at [`BIAS`].
    fn image() -> Vec<MapEntry> {
        vec![
            entry(BIAS, BIAS + 0x1_3000, "r--p", 0x0),
            entry(BIAS + 0x1_3000, BIAS + 0x41_4000, "r-xp", 0x1_2000),
            entry(BIAS + 0x41_4000, BIAS + 0x42_4000, "r--p", 0x41_2000),
            entry(BIAS + 0x42_4000, BIAS + 0x43_4000, "rw-p", 0x42_2000),
        ]
    }

    fn bias_of(entries: &[MapEntry]) -> Result<u64> {
        load_bias(&entries.iter().collect::<Vec<_>>(), &SEGMENTS)
    }

    #[test]
    fn every_mapping_of_a_matching_binary_implies_one_bias() {
        assert_eq!(bias_of(&image()).unwrap(), BIAS);
    }

    #[test]
    fn executable_segments_sharing_a_page_imply_one_bias() {
        // Two executable segments on one page: the one mapping that covers
        // both fits each of them, at the same bias.
        let shared_page = |vaddr| Segment {
            vaddr,
            memsz: 0x400,
            offset: vaddr,
            filesz: 0x400,
            align: 0x1000,
            executable: true,
        };
        let segments = [shared_page(0x1000), shared_page(0x1400)];
        let text = entry(BIAS + 0x1000, BIAS + 0x2000, "r-xp", 0x1000);
        assert_eq!(load_bias(&[&text], &segments).unwrap(), BIAS);
    }

    #[test]
    fn a_binary_from_another_build_is_refused() {
        // The text mapping is larger than this binary's text segment.
        let mut entries = image();
        entries[1].end += 0x10_0000;
        let err = bias_of(&entries).unwrap_err();
        assert!(err.to_string().contains("does not match"), "{err}");

        // The text mapping's offset implies another bias than the first line.
        let mut entries = image();
        entries[1].start += 0x1_0000;
        entries[1].end += 0x1_0000;
        assert!(bias_of(&entries).is_err());

        // The text agrees, but the RELRO mapping does not fit at its bias.
        let mut entries = image();
        entries[2].start += 0x1000;
        entries[2].end += 0x1000;
        assert!(bias_of(&entries).is_err());
    }

    #[test]
    fn the_process_mapping_its_own_file_is_not_part_of_the_image() {
        // A backtrace maps the whole executable read-only, from offset 0,
        // wherever there is room: longer than any segment, and at no bias.
        let mut entries = image();
        entries.push(entry(0x7f00_0000_0000, 0x7f00_0050_0000, "r--p", 0x0));
        assert_eq!(bias_of(&entries).unwrap(), BIAS);
    }

    #[test]
    fn an_offset_zero_mapping_inside_the_image_must_still_fit() {
        // A first segment longer than this binary's, where the image is: the
        // mark of another build, not of a copy of the file.
        let mut entries = image();
        entries[0].end += 0x1_0000;
        assert!(bias_of(&entries).is_err());

        // Overlapping the image only in part is no better.
        let mut entries = image();
        entries.push(entry(BIAS - 0x1000, BIAS + 0x1000, "r--p", 0x0));
        assert!(bias_of(&entries).is_err());

        // Clear of the image but from another offset: not a copy of the file.
        let mut entries = image();
        entries.push(entry(0x7f00_0000_0000, 0x7f00_0000_1000, "r--p", 0x41_2000));
        assert!(bias_of(&entries).is_err());
    }

    #[test]
    fn executable_lines_must_map_executable_segments() {
        // Executable, but where the read-only first segment is.
        let mut entries = image();
        entries[0] = entry(BIAS, BIAS + 0x1_3000, "r-xp", 0x0);
        assert!(bias_of(&entries).is_err());

        // No executable line at all.
        let entries: Vec<MapEntry> = image().into_iter().filter(|e| !e.executable).collect();
        let err = bias_of(&entries).unwrap_err();
        assert!(err.to_string().contains("no executable mapping"), "{err}");
    }

    #[test]
    fn the_binary_is_matched_by_its_path_bytes() {
        let at = |path: &[u8]| MapEntry {
            path: Some(path.to_vec()),
            ..entry(0, 0x1000, "r-xp", 0)
        };
        let non_utf8 = at(b"/opt/caf\xe9/eth\xfflambda");
        assert!(names_binary(&non_utf8, Some(b"eth\xfflambda"), None));
        assert!(!names_binary(&non_utf8, Some(b"ethlambda"), None));
        assert!(names_binary(
            &non_utf8,
            None,
            Some(b"/opt/caf\xe9/eth\xfflambda")
        ));
        // `--mapped-as` names the whole path, not a file name.
        assert!(!names_binary(&non_utf8, None, Some(b"eth\xfflambda")));

        let spaced = at(b"/opt/my  bin/ethlambda");
        assert!(names_binary(&spaced, Some(b"ethlambda"), None));
        assert!(names_binary(&spaced, None, Some(b"/opt/my  bin/ethlambda")));
        assert!(!names_binary(&spaced, None, Some(b"/opt/my bin/ethlambda")));

        assert!(!names_binary(&at(b"[heap]"), Some(b"[heap]"), None));
        assert!(!names_binary(&at(b"/usr/bin/x"), None, None));
    }

    #[cfg(unix)]
    #[test]
    fn os_strings_are_compared_as_their_bytes() {
        use std::os::unix::ffi::OsStrExt;
        let name = OsStr::from_bytes(b"eth\xfflambda");
        assert_eq!(os_bytes(name), b"eth\xfflambda");
        let binary = Path::new(OsStr::from_bytes(b"/tmp/eth\xfflambda"));
        assert_eq!(
            binary.file_name().map(os_bytes),
            Some(&b"eth\xfflambda"[..])
        );
    }

    #[test]
    fn a_build_id_is_read_as_hex() {
        assert_eq!(parse_build_id("0aFf").unwrap(), [0x0a, 0xff]);
        assert_eq!(parse_build_id("0x0aff").unwrap(), [0x0a, 0xff]);
        assert_eq!(parse_build_id(" 0X0AFF\r\n").unwrap(), [0x0a, 0xff]);
        for bad in ["", "0x", "abc", "zz", "+f", "0a ff", "0x0x0a"] {
            assert!(parse_build_id(bad).is_err(), "{bad:?}");
        }
    }

    fn at(file: &str, line: u32) -> Option<Place> {
        Some((Some(file.to_owned()), Some(line)))
    }

    fn frame(function: &str, file: &str, line: u32) -> Frame {
        Frame {
            function: function.to_owned(),
            file: Some(file.to_owned()),
            line: Some(line),
        }
    }

    #[test]
    fn a_location_without_file_or_line_is_no_place() {
        let location = |file, line, column| addr2line::Location { file, line, column };
        assert_eq!(place(None), None);
        assert_eq!(place(Some(&location(None, None, Some(3)))), None);
        let file_only = location(Some("src/lib.rs"), None, None);
        assert_eq!(
            place(Some(&file_only)),
            Some((Some("src/lib.rs".into()), None))
        );
        assert_eq!(
            place(Some(&location(None, Some(9), None))),
            Some((None, Some(9)))
        );
    }

    #[test]
    fn an_unnamed_frame_keeps_its_place_under_the_symbol() {
        let symbol = || Some("ethlambda::f".to_owned());
        let line_table = || -> Option<Place> { panic!("debug info gave a place") };

        // A line-table row with no function entry over it.
        let frames = name_frames(vec![(None, at("src/lib.rs", 42))], symbol, line_table);
        assert_eq!(frames, [frame("ethlambda::f", "src/lib.rs", 42)]);

        // Unnamed frames, innermost first: the place is the first one given.
        let debug = vec![
            (None, None),
            (None, at("src/inner.rs", 1)),
            (None, at("src/outer.rs", 2)),
        ];
        let frames = name_frames(debug, symbol, line_table);
        assert_eq!(frames, [frame("ethlambda::f", "src/inner.rs", 1)]);
    }

    #[test]
    fn without_a_place_from_debug_info_the_symbol_takes_the_line_tables() {
        let symbol = || Some("ethlambda::f".to_owned());
        // Reading the frames failed, or gave no place.
        for debug in [vec![], vec![(None, None)]] {
            let frames = name_frames(debug, symbol, || at("src/lib.rs", 7));
            assert_eq!(frames, [frame("ethlambda::f", "src/lib.rs", 7)]);
        }
        // Neither knows one: the name alone.
        let frames = name_frames(vec![(None, None)], symbol, || None);
        assert_eq!(frames, [Frame::named("ethlambda::f".to_owned())]);
    }

    #[test]
    fn named_frames_are_kept_as_debug_info_gives_them() {
        let symbol = || -> Option<String> { panic!("a frame is named") };
        let line_table = || -> Option<Place> { panic!("a frame is named") };

        let debug = vec![
            (Some("inner".to_owned()), at("src/inner.rs", 1)),
            (Some("outer".to_owned()), at("src/outer.rs", 2)),
        ];
        let frames = name_frames(debug, symbol, line_table);
        assert_eq!(
            frames,
            [
                frame("inner", "src/inner.rs", 1),
                frame("outer", "src/outer.rs", 2)
            ]
        );

        // An unnamed frame beside a named one is dropped, and its place does
        // not move onto another frame.
        let debug = vec![
            (None, at("src/inner.rs", 1)),
            (Some("outer".to_owned()), at("src/outer.rs", 2)),
        ];
        let frames = name_frames(debug, symbol, line_table);
        assert_eq!(frames, [frame("outer", "src/outer.rs", 2)]);
        let debug = vec![
            (Some("inner".to_owned()), None),
            (None, at("src/outer.rs", 2)),
        ];
        let frames = name_frames(debug, symbol, line_table);
        assert_eq!(frames, [Frame::named("inner".to_owned())]);
    }

    #[test]
    fn without_a_symbol_there_is_no_frame() {
        // The caller then names the address by its object.
        let frames = name_frames(vec![(None, at("src/lib.rs", 7))], || None, || None);
        assert!(frames.is_empty());
        assert!(name_frames(vec![], || None, || at("src/lib.rs", 7)).is_empty());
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

        let exe = std::env::current_exe().unwrap();
        let exe_len = std::fs::metadata(&exe).unwrap().len();
        let mut maps = std::fs::read_to_string("/proc/self/maps").unwrap();
        // A copy of the whole file, as a backtrace leaves mapped, a gigabyte
        // above the loaded image.
        let exe_path = exe.to_str().unwrap();
        let image_end = maps
            .lines()
            .filter(|line| line.ends_with(exe_path))
            .filter_map(|line| line.split(['-', ' ']).nth(1))
            .filter_map(|end| u64::from_str_radix(end, 16).ok())
            .max()
            .unwrap();
        let copy = (image_end + (1 << 30)) & !0xfff;
        let copy_end = copy + exe_len.next_multiple_of(0x1000);
        maps.push_str(&format!(
            "{copy:x}-{copy_end:x} r--p 00000000 00:00 0 {exe_path}\n"
        ));
        let dump = format!("heap_v2/524288\n\nMAPPED_LIBRARIES:\n{maps}");
        let maps = crate::dump::HeapDump::parse(dump.as_bytes()).unwrap().maps;
        let mut symbolizer = Symbolizer::new(&maps, &exe, None, None).unwrap();
        assert_eq!(symbolizer.objects()[0].build_id, None, "not checked");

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
        // Whatever debug info this test build carries, the line table's place
        // for the address reaches a frame, whether debug info names the
        // function or the symbol table does.
        let row = place(
            symbolizer
                .loader
                .find_location(resolved.address)
                .unwrap()
                .as_ref(),
        );
        let (file, line) = row.unwrap_or_default();
        assert!(
            resolved
                .frames
                .iter()
                .any(|frame| frame.file == file && frame.line == line),
            "{file:?}:{line:?} in {:?}",
            resolved.frames
        );
        // The copy's addresses are not the binary's.
        assert_ne!(symbolizer.resolve(copy + 0x1001).object, Some(0));

        // With the build ID it was built with, the binary's is checked and
        // recorded; with another, it is refused.
        let data = std::fs::read(&exe).unwrap();
        let own = object::File::parse(&*data).unwrap().build_id().unwrap();
        let own = own.expect("Linux toolchains link with a GNU build ID");
        let checked = Symbolizer::new(&maps, &exe, None, Some(own)).unwrap();
        assert_eq!(checked.objects()[0].build_id.as_deref(), Some(own));
        let mut other = own.to_vec();
        other[0] ^= 0xff;
        let err = Symbolizer::new(&maps, &exe, None, Some(&other))
            .err()
            .unwrap();
        assert!(
            err.to_string()
                .contains("not the build that produced the dump"),
            "{err}"
        );
    }
}
