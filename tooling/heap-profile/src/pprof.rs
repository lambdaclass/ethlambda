//! A symbolized pprof profile (gzipped `perftools.profiles.Profile`).
//!
//! `pprof_util` can encode a profile too, but it can only name functions by
//! resolving addresses in its own process. Here the names come from the
//! [`Symbolizer`], so this writes the message itself: the subset of
//! `profile.proto` that a heap profile uses, field numbers as upstream.

use std::{collections::HashMap, io::Write};

use flate2::{Compression, write::GzEncoder};
use prost::Message;

use crate::{dump::HeapDump, symbols::Symbolizer};

#[derive(Clone, PartialEq, Message)]
pub struct Profile {
    #[prost(message, repeated, tag = "1")]
    pub sample_type: Vec<ValueType>,
    #[prost(message, repeated, tag = "2")]
    pub sample: Vec<Sample>,
    #[prost(message, repeated, tag = "3")]
    pub mapping: Vec<Mapping>,
    #[prost(message, repeated, tag = "4")]
    pub location: Vec<Location>,
    #[prost(message, repeated, tag = "5")]
    pub function: Vec<Function>,
    #[prost(string, repeated, tag = "6")]
    pub string_table: Vec<String>,
    #[prost(message, optional, tag = "11")]
    pub period_type: Option<ValueType>,
}

#[derive(Clone, PartialEq, Message)]
pub struct ValueType {
    #[prost(int64, tag = "1")]
    pub r#type: i64,
    #[prost(int64, tag = "2")]
    pub unit: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Sample {
    /// Innermost frame first.
    #[prost(uint64, repeated, tag = "1")]
    pub location_id: Vec<u64>,
    #[prost(int64, repeated, tag = "2")]
    pub value: Vec<i64>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Mapping {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub memory_start: u64,
    #[prost(uint64, tag = "3")]
    pub memory_limit: u64,
    #[prost(uint64, tag = "4")]
    pub file_offset: u64,
    #[prost(int64, tag = "5")]
    pub filename: i64,
    #[prost(int64, tag = "6")]
    pub build_id: i64,
    #[prost(bool, tag = "7")]
    pub has_functions: bool,
    #[prost(bool, tag = "8")]
    pub has_filenames: bool,
    #[prost(bool, tag = "9")]
    pub has_line_numbers: bool,
    #[prost(bool, tag = "10")]
    pub has_inline_frames: bool,
}

#[derive(Clone, PartialEq, Message)]
pub struct Location {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(uint64, tag = "2")]
    pub mapping_id: u64,
    #[prost(uint64, tag = "3")]
    pub address: u64,
    /// Innermost (inlined) function first, the caller it was inlined into last.
    #[prost(message, repeated, tag = "4")]
    pub line: Vec<Line>,
}

#[derive(Clone, PartialEq, Message)]
pub struct Line {
    #[prost(uint64, tag = "1")]
    pub function_id: u64,
    #[prost(int64, tag = "2")]
    pub line: i64,
}

#[derive(Clone, PartialEq, Message)]
pub struct Function {
    #[prost(uint64, tag = "1")]
    pub id: u64,
    #[prost(int64, tag = "2")]
    pub name: i64,
    #[prost(int64, tag = "3")]
    pub system_name: i64,
    #[prost(int64, tag = "4")]
    pub filename: i64,
}

/// pprof's string table: index 0 is the empty string.
#[derive(Default)]
struct Strings {
    table: Vec<String>,
    index: HashMap<String, i64>,
}

impl Strings {
    fn new() -> Self {
        let mut strings = Self::default();
        strings.insert("");
        strings
    }

    fn insert(&mut self, s: &str) -> i64 {
        if let Some(&index) = self.index.get(s) {
            return index;
        }
        let index = self.table.len() as i64;
        self.table.push(s.to_owned());
        self.index.insert(s.to_owned(), index);
        index
    }
}

/// The in-use heap as a profile, like the node's old `/debug/pprof/allocs`:
/// one `inuse_space` value in bytes per sampled stack.
pub fn build(dump: &HeapDump, symbolizer: &mut Symbolizer) -> Profile {
    let mut strings = Strings::new();
    let mut profile = Profile {
        sample_type: vec![ValueType {
            r#type: strings.insert("inuse_space"),
            unit: strings.insert("bytes"),
        }],
        period_type: Some(ValueType {
            r#type: strings.insert("space"),
            unit: strings.insert("bytes"),
        }),
        ..Default::default()
    };

    // Addresses are object-relative, so a mapping covers every address.
    for (object, id) in symbolizer.objects().to_vec().iter().zip(1..) {
        let build_id = object.build_id.as_ref().map_or(0, |id| {
            let hex: String = id.iter().map(|byte| format!("{byte:02x}")).collect();
            strings.insert(&hex)
        });
        profile.mapping.push(Mapping {
            id,
            memory_start: 0,
            memory_limit: u64::MAX,
            file_offset: 0,
            filename: strings.insert(&object.path),
            build_id,
            has_functions: object.symbolized,
            ..Default::default()
        });
    }

    let mut locations: HashMap<u64, u64> = HashMap::new();
    let mut functions: HashMap<(String, Option<String>), u64> = HashMap::new();
    for stack in &dump.stacks {
        let mut sample = Sample {
            value: vec![stack.bytes.trunc() as i64],
            ..Default::default()
        };
        for &return_address in stack.addrs.iter().rev() {
            if let Some(&id) = locations.get(&return_address) {
                sample.location_id.push(id);
                continue;
            }
            let resolved = symbolizer.resolve(return_address);
            let mapping_id = resolved.object.map_or(0, |index| index as u64 + 1);
            let mut lines = Vec::with_capacity(resolved.frames.len());
            for frame in &resolved.frames {
                let key = (frame.function.clone(), frame.file.clone());
                let function_id = match functions.get(&key) {
                    Some(&id) => id,
                    None => {
                        let id = profile.function.len() as u64 + 1;
                        let name = strings.insert(&frame.function);
                        profile.function.push(Function {
                            id,
                            name,
                            system_name: name,
                            filename: strings.insert(frame.file.as_deref().unwrap_or("")),
                        });
                        functions.insert(key, id);
                        id
                    }
                };
                lines.push(Line {
                    function_id,
                    line: frame.line.map_or(0, i64::from),
                });
                if let Some(mapping) = mapping_id
                    .checked_sub(1)
                    .and_then(|index| profile.mapping.get_mut(index as usize))
                {
                    mapping.has_filenames |= frame.file.is_some();
                    mapping.has_line_numbers |= frame.line.is_some();
                    mapping.has_inline_frames |= resolved.frames.len() > 1;
                }
            }
            // pprof wants ids sequential from 1.
            let id = profile.location.len() as u64 + 1;
            profile.location.push(Location {
                id,
                mapping_id,
                address: resolved.address,
                line: lines,
            });
            locations.insert(return_address, id);
            sample.location_id.push(id);
        }
        profile.sample.push(sample);
    }

    profile.string_table = strings.table;
    profile
}

/// The profile as pprof stores it: protobuf, gzipped.
pub fn encode(profile: &Profile) -> Vec<u8> {
    let mut gz = GzEncoder::new(Vec::new(), Compression::default());
    gz.write_all(&profile.encode_to_vec())
        .expect("writing to a Vec cannot fail");
    gz.finish().expect("writing to a Vec cannot fail")
}
