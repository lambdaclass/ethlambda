//! The vectors `soundness/ethlib_vectors.txt` pins: inputs to pure protocol
//! functions, with what EthLib's Lean definitions answer for them.
//!
//! Tests of this crate and of `ethlambda-p2p` hold ethlambda's own functions
//! to those answers, and `soundness/scripts/check_ethlib_diff.py` holds EthLib's
//! definitions to them, so a vector both sides accept is one on which the two
//! agree. The file's header describes its format: one vector a line, a
//! component and then `key=value` fields.
//!
//! Every line of the file is held to [`SCHEMA`] whenever any component is
//! read, as the script holds it to its own copy: an unknown component, a field
//! its component does not define (`ethlambda_` answers included), a repeated
//! or missing field, not exactly one whole answer, a value its field's
//! [`Value`] refuses, and more update participants than the row's preset has
//! sync committee seats all panic, naming the line.

use std::collections::BTreeMap;

use crate::beacon::preset;

const VECTORS: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../../soundness/ethlib_vectors.txt"
));

/// One line of the file.
pub struct Vector {
    /// 1-based, for failure messages.
    pub line: usize,
    fields: BTreeMap<&'static str, &'static str>,
}

/// What a field's value has to be.
#[derive(Clone, Copy)]
enum Value {
    /// A decimal u64 with no sign, `_` or leading zero.
    U64,
    /// `-`, or u64s separated by single commas.
    U64List,
    /// The seven altair to gloas fork epochs.
    ForkEpochs,
    Bool,
    /// `0x` and 32 bytes of hex.
    NodeId,
    /// `none`, or `0x` and 4 bytes of hex.
    DigestOrNone,
    /// `<digest>/<next version>/<next epoch>`.
    ForkId,
    /// `mainnet` or `minimal`.
    Preset,
    /// `<participants>/<sync>/<finality>/<attested>/<finalized>/<signature>`.
    UpdateSide,
    /// A light client fork, altair to gloas.
    LightClientFork,
    /// One of the execution branch's generalized index constants.
    GindexName,
    /// `too_many_groups` or `group_out_of_range`.
    CustodyError,
    /// `phase0` or a fork after it.
    ForkName,
    /// `none`, `zero` or `at:<epoch>`.
    Nfd,
    /// Anything but nothing (a `case`, or a reason the tests read).
    Word,
}

/// Whether a field must be given.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Presence {
    Required,
    Optional,
}

use Presence::{Optional, Required};

/// A field of a component: its key, its [`Value`] and whether it is required.
type Field = (&'static str, Value, Presence);

/// Every field a vector of each component may give, its [`Value`], and
/// whether it is required (`check_ethlib_diff.py`'s `VECTOR_SCHEMA`). Any other
/// field, and any other component, is refused.
const SCHEMA: &[(&str, &[Field])] = &[
    (
        "custody_groups",
        &[
            ("node_id", Value::NodeId, Required),
            ("count", Value::U64, Required),
            ("groups", Value::U64List, Optional),
            ("error", Value::CustodyError, Optional),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "custody_columns",
        &[
            ("group", Value::U64, Required),
            ("columns", Value::U64List, Optional),
            ("error", Value::CustodyError, Optional),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "sampling",
        &[
            ("node_id", Value::NodeId, Required),
            ("count", Value::U64, Required),
            ("size", Value::U64, Optional),
            ("columns", Value::U64List, Optional),
            ("error", Value::CustodyError, Optional),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "update_ranking",
        &[
            ("preset", Value::Preset, Required),
            ("new", Value::UpdateSide, Required),
            ("old", Value::UpdateSide, Required),
            ("better", Value::Bool, Required),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "state_gindices",
        &[
            ("fork", Value::LightClientFork, Required),
            ("finalized_root", Value::U64, Required),
            ("current_sync_committee", Value::U64, Required),
            ("next_sync_committee", Value::U64, Required),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "gindex_constant",
        &[
            ("name", Value::GindexName, Required),
            ("value", Value::U64, Required),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "may_disconnect",
        &[
            ("local", Value::ForkId, Required),
            ("local_nfd", Value::DigestOrNone, Required),
            ("remote", Value::ForkId, Required),
            ("remote_nfd", Value::DigestOrNone, Required),
            ("epoch", Value::U64, Required),
            ("also_admitted", Value::DigestOrNone, Required),
            ("ethlib", Value::Bool, Required),
            ("ethlambda", Value::Bool, Required),
            ("refinement", Value::Word, Optional),
            ("case", Value::Word, Optional),
        ],
    ),
    (
        "enr_fork_id",
        &[
            ("forks", Value::ForkEpochs, Required),
            ("blobs", Value::U64List, Required),
            ("epoch", Value::U64, Required),
            ("next_fork", Value::ForkName, Required),
            ("next_epoch", Value::U64, Required),
            ("nfd", Value::Nfd, Required),
            ("ethlambda_next_fork", Value::ForkName, Optional),
            ("ethlambda_nfd", Value::Nfd, Optional),
            ("divergence", Value::Word, Optional),
            ("case", Value::Word, Optional),
        ],
    ),
];

/// The keys of one answer a vector may give.
type Answer = &'static [&'static str];

/// The answers a vector of the component gives exactly one of, whole: the
/// value, or the error EthLib answers with.
const ALTERNATIVES: &[(&str, &[Answer])] = &[
    ("custody_groups", &[&["groups"], &["error"]]),
    ("custody_columns", &[&["columns"], &["error"]]),
    ("sampling", &[&["size", "columns"], &["error"]]),
];

/// The light client forks, each with a `state_gindices` row.
pub const LIGHT_CLIENT_FORKS: &[&str] = &[
    "altair",
    "bellatrix",
    "capella",
    "deneb",
    "electra",
    "fulu",
    "gloas",
];

/// The execution branch's generalized index constants, each with a
/// `gindex_constant` row.
pub const GINDEX_NAMES: &[&str] = &[
    "EXECUTION_PAYLOAD_GINDEX",
    "EXECUTION_BLOCK_HASH_GINDEX",
    "EXECUTION_BLOCK_HASH_GINDEX_DENEB",
    "EXECUTION_BLOCK_HASH_GINDEX_GLOAS",
];

/// Every component the file holds.
pub const COMPONENTS: &[&str] = &[
    "custody_groups",
    "custody_columns",
    "sampling",
    "update_ranking",
    "state_gindices",
    "gindex_constant",
    "may_disconnect",
    "enr_fork_id",
];

/// Every vector of `component`, in file order. Panics when there is none, so a
/// renamed component cannot leave a test checking nothing, and on any line of
/// the file [`SCHEMA`] refuses.
pub fn vectors(component: &str) -> Vec<Vector> {
    vectors_in(VECTORS, component)
}

/// Every vector of `component` in `text`, a file in the vectors file's format,
/// after every line of `text` is checked ([`parse_line`]). Panics when there
/// is no vector of `component`, and on a control character other than a tab
/// or a line feed (a carriage return only right before one): Rust and Python
/// split and trim at different ones, so the file holds none of them. A line
/// ends at a line feed alone, a carriage return before it dropped, and is
/// trimmed of spaces and tabs alone, as `check_ethlib_diff.py`'s
/// `vector_lines` and `read_vectors` read it.
fn vectors_in(text: &'static str, component: &str) -> Vec<Vector> {
    let control = text.char_indices().find(|&(offset, c)| {
        c.is_control() && c != '\t' && c != '\n' && !text[offset..].starts_with("\r\n")
    });
    if let Some((offset, c)) = control {
        panic!("offset {offset}: {c:?} is a control character other than a tab or a line break");
    }
    let mut found = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let (name, vector) = parse_line(trimmed, index + 1);
        if name == component {
            found.push(vector);
        }
    }
    assert!(!found.is_empty(), "no `{component}` vector in the file");
    found
}

/// One line of the file: its component and its fields, each checked against
/// [`SCHEMA`]. Panics, naming the line, on whatever the schema refuses. Words
/// are separated by spaces and tabs alone: any other space is part of a word,
/// and fails its field's check.
fn parse_line(text: &'static str, line: usize) -> (&'static str, Vector) {
    let mut words = text.split([' ', '\t']).filter(|word| !word.is_empty());
    let component = words.next().expect("a line that is not blank");
    let schema = SCHEMA
        .iter()
        .find(|(name, _)| *name == component)
        .map(|(_, schema)| *schema)
        .unwrap_or_else(|| panic!("line {line}: unknown component `{component}`"));
    let mut fields = BTreeMap::new();
    for pair in words {
        let (key, value) = pair
            .split_once('=')
            .unwrap_or_else(|| panic!("line {line}: `{pair}` is not key=value"));
        let Some(&(_, kind, _)) = schema.iter().find(|(name, ..)| *name == key) else {
            let what = if key.starts_with("ethlambda_") {
                "answer"
            } else {
                "field"
            };
            panic!("line {line}: `{key}` is no {what} the file defines for `{component}`");
        };
        if let Err(why) = check_value(kind, value) {
            panic!("line {line}: `{key}={value}`: {why}");
        }
        assert!(
            fields.insert(key, value).is_none(),
            "line {line}: `{key}` is given twice"
        );
    }
    for &(key, _, presence) in schema {
        assert!(
            presence == Optional || fields.contains_key(key),
            "line {line}: no `{key}`"
        );
    }
    if let Some((_, answers)) = ALTERNATIVES.iter().find(|(name, _)| *name == component) {
        let given: Vec<&Answer> = answers
            .iter()
            .filter(|answer| answer.iter().any(|key| fields.contains_key(key)))
            .collect();
        assert!(
            given.len() == 1 && given[0].iter().all(|key| fields.contains_key(key)),
            "line {line}: not exactly one whole answer of {answers:?}"
        );
    }
    if component == "update_ranking" {
        let seats = match fields["preset"] {
            "mainnet" => preset::mainnet::SYNC_COMMITTEE_SIZE,
            _ => preset::minimal::SYNC_COMMITTEE_SIZE,
        } as u64;
        for side in ["new", "old"] {
            let participants = decimal_u64(fields[side].split('/').next().unwrap_or_default())
                .expect("checked as an update side");
            assert!(
                participants <= seats,
                "line {line}: `{side}` has {participants} participants, more than a {} sync \
                 committee's {seats} seats",
                fields["preset"]
            );
        }
    }
    (component, Vector { line, fields })
}

/// Why `text` is not a value of `kind`, if it is not.
fn check_value(kind: Value, text: &str) -> Result<(), String> {
    let one_of = |allowed: &[&str]| {
        allowed
            .contains(&text)
            .then_some(())
            .ok_or_else(|| format!("none of {}", allowed.join(", ")))
    };
    match kind {
        Value::U64 => decimal_u64(text).map(drop),
        Value::U64List => decimal_list(text).map(drop),
        Value::ForkEpochs => match decimal_list(text)?.len() {
            7 => Ok(()),
            count => Err(format!("{count} epochs, not 7")),
        },
        Value::Bool => one_of(&["true", "false"]),
        Value::NodeId => hex_digits(text, 32).map(drop),
        Value::DigestOrNone if text == "none" => Ok(()),
        Value::DigestOrNone => hex_digits(text, 4).map(drop),
        Value::ForkId => match text.split('/').collect::<Vec<_>>()[..] {
            [digest, version, epoch] => {
                hex_digits(digest, 4)?;
                hex_digits(version, 4)?;
                decimal_u64(epoch).map(drop)
            }
            _ => Err("not digest/version/epoch".to_owned()),
        },
        Value::Preset => one_of(&["mainnet", "minimal"]),
        Value::UpdateSide => match text.split('/').collect::<Vec<_>>()[..] {
            [participants, sync, finality, attested, finalized, signature] => {
                for number in [participants, attested, finalized, signature] {
                    decimal_u64(number)?;
                }
                for flag in [sync, finality] {
                    if !matches!(flag, "true" | "false") {
                        return Err(format!("`{flag}` is not true or false"));
                    }
                }
                Ok(())
            }
            _ => Err("not six fields".to_owned()),
        },
        Value::LightClientFork => one_of(LIGHT_CLIENT_FORKS),
        Value::GindexName => one_of(GINDEX_NAMES),
        Value::CustodyError => one_of(&["too_many_groups", "group_out_of_range"]),
        Value::ForkName => match text {
            "phase0" => Ok(()),
            _ => one_of(LIGHT_CLIENT_FORKS),
        },
        Value::Nfd => match text.strip_prefix("at:") {
            Some(epoch) => decimal_u64(epoch).map(drop),
            None => one_of(&["none", "zero"]),
        },
        Value::Word if text.is_empty() => Err("an empty value".to_owned()),
        Value::Word => Ok(()),
    }
}

/// `text` as a u64 written in decimal: digits only (no sign, which `str::parse`
/// takes, nor `_`), and no leading zero, so each number has one spelling.
fn decimal_u64(text: &str) -> Result<u64, String> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    canonical
        .then(|| text.parse().ok())
        .flatten()
        .ok_or_else(|| format!("`{text}` is not a u64 written in decimal"))
}

/// `-`, or u64s separated by single commas.
fn decimal_list(text: &str) -> Result<Vec<u64>, String> {
    if text == "-" {
        return Ok(Vec::new());
    }
    text.split(',').map(decimal_u64).collect()
}

/// `0x` and exactly `size` bytes of hex digits.
fn hex_digits(text: &str, size: usize) -> Result<Vec<u8>, String> {
    let digits = text
        .strip_prefix("0x")
        .filter(|digits| digits.len() == 2 * size && digits.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| format!("`{text}` is not {size} bytes written as 0x hex"))?;
    digits
        .as_bytes()
        .chunks(2)
        .map(|pair| {
            let pair = std::str::from_utf8(pair).expect("ASCII hex");
            u8::from_str_radix(pair, 16).map_err(|err| err.to_string())
        })
        .collect()
}

impl Vector {
    /// The field `key`, which the vector must have.
    pub fn get(&self, key: &str) -> &'static str {
        self.optional(key)
            .unwrap_or_else(|| panic!("line {}: no `{key}`", self.line))
    }

    /// The field `key`, if the vector has it.
    pub fn optional(&self, key: &str) -> Option<&'static str> {
        self.fields.get(key).copied()
    }

    pub fn u64(&self, key: &str) -> u64 {
        let text = self.get(key);
        decimal_u64(text).unwrap_or_else(|why| panic!("line {}: `{key}`: {why}", self.line))
    }

    pub fn bool(&self, key: &str) -> bool {
        match self.get(key) {
            "true" => true,
            "false" => false,
            other => panic!("line {}: `{key}={other}` is not true or false", self.line),
        }
    }

    /// A comma-separated list, `-` being the empty one.
    pub fn u64s(&self, key: &str) -> Vec<u64> {
        list(self.get(key), self.line)
    }

    /// `N` bytes written as `0x` hex.
    pub fn bytes<const N: usize>(&self, key: &str) -> [u8; N] {
        hex_bytes(self.get(key), self.line)
    }
}

/// A comma-separated list of numbers, `-` being the empty one.
pub fn list(text: &str, line: usize) -> Vec<u64> {
    decimal_list(text).unwrap_or_else(|why| panic!("line {line}: {why}"))
}

/// `N` bytes written as `0x` hex.
pub fn hex_bytes<const N: usize>(text: &str, line: usize) -> [u8; N] {
    let bytes = hex_digits(text, N).unwrap_or_else(|why| panic!("line {line}: {why}"));
    bytes.try_into().expect("N bytes")
}

#[cfg(test)]
mod tests {
    use super::{COMPONENTS, vectors, vectors_in};

    const ENR_ROW: &str = "enr_fork_id forks=1,2,3,4,5,10,20 blobs=- epoch=25 next_fork=gloas \
                           next_epoch=18446744073709551615 nfd=zero";
    const DISCONNECT_ROW: &str = "may_disconnect local=0x01020304/0x09000001/500 \
                                  local_nfd=none remote=0x01020304/0x09000001/500 \
                                  remote_nfd=none epoch=0 also_admitted=none ethlib=false \
                                  ethlambda=false";

    fn leaked(text: String) -> &'static str {
        Box::leak(text.into_boxed_str())
    }

    #[test]
    fn an_ethlambda_answer_the_file_defines_is_read() {
        let row = leaked(format!(
            "{ENR_ROW} ethlambda_nfd=none divergence=fulu_unscheduled"
        ));
        let found = vectors_in(row, "enr_fork_id");
        assert_eq!(found[0].get("ethlambda_nfd"), "none");
        // `may_disconnect`'s own `ethlambda` field is no `ethlambda_` answer.
        let found = vectors_in(DISCONNECT_ROW, "may_disconnect");
        assert!(!found[0].bool("ethlambda"));
    }

    #[test]
    #[should_panic(
        expected = "line 2: `ethlambda_next_epoch` is no answer the file defines for `enr_fork_id`"
    )]
    fn an_ethlambda_field_the_file_does_not_define_is_refused() {
        vectors_in(
            leaked(format!("# header\n{ENR_ROW} ethlambda_next_epoch=1")),
            "enr_fork_id",
        );
    }

    #[test]
    #[should_panic(
        expected = "line 1: `ethlambda_nfd` is no answer the file defines for `may_disconnect`"
    )]
    fn an_ethlambda_answer_on_another_component_is_refused() {
        vectors_in(
            leaked(format!("{DISCONNECT_ROW} ethlambda_nfd=none")),
            "may_disconnect",
        );
    }

    /// Lines end at a line feed alone, and words are separated by spaces and
    /// tabs alone, as `check_ethlib_diff.py` reads the file: another space
    /// stays in its word.
    #[test]
    fn lines_and_words_are_split_as_the_script_splits_them() {
        let found = vectors_in(
            "# c\r\n gindex_constant\tname=EXECUTION_PAYLOAD_GINDEX  value=25 \r\n",
            "gindex_constant",
        );
        assert_eq!((found[0].line, found[0].u64("value")), (2, 25));
        for (row, needle) in [
            (
                "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25\u{a0}",
                "`25\u{a0}` is not a u64",
            ),
            (
                "gindex_constant name=EXECUTION_PAYLOAD_GINDEX\u{3000}value=25",
                "`name=EXECUTION_PAYLOAD_GINDEX\u{3000}value=25`: none of",
            ),
        ] {
            let payload = std::panic::catch_unwind(|| vectors_in(row, "gindex_constant"))
                .err()
                .unwrap_or_else(|| panic!("accepted `{row}`"));
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .unwrap_or_default();
            assert!(message.contains(needle), "`{row}` refused as `{message}`");
        }
    }

    /// A control character other than a tab or a line feed is refused
    /// wherever it is, a comment and a lone carriage return included.
    #[test]
    fn a_control_character_is_refused() {
        for c in [
            '\u{b}', '\u{c}', '\r', '\0', '\u{1c}', '\u{1f}', '\u{7f}', '\u{85}', '\u{9f}',
        ] {
            for row in [
                format!("gindex_constant name=EXECUTION_PAYLOAD_GINDEX{c} value=25\n"),
                format!("# {c}x\ngindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25\n"),
                format!("gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25\n{c}"),
            ] {
                let row = leaked(row);
                let payload = std::panic::catch_unwind(|| vectors_in(row, "gindex_constant"))
                    .err()
                    .unwrap_or_else(|| panic!("accepted {row:?}"));
                let message = payload
                    .downcast_ref::<String>()
                    .cloned()
                    .unwrap_or_default();
                assert!(
                    message.contains("control character"),
                    "{row:?} refused as `{message}`"
                );
            }
        }
    }

    #[test]
    #[should_panic(expected = "line 1: `value` is given twice")]
    fn a_repeated_field_is_refused() {
        vectors_in(
            "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25 value=26",
            "gindex_constant",
        );
    }

    #[test]
    #[should_panic(
        expected = "line 1: `divergence` is no field the file defines for `gindex_constant`"
    )]
    fn an_unknown_field_is_refused() {
        vectors_in(
            "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25 divergence=typo",
            "gindex_constant",
        );
    }

    #[test]
    #[should_panic(expected = "line 2: unknown component `gindex_constants`")]
    fn an_unknown_component_elsewhere_in_the_file_is_refused() {
        vectors_in(
            "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=25\n\
             gindex_constants name=EXECUTION_PAYLOAD_GINDEX value=25",
            "gindex_constant",
        );
    }

    #[test]
    #[should_panic(
        expected = "line 1: `new` has 33 participants, more than a minimal sync committee's 32 seats"
    )]
    fn more_participants_than_the_preset_has_seats_are_refused() {
        vectors_in(
            "update_ranking preset=minimal new=33/true/true/10/5/11 old=32/true/true/10/5/11 \
             better=true",
            "update_ranking",
        );
    }

    /// Every value is held to its field's form, whichever component a test
    /// asks for, each row refused for the reason it is written to break.
    #[test]
    fn a_value_out_of_its_form_is_refused() {
        let node = "0x0000000000000000000000000000000000000000000000000000000000000000";
        let rows = [
            (
                "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=+25".to_owned(),
                "`+25` is not a u64",
            ),
            (
                "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=025".to_owned(),
                "`025` is not a u64",
            ),
            (
                "gindex_constant name=EXECUTION_PAYLOAD_GINDEX value=18446744073709551616"
                    .to_owned(),
                "is not a u64",
            ),
            (
                "gindex_constant name=EXECUTION_PAYLOAD_INDEX value=25".to_owned(),
                "none of",
            ),
            (
                "custody_columns group=1".to_owned(),
                "not exactly one whole answer",
            ),
            (
                "custody_columns group=1 columns=1 error=group_out_of_range".to_owned(),
                "not exactly one whole answer",
            ),
            (
                "custody_columns group=1 columns=1,,2".to_owned(),
                "`` is not a u64",
            ),
            (
                "custody_columns group=1 error=out_of_fuel".to_owned(),
                "none of",
            ),
            (
                "sampling node_id=0x00 count=0 size=8 columns=1".to_owned(),
                "is not 32 bytes written as 0x hex",
            ),
            (
                format!(
                    "sampling node_id=0x+{} count=0 size=8 columns=1",
                    &node[3..]
                ),
                "is not 32 bytes written as 0x hex",
            ),
            (
                format!("sampling node_id={node} count=129 size=8 error=too_many_groups"),
                "not exactly one whole answer",
            ),
            (
                "update_ranking preset=mainnet new=513/true/true/10/5/11 old=1/true/true/10/5/11 \
                 better=true"
                    .to_owned(),
                "513 participants, more than a mainnet sync committee's 512 seats",
            ),
            (
                "update_ranking preset=mainnet new=1/yes/true/10/5/11 old=1/true/true/10/5/11 \
                 better=true"
                    .to_owned(),
                "`yes` is not true or false",
            ),
            (
                "may_disconnect local=0x010203/0x09000001/500 local_nfd=none \
                 remote=0x01020304/0x09000001/500 remote_nfd=none epoch=0 also_admitted=none \
                 ethlib=false ethlambda=false"
                    .to_owned(),
                "is not 4 bytes written as 0x hex",
            ),
            (
                "enr_fork_id forks=1,2,3,4,5,10 blobs=- epoch=25 next_fork=gloas next_epoch=1 \
                 nfd=zero"
                    .to_owned(),
                "6 epochs, not 7",
            ),
            (
                "enr_fork_id forks=1,2,3,4,5,10,20 blobs=- epoch=25 next_fork=gloas next_epoch=1 \
                 nfd=at:x"
                    .to_owned(),
                "`x` is not a u64",
            ),
            (
                "state_gindices fork=phase0 finalized_root=1 current_sync_committee=1 \
                 next_sync_committee=1"
                    .to_owned(),
                "none of",
            ),
        ];
        for (row, needle) in rows {
            let row = leaked(row);
            let component = row.split_whitespace().next().expect("a component");
            let payload = std::panic::catch_unwind(|| vectors_in(row, component))
                .err()
                .unwrap_or_else(|| panic!("accepted `{row}`"));
            let message = payload
                .downcast_ref::<String>()
                .cloned()
                .or_else(|| {
                    payload
                        .downcast_ref::<&str>()
                        .map(|text| (*text).to_owned())
                })
                .unwrap_or_default();
            assert!(
                message.contains(needle),
                "`{row}` refused as `{message}`, not `{needle}`"
            );
        }
    }

    /// The file holds a vector of every component.
    #[test]
    fn the_file_covers_every_component() {
        for component in COMPONENTS {
            assert!(!vectors(component).is_empty(), "{component}");
        }
    }
}
