//! Altered vectors: proof that the runners can fail.
//!
//! A runner that forgets to compare something passes every official case, and
//! nothing in a normal run says so. With [`ALTERED_VAR`] set (`make
//! test-beacon-altered`), this module takes one case in [`SAMPLE_EVERY`] of
//! each handler and, for every kind of expected value the case carries, changes
//! that one value and requires the runner to fail. The same case unaltered must
//! pass first, as the control. An alteration that still passes is a runner that
//! does not check what the fixture says.
//!
//! The change is made where a runner reads the file ([`Case::ssz_bytes`],
//! [`Case::yaml`], [`Case::has`]), so the runners themselves are the ones a
//! normal run uses, no second fixture tree is written, and a value a runner
//! never reads shows up as an alteration that passes. Without the variable
//! [`Case::altered`] is always `None` and nothing here runs.
//!
//! A failure counts as a *mismatch* when the runner reported one, and as
//! *unreadable* when the altered file no longer parsed or the runner panicked:
//! the latter proves less, so the summary keeps the two apart.

use std::collections::{BTreeMap, BTreeSet};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::Mutex;

use libtest_mimic::{Failed, Trial};
use serde_yaml_ng::Value;

use super::Case;

/// The environment variable that turns a run into an altered one.
const ALTERED_VAR: &str = "BEACON_SPEC_ALTERED";

/// One case in this many is altered, per handler. The first case with
/// something to alter always is, so every handler has at least one.
const SAMPLE_EVERY: usize = 20;

pub fn enabled() -> bool {
    std::env::var_os(ALTERED_VAR).is_some()
}

/// One change to what a case expects.
#[derive(Debug, Clone)]
pub enum Alteration {
    /// Flip the low bit of one byte of an SSZ file, the last one when `None`.
    FlipBit { file: String, offset: Option<usize> },
    /// Give a case that must be refused an expected state (`file`), read from
    /// `from`, so it claims the input is accepted.
    Supply {
        file: &'static str,
        from: &'static str,
    },
    /// Read each of two files in the other's place.
    Swap(&'static str, &'static str),
    /// Set one value of a YAML file.
    Yaml {
        file: &'static str,
        path: Vec<Key>,
        to: Value,
    },
}

/// One level of a path into a YAML document.
#[derive(Debug, Clone, PartialEq)]
pub enum Key {
    Field(String),
    Item(usize),
}

impl Alteration {
    /// Whether the change makes a refused input claim to be accepted. The
    /// runner's report then quotes the refusal, which may itself be about
    /// decoding.
    fn claims_success(&self) -> bool {
        match self {
            Self::Supply { .. } => true,
            Self::Yaml { path, to, .. } => {
                *to == Value::Bool(true) && path.last() == Some(&Key::Field("valid".into()))
            }
            Self::FlipBit { .. } | Self::Swap(..) => false,
        }
    }

    /// Whether the file exists only through this alteration.
    pub fn supplies(&self, name: &str) -> bool {
        matches!(self, Self::Supply { file, .. } if *file == name)
    }

    /// The file to read when a runner asks for `name`.
    pub fn redirect<'a>(&'a self, name: &'a str) -> &'a str {
        match self {
            Self::Supply { file, from } if *file == name => from,
            Self::Swap(a, b) if *a == name => b,
            Self::Swap(a, b) if *b == name => a,
            _ => name,
        }
    }

    pub fn edit_ssz(&self, name: &str, bytes: &mut [u8]) {
        if let Self::FlipBit { file, offset } = self
            && file == name
        {
            bytes[offset.unwrap_or(bytes.len() - 1)] ^= 1;
        }
    }

    /// `<name>.yaml` with this alteration made, if it is one of that file.
    pub fn edit_yaml(&self, name: &str, text: String) -> String {
        let Self::Yaml { file, path, to } = self else {
            return text;
        };
        if *file != name {
            return text;
        }
        let mut document = parse(&text);
        let mut value = &mut document;
        for key in path {
            value = match key {
                // Inserts a missing key: a step may leave `valid` out.
                Key::Field(name) => value
                    .as_mapping_mut()
                    .expect("the path was read from this document")
                    .entry(name.as_str().into())
                    .or_insert(Value::Null),
                Key::Item(index) => &mut value[*index],
            };
        }
        *value = to.clone();
        serde_yaml_ng::to_string(&document).expect("a YAML document serializes")
    }
}

/// Reads a document so that writing it back changes nothing in it. A bare
/// integer past 64 bits (a node id) would come back as a float, so it is read
/// as a string; its runner takes either.
fn parse(text: &str) -> Value {
    let wide = |word: &str| word.len() > 20 && word.bytes().all(|byte| byte.is_ascii_digit());
    let quoted: String = text
        .split_inclusive(char::is_whitespace)
        .map(|word| match word.trim_end() {
            digits if wide(digits) => format!("'{digits}'{}", &word[digits.len()..]),
            _ => word.to_string(),
        })
        .collect();
    serde_yaml_ng::from_str(&quoted).expect("the fixture is valid YAML")
}

// ---------------------------------------------------------------------------
// What to alter in a case
// ---------------------------------------------------------------------------

/// `fork_choice` step kinds that carry a `valid` outcome.
const EXECUTION_STEPS: &[&str] = &[
    "tick",
    "block",
    "attestation",
    "attester_slashing",
    "pow_block",
    "execution_payload",
    "payload_attestation_message",
];

/// Every alteration to try on one case, each with a name for its report: the
/// first value of every kind the case expects.
///
/// A runner this does not know has nothing to alter, which
/// [`coverage_trials`] fails on.
fn alterations(runner: &str, handler: &str, case: &Case) -> Vec<(String, Alteration)> {
    // Genesis time's low byte: a flip there always decodes, so the case can
    // only fail on the comparison.
    let flip = |file: &str, offset| {
        let place = if offset == Some(0) { "" } else { " (list)" };
        let file = file.to_string();
        (
            format!("{file}{place} at {offset:?}"),
            Alteration::FlipBit { file, offset },
        )
    };
    match runner {
        "epoch_processing" | "operations" | "sanity" | "finality" | "random" | "transition"
        | "fork" => {
            let mut out = Vec::new();
            for (file, from) in [("post", "pre"), ("post_epoch", "pre_epoch")] {
                if case.has(file) {
                    out.push(flip(file, Some(0)));
                } else if case.has(from) {
                    let supplied = format!("{file} supplied to a refused case");
                    out.push((supplied, Alteration::Supply { file, from }));
                }
            }
            out
        }
        "rewards" => [
            "source_deltas",
            "target_deltas",
            "head_deltas",
            "inclusion_delay_deltas",
            "inactivity_penalty_deltas",
        ]
        .into_iter()
        .filter(|file| case.has(file))
        // Two offsets, then the rewards, then the penalties.
        .flat_map(|file| [flip(file, Some(8)), flip(file, None)])
        .collect(),
        "genesis/initialization" => vec![flip("state", Some(0))],
        "genesis/validity" => expected_values(case, "is_valid", |_| true),
        "bls" | "kzg" => expected_values(case, "data", |path| under(path, "output")),
        "shuffling" => expected_values(case, "mapping", |path| under(path, "mapping")),
        "networking" => expected_values(case, "meta", |path| under(path, "result")),
        "gossip" => expected_values(case, "meta", |path| under(path, "expected")),
        "merkle_proof" => expected_values(case, "proof", |_| true),
        "light_client" => match handler {
            "single_merkle_proof" => expected_values(case, "proof", |_| true),
            // The expectation is the order the updates are listed in.
            "update_ranking" => vec![(
                "the order of the first two updates".to_string(),
                Alteration::Swap("updates_0", "updates_1"),
            )],
            "sync" | "data_collection" => expected_values(case, "steps", in_checks),
            _ => Vec::new(),
        },
        "fork_choice" | "fast_confirmation" | "sync" => {
            let mut out = expected_values(case, "steps", in_checks);
            out.extend(step_outcomes(case));
            out
        }
        "ssz_static" => {
            if case.has("meta") {
                return expected_values(case, "meta", |path| under(path, "valid"));
            }
            let mut out = expected_values(case, "roots", |path| under(path, "root"));
            // The runner reads no other container's `value.yaml`; see its
            // module documentation.
            if handler.starts_with("LightClient") {
                out.extend(expected_values(case, "value", |_| true));
            }
            out
        }
        _ => Vec::new(),
    }
}

fn under(path: &[Key], field: &str) -> bool {
    path.iter()
        .any(|key| matches!(key, Key::Field(name) if name == field))
}

fn in_checks(path: &[Key]) -> bool {
    under(path, "checks")
}

/// The opposite outcome for the first step of each kind and outcome.
fn step_outcomes(case: &Case) -> Vec<(String, Alteration)> {
    let steps: Vec<Value> = case.yaml("steps");
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for (index, step) in steps.iter().enumerate() {
        let Some(kind) = EXECUTION_STEPS
            .iter()
            .find(|kind| step.get(**kind).is_some())
        else {
            continue;
        };
        let valid = step.get("valid").and_then(Value::as_bool).unwrap_or(true);
        if seen.insert((kind, valid)) {
            out.push((
                format!("steps: {kind} step's valid: {valid}"),
                Alteration::Yaml {
                    file: "steps",
                    path: vec![Key::Item(index), Key::Field("valid".into())],
                    to: Value::Bool(!valid),
                },
            ));
        }
    }
    out
}

/// A changed value for the first leaf of each kind in `<file>.yaml` that `keep`
/// selects. A leaf's kind is its path without list positions.
fn expected_values(
    case: &Case,
    file: &'static str,
    keep: impl Fn(&[Key]) -> bool,
) -> Vec<(String, Alteration)> {
    let document: Value = case.yaml(file);
    let mut leaves = Vec::new();
    collect_leaves(&document, &mut Vec::new(), &mut leaves);

    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    // `output: [proof, y]` names two values by position, where every other list
    // repeats one kind.
    let pair =
        (document.get("output").and_then(Value::as_sequence)).is_some_and(|it| it.len() == 2);
    for (path, value) in leaves {
        if !keep(&path) {
            continue;
        }
        let fields: Vec<&str> = path
            .iter()
            .filter_map(|key| match key {
                Key::Field(name) => Some(name.as_str()),
                Key::Item(_) => None,
            })
            .collect();
        let mut kind = format!("{file}: {}", fields.join("."));
        if pair && let Some(Key::Item(index)) = path.get(1) {
            kind += &format!("[{index}]");
        }
        let alteration = match (fields.last().copied(), value) {
            // A light client object named by file: its bytes are what the step
            // expects.
            (Some("data"), Value::String(name)) => Alteration::FlipBit {
                file: name.clone(),
                offset: None,
            },
            (field, value) => {
                let Some(to) = changed(field, value) else {
                    continue;
                };
                // Each gossip verdict is a kind of its own.
                if field == Some("expected") {
                    kind += &format!(" {}", value.as_str().unwrap_or_default());
                }
                let path = path.clone();
                Alteration::Yaml { file, path, to }
            }
        };
        if seen.insert(kind.clone()) {
            out.push((kind, alteration));
        }
    }
    out
}

/// Every scalar of a document with its path.
fn collect_leaves<'a>(value: &'a Value, path: &mut Vec<Key>, out: &mut Vec<(Vec<Key>, &'a Value)>) {
    match value {
        Value::Mapping(mapping) => {
            // A light client entry with a key and no object says nothing exists
            // under that key, which stays true of a changed key.
            let absent = |key: &str, object: &str| {
                mapping.contains_key(key) && mapping.get(object).is_none_or(Value::is_null)
            };
            let listed = matches!(path.last(), Some(Key::Item(_)));
            if listed
                && in_checks(path)
                && (absent("period", "update")
                    || (absent("block_root", "bootstrap") && !mapping.contains_key("votes")))
            {
                return;
            }
            for (key, value) in mapping {
                let key = key.as_str().expect("fixture keys are strings");
                path.push(Key::Field(key.to_string()));
                collect_leaves(value, path, out);
                path.pop();
            }
        }
        Value::Sequence(items) => {
            for (index, value) in items.iter().enumerate() {
                path.push(Key::Item(index));
                collect_leaves(value, path, out);
                path.pop();
            }
        }
        scalar => out.push((path.clone(), scalar)),
    }
}

/// `value` with one thing changed, still of the type its field has, or `None`
/// when no such change says something different.
fn changed(field: Option<&str>, value: &Value) -> Option<Value> {
    match value {
        Value::Bool(value) => Some(Value::Bool(!value)),
        Value::Number(value) => Some((value.as_u64()? ^ 1).into()),
        // A committee position that has not voted.
        Value::Null if field == Some("votes") => Some(Value::Bool(true)),
        // A refused input: the point at infinity's length and shape, which no
        // function under test may return for it.
        Value::Null if field == Some("output") => Some(format!("0x{}", "00".repeat(48)).into()),
        Value::String(text) => match text.as_str() {
            "valid" => Some("ignore".into()),
            "ignore" => Some("reject".into()),
            "reject" => Some("valid".into()),
            _ => {
                let last = text.chars().last()?;
                let number = text.strip_prefix("0x").unwrap_or(text);
                if !number.chars().all(|digit| digit.is_ascii_hexdigit()) {
                    return None;
                }
                let other = if last == '0' { '1' } else { '0' };
                Some(format!("{}{other}", &text[..text.len() - 1]).into())
            }
        },
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Running
// ---------------------------------------------------------------------------

/// What one handler's sample came to.
#[derive(Default)]
struct Tally {
    /// In-scope cases seen since the last sampled one.
    since_sampled: usize,
    sampled: usize,
    alterations: usize,
    mismatches: usize,
    unreadable: BTreeMap<String, usize>,
    passed: usize,
}

/// Keyed by runner and handler.
static TALLIES: Mutex<BTreeMap<(String, String), Tally>> = Mutex::new(BTreeMap::new());

fn tally<T>(key: &(String, String), update: impl FnOnce(&mut Tally) -> T) -> T {
    let mut tallies = TALLIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    update(tallies.entry(key.clone()).or_default())
}

/// The altered-run counterpart of [`super::case_trial`]'s test: `None` when the
/// case is not in the sample, or a normal run ignores it.
pub fn trial(
    ignored: bool,
    runner: &str,
    case: Case,
    run: impl Fn(&Case) -> Result<(), String> + Send + 'static,
) -> Option<Trial> {
    let key = (runner.to_string(), case.handler());
    let due = tally(&key, |tally| {
        if ignored {
            return false;
        }
        let due = tally.sampled == 0 || tally.since_sampled + 1 >= SAMPLE_EVERY;
        tally.since_sampled += 1;
        due
    });
    if !due {
        return None;
    }
    let alterations = alterations(runner, &key.1, &case);
    if alterations.is_empty() {
        // Nothing to change in this one: the next case takes its place.
        return None;
    }
    tally(&key, |tally| {
        tally.since_sampled = 0;
        tally.sampled += 1;
        tally.alterations += alterations.len();
    });

    let name = format!("altered/{runner}/{}", case.id());
    Some(Trial::test(name, move || {
        run(&case).map_err(|err| format!("the unaltered case fails: {err}"))?;
        let mut passed = Vec::new();
        for (what, alteration) in alterations {
            let claims_success = alteration.claims_success();
            let altered = Case {
                altered: Some(alteration),
                ..case.clone()
            };
            let readable = match catch_unwind(AssertUnwindSafe(|| run(&altered))) {
                Ok(Ok(())) => {
                    passed.push(what);
                    continue;
                }
                Ok(Err(err)) => claims_success || !err.contains("does not de"),
                Err(_) => false,
            };
            tally(&key, |tally| {
                if readable {
                    tally.mismatches += 1;
                } else {
                    *tally.unreadable.entry(what).or_default() += 1;
                }
            });
        }
        if passed.is_empty() {
            return Ok(());
        }
        tally(&key, |tally| tally.passed += passed.len());
        Err(Failed::from(format!(
            "still passes with these expected values changed, so the runner does not check them:\n  {}",
            passed.join("\n  ")
        )))
    }))
}

/// Runners none of whose cases a normal run executes, so there is nothing to
/// alter: `fast_confirmation`'s are unsigned, and signature checks are never
/// switched off (see [`super::fast_confirmation`]).
const NEVER_RUN: &[&str] = &["fast_confirmation"];

/// One test per handler that fails when nothing in it was altered. A runner
/// whose fixtures are missing altogether fails its own
/// [`super::discovery_trial`], which an altered run keeps.
pub fn coverage_trials() -> Vec<Trial> {
    let tallies = TALLIES.lock().expect("no trial has run yet");
    tallies
        .iter()
        .filter(|((runner, _), tally)| {
            let ran = tally.sampled + tally.since_sampled > 0;
            ran || !NEVER_RUN.contains(&runner.as_str())
        })
        .map(|((runner, handler), tally)| {
            let altered = tally.alterations;
            Trial::test(
                format!("altered/{runner}/{handler}/alters_a_case"),
                move || {
                    if altered == 0 {
                        return Err(Failed::from("no case of this handler was altered"));
                    }
                    Ok(())
                },
            )
        })
        .collect()
}

/// Prints one line per runner, and every kind of alteration that failed only
/// because its file stopped parsing.
pub fn print_summary() {
    let tallies = TALLIES
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    let mut runners: BTreeMap<&str, [usize; 6]> = BTreeMap::new();
    let mut unreadable: BTreeMap<String, usize> = BTreeMap::new();
    for ((runner, handler), tally) in tallies.iter() {
        let broken: usize = tally.unreadable.values().sum();
        let counts = [
            1,
            tally.sampled,
            tally.alterations,
            tally.mismatches,
            broken,
            tally.passed,
        ];
        for (total, count) in runners.entry(runner).or_default().iter_mut().zip(counts) {
            *total += count;
        }
        for (what, count) in &tally.unreadable {
            *unreadable
                .entry(format!("{runner}/{handler}: {what}"))
                .or_default() += count;
        }
    }
    println!("runner: handlers, cases, alterations, mismatches, unreadable, still passing");
    for (runner, counts) in &runners {
        println!("{runner}: {counts:?}");
    }
    for (what, count) in &unreadable {
        println!("unreadable: {what} ({count})");
    }
}
