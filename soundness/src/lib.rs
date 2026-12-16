//! The soundness registry and the checks that keep it honest.
//!
//! `soundness/invariants.toml` names every invariant this repository claims,
//! the production files each one covers, the tests that check it and the
//! planted patches that re-introduce the bug each one rules out. This crate
//! reads that registry and the tracked sources; it builds and runs nothing of
//! the node itself. The drift guard (`tests/drift_guard.rs`) holds the registry
//! to the tree, `soundness-registry` (`src/main.rs`) hands the test plan and
//! the patch list to `verify.sh` and `planted/run.sh`, and the `unsafe` lexer
//! below backs the reviewed-`unsafe` baseline.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use serde::Deserialize;

/// The registry's file, relative to the repository root.
pub const REGISTRY_PATH: &str = "soundness/invariants.toml";
/// The reviewed-`unsafe` baseline, relative to the repository root.
pub const UNSAFE_BASELINE_PATH: &str = "soundness/unsafe_baseline.toml";
/// Where the planted patches live, relative to the repository root.
pub const PATCHES_DIR: &str = "soundness/planted/patches";
/// The registry schema this crate reads.
pub const SCHEMA: u32 = 1;
/// The milestones an invariant may belong to.
pub const MILESTONES: &[&str] = &["Foundation", "S0", "S1", "S2", "S3", "S4"];

/// `soundness/invariants.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Registry {
    pub schema: u32,
    #[serde(rename = "invariant")]
    pub invariants: Vec<Invariant>,
}

/// One invariant the repository claims.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    /// `AREA-NNN`, unique across the registry.
    pub id: String,
    /// One of [`MILESTONES`].
    pub milestone: String,
    /// Which chain's code the invariant holds for. Required: an entry
    /// without it, or with any other value, does not parse.
    pub chain: Chain,
    pub status: Status,
    pub title: String,
    pub summary: String,
    /// Production files (or globs: `*` within a path segment, `**` across
    /// segments) whose code the invariant is about. Each must match at least
    /// one tracked file.
    #[serde(default)]
    pub covers: Vec<String>,
    /// The tests that check it, grouped by the test binary they are in.
    #[serde(default)]
    pub tests: Vec<TestGroup>,
    /// How many of those tests must run, at the least, for a run to count.
    /// Every name is run by `--exact`, so a run must execute every one of
    /// them; this is the floor the plan states up front.
    #[serde(default)]
    pub min_executed: usize,
    /// Files in [`PATCHES_DIR`], each re-introducing the bug this invariant
    /// rules out.
    #[serde(default)]
    pub planted_patches: Vec<String>,
    /// Definitions and theorems in EthLib, the Lean model of the protocol,
    /// that state what this invariant rests on, as `<path>.lean#<symbol>`. See
    /// [`ethlib_ref_problem`].
    #[serde(default)]
    pub ethlib_refs: Vec<String>,
}

/// What is wrong with `reference` as an [`Invariant::ethlib_refs`] entry, or
/// `None` for one shaped `<path>.lean#<symbol>`.
///
/// The shape alone: EthLib is another repository, which nothing here checks
/// out, so whether the symbol exists there is not something this can say.
pub fn ethlib_ref_problem(reference: &str) -> Option<String> {
    if reference.is_empty() {
        return Some("an empty EthLib reference".to_owned());
    }
    if reference.contains(char::is_whitespace) {
        return Some(format!(
            "EthLib reference `{reference}` has whitespace in it"
        ));
    }
    let shaped = reference.split_once('#').is_some_and(|(path, symbol)| {
        path.strip_suffix(".lean")
            .is_some_and(|stem| !stem.is_empty() && !stem.ends_with('/'))
            && !symbol.is_empty()
            && !symbol.contains('#')
    });
    (!shaped).then(|| format!("EthLib reference `{reference}` is not shaped <path>.lean#<symbol>"))
}

/// Which of the two protocols this binary runs an invariant holds for:
/// `ethlambda beacon` (the Beacon Chain), `ethlambda node` (Lean consensus),
/// or code both of them run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Chain {
    Beacon,
    Lean,
    /// Both chains: shared code, or a rule enforced on each chain's own path.
    Shared,
}

impl Chain {
    /// The registry's spelling, as `invariants.toml` writes it.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Beacon => "beacon",
            Self::Lean => "lean",
            Self::Shared => "shared",
        }
    }

    /// The roadmap's spelling, as its registry table writes it.
    pub fn label(self) -> &'static str {
        match self {
            Self::Beacon => "Beacon",
            Self::Lean => "Lean",
            Self::Shared => "Shared",
        }
    }
}

/// Whether an invariant is only planned or is checked on every run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Described, not yet checked: no test or patch is required.
    Planned,
    /// Checked: its tests must exist, run and pass, and each planted patch
    /// must make one of them fail.
    Enforced,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Enforced => "enforced",
        }
    }
}

/// Tests of one invariant that live in one test binary.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TestGroup {
    /// The package name, as `cargo test -p` takes it.
    #[serde(rename = "crate")]
    pub krate: String,
    /// `lib` for the crate's unit tests, `test:<name>` for `tests/<name>.rs`.
    pub target: String,
    /// Full test paths inside that binary, as `cargo test -- --exact` takes
    /// them (`module::tests::name`).
    pub names: Vec<String>,
}

impl TestGroup {
    /// The cargo arguments that select this group's test binary.
    pub fn cargo_target_args(&self) -> Result<Vec<String>, String> {
        match self.target.as_str() {
            "lib" => Ok(vec!["--lib".to_owned()]),
            other => match other.strip_prefix("test:") {
                Some(name) if !name.is_empty() => Ok(vec!["--test".to_owned(), name.to_owned()]),
                _ => Err(format!(
                    "test target `{other}` is neither `lib` nor `test:<name>`"
                )),
            },
        }
    }
}

impl Registry {
    /// Read and parse the registry at `root`.
    pub fn load(root: &Path) -> Result<Self, String> {
        let path = root.join(REGISTRY_PATH);
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        toml::from_str(&text).map_err(|err| format!("cannot parse {}: {err}", path.display()))
    }

    pub fn enforced(&self) -> impl Iterator<Item = &Invariant> {
        self.invariants
            .iter()
            .filter(|invariant| invariant.status == Status::Enforced)
    }
}

/// The repository root: `git rev-parse --show-toplevel` from the current
/// directory, so a binary built once answers for whichever checkout (or
/// disposable worktree) it is run in. `cargo test` runs a test binary from
/// its package's directory, which is inside the checkout that built it.
pub fn repo_root() -> Result<PathBuf, String> {
    let here = std::env::current_dir().map_err(|err| format!("no current directory: {err}"))?;
    let output = git(&here, &["rev-parse", "--show-toplevel"])?;
    Ok(PathBuf::from(output.trim()))
}

/// Run `git` in `dir` and return its stdout, or why it failed.
pub fn git(dir: &Path, args: &[&str]) -> Result<String, String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(dir)
        .args(args)
        .output()
        .map_err(|err| format!("cannot run git {args:?}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    String::from_utf8(output.stdout).map_err(|err| format!("git {args:?} printed non-UTF-8: {err}"))
}

/// Every tracked file, relative to the root. An empty list is an error: the
/// checks built on it would otherwise pass for want of anything to check.
pub fn tracked_files(root: &Path) -> Result<Vec<String>, String> {
    let listing = git(root, &["ls-files", "-z"])?;
    let files: Vec<String> = listing
        .split('\0')
        .filter(|path| !path.is_empty())
        .map(str::to_owned)
        .collect();
    if files.is_empty() {
        return Err("git listed no tracked files".to_owned());
    }
    Ok(files)
}

/// Whether `path` matches `pattern`: `*` and `?` stay within one path
/// segment, a `**` segment spans any number of segments, none included.
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pattern: Vec<&str> = pattern.split('/').collect();
    let path: Vec<&str> = path.split('/').collect();
    match_segments(&pattern, &path)
}

fn match_segments(pattern: &[&str], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((&"**", rest)) => (0..=path.len()).any(|skip| match_segments(rest, &path[skip..])),
        Some((segment, rest)) => match path.split_first() {
            Some((name, path_rest)) => {
                match_segment(segment.as_bytes(), name.as_bytes())
                    && match_segments(rest, path_rest)
            }
            None => false,
        },
    }
}

fn match_segment(pattern: &[u8], name: &[u8]) -> bool {
    match pattern.split_first() {
        None => name.is_empty(),
        Some((b'*', rest)) => (0..=name.len()).any(|skip| match_segment(rest, &name[skip..])),
        Some((b'?', rest)) => !name.is_empty() && match_segment(rest, &name[1..]),
        Some((byte, rest)) => name.first() == Some(byte) && match_segment(rest, &name[1..]),
    }
}

/// The package each tracked `Cargo.toml` declares, by name, with its
/// directory relative to the root (`""` for the root package, if any).
pub fn crate_dirs(root: &Path, tracked: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut dirs = BTreeMap::new();
    for manifest in tracked
        .iter()
        .filter(|path| *path == "Cargo.toml" || path.ends_with("/Cargo.toml"))
    {
        let text = std::fs::read_to_string(root.join(manifest))
            .map_err(|err| format!("cannot read {manifest}: {err}"))?;
        let value: toml::Value =
            toml::from_str(&text).map_err(|err| format!("cannot parse {manifest}: {err}"))?;
        let Some(name) = value
            .get("package")
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
        else {
            continue;
        };
        let dir = manifest
            .strip_suffix("Cargo.toml")
            .unwrap_or_default()
            .trim_end_matches('/')
            .to_owned();
        dirs.insert(name.to_owned(), dir);
    }
    Ok(dirs)
}

/// The tracked `.rs` files that belong to the package in `crate_dir`: under
/// it, and not under a nested package's directory.
pub fn crate_sources<'a>(
    crate_dir: &str,
    all_crate_dirs: &BTreeSet<&str>,
    tracked: &'a [String],
) -> Vec<&'a str> {
    let prefix = if crate_dir.is_empty() {
        String::new()
    } else {
        format!("{crate_dir}/")
    };
    tracked
        .iter()
        .map(String::as_str)
        .filter(|path| path.ends_with(".rs") && path.starts_with(&prefix))
        .filter(|path| {
            // The innermost package directory containing the file must be
            // this one.
            !all_crate_dirs.iter().any(|other| {
                other.len() > crate_dir.len()
                    && other.starts_with(&prefix)
                    && path.starts_with(&format!("{other}/"))
            })
        })
        .collect()
}

/// The module path a source file defines, relative to its target root:
/// `src/lib.rs` is `""`, `src/beacon/verdict.rs` is `beacon::verdict`,
/// `src/beacon/mod.rs` is `beacon`. `None` for a file that is not under
/// `root_dir` (`src` or `tests`).
pub fn module_path_of(relative_to_crate: &str, root_dir: &str) -> Option<String> {
    let inner = relative_to_crate.strip_prefix(&format!("{root_dir}/"))?;
    let inner = inner.strip_suffix(".rs")?;
    let mut segments: Vec<&str> = inner.split('/').collect();
    match segments.last() {
        Some(&"lib") | Some(&"main") if segments.len() == 1 => segments.clear(),
        Some(&"mod") => {
            segments.pop();
        }
        _ => {}
    }
    // An integration test file is its own crate root.
    if root_dir == "tests" && segments.len() == 1 {
        segments.clear();
    }
    Some(segments.join("::"))
}

/// What the lines just above a `fn` say about it as a test.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestAttributes {
    /// `#[test]` or `#[tokio::test(...)]`.
    pub is_test: bool,
    /// `#[ignore]`, `#[cfg(...)]` or `#[cfg_attr(...)]` on the test: anything
    /// that can keep it from running in a plain `cargo test`.
    pub disabling: Vec<String>,
}

/// Find `fn name` in `source` and read the attribute block above it. `None`
/// when the file defines no such function. Only the first definition counts;
/// a name defined twice in one file is not a test path the registry can name
/// unambiguously anyway.
///
/// The block is read upwards from the `fn` until the first line that is
/// neither an attribute (or a line of a multi-line one), a comment nor blank.
/// Blank lines and comments are skipped wherever they sit, between the
/// attributes or between the last one and the `fn`: Rust attaches every
/// attribute above them to the function all the same, so stopping at a blank
/// line would miss an `#[ignore]` written above it and count a disabled test
/// as enabled.
pub fn test_attributes(source: &str, name: &str) -> Option<TestAttributes> {
    let lines: Vec<&str> = source.lines().collect();
    let position = lines.iter().position(|line| defines_fn(line, name))?;
    let mut attributes = TestAttributes::default();
    let mut in_attribute = false;
    for line in lines[..position].iter().rev().map(|line| line.trim()) {
        if line.is_empty() || is_comment(line) {
            continue;
        }
        if line.starts_with("#[") {
            // A one-line attribute, or the first line of a multi-line one,
            // which is where its name is.
            in_attribute = false;
            let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
            if compact == "#[test]" || compact.starts_with("#[tokio::test") {
                attributes.is_test = true;
            }
            if compact.starts_with("#[ignore")
                || compact.starts_with("#[cfg(")
                || compact.starts_with("#[cfg_attr(")
            {
                attributes.disabling.push(line.to_owned());
            }
            continue;
        }
        if in_attribute {
            continue;
        }
        // The last line of a multi-line attribute, read bottom-up.
        if line.ends_with(']') {
            in_attribute = true;
            continue;
        }
        break;
    }
    Some(attributes)
}

/// Whether a trimmed line is a comment, or a line of a block comment.
fn is_comment(line: &str) -> bool {
    line.starts_with("//")
        || line.starts_with("/*")
        || line.starts_with("*/")
        || line.starts_with("* ")
        || line == "*"
}

fn defines_fn(line: &str, name: &str) -> bool {
    let mut rest = line.trim_start();
    for prefix in ["pub(crate) ", "pub(super) ", "pub ", "async ", "unsafe "] {
        rest = rest.strip_prefix(prefix).unwrap_or(rest);
    }
    let Some(after) = rest.strip_prefix("fn ") else {
        return false;
    };
    let Some(after_name) = after.trim_start().strip_prefix(name) else {
        return false;
    };
    matches!(after_name.chars().next(), Some('(' | '<' | ' '))
}

/// Whether `source` declares an inline `mod name` (`mod name {`).
pub fn declares_inline_mod(source: &str, name: &str) -> bool {
    source.lines().any(|line| {
        let mut rest = line.trim_start();
        for prefix in ["pub(crate) ", "pub(super) ", "pub "] {
            rest = rest.strip_prefix(prefix).unwrap_or(rest);
        }
        rest.strip_prefix("mod ")
            .and_then(|after| after.trim_start().strip_prefix(name))
            .is_some_and(|after_name| after_name.trim_start().starts_with('{'))
    })
}

/// What a planted patch's header says it re-introduces and what must catch it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchHeader {
    /// `# Planted bug: ...`, one line.
    pub description: String,
    /// `# Invariant: <id>`.
    pub invariant: String,
    /// `# Expect: <full test name>`: a test of that invariant which must fail.
    pub expect: String,
}

impl PatchHeader {
    /// Read the `# Key: value` lines before the first `diff --git`.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut description = None;
        let mut invariant = None;
        let mut expect = None;
        for line in text.lines() {
            if line.starts_with("diff --git ") {
                break;
            }
            if let Some(value) = line.strip_prefix("# Planted bug:") {
                description = Some(value.trim().to_owned());
            } else if let Some(value) = line.strip_prefix("# Invariant:") {
                invariant = Some(value.trim().to_owned());
            } else if let Some(value) = line.strip_prefix("# Expect:") {
                expect = Some(value.trim().to_owned());
            }
        }
        if !text.lines().any(|line| line.starts_with("diff --git ")) {
            return Err("no `diff --git` section".to_owned());
        }
        match (description, invariant, expect) {
            (Some(description), Some(invariant), Some(expect))
                if !description.is_empty() && !invariant.is_empty() && !expect.is_empty() =>
            {
                Ok(Self {
                    description,
                    invariant,
                    expect,
                })
            }
            _ => Err(
                "the header needs non-empty `# Planted bug:`, `# Invariant:` and `# Expect:` lines"
                    .to_owned(),
            ),
        }
    }
}

/// The planted patch files, by file name, sorted.
pub fn patch_files(root: &Path) -> Result<Vec<String>, String> {
    let dir = root.join(PATCHES_DIR);
    let entries = match std::fs::read_dir(&dir) {
        Ok(entries) => entries,
        // No patch planted yet: git keeps no empty directory.
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(format!("cannot list {}: {err}", dir.display())),
    };
    let mut names = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|err| format!("cannot list {}: {err}", dir.display()))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".patch") {
            names.push(name);
        }
    }
    names.sort();
    Ok(names)
}

/// `soundness/unsafe_baseline.toml`: how many `unsafe` tokens each tracked
/// Rust file may hold, and why.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsafeBaseline {
    #[serde(rename = "file")]
    pub files: Vec<UnsafeFile>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsafeFile {
    pub path: String,
    pub count: usize,
    pub reason: String,
}

impl UnsafeBaseline {
    pub fn load(root: &Path) -> Result<Self, String> {
        let path = root.join(UNSAFE_BASELINE_PATH);
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        toml::from_str(&text).map_err(|err| format!("cannot parse {}: {err}", path.display()))
    }
}

/// How many `unsafe` keyword tokens each tracked Rust file holds, for the
/// files that hold any.
pub fn unsafe_counts(root: &Path, tracked: &[String]) -> Result<BTreeMap<String, usize>, String> {
    let mut counts = BTreeMap::new();
    for path in tracked.iter().filter(|path| path.ends_with(".rs")) {
        let source = match std::fs::read_to_string(root.join(path)) {
            Ok(source) => source,
            // Tracked but deleted in the working tree: nothing compiles it.
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => return Err(format!("cannot read {path}: {err}")),
        };
        let count = count_unsafe_tokens(&source);
        if count > 0 {
            counts.insert(path.clone(), count);
        }
    }
    Ok(counts)
}

/// How many times the `unsafe` keyword appears in `source` as a token: not
/// inside a comment, a string, a raw string, a byte or C string or a
/// character literal, and not as the raw identifier `r#unsafe`.
///
/// A lexer rather than a grep, because the word turns up in log messages
/// ("judged this block unsafe") and comments, and a grep can neither skip
/// those nor be trusted not to miss a real block written on one line with a
/// string.
pub fn count_unsafe_tokens(source: &str) -> usize {
    let bytes = source.as_bytes();
    let mut index = 0;
    let mut count = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index = skip_block_comment(bytes, index + 2);
        } else if byte == b'"' {
            index = skip_quoted(bytes, index + 1);
        } else if byte == b'\'' {
            index = skip_char_or_lifetime(bytes, index);
        } else if is_ident_start(byte) {
            let start = index;
            while index < bytes.len() && is_ident_continue(bytes[index]) {
                index += 1;
            }
            let ident = &bytes[start..index];
            let next = bytes.get(index).copied();
            match (ident, next) {
                (b"r" | b"br" | b"cr", Some(b'"' | b'#')) => index = skip_raw(bytes, index),
                (b"b" | b"c", Some(b'"')) => index = skip_quoted(bytes, index + 1),
                (b"b", Some(b'\'')) => index = skip_char_or_lifetime(bytes, index),
                (b"unsafe", _) => count += 1,
                _ => {}
            }
        } else {
            index += 1;
        }
    }
    count
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic() || byte >= 0x80
}

fn is_ident_continue(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric() || byte >= 0x80
}

/// Past a block comment whose opening `/*` ends just before `index`. Block
/// comments nest.
fn skip_block_comment(bytes: &[u8], mut index: usize) -> usize {
    let mut depth = 1;
    while index < bytes.len() && depth > 0 {
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'*') {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') {
            depth -= 1;
            index += 2;
        } else {
            index += 1;
        }
    }
    index
}

/// Past a `"`-delimited literal whose opening quote ends just before `index`.
fn skip_quoted(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len() {
        match bytes[index] {
            b'\\' => index += 2,
            b'"' => return index + 1,
            _ => index += 1,
        }
    }
    bytes.len()
}

/// Past a raw string (`r"..."`, `r#"..."#`, ...) or a raw identifier
/// (`r#name`), `index` being just after the `r`, `br` or `cr`.
fn skip_raw(bytes: &[u8], mut index: usize) -> usize {
    let mut hashes = 0;
    while bytes.get(index) == Some(&b'#') {
        hashes += 1;
        index += 1;
    }
    if bytes.get(index) != Some(&b'"') {
        // A raw identifier: `r#unsafe` names something, it is not the keyword.
        while index < bytes.len() && is_ident_continue(bytes[index]) {
            index += 1;
        }
        return index;
    }
    index += 1;
    let closing_hashes = vec![b'#'; hashes];
    while index < bytes.len() {
        if bytes[index] == b'"' && bytes[index + 1..].starts_with(&closing_hashes) {
            return index + 1 + hashes;
        }
        index += 1;
    }
    bytes.len()
}

/// Past a character literal, or past the `'` of a lifetime or label, `index`
/// being at that `'`.
fn skip_char_or_lifetime(bytes: &[u8], index: usize) -> usize {
    let body = index + 1;
    if bytes.get(body) == Some(&b'\\') {
        // An escape: `'\n'`, `'\''`, `'\u{..}'`.
        let mut end = body + 2;
        while end < bytes.len() && bytes[end] != b'\'' {
            end += 1;
        }
        return (end + 1).min(bytes.len());
    }
    let Some(&first) = bytes.get(body) else {
        return bytes.len();
    };
    let width = utf8_width(first);
    if bytes.get(body + width) == Some(&b'\'') {
        return body + width + 1;
    }
    // A lifetime or a label: the name after it is lexed as an identifier.
    body
}

fn utf8_width(first: u8) -> usize {
    match first {
        0x00..=0x7f => 1,
        0xc0..=0xdf => 2,
        0xe0..=0xef => 3,
        _ => 4,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_lexer_counts_unsafe_tokens_only() {
        let source = r##"
            // unsafe in a line comment
            /* unsafe /* nested unsafe */ still a comment unsafe */
            let message = "judged this block unsafe";
            let raw = r#"unsafe "quoted" unsafe"#;
            let bytes = b"unsafe";
            let ch = 'u';
            let escaped = '\'';
            fn lifetime<'unsafe_lifetime>(x: &'unsafe_lifetime u8) {}
            let r#unsafe = 1;
            #[unsafe(export_name = "malloc_conf")]
            static X: u8 = 0;
            unsafe { do_it() }
            unsafe impl Send for T {}
            let not_unsafe_ident = unsafe_fn_name();
        "##;
        assert_eq!(count_unsafe_tokens(source), 3);
    }

    #[test]
    fn globs_stay_within_segments_unless_doubled() {
        assert!(glob_match(
            "crates/net/p2p/src/lib.rs",
            "crates/net/p2p/src/lib.rs"
        ));
        assert!(glob_match(
            "crates/*/p2p/src/*.rs",
            "crates/net/p2p/src/lib.rs"
        ));
        assert!(!glob_match(
            "crates/*/src/*.rs",
            "crates/net/p2p/src/lib.rs"
        ));
        assert!(glob_match("crates/**/*.rs", "crates/net/p2p/src/lib.rs"));
        assert!(glob_match("crates/**/lib.rs", "crates/lib.rs"));
        assert!(!glob_match(
            "crates/**/lib.rs",
            "crates/net/p2p/src/main.rs"
        ));
    }

    #[test]
    fn module_paths_follow_the_file_layout() {
        assert_eq!(module_path_of("src/lib.rs", "src").as_deref(), Some(""));
        assert_eq!(
            module_path_of("src/beacon/verdict.rs", "src").as_deref(),
            Some("beacon::verdict")
        );
        assert_eq!(
            module_path_of("src/beacon/mod.rs", "src").as_deref(),
            Some("beacon")
        );
        assert_eq!(
            module_path_of("tests/shutdown.rs", "tests").as_deref(),
            Some("")
        );
        assert_eq!(module_path_of("benches/x.rs", "src"), None);
    }

    #[test]
    fn test_attributes_see_ignore_and_cfg() {
        let source = "
            #[test]
            fn plain() {}

            /// Doc.
            #[tokio::test]
            #[ignore = \"slow\"]
            async fn ignored() {}

            #[cfg_attr(
                not(feature = \"x\"),
                ignore
            )]
            #[test]
            fn conditional() {}

            fn helper() {}
        ";
        let plain = test_attributes(source, "plain").expect("defined");
        assert!(plain.is_test && plain.disabling.is_empty());
        let ignored = test_attributes(source, "ignored").expect("defined");
        assert!(ignored.is_test && !ignored.disabling.is_empty());
        let conditional = test_attributes(source, "conditional").expect("defined");
        assert!(conditional.is_test && !conditional.disabling.is_empty());
        assert!(!test_attributes(source, "helper").expect("defined").is_test);
        assert!(test_attributes(source, "missing").is_none());
    }

    #[test]
    fn test_attributes_read_through_blank_lines_and_comments() {
        let source = "
            #[ignore]

            // Still this function's: Rust attaches it across the blank line.
            #[test]

            fn ignored_above_a_blank_line() {}

            #[test]
            /* a block comment */
            // and a line comment
            fn plain_under_comments() {}

            #[cfg_attr(
                not(feature = \"x\"),
                ignore
            )]

            #[tokio::test]
            async fn conditional_above_a_blank_line() {}

            #[ignore]
            fn helper() {}

            #[test]
            fn after_another_item() {}
        ";
        let ignored = test_attributes(source, "ignored_above_a_blank_line").expect("defined");
        assert!(ignored.is_test);
        assert_eq!(ignored.disabling, vec!["#[ignore]".to_owned()]);
        let plain = test_attributes(source, "plain_under_comments").expect("defined");
        assert!(plain.is_test && plain.disabling.is_empty());
        let conditional =
            test_attributes(source, "conditional_above_a_blank_line").expect("defined");
        assert!(conditional.is_test && !conditional.disabling.is_empty());
        let after = test_attributes(source, "after_another_item").expect("defined");
        assert!(
            after.is_test && after.disabling.is_empty(),
            "an attribute of the item above is not this function's"
        );
    }

    #[test]
    fn an_invariant_names_one_of_the_three_chains() {
        let entry = |chain_line: &str| {
            format!(
                "schema = 1\n[[invariant]]\nid = \"NET-001\"\nmilestone = \"S0\"\n{chain_line}status = \"planned\"\ntitle = \"t\"\nsummary = \"s\"\n"
            )
        };
        for (spelled, chain) in [
            ("beacon", Chain::Beacon),
            ("lean", Chain::Lean),
            ("shared", Chain::Shared),
        ] {
            let registry: Registry =
                toml::from_str(&entry(&format!("chain = \"{spelled}\"\n"))).expect("parses");
            assert_eq!(registry.invariants[0].chain, chain);
            assert_eq!(chain.as_str(), spelled);
        }
        assert!(
            toml::from_str::<Registry>(&entry("")).is_err(),
            "chain is required"
        );
        for wrong in ["both", "Beacon", ""] {
            assert!(
                toml::from_str::<Registry>(&entry(&format!("chain = \"{wrong}\"\n"))).is_err(),
                "chain = {wrong:?} parsed"
            );
        }
    }

    #[test]
    fn patch_headers_name_their_invariant_and_test() {
        let patch = "# Planted bug: the cap is gone\n# Invariant: NET-001\n# Expect: tests::a\ndiff --git a/x b/x\n";
        let header = PatchHeader::parse(patch).expect("parses");
        assert_eq!(header.invariant, "NET-001");
        assert_eq!(header.expect, "tests::a");
        assert!(PatchHeader::parse("# Invariant: NET-001\ndiff --git a/x b/x\n").is_err());
        assert!(PatchHeader::parse("# Planted bug: x\n# Invariant: A\n# Expect: b\n").is_err());
    }
}
