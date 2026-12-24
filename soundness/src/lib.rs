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
    /// `lib` for the unit tests of the crate's library, `bin:<name>` for those
    /// of its binary target `<name>`, `test:<name>` for `tests/<name>.rs`.
    pub target: String,
    /// Full test paths inside that binary, as `cargo test -- --exact` takes
    /// them (`module::tests::name`).
    pub names: Vec<String>,
}

impl TestGroup {
    /// The cargo arguments that select this group's test binary.
    pub fn cargo_target_args(&self) -> Result<Vec<String>, String> {
        match self.target.split_once(':') {
            None if self.target == "lib" => Ok(vec!["--lib".to_owned()]),
            Some(("bin", name)) if is_target_name(name) => {
                Ok(vec!["--bin".to_owned(), name.to_owned()])
            }
            Some(("test", name)) if is_target_name(name) => {
                Ok(vec!["--test".to_owned(), name.to_owned()])
            }
            _ => Err(format!(
                "test target `{}` is none of `lib`, `bin:<name>` and `test:<name>`",
                self.target
            )),
        }
    }
}

/// Whether `name` can name a binary or integration test target: ASCII letters,
/// digits, `_` and `-`, not starting with `-`. The name reaches cargo's command
/// line through the tab-separated plan and a shell, and cargo reads `*`, `?`
/// and `[` in a target name as a glob, which would select several binaries.
fn is_target_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-'))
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

/// Where the unit tests of one library or binary target are.
#[derive(Debug, PartialEq, Eq)]
pub struct CrateTarget {
    /// The target's crate root, relative to its package's directory.
    pub root: String,
    /// The files its modules are in, the root included, each with the module
    /// path it defines in the target. Relative to the package's directory too.
    pub sources: Vec<(String, String)>,
}

/// The library target of the package whose `Cargo.toml` is `manifest` and whose
/// tracked `.rs` files, relative to its directory, are `files`. `read` returns
/// the source of one of those files.
///
/// Finds the crate root the way cargo does: the `path` of the `[lib]` table, or
/// `src/lib.rs`, which a package without that table has for a library only if
/// the file is there and it does not set `autolib = false`. `Err` for a package
/// with no library, or whose library's root is not among `files`.
///
/// The library's other files are found as [`resolve_bin_target`] finds a
/// binary's, so a file of the package's binary is not the library's.
pub fn resolve_lib_target(
    manifest: &str,
    files: &[&str],
    read: impl Fn(&str) -> Result<String, String>,
) -> Result<CrateTarget, String> {
    let root = lib_root(manifest, files)?.ok_or("the package has no library target")?;
    follow_modules(&root, files, read)
}

/// The binary target `name` of the package whose `Cargo.toml` is `manifest` and
/// whose tracked `.rs` files, relative to its directory, are `files`. `read`
/// returns the source of one of those files.
///
/// Finds the crate root the way cargo does: the `path` of the `[[bin]]` entry
/// of that name, or, for one without a `path`, the file cargo infers for the
/// name; and, unless the package sets `autobins = false`, any inferred binary
/// whose name and file no `[[bin]]` entry takes. The inferred ones are
/// `src/main.rs`, named after the package, `src/bin/<name>.rs` and
/// `src/bin/<name>/main.rs`. `Err` for a name that is none of these, whose root
/// is not among `files`, or that is inferred from two files. Two files for
/// another name are not this binary's concern, even where cargo would refuse
/// the package for them: its own tests then do not build.
///
/// The binary's other files are the ones the compiler would reach from that
/// root: each `mod name;` is followed to its file, and so on from there. A file
/// that only sits beside the root is not the binary's. In a package with a
/// library too, `src/collector.rs` is a module of `src/lib.rs` alone unless
/// `src/main.rs` declares it as well, and its tests then run under `--lib` and
/// not under `--bin`.
///
/// A module named by a raw identifier is spelled in module paths as the test
/// harness prints it, with the `r#` only where the name is a keyword's, and in
/// file names without it: `mod r#async { mod r#wire; }` has `src/async/wire.rs`
/// for `r#async::wire`.
///
/// `Err` too for a declaration no tracked file answers, or two do, and for a
/// file declared twice. A `cfg` on a declaration is not read, so a module
/// compiled out on every platform still counts.
pub fn resolve_bin_target(
    manifest: &str,
    files: &[&str],
    name: &str,
    read: impl Fn(&str) -> Result<String, String>,
) -> Result<CrateTarget, String> {
    let roots = bin_roots(manifest, files)?;
    match roots.get(name).map(Vec::as_slice) {
        Some([root]) => follow_modules(root, files, read),
        Some(several) => Err(format!("{several:?} all define binary `{name}`")),
        None => Err(format!("the package has no binary target `{name}`")),
    }
}

/// The target whose crate root is `root`: that file, and every file its `mod`
/// declarations reach, as [`resolve_bin_target`] describes.
fn follow_modules(
    root: &str,
    files: &[&str],
    read: impl Fn(&str) -> Result<String, String>,
) -> Result<CrateTarget, String> {
    if !files.contains(&root) {
        return Err(format!("`{root}`, the target's root, is not tracked"));
    }
    let mut sources = vec![(root.to_owned(), String::new())];
    // Files still to read, each with its module path and the directory the
    // files of the modules it declares are in.
    let mut unread = vec![(root.to_owned(), String::new(), dir_of(root).to_owned())];
    while let Some((file, module, modules_dir)) = unread.pop() {
        let source = read(&file)?;
        for declared in mod_declarations(&source) {
            let stem = without_raw_prefix(declared.name);
            let mut child_module = module.clone();
            let mut dir = modules_dir.clone();
            // What a `path` is relative to: the declaring file's directory, or,
            // inside an inline module, that module's.
            let mut path_base = dir_of(&file).to_owned();
            for (inline, inline_path) in &declared.inside {
                child_module = join(&child_module, "::", harness_name(inline));
                // An inline module's `path` names its directory, which its own
                // name is then no part of.
                dir = match inline_path {
                    Some(path) => relative_dir(&path_base, path)?,
                    None => join(&dir, "/", without_raw_prefix(inline)),
                };
                path_base.clone_from(&dir);
            }
            child_module = join(&child_module, "::", harness_name(declared.name));

            let candidates = match declared.path {
                Some(path) => vec![relative_path(&path_base, path)?],
                None => {
                    let base = join(&dir, "/", stem);
                    vec![format!("{base}.rs"), format!("{base}/mod.rs")]
                }
            };
            let found: Vec<&String> = candidates
                .iter()
                .filter(|candidate| files.contains(&candidate.as_str()))
                .collect();
            let [child] = found[..] else {
                return Err(format!(
                    "`{file}` declares `mod {stem};`, and {} of {candidates:?} are tracked",
                    found.len()
                ));
            };
            if sources.iter().any(|(source, _)| source == child) {
                return Err(format!("`{child}` is declared as a module twice"));
            }
            // A file named by a `path` attribute is taken for a `mod.rs`: its
            // own modules are beside it.
            let child_dir = match declared.path {
                Some(_) => dir_of(child).to_owned(),
                None => join(&dir, "/", stem),
            };
            sources.push((child.clone(), child_module.clone()));
            unread.push((child.clone(), child_module, child_dir));
        }
    }
    Ok(CrateTarget {
        root: root.to_owned(),
        sources,
    })
}

/// What the files of the module `name` are called: a raw identifier's `r#` is no
/// part of it.
fn without_raw_prefix(name: &str) -> &str {
    name.strip_prefix("r#").unwrap_or(name)
}

/// Rust 2024's strict and reserved keywords: the names that need an `r#` to be
/// identifiers at all.
const KEYWORDS: &[&str] = &[
    "as", "async", "await", "break", "const", "continue", "crate", "dyn", "else", "enum", "extern",
    "false", "fn", "for", "gen", "if", "impl", "in", "let", "loop", "match", "mod", "move", "mut",
    "pub", "ref", "return", "self", "Self", "static", "struct", "super", "trait", "true", "type",
    "unsafe", "use", "where", "while", "abstract", "become", "box", "do", "final", "macro",
    "override", "priv", "try", "typeof", "unsized", "virtual", "yield",
];

/// How `rustc --test` spells the module or function `name` in a test's path: a
/// raw identifier's `r#` stays where the name is a keyword, and goes where it
/// stands for nothing.
fn harness_name(name: &str) -> &str {
    let bare = without_raw_prefix(name);
    if KEYWORDS.contains(&bare) { name } else { bare }
}

/// The directory `path` is in, `""` for one at the top.
fn dir_of(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(dir, _)| dir)
}

/// `base` and `name` with `separator` between them, or `name` alone after an
/// empty `base`.
fn join(base: &str, separator: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_owned()
    } else {
        format!("{base}{separator}{name}")
    }
}

/// The file `path` names from the directory `dir`, spelled as [`relative_dir`]
/// spells a directory. `Err` where that is, and for a path that names no file.
fn relative_path(dir: &str, path: &str) -> Result<String, String> {
    if matches!(path.rsplit('/').next(), None | Some("" | "." | "..")) {
        return Err(format!("`{path}` names no file"));
    }
    relative_dir(dir, path)
}

/// The directory `path` names from the directory `dir`, spelled as git spells
/// it: one `/` between segments, and no `.` or `..`. `Err` for a path that is
/// absolute, has a backslash, or leaves the package.
fn relative_dir(dir: &str, path: &str) -> Result<String, String> {
    if path.starts_with('/') || path.contains('\\') {
        return Err(format!("`{path}` is not a relative path"));
    }
    let mut segments: Vec<&str> = dir.split('/').filter(|part| !part.is_empty()).collect();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments
                    .pop()
                    .ok_or_else(|| format!("`{path}` leaves the package"))?;
            }
            _ => segments.push(segment),
        }
    }
    Ok(segments.join("/"))
}

/// A module a source file declares to be in a file of its own (`mod name;`).
#[derive(Debug, PartialEq, Eq)]
struct ModDeclaration<'a> {
    /// The inline modules (`mod outer { ... }`) it is declared inside,
    /// outermost first, each with the value of its own `#[path = "..."]`.
    inside: Vec<(&'a str, Option<&'a str>)>,
    name: &'a str,
    /// The value of its `#[path = "..."]`.
    path: Option<&'a str>,
}

/// Every `mod name;` in `source`, read from its code alone: one in a comment or
/// a string declares nothing. An inline module is no declaration itself, but
/// its body can hold some.
///
/// Nor does one in a macro invocation or a `macro_rules!` definition, whose
/// tokens are the macro's to read: `stringify!(mod name;)` is a string. A macro
/// that does emit the declarations it is given has them missed, so a test in
/// such a module is refused rather than taken on trust.
///
/// Nor does one in an attribute, `#[...]` or `#![...]`, whose tokens are the
/// attribute's: nothing but a module's own `#[path = "..."]` is read from one.
///
/// Nor does one in the body of a function, or in any other braces than a
/// module's: the test harness runs no test it would lead to.
fn mod_declarations(source: &str) -> Vec<ModDeclaration<'_>> {
    let mut declarations = Vec::new();
    // The inline modules open at this point, each with its `path` and its
    // body's brace depth.
    let mut inline: Vec<(&str, Option<&str>, usize)> = Vec::new();
    let mut depth = 0;
    let mut path = None;
    let tokens = tokens(source);
    let mut rest = tokens.as_slice();
    loop {
        use Token::{Ident, Punct, Str};
        if let Some(after) = after_macro(rest) {
            rest = after;
            continue;
        }
        let module_depth = inline.last().map_or(0, |(_, _, body)| *body);
        let in_module = depth == module_depth;
        rest = match rest {
            [] => return declarations,
            // A `path` elsewhere is no later module's either.
            [
                Punct(b'#'),
                Punct(b'['),
                Ident(attribute),
                Punct(b'='),
                Str(value),
                Punct(b']'),
                rest @ ..,
            ] if in_module && without_raw_prefix(attribute) == "path" => {
                path = Some(*value);
                rest
            }
            [Punct(b'#'), Punct(b'['), attribute @ ..]
            | [Punct(b'#'), Punct(b'!'), Punct(b'['), attribute @ ..] => {
                after_token_tree(attribute)
            }
            [Ident("mod"), Ident(name), Punct(b';'), rest @ ..] if in_module => {
                declarations.push(ModDeclaration {
                    inside: inline
                        .iter()
                        .map(|(name, path, _)| (*name, *path))
                        .collect(),
                    name,
                    path: path.take(),
                });
                rest
            }
            [Ident("mod"), Ident(name), Punct(b'{'), rest @ ..] if in_module => {
                depth += 1;
                inline.push((name, path.take(), depth));
                rest
            }
            [Punct(b'{'), rest @ ..] => {
                depth += 1;
                rest
            }
            [Punct(b'}'), rest @ ..] => {
                inline.retain(|(_, _, body)| *body < depth);
                depth = depth.saturating_sub(1);
                rest
            }
            [_, rest @ ..] => rest,
        };
    }
}

/// The tokens after the macro invocation or `macro_rules!` definition `tokens`
/// starts with, `None` when it starts with neither. What is inside is the macro's
/// to read, so it declares no module and defines no function here.
fn after_macro<'t, 'a>(tokens: &'t [Token<'a>]) -> Option<&'t [Token<'a>]> {
    use Token::{Ident, Punct};
    match tokens {
        [
            Ident("macro_rules"),
            Punct(b'!'),
            Ident(_),
            Punct(b'(' | b'[' | b'{'),
            body @ ..,
        ]
        | [Ident(_), Punct(b'!'), Punct(b'(' | b'[' | b'{'), body @ ..] => {
            Some(after_token_tree(body))
        }
        _ => None,
    }
}

/// The tokens after the delimited group whose opening delimiter comes just
/// before `body`, or none when the source ends inside it. Rust source pairs its
/// delimiters, so counting them without telling the kinds apart is enough.
fn after_token_tree<'t, 'a>(body: &'t [Token<'a>]) -> &'t [Token<'a>] {
    let mut depth = 1;
    for (index, token) in body.iter().enumerate() {
        match token {
            Token::Punct(b'(' | b'[' | b'{') => depth += 1,
            Token::Punct(b')' | b']' | b'}') => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            return &body[index + 1..];
        }
    }
    &[]
}

/// The tokens after the `{` that opens the body of the function whose name comes
/// just before `signature`, or none for a function without a body. A brace in
/// the signature itself opens no body: a const argument's (`-> Held<{ 1 }>`), an
/// array length's or a type macro's.
fn function_body<'t, 'a>(signature: &'t [Token<'a>]) -> &'t [Token<'a>] {
    use Token::Punct;
    let mut rest = signature;
    // How many `<` are open.
    let mut angles = 0usize;
    loop {
        if let Some(after) = after_macro(rest) {
            rest = after;
            continue;
        }
        rest = match rest {
            [] | [Punct(b';'), ..] => return &[],
            [Punct(b'{'), body @ ..] if angles == 0 => return body,
            [Punct(b'(' | b'[' | b'{'), group @ ..] => after_token_tree(group),
            // The `>` of an arrow closes nothing.
            [Punct(b'-'), Punct(b'>'), rest @ ..] => rest,
            [Punct(b'<'), rest @ ..] => {
                angles += 1;
                rest
            }
            [Punct(b'>'), rest @ ..] => {
                angles = angles.saturating_sub(1);
                rest
            }
            [_, rest @ ..] => rest,
        };
    }
}

/// The name, without an `r#`, of the attribute whose `[` comes just before
/// `attribute`, if it is one that can keep a test from running. The name has to
/// be the attribute's whole path: `#[ignore::instrument]` is another crate's.
fn disabling_attribute<'a>(attribute: &[Token<'a>]) -> Option<&'a str> {
    use Token::{Ident, Punct};
    let [Ident(name), Punct(b']' | b'(' | b'='), ..] = attribute else {
        return None;
    };
    Some(without_raw_prefix(name)).filter(|name| matches!(*name, "ignore" | "cfg" | "cfg_attr"))
}

fn parse_manifest(manifest: &str) -> Result<toml::Table, String> {
    toml::from_str(manifest).map_err(|err| format!("cannot parse the manifest: {err}"))
}

/// The `path` a manifest gives `target`, spelled as the tracked files are, which
/// it is compared with.
fn declared_root(target: &str, path: &str) -> Result<String, String> {
    if path.split('/').any(|segment| segment == "..") {
        return Err(format!("{target} has `..` in its path `{path}`"));
    }
    relative_path("", path).map_err(|err| format!("{target}: {err}"))
}

/// The crate root of a package's library target, `None` when it has none.
fn lib_root(manifest: &str, files: &[&str]) -> Result<Option<String>, String> {
    const INFERRED: &str = "src/lib.rs";
    let manifest = parse_manifest(manifest)?;
    let declared = manifest.get("lib");
    if let Some(path) = declared
        .and_then(|lib| lib.get("path"))
        .and_then(toml::Value::as_str)
    {
        return declared_root("[lib]", path).map(Some);
    }
    let autolib = manifest
        .get("package")
        .and_then(|package| package.get("autolib"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);
    let exists = declared.is_some() || (autolib && files.contains(&INFERRED));
    Ok(exists.then(|| INFERRED.to_owned()))
}

/// Every binary target of a package, by name, with its crate root. One that
/// cargo would infer from more than one file has them all: which of them is
/// meant is a question only for whoever wants that binary.
fn bin_roots(manifest: &str, files: &[&str]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let manifest = parse_manifest(manifest)?;
    let package = manifest.get("package");
    let package_name = package
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
        .ok_or("the manifest names no package")?;
    let autobins = package
        .and_then(|package| package.get("autobins"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(true);

    let mut inferred: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for file in files {
        let bin = match *file {
            "src/main.rs" => Some(package_name),
            other => other.strip_prefix("src/bin/").and_then(|rest| {
                let stem = rest
                    .strip_suffix("/main.rs")
                    .or_else(|| rest.strip_suffix(".rs"))?;
                (!stem.contains('/')).then_some(stem)
            }),
        };
        let Some(bin) = bin else { continue };
        let candidates = inferred.entry(bin.to_owned()).or_default();
        candidates.push(file.to_string());
    }

    let mut roots: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let declared = manifest.get("bin").and_then(toml::Value::as_array);
    for entry in declared.into_iter().flatten() {
        let name = entry
            .get("name")
            .and_then(toml::Value::as_str)
            .ok_or("a [[bin]] entry has no name")?;
        let root = match entry.get("path").and_then(toml::Value::as_str) {
            Some(path) => vec![declared_root(&format!("[[bin]] `{name}`"), path)?],
            None => inferred
                .get(name)
                .cloned()
                .ok_or_else(|| format!("no source file for [[bin]] `{name}`"))?,
        };
        if roots.insert(name.to_owned(), root).is_some() {
            return Err(format!("[[bin]] `{name}` is declared twice"));
        }
    }
    if autobins {
        for (name, mut candidates) in inferred {
            candidates.retain(|file| !roots.values().flatten().any(|taken| taken == file));
            if !candidates.is_empty() {
                roots.entry(name).or_insert(candidates);
            }
        }
    }
    Ok(roots)
}

/// What the attributes on a `fn` say about it as a test.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct TestAttributes {
    /// `#[test]` or `#[tokio::test(...)]`.
    pub is_test: bool,
    /// `#[ignore]`, `#[cfg]` or `#[cfg_attr]`, without their arguments, or the
    /// same as an inner attribute (`#![ignore]`) of the function: anything that
    /// can keep the test from running in a plain `cargo test`.
    pub disabling: Vec<String>,
}

/// Find `fn function` in the inline module `inline_path` of `source` and read the
/// attributes on it. `inline_path` is the module's path within the file, such as
/// `tests::wire` for `mod tests { mod wire { ... } }`, and empty for the file's
/// own top level. Both are spelled as the test harness prints them (see
/// [`harness_name`]). `None` when that module defines no such function: one of
/// that name in another module of the file, beside, around or inside it, or in
/// the body of a function, or of a module in one, is not it. Only the first
/// definition counts, since a module defines a name twice only under `cfg`s.
///
/// Read from the code alone, as [`mod_declarations`] reads modules. What is among
/// a macro's tokens is not defined there: `stringify!(#[test] fn a() {})` is a
/// string. Nor is what is among an attribute's, and an inner one (`#![...]`) says
/// nothing about the function after it. The inner ones a function's own body
/// starts with are on that function, as the ones above it are. Blank lines and
/// comments between the attributes, or between the last one and the `fn`,
/// separate nothing: Rust attaches every attribute above them to the function all
/// the same, an `#[ignore]` included. An attribute's name means the same with an
/// `r#` as without.
pub fn test_attributes_in_module(
    source: &str,
    inline_path: &str,
    function: &str,
) -> Option<TestAttributes> {
    use Token::{Ident, Punct};
    let tokens = tokens(source);
    let mut rest = tokens.as_slice();
    // The file, then the inline modules open at this point: the path of each and
    // its body's brace depth.
    let mut open = vec![(String::new(), 0)];
    let mut depth = 0usize;
    // The attributes on whatever comes next.
    let mut attributes = TestAttributes::default();
    loop {
        let (module, module_depth) = open.last().map_or(("", 0), |(path, body)| (path, *body));
        let in_module = depth == module_depth;
        rest = match rest {
            [] => return None,
            [Ident("fn"), Ident(name), signature @ ..]
                if in_module && module == inline_path && harness_name(name) == function =>
            {
                let mut body = function_body(signature);
                while let [Punct(b'#'), Punct(b'!'), Punct(b'['), attribute @ ..] = body {
                    if let Some(kind) = disabling_attribute(attribute) {
                        attributes.disabling.push(format!("#![{kind}]"));
                    }
                    body = after_token_tree(attribute);
                }
                return Some(attributes);
            }
            [Punct(b'#'), Punct(b'['), attribute @ ..] => {
                match attribute {
                    [Ident(name), Punct(b']'), ..] if without_raw_prefix(name) == "test" => {
                        attributes.is_test = true;
                    }
                    [
                        Ident(krate),
                        Punct(b':'),
                        Punct(b':'),
                        Ident(name),
                        Punct(b'(' | b']'),
                        ..,
                    ] if without_raw_prefix(krate) == "tokio"
                        && without_raw_prefix(name) == "test" =>
                    {
                        attributes.is_test = true;
                    }
                    _ => {}
                }
                if let Some(kind) = disabling_attribute(attribute) {
                    attributes.disabling.push(format!("#[{kind}]"));
                }
                after_token_tree(attribute)
            }
            [Punct(b'#'), Punct(b'!'), Punct(b'['), inner @ ..] => after_token_tree(inner),
            // What may stand between a function's attributes and its `fn`.
            [Ident("pub"), Punct(b'('), visibility @ ..] => after_token_tree(visibility),
            [Ident("pub" | "async" | "unsafe"), rest @ ..] => rest,
            [_, next @ ..] => {
                attributes = TestAttributes::default();
                if let Some(after) = after_macro(rest) {
                    rest = after;
                    continue;
                }
                match rest {
                    [Ident("mod"), Ident(name), Punct(b'{'), body @ ..] if in_module => {
                        depth += 1;
                        open.push((join(module, "::", harness_name(name)), depth));
                        body
                    }
                    [Punct(b'{'), ..] => {
                        depth += 1;
                        next
                    }
                    [Punct(b'}'), ..] => {
                        open.retain(|(_, body)| *body < depth);
                        depth = depth.saturating_sub(1);
                        next
                    }
                    _ => next,
                }
            }
        };
    }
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
    tokens(source)
        .iter()
        .filter(|token| **token == Token::Ident("unsafe"))
        .count()
}

/// What [`tokens`] tells apart in Rust source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    /// An identifier or a keyword. A raw identifier keeps its `r#`, so it is
    /// never taken for the keyword it spells.
    Ident(&'a str),
    /// What is between a string literal's quotes, escapes left as written.
    Str(&'a str),
    /// Any other byte of the code.
    Punct(u8),
}

/// The tokens of `source`, as far as this crate reads them: whitespace,
/// comments and character literals are skipped.
fn tokens(source: &str) -> Vec<Token<'_>> {
    let bytes = source.as_bytes();
    // Empty for a literal the source ends inside of.
    let text = |start: usize, end: usize| source.get(start..end).unwrap_or_default();
    let mut tokens = Vec::new();
    let mut index = 0;
    while index < bytes.len() {
        let byte = bytes[index];
        if let Some(width) = whitespace_width(&bytes[index..]) {
            index += width;
        } else if byte == b'/' && bytes.get(index + 1) == Some(&b'/') {
            while index < bytes.len() && bytes[index] != b'\n' {
                index += 1;
            }
        } else if byte == b'/' && bytes.get(index + 1) == Some(&b'*') {
            index = skip_block_comment(bytes, index + 2);
        } else if byte == b'"' {
            let start = index + 1;
            index = skip_quoted(bytes, start);
            tokens.push(Token::Str(text(start, index - 1)));
        } else if byte == b'\'' {
            index = skip_char_or_lifetime(bytes, index);
        } else if is_ident_start(byte) {
            let start = index;
            index = skip_ident(bytes, index);
            let next = bytes.get(index).copied();
            match (&bytes[start..index], next) {
                (b"r" | b"br" | b"cr", Some(b'"' | b'#')) => {
                    let hashes = bytes[index..].iter().take_while(|b| **b == b'#').count();
                    let quote = index + hashes;
                    index = skip_raw(bytes, index);
                    tokens.push(if bytes.get(quote) == Some(&b'"') {
                        Token::Str(text(quote + 1, index.saturating_sub(hashes + 1)))
                    } else {
                        Token::Ident(text(start, index))
                    });
                }
                (b"b" | b"c", Some(b'"')) => {
                    let start = index + 1;
                    index = skip_quoted(bytes, start);
                    tokens.push(Token::Str(text(start, index - 1)));
                }
                (b"b", Some(b'\'')) => index = skip_char_or_lifetime(bytes, index),
                _ => tokens.push(Token::Ident(text(start, index))),
            }
        } else {
            tokens.push(Token::Punct(byte));
            index += 1;
        }
    }
    tokens
}

/// The width of the whitespace character `bytes` starts with, `None` when it
/// starts with none. Rust's whitespace is Unicode's `Pattern_White_Space`, whose
/// characters outside ASCII are part of no identifier.
fn whitespace_width(bytes: &[u8]) -> Option<usize> {
    match bytes {
        // U+0009 to U+000D, and the space.
        [0x09..=0x0d | b' ', ..] => Some(1),
        // U+0085.
        [0xc2, 0x85, ..] => Some(2),
        // U+200E, U+200F, U+2028 and U+2029.
        [0xe2, 0x80, 0x8e | 0x8f | 0xa8 | 0xa9, ..] => Some(3),
        _ => None,
    }
}

fn is_ident_start(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphabetic() || byte >= 0x80
}

fn is_ident_continue(byte: u8) -> bool {
    byte == b'_' || byte.is_ascii_alphanumeric() || byte >= 0x80
}

/// Past what is left at `index` of an identifier.
fn skip_ident(bytes: &[u8], mut index: usize) -> usize {
    while index < bytes.len()
        && is_ident_continue(bytes[index])
        && whitespace_width(&bytes[index..]).is_none()
    {
        index += 1;
    }
    index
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
        return skip_ident(bytes, index);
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
        assert_eq!(module_path_of("src/main.rs", "src").as_deref(), Some(""));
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

            #[r#test]
            fn raw_test() {}
            #[r#tokio::r#test]
            async fn raw_tokio_test() {}
            #[test]
            #[r#ignore]
            fn raw_ignore() {}
            #[test]
            #[r#cfg(any())]
            fn raw_cfg() {}
            #[test]
            #[r#cfg_attr(all(), ignore)]
            fn raw_cfg_attr() {}

            #[test]
            fn inner_ignore() { #![ignore] }
            #[test]
            fn inner_cfg() { #![cfg(any())] }
            #[test]
            fn inner_cfg_attr() { #![cfg_attr(all(), ignore)] }
            #[test]
            fn inner_raw() { #![r#cfg_attr(all(), ignore)] }
            #[test]
            fn inner_after_another() {
                #![allow(unused, reason = \"}\")]
                // A comment ends no run of attributes.
                #![ignore]
            }
            #[test]
            fn inner_after_braces() -> Held<fn() -> u8, { 1 }>
            where
                unit! {}: Sized,
                [u8; { 3 }]: Sized,
            {
                #![ignore]
            }
            #[test]
            fn inner_elsewhere() {
                #![allow(unused)]
                fn nested() { #![ignore] }
            }
            #[test]
            fn before_a_disabled_one() {}
            #[test]
            fn disabled_one() { #![ignore] }

            #[test]
            fn inner_after_next_line() {\u{85}#![ignore] }
            #[test]
            #[r#ignore::instrument]
            fn raw_ignore_path() {}
            #[test]
            #[ignore::foo(1)]
            fn ignore_path() {}
            #[test]
            #[cfg::bar]
            fn cfg_path() {}
            #[test]
            fn inner_path() { #![cfg_attr::baz] }
            #[test::something]
            fn test_path() {}
            #[tokio::test::something]
            fn tokio_test_path() {}
        ";
        let plain = test_attributes_in_module(source, "", "plain").expect("defined");
        assert!(plain.is_test && plain.disabling.is_empty());
        let ignored = test_attributes_in_module(source, "", "ignored").expect("defined");
        assert!(ignored.is_test && !ignored.disabling.is_empty());
        let conditional = test_attributes_in_module(source, "", "conditional").expect("defined");
        assert!(conditional.is_test && !conditional.disabling.is_empty());
        assert!(
            !test_attributes_in_module(source, "", "helper")
                .expect("defined")
                .is_test
        );
        assert!(test_attributes_in_module(source, "", "missing").is_none());

        for (function, disabling) in [
            ("raw_test", None),
            ("raw_tokio_test", None),
            ("raw_ignore", Some("#[ignore]")),
            ("raw_cfg", Some("#[cfg]")),
            ("raw_cfg_attr", Some("#[cfg_attr]")),
            ("inner_ignore", Some("#![ignore]")),
            ("inner_cfg", Some("#![cfg]")),
            ("inner_cfg_attr", Some("#![cfg_attr]")),
            ("inner_raw", Some("#![cfg_attr]")),
            ("inner_after_another", Some("#![ignore]")),
            ("inner_after_braces", Some("#![ignore]")),
            // What a nested function or the next one starts with is not its own.
            ("inner_elsewhere", None),
            ("before_a_disabled_one", None),
            ("inner_after_next_line", Some("#![ignore]")),
            // A path that only starts with such a name is another attribute.
            ("raw_ignore_path", None),
            ("ignore_path", None),
            ("cfg_path", None),
            ("inner_path", None),
        ] {
            let found = test_attributes_in_module(source, "", function).expect("defined");
            assert!(found.is_test, "{function}");
            assert_eq!(found.disabling, Vec::from_iter(disabling), "{function}");
        }
        for function in ["test_path", "tokio_test_path"] {
            let found = test_attributes_in_module(source, "", function).expect("defined");
            assert!(!found.is_test, "{function}");
        }

        // Every character Rust takes for whitespace separates tokens, also right
        // after an identifier.
        for space in [
            '\u{9}', '\u{a}', '\u{b}', '\u{c}', '\u{d}', '\u{20}', '\u{85}', '\u{200e}',
            '\u{200f}', '\u{2028}', '\u{2029}',
        ] {
            let source = "#[test_] fn_probe_() {_#!_[r#ignore_] }".replace('_', &space.to_string());
            let found = test_attributes_in_module(&source, "", "probe").expect("defined");
            assert!(found.is_test, "{space:?}");
            assert_eq!(found.disabling, ["#![ignore]"], "{space:?}");
        }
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
        let ignored =
            test_attributes_in_module(source, "", "ignored_above_a_blank_line").expect("defined");
        assert!(ignored.is_test);
        assert_eq!(ignored.disabling, vec!["#[ignore]".to_owned()]);
        let plain = test_attributes_in_module(source, "", "plain_under_comments").expect("defined");
        assert!(plain.is_test && plain.disabling.is_empty());
        let conditional = test_attributes_in_module(source, "", "conditional_above_a_blank_line")
            .expect("defined");
        assert!(conditional.is_test && !conditional.disabling.is_empty());
        let after = test_attributes_in_module(source, "", "after_another_item").expect("defined");
        assert!(
            after.is_test && after.disabling.is_empty(),
            "an attribute of the item above is not this function's"
        );
    }

    fn target_args(target: &str) -> Result<Vec<String>, String> {
        TestGroup {
            krate: "a-crate".to_owned(),
            target: target.to_owned(),
            names: vec!["tests::a".to_owned()],
        }
        .cargo_target_args()
    }

    #[test]
    fn a_test_target_selects_its_own_binary() {
        for (target, args) in [
            ("lib", vec!["--lib"]),
            ("bin:ethlambda", vec!["--bin", "ethlambda"]),
            ("bin:a_tool-2", vec!["--bin", "a_tool-2"]),
            ("test:shutdown", vec!["--test", "shutdown"]),
        ] {
            let selected = target_args(target).expect("a target the registry may name");
            assert_eq!(selected, args, "{target}");
        }
    }

    #[test]
    fn a_malformed_test_target_is_refused() {
        for target in [
            "",
            "lib:",
            "lib:ethlambda",
            "bin",
            "bin:",
            "bin: ",
            "bin:two words",
            "bin:ethlambda ",
            "bin:tab\tbed",
            "bin:src/main",
            "bin:src\\main",
            "bin:..",
            "bin:main.rs",
            "bin:-p",
            "bin:bin:ethlambda",
            "bins:ethlambda",
            "Bin:ethlambda",
            "test",
            "test:",
            "test: ",
            "test:a b",
            "test:shutdown ",
            "test:tab\tbed",
            "test:../x",
            "test:src/main",
            "test:shutdown.rs",
            "test:--lib",
            "test:-p",
            "test:foo*",
            "test:foo?",
            "test:[ab]",
            "test:$HOME",
            "test:test:shutdown",
        ] {
            assert!(target_args(target).is_err(), "`{target}` passes");
        }
    }

    const PACKAGE: &str = "[package]\nname = \"tool\"\n";

    /// The source of `path` in a package held in memory, `files` being each
    /// file's path and source.
    fn read_from(files: &[(&str, &str)], path: &str) -> Result<String, String> {
        files
            .iter()
            .find(|(file, _)| *file == path)
            .map(|(_, source)| source.to_string())
            .ok_or_else(|| format!("no file {path}"))
    }

    /// [`resolve_bin_target`] over a package held in memory.
    fn resolve(manifest: &str, files: &[(&str, &str)], name: &str) -> Result<CrateTarget, String> {
        let paths: Vec<&str> = files.iter().map(|(path, _)| *path).collect();
        resolve_bin_target(manifest, &paths, name, |path| read_from(files, path))
    }

    /// The binary's root and its sources, as [`sorted`] lists them.
    fn resolved(
        manifest: &str,
        files: &[(&str, &str)],
        name: &str,
    ) -> Result<(String, Vec<String>), String> {
        resolve(manifest, files, name).and_then(sorted)
    }

    /// [`resolve_lib_target`] over a package held in memory, as [`sorted`]
    /// lists it.
    fn resolved_lib(
        manifest: &str,
        files: &[(&str, &str)],
    ) -> Result<(String, Vec<String>), String> {
        let paths: Vec<&str> = files.iter().map(|(path, _)| *path).collect();
        resolve_lib_target(manifest, &paths, |path| read_from(files, path)).and_then(sorted)
    }

    /// The target's root and its sources as `file => module path`, sorted.
    fn sorted(target: CrateTarget) -> Result<(String, Vec<String>), String> {
        let mut sources: Vec<String> = target
            .sources
            .iter()
            .map(|(file, module)| format!("{file} => {module}"))
            .collect();
        sources.sort();
        Ok((target.root, sources))
    }

    fn expected(root: &str, sources: &[&str]) -> Result<(String, Vec<String>), String> {
        let sources = sources.iter().map(|source| source.to_string()).collect();
        Ok((root.to_owned(), sources))
    }

    #[test]
    fn a_binary_target_the_package_does_not_have_is_refused() {
        let files = [
            ("src/main.rs", "mod cli;"),
            ("src/cli.rs", ""),
            ("src/bin/other.rs", ""),
        ];
        assert!(resolve(PACKAGE, &files, "tool").is_ok());
        for name in ["nonexistent", "main", "cli", "bin", "Tool", ""] {
            assert!(resolve(PACKAGE, &files, name).is_err(), "`{name}` resolves");
        }
        // A library only, and roots that are declared but not there.
        assert!(resolve(PACKAGE, &[("src/lib.rs", "")], "tool").is_err());
        let gone = format!("{PACKAGE}[[bin]]\nname = \"gone\"\npath = \"src/gone.rs\"\n");
        assert!(resolve(&gone, &files, "gone").is_err());
        let unplaced = format!("{PACKAGE}[[bin]]\nname = \"gone\"\n");
        assert!(resolve(&unplaced, &files, "gone").is_err());
        // Two files for one name, and manifests that say too little.
        let twice = [("src/bin/x.rs", ""), ("src/bin/x/main.rs", "")];
        assert!(resolve(PACKAGE, &twice, "x").is_err());
        assert!(resolve("[workspace]\n", &files, "tool").is_err());
        assert!(resolve("not toml", &files, "tool").is_err());
    }

    /// Each binary's tests are looked for in its own files and nobody else's,
    /// so a test of one cannot stand in for a missing test of another.
    #[test]
    fn a_discovered_binary_target_has_only_its_own_sources() {
        let files = [
            ("src/lib.rs", ""),
            ("src/main.rs", "mod cli;\nmod net;"),
            ("src/cli.rs", ""),
            ("src/net/mod.rs", "mod dial;"),
            ("src/net/dial.rs", ""),
            ("src/bin/one.rs", ""),
            ("src/bin/two/main.rs", "mod args;"),
            ("src/bin/two/args.rs", ""),
            ("tests/smoke.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/cli.rs => cli",
                    "src/main.rs => ",
                    "src/net/dial.rs => net::dial",
                    "src/net/mod.rs => net",
                ]
            )
        );
        assert_eq!(
            resolved(PACKAGE, &files, "one"),
            expected("src/bin/one.rs", &["src/bin/one.rs => "])
        );
        assert_eq!(
            resolved(PACKAGE, &files, "two"),
            expected(
                "src/bin/two/main.rs",
                &["src/bin/two/args.rs => args", "src/bin/two/main.rs => "]
            )
        );
    }

    /// A library's modules sit beside the binary's root, where a test in one
    /// runs under `--lib` and never under `--bin`. Using them through the
    /// library does not make them the binary's; declaring them does.
    #[test]
    fn a_librarys_modules_are_not_the_binarys_beside_it() {
        let package = |main| {
            [
                ("src/lib.rs", "pub mod collector;"),
                ("src/main.rs", main),
                ("src/collector.rs", "#[cfg(test)]\nmod tests {}"),
            ]
        };
        assert_eq!(
            resolved(PACKAGE, &package("use tool::collector;"), "tool"),
            expected("src/main.rs", &["src/main.rs => "])
        );
        assert_eq!(
            resolved(PACKAGE, &package("mod collector;"), "tool"),
            expected(
                "src/main.rs",
                &["src/collector.rs => collector", "src/main.rs => "]
            )
        );
    }

    /// Where a declared module's file is depends on the file that declares it:
    /// beside a crate root or a `mod.rs`, in a directory of its own name under
    /// any other, and in one more for each inline module around it.
    #[test]
    fn a_binarys_modules_are_followed_from_its_root() {
        let files = [
            (
                "src/main.rs",
                "mod a;\nmod c;\nmod e { pub mod f; }\n#[path = \"odd/name.rs\"]\nmod g;\n\
                 #[r#path = \"chosen.rs\"]\nmod raw;",
            ),
            ("src/chosen.rs", ""),
            ("src/raw.rs", "not declared here"),
            ("src/a.rs", "pub(crate) mod b;"),
            ("src/a/b.rs", ""),
            ("src/b.rs", "not declared here"),
            ("src/c/mod.rs", "mod d;"),
            ("src/c/d.rs", "#[path = \"../shared.rs\"]\nmod shared;"),
            ("src/shared.rs", ""),
            ("src/e/f.rs", ""),
            ("src/odd/name.rs", "mod h;"),
            ("src/odd/h.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/a.rs => a",
                    "src/a/b.rs => a::b",
                    "src/c/d.rs => c::d",
                    "src/c/mod.rs => c",
                    "src/chosen.rs => raw",
                    "src/e/f.rs => e::f",
                    "src/main.rs => ",
                    "src/odd/h.rs => g::h",
                    "src/odd/name.rs => g",
                    "src/shared.rs => c::d::shared",
                ]
            )
        );

        // No file for a declaration, two of them, one file declared twice
        // (which a loop of `path`s comes to), and a path out of the package.
        for files in [
            &[("src/main.rs", "mod a;")][..],
            &[
                ("src/main.rs", "mod a;"),
                ("src/a.rs", ""),
                ("src/a/mod.rs", ""),
            ],
            &[("src/main.rs", "#[path = \"main.rs\"]\nmod again;")],
            &[("src/main.rs", "#[path = \"../../a.rs\"]\nmod a;")],
        ] {
            assert!(resolve(PACKAGE, files, "tool").is_err(), "{files:?}");
        }
    }

    #[test]
    fn module_declarations_are_read_from_code_only() {
        let source = r##"
            #![cfg_attr(any(), fixture(mod ghost; #[test] fn phantom() {}))]
            // mod line_comment;
            /* mod block; /* mod nested; */ mod comment; */
            const TEXT: &str = "mod string;";
            const RAW: &str = r#"mod "raw"; mod string;"#;
            const BRACE: char = '{';
            mod inline { fn body() { let _ = "}"; } }
            fn helper() { mod ghost; #[path = "ghost.rs"] mod placed_ghost; }
            fn around() { mod nested { mod ghost; } { mod ghost; } }
            mod holder { fn helper() { mod ghost; mod nested { mod ghost; } } mod held; }
            pub(crate) mod plain;
            #[cfg(test)]
            #[path = "elsewhere.rs"]
            #[cfg_attr(any(), fixture(mod ghost; #[test] fn phantom() {}))]
            mod placed;
            #[cfg_attr(any(), fixture(#[path = "ghost.rs"] mod ghost { mod ghost; }))]
            mod unplaced;
            mod outer {
                #![cfg_attr(any(), fixture(#[path = "ghost.rs"] mod ghost { mod ghost; }))]
                mod inner { mod deep; }
                mod shallow;
            }
            mod r#async;
        "##;
        let declared = |inside: &[&'static str], name, path| ModDeclaration {
            inside: inside.iter().map(|name| (*name, None)).collect(),
            name,
            path,
        };
        assert_eq!(
            mod_declarations(source),
            [
                declared(&["holder"], "held", None),
                declared(&[], "plain", None),
                declared(&[], "placed", Some("elsewhere.rs")),
                declared(&[], "unplaced", None),
                declared(&["outer", "inner"], "deep", None),
                declared(&["outer"], "shallow", None),
                declared(&[], "r#async", None),
            ]
        );
    }

    /// `mod name;` among a macro's tokens declares nothing, whatever delimits
    /// them, and the code after the macro is read as ever: the braces inside it
    /// close no module around it.
    #[test]
    fn a_macros_tokens_declare_no_module() {
        let files = [
            (
                "src/main.rs",
                r#"
                    const TEXT: &str = stringify!(mod collector;);
                    const LIST: &[&str] = &std::vec![stringify! { mod collector; }];
                    macro_rules! declare {
                        ($name:ident) => { mod collector; #[path = "stray.rs"] mod $name; };
                    }
                    macro_rules! other [ () => { mod collector; } ];
                    mod inline {
                        thread_local! { static X: u8 = { mod collector; 0 }; }
                        mod kept;
                    }
                    fn differ(a: u8, b: u8) -> bool { if !(a != b) { return !true } a != (b) }
                    mod last;
                "#,
            ),
            ("src/collector.rs", ""),
            ("src/inline/kept.rs", ""),
            ("src/last.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/inline/kept.rs => inline::kept",
                    "src/last.rs => last",
                    "src/main.rs => ",
                ]
            )
        );
        // Outside a macro the same tokens declare it.
        let plain = [("src/main.rs", "mod collector;"), ("src/collector.rs", "")];
        assert_eq!(
            resolved(PACKAGE, &plain, "tool"),
            expected(
                "src/main.rs",
                &["src/collector.rs => collector", "src/main.rs => "]
            )
        );
    }

    /// Nor is a test found among a macro's tokens, on one line or on several, or
    /// in a string. The same code outside a macro is, after the macros too.
    #[test]
    fn a_macros_tokens_define_no_test() {
        let ghost = "
mod ghost {
    #[test]
    fn check() {}
}
";
        for hidden in [
            format!("const TEXT: &str = stringify!({ghost});"),
            format!("const TEXT: &str = std::stringify! {{{ghost}}};"),
            format!("const LIST: &[&str] = &[stringify![{ghost}]];"),
            format!("macro_rules! declare {{ () => {{{ghost}}}; }}"),
            format!("macro_rules! declare [ () => {{{ghost}}} ];"),
            format!("mod real {{ thread_local! {{{ghost}}} }}"),
            format!("const TEXT: &str = \"{ghost}\";"),
            format!("const TEXT: &str = r#\"{ghost}\"#;"),
            format!("/*{ghost}*/"),
        ] {
            for module in ["ghost", "real::ghost", "real", ""] {
                let found = test_attributes_in_module(&hidden, module, "check");
                assert_eq!(found, None, "`{module}` of {hidden}");
            }

            // An attribute above the macro is not the next function's, nor are
            // the braces inside it the code's.
            let source = format!("#[ignore]\n{hidden}{ghost}");
            let check = test_attributes_in_module(&source, "ghost", "check").expect("defined");
            assert!(check.is_test && check.disabling.is_empty(), "{source}");
        }
    }

    /// A raw identifier's `r#` is in the module path the test harness prints and
    /// in no file's name, for an inline module as for one in a file of its own.
    #[test]
    fn a_raw_module_name_keeps_its_prefix_only_in_the_module_path() {
        let files = [
            ("src/main.rs", "mod r#async { mod wire; }\nmod r#move;"),
            ("src/async/wire.rs", ""),
            ("src/move.rs", "mod inner;"),
            ("src/move/inner.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/async/wire.rs => r#async::wire",
                    "src/main.rs => ",
                    "src/move.rs => r#move",
                    "src/move/inner.rs => r#move::inner",
                ]
            )
        );
    }

    /// The harness prints an `r#` only in front of a keyword, whichever way the
    /// module is written, and a file's name never has one.
    #[test]
    fn a_raw_name_that_is_no_keyword_loses_its_prefix_in_the_module_path_too() {
        let files = [
            (
                "src/main.rs",
                "mod r#async { mod r#ordinary; }\nmod r#plain { mod r#gen; }\nmod r#union;",
            ),
            ("src/async/ordinary.rs", ""),
            ("src/plain/gen.rs", ""),
            ("src/union.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/async/ordinary.rs => r#async::ordinary",
                    "src/main.rs => ",
                    "src/plain/gen.rs => plain::r#gen",
                    "src/union.rs => union",
                ]
            )
        );

        let source =
            "mod r#async { mod r#ordinary { #[test] fn r#works() {} #[test] fn r#try() {} } }";
        let found = |module, function| test_attributes_in_module(source, module, function);
        for function in ["works", "r#try"] {
            let test = found("r#async::ordinary", function).expect("defined");
            assert!(test.is_test, "{function}");
        }
        // As written, and with every prefix gone.
        for (module, function) in [
            ("r#async::r#ordinary", "works"),
            ("async::ordinary", "works"),
            ("r#async::ordinary", "r#works"),
            ("r#async::ordinary", "try"),
        ] {
            assert_eq!(found(module, function), None, "{module}::{function}");
        }
    }

    /// A function is looked for in the one module named, not in any the file
    /// happens to hold: a registered test that moved to a sibling, or whose
    /// module moved, is gone under its old name.
    #[test]
    fn a_test_is_found_only_in_its_own_inline_module() {
        let source = "
            #![cfg_attr(any(), fixture(mod ghost; #[test] fn phantom() {}))]
            #[cfg_attr(any(), fixture(mod ghost; #[test] fn phantom() {}))]
            mod a {}
            mod b { #[test] fn works() {} }
            mod attributed {
                #![cfg_attr(any(), fixture(mod ghost { #[test] fn phantom() {} }))]
                #[test]
                fn real() {}
                #[cfg_attr(any(), fixture(mod ghost { #[test] fn phantom() {} }))]
                #[test]
                fn conditional() {}
            }
            mod outer {
                #[test]
                fn around() { if true { let _ = [0; { 1 }]; } }
                mod inner { #[ignore] #[test] fn deep() {} }
                #[test]
                fn after() {}
            }
            mod inner { fn deep() {} }
            fn body() { #[test] fn nested() {} }
            fn helper() { mod nested { #[test] fn audit() {} } }
            mod holder {
                fn helper() { mod nested { #[test] fn audit() {} } }
                #[test]
                fn held() {}
            }
            impl Type { #[test] fn method() {} }
            #[test]
            fn top() {}
        ";
        let found = |module, function| test_attributes_in_module(source, module, function);
        for (module, function) in [
            ("b", "works"),
            ("attributed", "real"),
            ("outer", "around"),
            ("outer", "after"),
            ("holder", "held"),
            ("", "top"),
        ] {
            let test = found(module, function).expect("defined");
            assert!(test.is_test && test.disabling.is_empty(), "{function}");
        }
        // Two modules of one name, each with a function of one name.
        let deep = found("outer::inner", "deep").expect("defined");
        assert!(deep.is_test && !deep.disabling.is_empty());
        assert!(!found("inner", "deep").expect("defined").is_test);
        // Skipped for what is in it, an attribute on a test still counts as one.
        let conditional = found("attributed", "conditional").expect("defined");
        assert!(conditional.is_test);
        assert_eq!(conditional.disabling, ["#[cfg_attr]"]);

        for (module, function) in [
            ("a", "works"),
            ("", "works"),
            ("a::b", "works"),
            ("b::a", "works"),
            ("outer::inner", "around"),
            ("inner::outer", "deep"),
            ("outer", "deep"),
            ("outer", "top"),
            ("", "after"),
            ("", "nested"),
            ("", "method"),
            ("body", "nested"),
            // A module in the body of a function is none of the file's.
            ("nested", "audit"),
            ("helper::nested", "audit"),
            ("holder::nested", "audit"),
            ("holder", "audit"),
            ("", "audit"),
            // What is in an attribute is the attribute's.
            ("", "phantom"),
            ("ghost", "phantom"),
            ("attributed", "phantom"),
            ("attributed::ghost", "phantom"),
        ] {
            assert_eq!(found(module, function), None, "{module}::{function}");
        }
    }

    /// The `path` of an inline module is the directory its own modules are in,
    /// in place of its name, which stays in their module paths. It is relative
    /// to the declaring file's directory, or to the inline module around it.
    #[test]
    fn an_inline_modules_path_is_its_directory() {
        let files = [
            (
                "src/main.rs",
                r#"
                    #[path = "parts"]
                    mod api {
                        mod wire;
                        #[path = "odd.rs"]
                        mod named;
                        mod deep { mod er; }
                    }
                    mod plain;
                    mod outer { #[path = "in/"] mod x { mod y; } }
                    #[path = "."]
                    mod dot { mod beside; }
                    mod after { mod z; }
                "#,
            ),
            ("src/parts/wire.rs", ""),
            ("src/parts/odd.rs", ""),
            ("src/parts/deep/er.rs", ""),
            // Not `src/plain/q`: the file's own name is no part of it either.
            ("src/plain.rs", "#[path = \"q\"] mod inl { mod z; }"),
            ("src/q/z.rs", ""),
            ("src/outer/in/y.rs", ""),
            ("src/beside.rs", ""),
            ("src/after/z.rs", ""),
            // Where the names alone would lead.
            ("src/api/wire.rs", ""),
            ("src/plain/q/z.rs", ""),
        ];
        assert_eq!(
            resolved(PACKAGE, &files, "tool"),
            expected(
                "src/main.rs",
                &[
                    "src/after/z.rs => after::z",
                    "src/beside.rs => dot::beside",
                    "src/main.rs => ",
                    "src/outer/in/y.rs => outer::x::y",
                    "src/parts/deep/er.rs => api::deep::er",
                    "src/parts/odd.rs => api::named",
                    "src/parts/wire.rs => api::wire",
                    "src/plain.rs => plain",
                    "src/q/z.rs => plain::inl::z",
                ]
            )
        );
        for path in ["../..", "/parts", "a\\b"] {
            let source = format!("#[path = \"{path}\"] mod api {{ mod wire; }}");
            let files = [("src/main.rs", source.as_str()), ("src/api/wire.rs", "")];
            assert!(resolve(PACKAGE, &files, "tool").is_err(), "`{path}`");
        }
    }

    #[test]
    fn a_library_target_is_the_one_its_manifest_gives() {
        let files = [
            ("src/lib.rs", "pub mod collector;"),
            ("src/collector.rs", ""),
            ("src/main.rs", "mod cli;"),
            ("src/cli.rs", ""),
            ("core/root.rs", "mod part;"),
            ("core/part.rs", ""),
        ];
        // The binary's files, and any no module declares, are not the library's.
        let inferred = expected(
            "src/lib.rs",
            &["src/collector.rs => collector", "src/lib.rs => "],
        );
        for lib in [
            "",
            "[lib]\nname = \"named\"\n",
            "[lib]\npath = \"./src//lib.rs\"\n",
            // A `[lib]` table asks for the library `autolib` only infers.
            "autolib = false\n[lib]\n",
        ] {
            let manifest = format!("{PACKAGE}{lib}");
            assert_eq!(resolved_lib(&manifest, &files), inferred, "{lib}");
        }
        let elsewhere = format!("{PACKAGE}[lib]\npath = \"core/root.rs\"\n");
        assert_eq!(
            resolved_lib(&elsewhere, &files),
            expected(
                "core/root.rs",
                &["core/part.rs => part", "core/root.rs => "]
            )
        );

        // No library, though `src` holds other files.
        assert!(resolved_lib(PACKAGE, &files[2..]).is_err());
        assert!(resolved_lib(&format!("{PACKAGE}autolib = false\n"), &files).is_err());
        // One that is declared and not there, or has no path in the package.
        assert!(resolved_lib(&format!("{PACKAGE}[lib]\n"), &files[2..]).is_err());
        for path in [
            "src/gone.rs",
            "src/../src/lib.rs",
            "/src/lib.rs",
            "src/",
            "",
        ] {
            let manifest = format!("{PACKAGE}[lib]\npath = \"{path}\"\n");
            assert!(resolved_lib(&manifest, &files).is_err(), "`{path}`");
        }
        assert!(resolved_lib("not toml", &files).is_err());
    }

    /// Two files cargo would infer one binary from are refused for that binary
    /// alone. The others are found, and so is it once a `path` says which file
    /// it is.
    #[test]
    fn a_binary_inferred_from_two_files_is_refused_only_for_itself() {
        let files = [
            ("src/main.rs", ""),
            ("src/bin/x.rs", ""),
            ("src/bin/x/main.rs", ""),
        ];
        let tool = "[[bin]]\nname = \"tool\"\npath = \"src/main.rs\"\n";
        let unplaced = "[[bin]]\nname = \"x\"\n";
        for bins in [
            format!("autobins = false\n{tool}"),
            format!("autobins = false\n{tool}{unplaced}"),
            tool.to_owned(),
            format!("{tool}{unplaced}"),
            String::new(),
        ] {
            let manifest = format!("{PACKAGE}{bins}");
            assert_eq!(
                resolved(&manifest, &files, "tool"),
                expected("src/main.rs", &["src/main.rs => "]),
                "{bins}"
            );
            assert!(resolve(&manifest, &files, "x").is_err(), "{bins}");
        }
        let placed = format!("{PACKAGE}{unplaced}path = \"src/bin/x/main.rs\"\n");
        let target = resolve(&placed, &files, "x").expect("the `path` settles it");
        assert_eq!(target.root, "src/bin/x/main.rs");
        // Another binary takes one of the two, which leaves the other.
        let taken = format!("{PACKAGE}[[bin]]\nname = \"y\"\npath = \"src/bin/x.rs\"\n");
        for (name, root) in [("y", "src/bin/x.rs"), ("x", "src/bin/x/main.rs")] {
            let target = resolve(&taken, &files, name).expect(name);
            assert_eq!(target.root, root);
        }
    }

    #[test]
    fn a_declared_binary_target_resolves_to_its_path() {
        let files = [
            ("src/main.rs", "mod cli;"),
            ("src/cli.rs", ""),
            ("src/extra.rs", ""),
            ("src/daemon/main.rs", "mod ticks;"),
            ("src/daemon/ticks.rs", ""),
            ("src/bin/listed.rs", ""),
            ("tools/gen.rs", ""),
        ];
        let manifest = format!(
            "{PACKAGE}\
             [[bin]]\nname = \"renamed\"\npath = \"src/main.rs\"\n\
             [[bin]]\nname = \"daemon\"\npath = \"src/daemon/main.rs\"\n\
             [[bin]]\nname = \"extra\"\npath = \"src/extra.rs\"\n\
             [[bin]]\nname = \"listed\"\n\
             [[bin]]\nname = \"gen\"\npath = \"tools/gen.rs\"\n"
        );
        // The other binaries' roots and directories under `src` are theirs.
        assert_eq!(
            resolved(&manifest, &files, "renamed"),
            expected("src/main.rs", &["src/cli.rs => cli", "src/main.rs => "])
        );
        assert_eq!(
            resolved(&manifest, &files, "daemon"),
            expected(
                "src/daemon/main.rs",
                &["src/daemon/main.rs => ", "src/daemon/ticks.rs => ticks"]
            )
        );
        for (name, root) in [
            ("extra", "src/extra.rs"),
            ("listed", "src/bin/listed.rs"),
            ("gen", "tools/gen.rs"),
        ] {
            let own = format!("{root} => ");
            assert_eq!(
                resolved(&manifest, &files, name),
                expected(root, &[&own]),
                "{name}"
            );
        }
        // `src/main.rs` is `renamed`'s, so the package's name is no binary.
        assert!(resolve(&manifest, &files, "tool").is_err());
    }

    /// Cargo takes `./src/main.rs` for `src/main.rs`, so a `path` is compared
    /// with the tracked files, and with the roots cargo infers, only once it is
    /// spelled as they are. One that names nothing in the package is refused.
    #[test]
    fn a_declared_binary_path_is_normalized_or_refused() {
        let files = [("src/main.rs", "mod cli;"), ("src/cli.rs", "")];
        let declared =
            |path: &str| format!("{PACKAGE}[[bin]]\nname = \"renamed\"\npath = '{path}'\n");
        for path in [
            "src/main.rs",
            "./src/main.rs",
            "././src/main.rs",
            "src//main.rs",
            "src/./main.rs",
            ".//src/.//main.rs",
        ] {
            assert_eq!(
                resolved(&declared(path), &files, "renamed"),
                expected("src/main.rs", &["src/cli.rs => cli", "src/main.rs => "]),
                "{path}"
            );
            // The file is taken, so cargo infers no binary from it.
            assert!(resolve(&declared(path), &files, "tool").is_err(), "{path}");
        }
        for path in [
            "",
            ".",
            "./",
            "/",
            "src/",
            "src/main.rs/",
            "src/main.rs/.",
            "/abs/main.rs",
            "../escape.rs",
            "src/../src/main.rs",
            "src/..",
            "src\\main.rs",
        ] {
            assert!(
                resolve(&declared(path), &files, "renamed").is_err(),
                "`{path}` resolves"
            );
        }
    }

    #[test]
    fn autobins_false_leaves_only_the_declared_binary_targets() {
        let files = [
            ("src/main.rs", ""),
            ("src/bin/one.rs", ""),
            ("src/bin/two/main.rs", ""),
        ];
        let bare = format!("{PACKAGE}autobins = false\n");
        for name in ["tool", "one", "two"] {
            assert!(resolve(PACKAGE, &files, name).is_ok(), "{name}");
            assert!(resolve(&bare, &files, name).is_err(), "{name}");
        }
        // Declared by name alone, a binary is still found where cargo infers it.
        let declared = format!("{bare}[[bin]]\nname = \"two\"\n[[bin]]\nname = \"tool\"\n");
        assert!(resolve(&declared, &files, "one").is_err());
        for (name, root) in [("two", "src/bin/two/main.rs"), ("tool", "src/main.rs")] {
            let target = resolve(&declared, &files, name).expect(name);
            assert_eq!(target.root, root);
        }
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
