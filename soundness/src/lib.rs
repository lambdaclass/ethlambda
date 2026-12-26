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
/// The EthLib reference manifest, relative to the repository root.
pub const ETHLIB_MANIFEST_PATH: &str = "soundness/ethlib_manifest.toml";
/// The registry schema this crate reads, and the EthLib manifest's.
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
    /// that state what this invariant rests on, as `<path>.lean#<symbol>`.
    /// Each must be described in [`ETHLIB_MANIFEST_PATH`]; see
    /// [`ethlib_ref_problem`] and [`ethlib_manifest_problems`].
    #[serde(default)]
    pub ethlib_refs: Vec<String>,
}

/// What is wrong with `reference` as an [`Invariant::ethlib_refs`] entry, or
/// `None` for one shaped `<path>.lean#<symbol>`, with a relative path that
/// stays inside the checkout it is read from ([`relative_path_problem`]).
///
/// The shape alone: whether the symbol exists is checked against an EthLib
/// checkout by `soundness-registry check-ethlib` (see [`check_ethlib_checkout`]).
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
            && relative_path_problem(path).is_none()
            && !symbol.is_empty()
            && !symbol.contains('#')
    });
    (!shaped).then(|| {
        format!(
            "EthLib reference `{}` is not shaped <path>.lean#<symbol>",
            reference.escape_debug()
        )
    })
}

/// Why `path` cannot name a file below a checkout's root, or `None` when it
/// can: it has to be relative, of components that are neither empty, `.` nor
/// `..`, with no NUL, backslash or other control character. Checked before
/// anything is read at `path`, so no reference can reach outside the
/// checkout or name a file two ways.
pub fn relative_path_problem(path: &str) -> Option<String> {
    if path.is_empty() {
        return Some("an empty path".to_owned());
    }
    if path.chars().any(|c| c.is_control() || c == '\\') {
        return Some(format!(
            "`{}` holds a control character or a backslash",
            path.escape_debug()
        ));
    }
    if path.starts_with('/')
        || path
            .split('/')
            .any(|segment| matches!(segment, "" | "." | ".."))
    {
        return Some(format!(
            "`{path}` is not a relative path of plain components"
        ));
    }
    None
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
    let output = git_bytes(dir, args)?;
    String::from_utf8(output).map_err(|err| format!("git {args:?} printed non-UTF-8: {err}"))
}

/// What a caller's environment can set to make git read another repository,
/// work tree, index, object store, replacement refs or configuration than the
/// one in the directory it runs in, read a path as a pattern, or give a
/// repository `git init` makes another template (hooks among it) or object
/// format. Every git command here runs without them ([`git_command`]), so an
/// exported `GIT_DIR` cannot point a check at another repository than the one
/// it names. The EthLib script's `GIT_ENVIRONMENT_OVERRIDES` is the same list,
/// and `verify.sh` and `planted/run.sh` unset it.
pub const GIT_ENVIRONMENT_OVERRIDES: &[&str] = &[
    "GIT_DIR",
    "GIT_WORK_TREE",
    "GIT_INDEX_FILE",
    "GIT_OBJECT_DIRECTORY",
    "GIT_ALTERNATE_OBJECT_DIRECTORIES",
    "GIT_COMMON_DIR",
    "GIT_REPLACE_REF_BASE",
    "GIT_CONFIG_PARAMETERS",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_SYSTEM",
    "GIT_TEMPLATE_DIR",
    "GIT_DEFAULT_HASH",
    "GIT_GLOB_PATHSPECS",
    "GIT_NOGLOB_PATHSPECS",
    "GIT_ICASE_PATHSPECS",
    "GIT_LITERAL_PATHSPECS",
];

/// `git -C <dir>`, with [`GIT_ENVIRONMENT_OVERRIDES`] removed from the
/// environment it inherits.
pub fn git_command(dir: &Path) -> Command {
    let mut command = Command::new("git");
    for variable in GIT_ENVIRONMENT_OVERRIDES {
        command.env_remove(variable);
    }
    command.arg("-C").arg(dir);
    command
}

/// What `git -C <dir> <args>` prints, as bytes, or why it failed. Run by
/// [`git_command`].
pub fn git_bytes(dir: &Path, args: &[&str]) -> Result<Vec<u8>, String> {
    let output = git_command(dir)
        .args(args)
        .output()
        .map_err(|err| format!("cannot run git {args:?}: {err}"))?;
    if !output.status.success() {
        return Err(format!(
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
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

// ---------------------------------------------------------------------------
// EthLib: the Lean definitions and theorems the registry's `ethlib_refs` name.
// ---------------------------------------------------------------------------

/// `soundness/ethlib_manifest.toml`: every EthLib reference the registry
/// makes, once, with the EthLib commit it was read at, what kind of Lean
/// declaration it is, and which invariants rest on it.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthlibManifest {
    pub schema: u32,
    /// The EthLib commit every reference was read at: 40 lowercase hex digits.
    pub ethlib_commit: String,
    #[serde(rename = "reference")]
    pub references: Vec<EthlibReference>,
}

/// One EthLib declaration the registry names.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EthlibReference {
    /// `<path>.lean#<symbol>`, as `ethlib_refs` writes it. The symbol is the
    /// declaration's name, qualified as far as it takes to name one
    /// declaration of the file (`GoodbyeReason.toCode`).
    #[serde(rename = "ref")]
    pub reference: String,
    pub kind: LeanKind,
    pub role: EthlibRole,
    /// Every invariant whose `ethlib_refs` names this reference, and no other.
    pub invariants: Vec<String>,
    /// What the declaration states, in a sentence.
    pub summary: String,
}

impl EthlibReference {
    /// The file and symbol halves of the reference: `None` when it has no `#`,
    /// which [`ethlib_ref_problem`] reports.
    pub fn path_and_symbol(&self) -> Option<(&str, &str)> {
        self.reference.split_once('#')
    }
}

/// The Lean command that declares a referenced symbol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LeanKind {
    Def,
    Theorem,
    Structure,
    Inductive,
    Abbrev,
}

impl LeanKind {
    /// The keyword the declaration starts with.
    pub fn keyword(self) -> &'static str {
        match self {
            Self::Def => "def",
            Self::Theorem => "theorem",
            Self::Structure => "structure",
            Self::Inductive => "inductive",
            Self::Abbrev => "abbrev",
        }
    }
}

/// What a referenced declaration is to the invariant: the protocol rule it
/// states, or a theorem EthLib proves about such rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum EthlibRole {
    /// A definition: the specification of a rule.
    Spec,
    /// A theorem, which EthLib's Lean build checks; this crate only reads
    /// its source ([`check_ethlib_checkout`]).
    Proof,
}

impl EthlibManifest {
    /// Read and parse the manifest at `root`.
    pub fn load(root: &Path) -> Result<Self, String> {
        let path = root.join(ETHLIB_MANIFEST_PATH);
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        toml::from_str(&text).map_err(|err| format!("cannot parse {}: {err}", path.display()))
    }
}

/// Where `manifest` and `registry` disagree, or the manifest is malformed: the
/// manifest has to describe exactly the references the registry makes, each
/// listed under exactly the invariants that name it. Needs no EthLib checkout.
pub fn ethlib_manifest_problems(registry: &Registry, manifest: &EthlibManifest) -> Vec<String> {
    let mut problems = Vec::new();
    if manifest.schema != SCHEMA {
        problems.push(format!(
            "the EthLib manifest's schema {} is not {SCHEMA}",
            manifest.schema
        ));
    }
    let commit = &manifest.ethlib_commit;
    if !is_full_commit(commit) {
        problems.push(format!(
            "ethlib_commit `{}` is not 40 lowercase hex digits",
            commit.escape_debug()
        ));
    }
    // What the registry says: every reference, with the invariants naming it.
    let mut named: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    for invariant in &registry.invariants {
        for reference in &invariant.ethlib_refs {
            named
                .entry(reference.as_str())
                .or_default()
                .insert(invariant.id.as_str());
        }
    }
    let mut described = BTreeSet::new();
    for entry in &manifest.references {
        let reference = entry.reference.as_str();
        if let Some(problem) = ethlib_ref_problem(reference) {
            problems.push(problem);
        }
        if !described.insert(reference) {
            problems.push(format!("the EthLib manifest lists `{reference}` twice"));
        }
        if (entry.role == EthlibRole::Proof) != (entry.kind == LeanKind::Theorem) {
            problems.push(format!(
                "`{reference}`: role {:?} does not fit kind `{}` (a theorem is a proof, \
                 anything else a spec)",
                entry.role,
                entry.kind.keyword()
            ));
        }
        if entry.summary.trim().is_empty() {
            problems.push(format!("`{reference}` needs a summary"));
        }
        let listed: BTreeSet<&str> = entry.invariants.iter().map(String::as_str).collect();
        if listed.len() != entry.invariants.len() {
            problems.push(format!("`{reference}` lists an invariant twice"));
        }
        let naming = named.get(reference).cloned().unwrap_or_default();
        if naming.is_empty() {
            problems.push(format!(
                "the EthLib manifest lists `{reference}`, which no invariant names"
            ));
        } else if listed != naming {
            problems.push(format!(
                "the EthLib manifest lists `{reference}` under {listed:?}, the registry names it \
                 in {naming:?}"
            ));
        }
    }
    for (reference, ids) in &named {
        if !described.contains(reference) {
            problems.push(format!(
                "{ids:?} name `{reference}`, which the EthLib manifest does not list"
            ));
        }
    }
    problems
}

/// Whether `commit` is a full commit id: 40 lowercase hex digits.
fn is_full_commit(commit: &str) -> bool {
    commit.len() == 40
        && commit
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// What [`check_ethlib_checkout`] found in an EthLib checkout.
#[derive(Debug)]
pub struct EthlibCheckout {
    /// The commit the checkout's `HEAD` names, when git could read it.
    pub head: Option<String>,
    /// Why `HEAD` is not the pinned commit, when it is not and the caller
    /// allowed that: a warning, not a problem.
    pub commit_mismatch: Option<String>,
    /// How many referenced files were read, each one byte for byte its blob
    /// at the pinned commit.
    pub files: usize,
    /// Everything else that is wrong.
    pub problems: Vec<String>,
}

/// Every reference of `manifest` checked against the EthLib checkout at
/// `ethlib_root`, as the pinned commit holds it.
///
/// The pinned commit and every reference's shape ([`ethlib_ref_problem`]) are
/// checked first: when one is malformed, that is all that is reported and
/// nothing in the checkout is read, so no malformed path or commit reaches a
/// file system call or a git argument. The checkout's `HEAD` has to be
/// `ethlib_commit`; `allow_commit_mismatch` turns that one check into a
/// warning and relaxes nothing else. Every referenced file is read as
/// [`committed_file`] reads it, byte for byte its blob at `ethlib_commit`
/// whatever the commit `HEAD` names, then checked by [`lean_file_problems`]. A
/// git command that fails is a problem in either mode.
pub fn check_ethlib_checkout(
    ethlib_root: &Path,
    manifest: &EthlibManifest,
    allow_commit_mismatch: bool,
) -> EthlibCheckout {
    let shown = ethlib_root.display();
    let pinned = &manifest.ethlib_commit;
    let mut problems: Vec<String> = manifest
        .references
        .iter()
        .filter_map(|entry| ethlib_ref_problem(&entry.reference))
        .collect();
    if !is_full_commit(pinned) {
        problems.push(format!(
            "ethlib_commit `{}` is not 40 lowercase hex digits",
            pinned.escape_debug()
        ));
    }
    if !problems.is_empty() {
        return EthlibCheckout {
            head: None,
            commit_mismatch: None,
            files: 0,
            problems,
        };
    }
    let mut commit_mismatch = None;
    let head = match git(
        ethlib_root,
        &[
            "--no-replace-objects",
            "rev-parse",
            "--verify",
            "HEAD^{commit}",
        ],
    ) {
        Ok(head) => Some(head.trim().to_owned()),
        Err(err) => {
            problems.push(format!("cannot read the commit of {shown}: {err}"));
            None
        }
    };
    if let Some(head) = head.as_ref().filter(|head| *head != pinned) {
        let mismatch = format!("{shown} is at {head}, and the manifest pins {pinned}");
        if allow_commit_mismatch {
            commit_mismatch = Some(mismatch);
        } else {
            problems.push(format!(
                "{mismatch}\n(check out the pinned commit, or pass --allow-commit-mismatch to \
                 accept another commit whose referenced files are the pinned commit's, byte \
                 for byte)"
            ));
        }
    }
    let mut by_file: BTreeMap<&str, Vec<&EthlibReference>> = BTreeMap::new();
    for entry in &manifest.references {
        if let Some((path, _)) = entry.path_and_symbol() {
            by_file.entry(path).or_default().push(entry);
        }
    }
    let mut files = 0;
    for (path, references) in by_file {
        match committed_file(ethlib_root, pinned, path) {
            Ok(source) => {
                files += 1;
                problems.extend(lean_file_problems(path, &source, &references));
            }
            Err(err) => problems.push(format!("{path}: {err}")),
        }
    }
    EthlibCheckout {
        head,
        commit_mismatch,
        files,
        problems,
    }
}

/// The text of `path` in the checkout at `root`, which has to be byte for byte
/// its blob at `commit`.
///
/// `path` is checked first ([`relative_path_problem`]). Then the commit has to
/// hold exactly one entry at `path`, a regular file (mode `100644` or
/// `100755`, so not a symbolic link, a submodule or a tree), and the copy on
/// disk has to be a regular file reached through no symbolic link below
/// `root` ([`read_without_following`]), of the blob's size, and then the
/// blob's bytes. Those are compared directly rather than through `git
/// status`, which git's index flags (`assume-unchanged`, `skip-worktree`) can
/// keep from seeing an edit, and the blob is read with
/// `--no-replace-objects`, so that a `git replace` cannot stand another
/// commit's files in for `commit`'s. A path `commit` does not hold, an
/// untracked file among them, is an error, and so is a file that cannot be
/// read on either side. What is returned is the committed blob, the same
/// bytes as the file.
pub fn committed_file(root: &Path, commit: &str, path: &str) -> Result<String, String> {
    if let Some(problem) = relative_path_problem(path) {
        return Err(problem);
    }
    let size = committed_blob_size(root, commit, path)?;
    let on_disk = read_without_following(root, path, size)?;
    // `./` makes the path relative to `root`, which `git -C` runs in, rather
    // than to the top of the repository holding it.
    let object = format!("{commit}:./{path}");
    let committed = git_bytes(root, &["--no-replace-objects", "cat-file", "blob", &object])
        .map_err(|err| format!("cannot read its blob at {commit}: {err}"))?;
    if on_disk != committed {
        return Err(format!(
            "the copy in {} is not its blob at {commit}: the working tree changed it",
            root.display()
        ));
    }
    String::from_utf8(committed).map_err(|err| format!("is not UTF-8: {err}"))
}

/// The size of the regular file `commit` holds at `path` (below `root`), from
/// `git ls-tree -l`: an error unless it holds exactly one entry there, a blob
/// of mode `100644` or `100755`.
fn committed_blob_size(root: &Path, commit: &str, path: &str) -> Result<u64, String> {
    let pathspec = format!("./{path}");
    let listing = git_bytes(
        root,
        &[
            "--no-replace-objects",
            "--literal-pathspecs",
            "ls-tree",
            "-l",
            "-z",
            commit,
            "--",
            &pathspec,
        ],
    )
    .map_err(|err| format!("cannot list it at {commit}: {err}"))?;
    let entries: Vec<&[u8]> = listing
        .split(|&byte| byte == 0)
        .filter(|entry| !entry.is_empty())
        .collect();
    let [entry] = entries[..] else {
        return Err(format!(
            "{commit} holds {} entries at this path, not one file",
            entries.len()
        ));
    };
    let entry = String::from_utf8_lossy(entry);
    let fields = entry.split_once('\t').and_then(|(meta, name)| {
        let fields: Vec<&str> = meta.split_whitespace().collect();
        (name == path).then_some(fields)
    });
    let Some([mode, kind, _object, size]) = fields.as_deref() else {
        return Err(format!("git ls-tree printed `{entry}` for it"));
    };
    if !matches!(*mode, "100644" | "100755") || *kind != "blob" {
        return Err(format!(
            "it is a {kind} of mode {mode} at {commit}, not a regular file"
        ));
    }
    size.parse()
        .map_err(|_| format!("git ls-tree gave it the size `{size}`"))
}

/// `path` below `root`, opened for reading one component at a time, each
/// from its parent's descriptor (`openat`) with `O_NOFOLLOW`: every directory
/// on the way has to be one (`O_DIRECTORY`), not a link to one, and the last
/// component must not be a link either. Nothing is checked by path before
/// the open, so there is no window in which a component swapped for a link
/// is followed. The last component is opened with `O_NONBLOCK`, so a FIFO
/// does not wait for a writer. `root` itself is opened as given, so a link
/// above or at it is followed. `path` has to be a plain relative path
/// ([`relative_path_problem`]), which the callers check first.
#[cfg(unix)]
fn open_below_root(root: &Path, path: &str) -> Result<std::fs::File, String> {
    use std::os::fd::{AsFd, OwnedFd};
    use std::os::unix::fs::OpenOptionsExt;
    let shown = root.display();
    let (directories, name) = match path.rsplit_once('/') {
        Some((directories, name)) => (directories.split('/').collect(), name),
        None => (Vec::new(), path),
    };
    let mut directory: OwnedFd = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY)
        .open(root)
        .map_err(|err| format!("cannot open {shown}: {err}"))?
        .into();
    let walk = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_DIRECTORY | libc::O_NOFOLLOW;
    for component in directories {
        directory = open_at(directory.as_fd(), component, walk).map_err(|err| {
            format!("cannot open `{component}` in {shown} as a directory reached through no symbolic link: {err}")
        })?;
    }
    let last = libc::O_RDONLY | libc::O_CLOEXEC | libc::O_NOFOLLOW | libc::O_NONBLOCK;
    let file = open_at(directory.as_fd(), name, last)
        .map_err(|err| format!("cannot open it in {shown} through no symbolic link: {err}"))?;
    Ok(std::fs::File::from(file))
}

#[cfg(not(unix))]
fn open_below_root(_: &Path, _: &str) -> Result<std::fs::File, String> {
    Err("files are read only on Unix, where a symbolic link can be refused".to_owned())
}

/// `openat(directory, name, flags)`: the descriptor it returns, owned, or the
/// error it set. The one `unsafe` in this crate.
#[cfg(unix)]
fn open_at(
    directory: std::os::fd::BorrowedFd<'_>,
    name: &str,
    flags: libc::c_int,
) -> std::io::Result<std::os::fd::OwnedFd> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    let name = std::ffi::CString::new(name).map_err(|_| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "a NUL in a path component",
        )
    })?;
    // SAFETY: `directory` is a descriptor the borrow keeps open for the
    // call, and `name` a NUL-terminated string that outlives it. `flags`
    // holds no `O_CREAT`, so `openat` reads no mode argument. A non-negative
    // result is a descriptor this call just opened, which nothing else owns,
    // so `OwnedFd` takes it over and closes it once.
    unsafe {
        let descriptor = libc::openat(directory.as_raw_fd(), name.as_ptr(), flags);
        if descriptor < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(OwnedFd::from_raw_fd(descriptor))
    }
}

/// The bytes of `path` below `root`, read only when `path` is a regular file
/// of `size` bytes reached through no symbolic link ([`open_below_root`],
/// which neither follows a link nor waits on a FIFO): its open descriptor has
/// to be a regular file of `size` bytes. No more than one byte past `size`
/// is read, so a file that grew cannot make the read large.
fn read_without_following(root: &Path, path: &str, size: u64) -> Result<Vec<u8>, String> {
    let shown = root.display();
    let file = open_below_root(root, path)?;
    let metadata = file
        .metadata()
        .map_err(|err| format!("cannot read what it is in {shown}: {err}"))?;
    if !metadata.file_type().is_file() {
        return Err(format!("it is not a regular file in {shown}"));
    }
    if metadata.len() != size {
        return Err(format!(
            "the copy in {shown} is {} bytes and its blob {size}: the working tree changed it",
            metadata.len()
        ));
    }
    let mut bytes = Vec::new();
    std::io::Read::read_to_end(
        &mut std::io::Read::take(file, size.saturating_add(1)),
        &mut bytes,
    )
    .map_err(|err| format!("cannot read it in {shown}: {err}"))?;
    if bytes.len() as u64 != size {
        return Err(format!(
            "the copy in {shown} changed while it was read: the working tree changed it"
        ));
    }
    Ok(bytes)
}

/// What is wrong with the Lean file `path`, whose text is `source`, for the
/// `references` that name it: each symbol has to resolve to exactly one
/// declaration ([`resolve_lean_symbol`]) of the manifest's kind that is not
/// private, and the file may hold no [`LEAN_FORBIDDEN_TOKENS`] word outside
/// its comments and strings ([`lean_forbidden_tokens`]), nor any syntax that
/// scan does not read as Lean does ([`lean_unsupported_syntax`]: an escaped
/// identifier, an interpolating form other than `s!`, `m!` and `f!` or after a
/// number's point, a comment or literal glued to the token before it, a name
/// glued to a number, a name right after a `#`, a doc comment that starts with a
/// comment marker, or an `#exit`), which refuses the file whether or not it
/// holds a `sorry`.
pub fn lean_file_problems(
    path: &str,
    source: &str,
    references: &[&EthlibReference],
) -> Vec<String> {
    let declarations = lean_declarations(source);
    let mut problems = Vec::new();
    for entry in references {
        let Some((_, symbol)) = entry.path_and_symbol() else {
            continue;
        };
        match resolve_lean_symbol(&declarations, symbol) {
            Err(err) => problems.push(format!("`{}`: {err}", entry.reference)),
            Ok(declaration) => {
                if declaration.kind != entry.kind.keyword() {
                    problems.push(format!(
                        "`{}` is declared by `{}` at line {}, and the manifest says `{}`",
                        entry.reference,
                        declaration.kind,
                        declaration.line,
                        entry.kind.keyword()
                    ));
                }
                if !declaration.public {
                    problems.push(format!(
                        "`{}` is private (line {}): nothing outside its file can use it",
                        entry.reference, declaration.line
                    ));
                }
            }
        }
    }
    for (line, what) in lean_unsupported_syntax(source) {
        problems.push(format!(
            "{path}:{line}: {}",
            unsupported_syntax_message(what)
        ));
    }
    for (line, token) in lean_forbidden_tokens(source) {
        problems.push(format!(
            "{path}:{line}: `{token}` (a referenced file must hold no unproved step, assumed \
             axiom or skipped kernel check)"
        ));
    }
    problems
}

/// A declaration of a Lean file, as [`lean_declarations`] reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeanDeclaration {
    /// The full name: the enclosing namespaces, then the name as declared.
    pub name: String,
    /// The keyword that declares it: `def`, `theorem`, `structure`, ...
    pub kind: String,
    /// Whether code outside the file can use it.
    pub public: bool,
    /// 1-based.
    pub line: usize,
}

/// The one declaration of `declarations` whose full name is `symbol`, or ends
/// with `.` and `symbol`. Two such declarations make `symbol` ambiguous: a
/// reference has to qualify its symbol until it names one.
pub fn resolve_lean_symbol<'a>(
    declarations: &'a [LeanDeclaration],
    symbol: &str,
) -> Result<&'a LeanDeclaration, String> {
    let suffix = format!(".{symbol}");
    let matches: Vec<&LeanDeclaration> = declarations
        .iter()
        .filter(|declaration| declaration.name == symbol || declaration.name.ends_with(&suffix))
        .collect();
    match matches.as_slice() {
        [] => Err(format!("no declaration of `{symbol}` in the file")),
        [one] => Ok(one),
        many => Err(format!(
            "`{symbol}` is ambiguous: {}",
            many.iter()
                .map(|declaration| format!("{} (line {})", declaration.name, declaration.line))
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

/// The Lean commands that declare something by name.
const LEAN_DECLARATION_KEYWORDS: &[&str] = &[
    "def",
    "theorem",
    "lemma",
    "abbrev",
    "structure",
    "inductive",
    "class",
    "instance",
    "axiom",
    "opaque",
];

/// The modifiers that may come before a declaration's keyword.
const LEAN_MODIFIERS: &[&str] = &[
    "private",
    "protected",
    "public",
    "noncomputable",
    "partial",
    "unsafe",
    "nonrec",
    "scoped",
    "local",
    "meta",
];

/// The commands that may prefix the next one with `in` (`set_option ... in`,
/// `open ... in`). The command after `in`, on the same line or the next,
/// keeps the modifiers and attributes it is written with.
const LEAN_IN_PREFIXES: &[&str] = &[
    "set_option",
    "open",
    "attribute",
    "variable",
    "omit",
    "include",
];

/// The declarations of a Lean file, with their full names and visibility.
///
/// Reads the file's commands line by line, comments and strings blanked
/// ([`lean_code_only`]), which is how EthLib lays them out: each `namespace`,
/// `section`, `mutual`, `end` and declaration keyword starts its own line. Its
/// attribute lists and modifiers may come on lines before it (`private` alone
/// on a line, `@[simp,` continued on the next), so they are carried forward,
/// over blank lines and comments too, to the next line that holds anything
/// else, and across a command that prefixes it with `in` ([`LEAN_IN_PREFIXES`],
/// on its own line or the declaration's). It tracks the scopes those commands
/// open and close, one per component as Lean does: `namespace A.B` opens two,
/// and `end A.B` closes two, however they were opened. A declaration's full
/// name is the namespaces around it followed by its own (possibly dotted)
/// name, unless that name starts with `_root_.`.
///
/// Visibility follows the module system: in a file that starts with
/// `module`, a declaration is public when it says `public`, or when it sits in
/// a `public section` and does not say `private`; in any other file, when it
/// does not say `private`.
///
/// This reads source text. It does not elaborate Lean, so it knows nothing a
/// macro, a `set_option` or an imported file changes.
pub fn lean_declarations(source: &str) -> Vec<LeanDeclaration> {
    /// One scope component.
    enum Scope<'a> {
        Namespace(&'a str),
        Section { public: bool },
        Mutual,
    }
    let code = lean_code_only(source);
    let is_module = code.split_whitespace().next() == Some("module");
    let mut scopes: Vec<Scope> = Vec::new();
    let mut declarations = Vec::new();
    // Modifiers read on earlier lines, and the depth of an attribute list
    // still open at the end of the last one.
    let mut pending: Vec<&str> = Vec::new();
    let mut attribute_depth = 0;
    for (index, line) in code.lines().enumerate() {
        let mut rest = line.trim();
        loop {
            let (stripped, depth) = strip_lean_attributes(rest, attribute_depth);
            attribute_depth = depth;
            let words = words_with_ends(stripped);
            let mut position = 0;
            while let Some(&(word, _)) = words.get(position) {
                if !LEAN_MODIFIERS.contains(&word) {
                    break;
                }
                pending.push(word);
                position += 1;
            }
            // Nothing but attributes and modifiers, or nothing at all: they
            // belong to whatever the next line starts.
            let Some(&(keyword, _)) = words.get(position) else {
                break;
            };
            let after: Vec<&str> = words[position + 1..]
                .iter()
                .map(|&(word, _)| word)
                .collect();
            if LEAN_IN_PREFIXES.contains(&keyword)
                && let Some(offset) = after.iter().position(|word| *word == "in")
            {
                // The command after `in` follows, on this line or the next.
                rest = &stripped[words[position + 1 + offset].1..];
                continue;
            }
            let modifiers = std::mem::take(&mut pending);
            let mut names = after.iter().copied().peekable();
            match keyword {
                "namespace" => {
                    if let Some(name) = names.next() {
                        scopes.extend(name.split('.').map(Scope::Namespace));
                    }
                }
                "section" => {
                    let public = modifiers.contains(&"public");
                    let components = names.next().map_or(1, |name| name.split('.').count());
                    scopes.extend((0..components).map(|_| Scope::Section { public }));
                }
                "mutual" if modifiers.is_empty() => scopes.push(Scope::Mutual),
                "end" if modifiers.is_empty() => {
                    let components = names.next().map_or(1, |name| name.split('.').count());
                    scopes.truncate(scopes.len().saturating_sub(components));
                }
                keyword if LEAN_DECLARATION_KEYWORDS.contains(&keyword) => {
                    // `class inductive Name` declares the class `Name`. `class
                    // abbrev Name` is not followed: it reads as a class named
                    // `abbrev`, so a reference to `Name` does not resolve.
                    if keyword == "class" && names.peek().is_some_and(|next| *next == "inductive") {
                        names.next();
                    }
                    // An anonymous instance names nothing.
                    if let Some(name) = names.next().map(lean_name).filter(|name| !name.is_empty())
                    {
                        let namespace: Vec<&str> = scopes
                            .iter()
                            .filter_map(|scope| match scope {
                                Scope::Namespace(name) => Some(*name),
                                _ => None,
                            })
                            .collect();
                        let full = match name.strip_prefix("_root_.") {
                            Some(absolute) => absolute.to_owned(),
                            None if namespace.is_empty() => name.to_owned(),
                            None => format!("{}.{name}", namespace.join(".")),
                        };
                        let in_public_section = scopes
                            .iter()
                            .any(|scope| matches!(scope, Scope::Section { public: true }));
                        let public = if modifiers.contains(&"private") {
                            false
                        } else {
                            modifiers.contains(&"public") || !is_module || in_public_section
                        };
                        declarations.push(LeanDeclaration {
                            name: full,
                            kind: keyword.to_owned(),
                            public,
                            line: index + 1,
                        });
                    }
                }
                _ => {}
            }
            break;
        }
    }
    declarations
}

/// The whitespace-separated words of `text`, each with the byte offset just
/// past it.
fn words_with_ends(text: &str) -> Vec<(&str, usize)> {
    let mut words = Vec::new();
    let mut start = None;
    for (offset, c) in text.char_indices() {
        match (c.is_whitespace(), start) {
            (true, Some(begin)) => {
                words.push((&text[begin..offset], offset));
                start = None;
            }
            (false, None) => start = Some(offset),
            _ => {}
        }
    }
    if let Some(begin) = start {
        words.push((&text[begin..], text.len()));
    }
    words
}

/// `line` past any attribute lists it starts with (`@[simp] @[expose] ...`),
/// and how many `[` are still open at its end. `depth` is what the line
/// before left open: nonzero, the line starts inside an attribute list.
fn strip_lean_attributes(mut line: &str, mut depth: usize) -> (&str, usize) {
    loop {
        if depth == 0 {
            match line.strip_prefix("@[") {
                Some(inner) => {
                    line = inner;
                    depth = 1;
                }
                None => return (line, 0),
            }
        }
        let mut end = None;
        for (offset, byte) in line.bytes().enumerate() {
            match byte {
                b'[' => depth += 1,
                b']' => {
                    depth -= 1;
                    if depth == 0 {
                        end = Some(offset);
                        break;
                    }
                }
                _ => {}
            }
        }
        // The attribute list goes on past this line.
        let Some(end) = end else {
            return ("", depth);
        };
        line = line[end + 1..].trim_start();
    }
}

/// The declared name at the start of `word`: up to the first character that
/// cannot be in a Lean name (a binder's `(`, a type's `:`, ...), without the
/// `.` of a universe list (`name.{u}`).
fn lean_name(word: &str) -> &str {
    let end = word
        .char_indices()
        .find(|&(_, c)| !(is_lean_ident_char(c) || c == '.' || c == '«' || c == '»'))
        .map_or(word.len(), |(offset, _)| offset);
    word[..end].trim_end_matches('.')
}

/// Lean 4.36's `isLetterLike` (`Init/Meta/Defs.lean`) as inclusive code
/// point ranges: Greek but `λ`, `Π` and `Σ`, Coptic, polytonic Greek, the
/// Letterlike Symbols block (`ℕ`, `ℓ`, `℘`), the script, double-struck and
/// Fraktur Latin letters, Latin-1 letters but `×` and `÷`, Latin
/// Extended-A. `check_ethlib_diff.py`'s `LEAN_LETTER_LIKE` is the same.
const LEAN_LETTER_LIKE: &[(u32, u32)] = &[
    (0x3B1, 0x3BA),
    (0x3BC, 0x3C9),
    (0x391, 0x39F),
    (0x3A1, 0x3A2),
    (0x3A4, 0x3A9),
    (0x3CA, 0x3FB),
    (0x1F00, 0x1FFE),
    (0x2100, 0x214F),
    (0x1D49C, 0x1D59F),
    (0xC0, 0xD6),
    (0xD8, 0xF6),
    (0xF8, 0xFF),
    (0x100, 0x17F),
];

/// Lean 4.36's `isSubScriptAlnum`: the subscript digits and letters.
const LEAN_SUBSCRIPT_ALNUM: &[(u32, u32)] = &[
    (0x2080, 0x2089),
    (0x2090, 0x209C),
    (0x1D62, 0x1D6A),
    (0x2C7C, 0x2C7C),
];

fn in_ranges(c: char, ranges: &[(u32, u32)]) -> bool {
    let code = u32::from(c);
    ranges
        .iter()
        .any(|&(low, high)| (low..=high).contains(&code))
}

/// Lean's `isIdFirst`: whether an identifier can start with `c`. Only ASCII
/// letters count among the letters, beside `_` and [`LEAN_LETTER_LIKE`].
fn is_lean_ident_first(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || in_ranges(c, LEAN_LETTER_LIKE)
}

/// Lean's `isIdRest`: whether `c` can continue an identifier, which adds
/// ASCII digits, `'`, `!`, `?` and [`LEAN_SUBSCRIPT_ALNUM`] to
/// [`is_lean_ident_first`].
fn is_lean_ident_char(c: char) -> bool {
    is_lean_ident_first(c)
        || c.is_ascii_digit()
        || matches!(c, '\'' | '!' | '?')
        || in_ranges(c, LEAN_SUBSCRIPT_ALNUM)
}

/// Whether `before` ends inside an identifier, so that an identifier
/// character after it continues that identifier. Lean starts an identifier
/// only at an [`is_lean_ident_first`] character, so the run of identifier
/// characters `before` ends with has to hold one: after a digit, `!`, `?`,
/// `'` or a subscript alone (`!` in `!s!"..."`), the next character starts a
/// token of its own.
fn inside_identifier(before: &str) -> bool {
    before
        .chars()
        .rev()
        .take_while(|&c| is_lean_ident_char(c))
        .any(is_lean_ident_first)
}

/// Whether `before` ends with `word` as a whole word: not the end of a
/// longer identifier (`xs!`, `℘dbg_trace`) nor a field or a qualified name
/// (`a.s!`, `Lean.throwError`). Lean reads a run of dots as `...` tokens
/// first, then `..`, then `.`, so only a run that leaves one dot over makes
/// `word` a field: `a..s!` and `a...s!` are ranges, `a....s!` is `a ... .s!`.
fn ends_with_word(before: &str, word: &str) -> bool {
    before.strip_suffix(word).is_some_and(|rest| {
        let dots = rest.len() - rest.trim_end_matches('.').len();
        dots % 3 != 1 && !inside_identifier(rest)
    })
}

/// The identifiers by which a Lean 4.36 file takes a statement its kernel did
/// not check: an unproved step (`sorry`, `sorryAx`, the `admit` tactic, and
/// `stop`, which is `repeat sorry`), an assumption (an `axiom` declaration, or
/// the one compiled code's answer is taken as by `native_decide`, `decide`'s
/// `native` option and the `bv_decide` tactics), and the `debug.` options that
/// put `sorry` for a proof or add a declaration without the kernel. The axioms
/// `Lean.ofReduceBool`, `Lean.ofReduceNat` and `Lean.trustCompiler`, by which
/// earlier versions (4.32 among them) take compiled code's answer, are refused
/// too, though 4.36 defines none of them. `check_ethlib_diff.py`'s
/// `FORBIDDEN_TOKENS` is the same list.
pub const LEAN_FORBIDDEN_TOKENS: &[&str] = &[
    "sorry",
    "sorryAx",
    "admit",
    "stop",
    "axiom",
    "native_decide",
    "native",
    "bv_decide",
    "bv_decide?",
    "bv_check",
    "ofReduceBool",
    "ofReduceNat",
    "trustCompiler",
    "skipKernelTC",
    "byAsSorry",
    "proofAsSorry",
    "terminalTacticsAsSorry",
];

/// Every [`LEAN_FORBIDDEN_TOKENS`] word in `source` outside its comments and
/// strings, as `(line, word)`, 1-based. A word counts as a whole identifier, or
/// a whole component of a dotted one: `sorry_free` and `axioms` do not. An
/// identifier starts at its first [`is_lean_ident_first`] character, as Lean
/// reads one, so `!sorry` holds `sorry`: a `!`, `?`, `'`, digit or subscript
/// before it is a token of its own.
pub fn lean_forbidden_tokens(source: &str) -> Vec<(usize, String)> {
    let code = lean_code_only(source);
    let mut found = Vec::new();
    for (index, line) in code.lines().enumerate() {
        let mut chars = line.char_indices().peekable();
        while let Some((start, c)) = chars.next() {
            if !(is_lean_ident_char(c) || c == '.') {
                continue;
            }
            let mut end = start + c.len_utf8();
            while let Some(&(offset, next)) = chars.peek() {
                if !(is_lean_ident_char(next) || next == '.') {
                    break;
                }
                end = offset + next.len_utf8();
                chars.next();
            }
            for component in line[start..end].split('.') {
                let name = component.trim_start_matches(|c: char| !is_lean_ident_first(c));
                if LEAN_FORBIDDEN_TOKENS.contains(&name) {
                    found.push((index + 1, name.to_owned()));
                }
            }
        }
    }
    found
}

/// `source` with the text of every comment (`--` to the end of the line, and
/// `/- ... -/`, which nest, doc comments included), string literal (`"..."`,
/// raw `r"..."`, `r#"..."#`) and character literal replaced by spaces. Line
/// breaks are kept, so line numbers still hold.
///
/// An interpolated string (`s!"..."`, `m!"..."`, `f!"..."`; see
/// [`INTERPOLATING_PREFIXES`]) is text only between its interpolations: each
/// `{...}` is a Lean term, kept with its braces and read as code is (its
/// comments and literals blanked, nested strings and interpolations
/// included), so `s!"{sorry}"` hides nothing from [`lean_forbidden_tokens`],
/// and neither does `s! /- doc -/ "{sorry}"`: whitespace and comments between
/// the prefix and its string leave it interpolated, as in Lean. Lean escapes
/// a literal brace as `\{`, which stays text; `{{` opens an interpolation
/// whose term starts with `{`, as Lean parses it. An interpolation that never
/// closes leaves the rest of the source as code. Every other form Lean reads
/// an interpolated string after is not followed: its string is read as a
/// plain one here, and [`lean_unsupported_syntax`] refuses the file.
///
/// An escaped identifier, `«...»`, is kept as code through its first `»`, so
/// a `--`, `/-`, `"` or `'` inside it opens nothing and the code after it is
/// still read; one that never closes leaves the rest of the source as code.
/// [`lean_unsupported_syntax`] refuses a file that holds one. The scan is a
/// loop with an explicit stack, so no nesting can exhaust the call stack.
///
/// Lean looks for a comment only between two tokens, and reads the longest
/// token first: the `/-` of `{x : Int //-1 < x}` and `\/-1`, and the `--` of
/// `x <--1`, are the ends of `//`, `\/` and `<-`, each before a `-`. Which
/// tokens there are depends on what the file imports and declares, so a `--`
/// or `/-` opens a comment here only where no token can reach it: at the
/// start of the source, after whitespace, or after a comment or a literal.
/// Anywhere else it is kept as code, and [`lean_unsupported_syntax`] refuses
/// the file. It also refuses one with a doc comment whose text starts with a
/// comment marker ([`COMMENT_IN_DOC_COMMENT`]), which is read here as Lean
/// 4.36 reads it.
pub fn lean_code_only(source: &str) -> String {
    scan_lean(source).0
}

/// [`lean_code_only`]'s text, and what [`lean_unsupported_syntax`] refuses of
/// what only the scan sees, with its byte offset: each of [`GLUED_OPENERS`] met
/// where a token before it may reach it, and each [`COMMENT_IN_DOC_COMMENT`].
fn scan_lean(source: &str) -> (String, Vec<(usize, &'static str)>) {
    let bytes = source.as_bytes();
    let mut out = bytes.to_vec();
    let blank = |out: &mut Vec<u8>, from: usize, to: usize| {
        for byte in &mut out[from..to] {
            if *byte != b'\n' {
                *byte = b' ';
            }
        }
    };
    // The brace depth of each interpolation the scan is inside, innermost
    // last, and whether it is in an interpolated string's text rather than
    // in code.
    let mut interpolations: Vec<usize> = Vec::new();
    let mut in_text = false;
    let mut index = 0;
    // Where the last code before the scan ends: past the last byte that is
    // neither whitespace nor in a comment, a literal's closing delimiter
    // included, so it skips comments and nothing else.
    let mut code_end = 0;
    // Where the last literal or piece of an interpolated string's text ends,
    // and where that or the last comment does: Lean starts a new token there
    // whatever comes next, and no identifier reaches back past `literal_end`.
    let mut literal_end = 0;
    let mut boundary = 0;
    let mut refused = Vec::new();
    while index < bytes.len() {
        let byte = bytes[index];
        if in_text {
            // Every byte of the text but a `"` or `{` is blanked, a UTF-8
            // continuation byte included, so what is left stays UTF-8.
            match byte {
                b'"' => {
                    blank(&mut out, index, index + 1);
                    in_text = false;
                    index += 1;
                    code_end = index;
                    literal_end = index;
                    boundary = index;
                }
                b'\\' => {
                    let end = (index + 2).min(bytes.len());
                    blank(&mut out, index, end);
                    index = end;
                }
                b'{' => {
                    interpolations.push(0);
                    in_text = false;
                    index += 1;
                    code_end = index;
                    literal_end = index;
                    boundary = index;
                }
                _ => {
                    blank(&mut out, index, index + 1);
                    index += 1;
                }
            }
            continue;
        }
        if bytes[index..].starts_with("«".as_bytes()) {
            // An escaped identifier: kept as code through its `»`, before any
            // comment or literal could start inside it; unclosed, it runs to
            // the end. Its braces are no interpolation's. `«` starts with a
            // byte that only ever leads a character, so both slices are on
            // boundaries.
            let name_start = index + "«".len();
            index = source[name_start..]
                .find('»')
                .map_or(bytes.len(), |offset| name_start + offset + "»".len());
            code_end = index;
            continue;
        }
        let next = bytes.get(index + 1).copied();
        // Asked only at an ASCII byte, which always starts a character, so
        // `index` is a character boundary of `source` there.
        let after_ident = || inside_identifier(&source[literal_end..index]);
        let separated =
            index == boundary || matches!(bytes[index - 1], b' ' | b'\t' | b'\r' | b'\n');
        let opener = matches!((byte, next), (b'-' | b'/', Some(b'-')));
        let comment = opener && separated;
        let end = if opener && !separated {
            refused.push((index, if byte == b'-' { "--" } else { "/-" }));
            None
        } else if comment && byte == b'-' {
            let line_end = bytes[index..]
                .iter()
                .position(|&byte| byte == b'\n')
                .map_or(bytes.len(), |offset| index + offset);
            Some(line_end)
        } else if comment {
            if starts_with_comment_in_doc_comment(&source[index..]) {
                refused.push((index, COMMENT_IN_DOC_COMMENT));
            }
            Some(skip_lean_block_comment(bytes, index))
        } else if byte == b'"' && opens_interpolated_string(&source[literal_end..code_end]) {
            blank(&mut out, index, index + 1);
            in_text = true;
            index += 1;
            continue;
        } else if byte == b'"' {
            Some(skip_quoted(bytes, index + 1))
        } else if byte == b'r' && matches!(next, Some(b'"' | b'#')) && !after_ident() {
            let end = skip_raw(bytes, index + 1);
            // `r#name` is not a string; only blank what was one.
            (bytes.get(index + 1) == Some(&b'"') || bytes[index + 1..end].contains(&b'"'))
                .then_some(end)
        } else if byte == b'\'' && !after_ident() {
            // A lone `'` (not a character literal) is left as it is.
            lean_character_end(bytes, index)
        } else {
            None
        };
        match end {
            Some(end) => {
                // A string's `"` is in no token of Lean's, a `'` or `r` is
                // (`xs[i]'h`): the literal may start inside the one before it.
                if !separated && matches!(byte, b'\'' | b'r') {
                    refused.push((index, if byte == b'r' { "r\"" } else { "'" }));
                }
                blank(&mut out, index, end);
                index = end.max(index + 1);
                boundary = index;
                if !comment {
                    code_end = index;
                    literal_end = index;
                }
            }
            None => {
                if let Some(depth) = interpolations.last_mut() {
                    if byte == b'{' {
                        *depth += 1;
                    } else if byte == b'}' {
                        if *depth == 0 {
                            // The interpolation's own closing brace: back to
                            // its string's text.
                            interpolations.pop();
                            in_text = true;
                        } else {
                            *depth -= 1;
                        }
                    }
                }
                index += 1;
                if !matches!(byte, b' ' | b'\t' | b'\r' | b'\n') {
                    code_end = index;
                }
            }
        }
    }
    let code =
        String::from_utf8(out).expect("only whole UTF-8 sequences are blanked, byte by byte");
    (code, refused)
}

/// The prefixes whose string right after them Lean 4.36 reads as an
/// interpolated one (`interpolatedStr`) and [`lean_code_only`] follows.
/// `panic!` takes a term, so `panic! "{x}"` is a plain string, and so are the
/// messages of `logInfo`, `logWarning` and `logError`, which are functions;
/// reading one as interpolated would take a plain `"{"` for an
/// interpolation's start and hide the code after it. `check_ethlib_diff.py`
/// lists the same words.
const INTERPOLATING_PREFIXES: &[&str] = &["s!", "m!", "f!"];

/// Every other keyword or macro Lean 4.36, its `Lean` library and Lake read
/// an interpolated string after (`grep -rn interpolatedStr` over the
/// toolchain's `src/lean`), plus `logNamedInfo`, which 4.36 does not define,
/// refused all the same: [`lean_code_only`] does not follow them, so
/// [`lean_unsupported_syntax`] refuses a file that uses one as a whole
/// identifier. `check_ethlib_diff.py`'s `UNSUPPORTED_WORDS` is the same list.
const UNSUPPORTED_WORDS: &[&str] = &[
    "dbg_trace",
    "println!",
    "throwError",
    "throwErrorAt",
    "throwNamedError",
    "throwNamedErrorAt",
    "logNamedInfo",
    "logNamedError",
    "logNamedErrorAt",
    "logNamedWarning",
    "logNamedWarningAt",
    "reportIssue!",
    "reportDbgIssue!",
    "reportEMatchIssue!",
    "v!",
];

/// The interpolating forms that are one Lean token with their `[`: a whole
/// identifier glued to it, so `trace [x] "{"`, `trace` applied to a list and
/// a plain string, is none. `check_ethlib_diff.py`'s `UNSUPPORTED_BRACKETED`
/// is the same list.
const UNSUPPORTED_BRACKETED: &[&str] = &["trace[", "Macro.trace[", "trace_goal["];

/// What [`lean_unsupported_syntax`] reports for a line holding a `«` or `»`.
pub const ESCAPED_IDENTIFIER: &str = "«...»";

/// The comment and literal openers [`lean_unsupported_syntax`] refuses right
/// after a character that may be of the same token (`//-1`, `x--y`,
/// `xs[i]'h'`): anything but whitespace, a comment or a literal.
/// `check_ethlib_diff.py`'s `GLUED_OPENERS` is the same list.
const GLUED_OPENERS: &[&str] = &["--", "/-", "'", "r\""];

/// What [`lean_unsupported_syntax`] reports for a number with a name glued to
/// it ([`is_glued_number`]), or with an exponent right after its point
/// ([`starts_with_exponent`]).
const GLUED_NUMBER: &str = "0x1name";

/// What [`lean_unsupported_syntax`] reports for an interpolating form right
/// after a number's point ([`after_number_point`]).
const INTERPOLATING_AFTER_NUMBER: &str = "1.s!";

/// What [`lean_unsupported_syntax`] reports for a doc comment (`/--` or `/-!`)
/// whose text starts with `--` or `/-`, whitespace before it or not. The opener
/// is a token to Lean. Up to 4.35 Lean skips the whitespace after it, comments
/// included, before it reads the text, so the `/-` of `/-- -- /-` opens nothing
/// and the next `-/` ends the doc comment; 4.36 reads that `/-` as a nested
/// comment. A file whose comments may end in different places from one version
/// to the next is refused.
const COMMENT_IN_DOC_COMMENT: &str = "/-- --";

/// The command after which Lean reads nothing more of the file, so that a
/// declaration there is none. It is a token whatever is glued to it: `#exitx`
/// and `(x)#exit` hold it too.
const EXIT_COMMAND: &str = "#exit";

/// What [`lean_unsupported_syntax`] reports for any other `#` right before a
/// character an identifier can start with, but in a [`VECTOR_LITERAL`]. Lean's
/// `#` commands are tokens that end where they do whatever is glued to them, so
/// `#eval1axiom` is `#eval`, `1` and `axiom`, and `#whereaxiom` is `#where` and
/// `axiom`; and a `grind` anchor ends at its last hexadecimal digit, so
/// `#ab12sorry` is `#ab12` and `sorry`.
const NAME_AFTER_HASH: &str = "#name";

/// How a vector literal starts (`#v[1, 2]`): one token, `[` included, so
/// nothing after it is glued to its name.
const VECTOR_LITERAL: &str = "#v[";

/// What is wrong with one [`lean_unsupported_syntax`] finding.
/// `check_ethlib_diff.py` says it in the same words.
fn unsupported_syntax_message(what: &str) -> String {
    if what == ESCAPED_IDENTIFIER {
        format!("escaped identifier `{what}` is not supported by the source-level scanner")
    } else if what == GLUED_NUMBER {
        format!(
            "a name glued to a number (`{what}`), which Lean reads as two tokens, is not supported \
             by the source-level scanner"
        )
    } else if what == INTERPOLATING_AFTER_NUMBER {
        format!(
            "an interpolating form right after a number's point (`{what}`) is not supported by the \
             source-level scanner"
        )
    } else if what == COMMENT_IN_DOC_COMMENT {
        format!(
            "a doc comment that starts with a comment marker (`{what}`), which may end elsewhere \
             in Lean 4.35 than in 4.36, is not supported by the source-level scanner"
        )
    } else if what == EXIT_COMMAND {
        format!(
            "`{what}`, after which Lean reads nothing more of the file, is not supported by the \
             source-level scanner"
        )
    } else if what == NAME_AFTER_HASH {
        format!(
            "a name right after a `#` (`{what}`), which Lean may read as more than one token, is \
             not supported by the source-level scanner"
        )
    } else if GLUED_OPENERS.contains(&what) {
        format!(
            "`{what}` glued to the token before it, which Lean may read as part of that token, is \
             not supported by the source-level scanner"
        )
    } else {
        format!(
            "`{what}` takes an interpolated string, which the source-level scanner does not follow"
        )
    }
}

/// Whether `run`, a whole run of identifier characters, is a number with more
/// after it than its digits: Lean ends the number there and reads the rest as
/// another token, so `0x1sorry` is `0x1` and `sorry`. Only decimal and `0x`
/// numbers are read as numbers alone; `0b1`, `0o7` and `1e5` count as glued.
fn is_glued_number(run: &str) -> bool {
    let Some(run) = number_in(run) else {
        return false;
    };
    let hex = run.strip_prefix("0x");
    !hex.unwrap_or(run)
        .chars()
        .all(|c| c == '_' || c.is_ascii_digit() || (hex.is_some() && c.is_ascii_hexdigit()))
}

/// `run`, a whole run of identifier characters, from the digit Lean starts a
/// number at, if it does: `1` in `!1`, and none in `x1`.
fn number_in(run: &str) -> Option<&str> {
    let run = run.trim_start_matches(|c: char| !c.is_ascii_digit() && !is_lean_ident_first(c));
    run.starts_with(|c: char| c.is_ascii_digit()).then_some(run)
}

/// Whether `run`, a whole run of identifier characters, starts as an exponent
/// does. After a number's point ([`after_number_point`]) it is one, and Lean
/// ends the number at its last digit: `1.e5axiom` is `1.e5` and `axiom`.
fn starts_with_exponent(run: &str) -> bool {
    matches!(run.as_bytes(), [b'e' | b'E', b'0'..=b'9', ..])
}

/// Whether `before` ends with a number and one point, `1.`. Lean takes the
/// point with the number, and an exponent after it too
/// ([`starts_with_exponent`]), and refuses any other name right after the two,
/// so a name there is no field as it is in `a.s!`. A field's index (`a.1.`) and
/// a `0x` number, after which it is one, count as numbers too.
fn after_number_point(before: &str) -> bool {
    before.strip_suffix('.').is_some_and(|before| {
        let run = before.rsplit(|c| !is_lean_ident_char(c)).next();
        run.and_then(number_in).is_some()
    })
}

/// Whether `source` starts with a [`COMMENT_IN_DOC_COMMENT`]. Any Unicode
/// whitespace may lie between the opener and the marker, though Lean skips
/// only ASCII whitespace.
fn starts_with_comment_in_doc_comment(source: &str) -> bool {
    ["/--", "/-!"]
        .iter()
        .filter_map(|opener| source.strip_prefix(opener))
        .any(|text| {
            let text = text.trim_start();
            text.starts_with("--") || text.starts_with("/-")
        })
}

/// The syntax in `source`'s code (outside its comments and literal text, an
/// interpolation's `{...}` included) that [`lean_code_only`] does not read as
/// Lean does, as `(line, what)`, 1-based, in order: an escaped identifier
/// ([`ESCAPED_IDENTIFIER`], once per line, for any `«` or `»`), any of
/// [`UNSUPPORTED_WORDS`] or [`UNSUPPORTED_BRACKETED`] as a whole identifier
/// (not the end of a longer one nor a field or qualified name, so
/// `xdbg_trace`, `a.dbg_trace`, `℘dbg_trace`, `xtrace[a]` and `trace [a]` are
/// none), any interpolating form right after a number's point
/// ([`INTERPOLATING_AFTER_NUMBER`]), any of [`GLUED_OPENERS`], a name glued to
/// a number or an exponent right after its point ([`GLUED_NUMBER`]), a doc
/// comment that starts with a comment marker ([`COMMENT_IN_DOC_COMMENT`]), an
/// [`EXIT_COMMAND`], and a name right after any other `#`
/// ([`NAME_AFTER_HASH`]). A file holding any is refused rather than scanned for
/// `sorry`.
pub fn lean_unsupported_syntax(source: &str) -> Vec<(usize, &'static str)> {
    let (code, refused) = scan_lean(source);
    let mut refused = refused.into_iter().peekable();
    let mut line_start = 0;
    let mut found = Vec::new();
    for (index, line) in code.split('\n').enumerate() {
        let mut hits: Vec<(usize, &'static str)> = Vec::new();
        while let Some((offset, what)) =
            refused.next_if(|&(offset, _)| offset < line_start + line.len())
        {
            hits.push((offset - line_start, what));
        }
        line_start += line.len() + 1;
        let mut column = 0;
        for piece in line.split_inclusive(|c| !is_lean_ident_char(c)) {
            let run = piece.trim_end_matches(|c| !is_lean_ident_char(c));
            if is_glued_number(run)
                || (starts_with_exponent(run) && after_number_point(&line[..column]))
            {
                hits.push((column, GLUED_NUMBER));
            }
            column += piece.len();
        }
        if let Some(column) = line.find(['«', '»']) {
            hits.push((column, ESCAPED_IDENTIFIER));
        }
        for (column, _) in line.match_indices('#') {
            let text = &line[column..];
            if text.starts_with(EXIT_COMMAND) {
                hits.push((column, EXIT_COMMAND));
            } else if text[1..].starts_with(is_lean_ident_first)
                && !text.starts_with(VECTOR_LITERAL)
            {
                hits.push((column, NAME_AFTER_HASH));
            }
        }
        for &word in INTERPOLATING_PREFIXES.iter().chain(UNSUPPORTED_WORDS) {
            for (column, _) in line.match_indices(word) {
                let end = column + word.len();
                if line[end..].starts_with(is_lean_ident_char) {
                    continue;
                }
                if after_number_point(&line[..column]) {
                    hits.push((column, INTERPOLATING_AFTER_NUMBER));
                } else if UNSUPPORTED_WORDS.contains(&word) && ends_with_word(&line[..end], word) {
                    hits.push((column, word));
                }
            }
        }
        for &token in UNSUPPORTED_BRACKETED {
            let name = &token[..token.len() - 1];
            for (column, _) in line.match_indices(token) {
                if after_number_point(&line[..column]) {
                    hits.push((column, INTERPOLATING_AFTER_NUMBER));
                } else if ends_with_word(&line[..column + name.len()], name) {
                    hits.push((column, token));
                }
            }
        }
        hits.sort_by_key(|&(column, _)| column);
        found.extend(hits.into_iter().map(|(_, what)| (index + 1, what)));
    }
    found
}

/// Whether a `"` opens an interpolated string, `before` being the code since
/// the last literal, up to the last code before the `"`: that code ends with
/// one of [`INTERPOLATING_PREFIXES`] as a whole word ([`ends_with_word`]) with
/// no backquote right before it. Only whitespace and comments, which Lean
/// reads as whitespace, lie between the two ([`scan_lean`] tracks `code_end`),
/// so `s! /- doc -/ "{x}"` is interpolated and `s /- ! -/ "{x}"` is not. A
/// backquote makes the prefix a name literal (`` `s! `` is the `Lean.Name`
/// `s!`; ``` ``s! ``` Lean refuses), so the string after it is a plain one,
/// whose `{` opens nothing.
fn opens_interpolated_string(before: &str) -> bool {
    INTERPOLATING_PREFIXES.iter().any(|prefix| {
        let quoted = before
            .strip_suffix(prefix)
            .is_some_and(|rest| rest.ends_with('`'));
        !quoted && ends_with_word(before, prefix)
    })
}

/// Past the Lean character literal whose `'` is at `start`, if there is one:
/// a character other than `'` and `\`, or one of Lean's escapes, and a `'`.
fn lean_character_end(bytes: &[u8], start: usize) -> Option<usize> {
    let body = &bytes[start + 1..];
    let width = match body {
        [] | [b'\'', ..] => return None,
        [b'\\', b'\\' | b'"' | b'\'' | b'r' | b'n' | b't', ..] => 2,
        [b'\\', b'x', digits @ ..] if digits.iter().take(2).all(u8::is_ascii_hexdigit) => 4,
        [b'\\', b'u', digits @ ..] if digits.iter().take(4).all(u8::is_ascii_hexdigit) => 6,
        [b'\\', ..] => return None,
        [first, ..] => utf8_width(*first),
    };
    (body.get(width) == Some(&b'\'')).then_some(start + width + 2)
}

/// Past the Lean block comment whose `/-` is at `start`. Block comments nest.
/// Lean takes the character after the `/-` with it, the third of `/--` and
/// `/-!` or any other, so it opens and closes nothing: `/-/-/` is a whole
/// comment, and `/--/` an open one.
fn skip_lean_block_comment(bytes: &[u8], start: usize) -> usize {
    let mut index = (start + 3).min(bytes.len());
    let mut depth = 1;
    while index < bytes.len() && depth > 0 {
        if bytes[index] == b'/' && bytes.get(index + 1) == Some(&b'-') {
            depth += 1;
            index += 2;
        } else if bytes[index] == b'-' && bytes.get(index + 1) == Some(&b'/') {
            depth -= 1;
            index += 2;
        } else {
            index += 1;
        }
    }
    index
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
    fn lean_comments_and_strings_hide_their_contents() {
        let source = "module\n\
            -- sorry in a line comment\n\
            /- a /- nested sorry -/ comment admit -/\n\
            /-- a doc comment naming an axiom -/\n\
            def message := \"sorry \\\" axiom\"\n\
            def raw := r#\"admit\"#\n\
            def ch := 'x'\n\
            theorem h' (x' : Nat) : x' = x' := rfl\n\
            def tail := 1 -- admit\n";
        let code = lean_code_only(source);
        assert_eq!(code.lines().count(), source.lines().count());
        for hidden in ["nested", "comment", "doc", "\"", "admit", "'x'"] {
            assert!(!code.contains(hidden), "`{hidden}` survived in:\n{code}");
        }
        for kept in [
            "module",
            "def message :=",
            "theorem h' (x' : Nat)",
            "def tail := 1",
        ] {
            assert!(code.contains(kept), "`{kept}` was blanked in:\n{code}");
        }
        assert!(lean_forbidden_tokens(source).is_empty());
    }

    /// Lean 4.36's `isIdFirst` and `isIdRest`: ASCII letters, `_` and the
    /// letter-like ranges start an identifier; digits, `'`, `!`, `?` and
    /// subscripts only continue one. Other scripts' letters are neither.
    #[test]
    fn identifier_characters_are_lean_s() {
        for c in "aZ_αωΓΩϊϻἀ῾ℓℕ℘ℝ⅏𝒜𝖟ÀÖØöøÿĀſ".chars() {
            assert!(is_lean_ident_first(c) && is_lean_ident_char(c), "{c:?}");
        }
        for c in "09'!?₀₉ₐₜᵢᵪⱼ".chars() {
            assert!(!is_lean_ident_first(c) && is_lean_ident_char(c), "{c:?}");
        }
        for c in "λΠΣ×÷·¬→жЖ中 .«»-\u{a0}".chars() {
            assert!(!is_lean_ident_char(c), "{c:?}");
        }
        // `!` and a digit continue an identifier but start none, so a prefix
        // after them is a word of its own; `℘` starts one, so it is not.
        assert!(!inside_identifier("!"));
        assert!(!inside_identifier("12"));
        assert!(inside_identifier("℘"));
        assert!(inside_identifier("x1!"));
    }

    /// A `!`, `?`, `'`, digit or subscript before a name is a token of its
    /// own to Lean, so the name after it is still read; a letter Lean takes
    /// for one (`℘`) makes a longer name.
    #[test]
    fn a_forbidden_word_starts_at_an_identifier_s_first_character() {
        let source = "def b : Bool := !sorry\n\
            def c := f ?admit\n\
            def d := x.!sorryAx\n\
            def e := ℘sorry + x!sorry + жsorry\n";
        assert_eq!(
            lean_forbidden_tokens(source),
            vec![
                (1, "sorry".to_owned()),
                (2, "admit".to_owned()),
                (3, "sorryAx".to_owned()),
                (4, "sorry".to_owned()),
            ]
        );
    }

    #[test]
    fn lean_forbidden_tokens_are_whole_identifiers_outside_comments() {
        let source = "theorem a : True := by sorry\n\
            theorem b : True := by admit\n\
            axiom c : False\n\
            def d := Lean.sorryAx Nat\n\
            theorem e₁ : 1 ≤ 2 := by admit\n\
            def sorry_free := 1\n\
            def admitted := 1\n\
            #print axioms d\n\
            def f := \"sorry\" -- admit\n";
        assert_eq!(
            lean_forbidden_tokens(source),
            vec![
                (1, "sorry".to_owned()),
                (2, "admit".to_owned()),
                (3, "axiom".to_owned()),
                (4, "sorryAx".to_owned()),
                (5, "admit".to_owned()),
            ]
        );
    }

    #[test]
    fn lean_declarations_follow_namespaces_sections_and_mutual_blocks() {
        let source = "module\n\
            @[expose] public section\n\
            namespace EthLib.Consensus\n\
            def top : Nat := 1\n\
            namespace Config\n\
            /-- A doc comment with `end` and `namespace Bogus` in it. -/\n\
            def nextDigestEpoch (epoch : Nat) : Nat := epoch\n\
            end Config\n\
            def GoodbyeReason.toCode : Nat := 3\n\
            structure Status (fork : Nat) where\n\
            \x20 slot : Nat\n\
            @[simp] theorem _root_.Rooted.thm : True := trivial\n\
            noncomputable section Order\n\
            abbrev Key := Nat\n\
            end Order\n\
            mutual\n\
            def even : Nat → Bool\n\
            \x20 | _ => true\n\
            inductive Tree where\n\
            end\n\
            theorem poly.{u} : True := trivial\n\
            instance : Inhabited Nat := ⟨0⟩\n\
            instance namedInstance : Inhabited Nat := ⟨0⟩\n\
            end EthLib.Consensus\n\
            def outside := 1\n";
        let found: Vec<(String, String, usize)> = lean_declarations(source)
            .into_iter()
            .map(|declaration| (declaration.name, declaration.kind, declaration.line))
            .collect();
        let expected = [
            ("EthLib.Consensus.top", "def", 4),
            ("EthLib.Consensus.Config.nextDigestEpoch", "def", 7),
            ("EthLib.Consensus.GoodbyeReason.toCode", "def", 9),
            ("EthLib.Consensus.Status", "structure", 10),
            ("Rooted.thm", "theorem", 12),
            ("EthLib.Consensus.Key", "abbrev", 14),
            ("EthLib.Consensus.even", "def", 17),
            ("EthLib.Consensus.Tree", "inductive", 19),
            ("EthLib.Consensus.poly", "theorem", 21),
            ("EthLib.Consensus.namedInstance", "instance", 23),
            ("outside", "def", 25),
        ]
        .map(|(name, kind, line)| (name.to_owned(), kind.to_owned(), line));
        assert_eq!(found, expected);
    }

    #[test]
    fn lean_visibility_follows_the_module_system() {
        let public_of = |source: &str| -> Vec<(String, bool)> {
            lean_declarations(source)
                .into_iter()
                .map(|declaration| (declaration.name, declaration.public))
                .collect()
        };
        let owned = |pairs: &[(&str, bool)]| -> Vec<(String, bool)> {
            pairs
                .iter()
                .map(|&(name, public)| (name.to_owned(), public))
                .collect()
        };
        // A module: private unless in a public section or said `public`.
        let module = "module\n\
            def before := 1\n\
            public def said := 1\n\
            @[expose] public section\n\
            def inside := 1\n\
            private theorem hidden : True := trivial\n\
            protected def guarded := 1\n\
            section Nested\n\
            def nested := 1\n\
            end Nested\n\
            end\n\
            def after := 1\n";
        assert_eq!(
            public_of(module),
            owned(&[
                ("before", false),
                ("said", true),
                ("inside", true),
                ("hidden", false),
                ("guarded", true),
                ("nested", true),
                ("after", false),
            ])
        );
        // Not a module: public unless said `private`.
        let plain = "def open_ := 1\nprivate def closed := 1\n";
        assert_eq!(
            public_of(plain),
            owned(&[("open_", true), ("closed", false)])
        );
    }

    /// Lean reads a declaration's modifiers and attributes wherever its lines
    /// break, so a `private` on the line before `def`, or with a comment or
    /// an attribute list between them, still makes it private. Read one line
    /// at a time, it would be dropped and the declaration reported public.
    #[test]
    fn modifiers_on_earlier_lines_still_apply() {
        let source = "module\n\
            @[expose] public section\n\
            private\n\
            def secret := 1\n\
            private\n\
            -- a comment between them\n\
            \n\
            theorem commented : True := trivial\n\
            @[simp,\n\
            \x20 grind] private def spread := 1\n\
            @[simp]\n\
            private\n\
            def attributed := 1\n\
            private\n\
            noncomputable\n\
            def both := 1\n\
            protected\n\
            def guarded := 1\n\
            def plain := 1\n\
            end\n";
        let found: Vec<(String, bool, usize)> = lean_declarations(source)
            .into_iter()
            .map(|declaration| (declaration.name, declaration.public, declaration.line))
            .collect();
        let expected = [
            ("secret", false, 4),
            ("commented", false, 8),
            ("spread", false, 10),
            ("attributed", false, 13),
            ("both", false, 16),
            ("guarded", true, 18),
            ("plain", true, 19),
        ]
        .map(|(name, public, line)| (name.to_owned(), public, line));
        assert_eq!(found, expected);
        // A reference to the first is refused as private.
        let path = "EthLib/A.lean";
        let entry = reference(&format!("{path}#secret"), LeanKind::Def);
        let problems = lean_file_problems(path, source, &[&entry]);
        assert!(
            problems.len() == 1 && problems[0].contains("is private (line 4)"),
            "{problems:?}"
        );
    }

    fn reference(reference: &str, kind: LeanKind) -> EthlibReference {
        EthlibReference {
            reference: reference.to_owned(),
            kind,
            role: if kind == LeanKind::Theorem {
                EthlibRole::Proof
            } else {
                EthlibRole::Spec
            },
            invariants: vec!["NET-001".to_owned()],
            summary: "s".to_owned(),
        }
    }

    #[test]
    fn a_reference_resolves_to_one_public_declaration_of_its_kind() {
        let path = "EthLib/A.lean";
        let source = "module\n\
            @[expose] public section\n\
            namespace EthLib.A\n\
            def ok := 1\n\
            private def hidden := 1\n\
            def notATheorem := 1\n\
            theorem LightClientHeader.upgrade_beacon : True := trivial\n\
            theorem LightClientStore.upgrade_beacon : True := trivial\n\
            end EthLib.A\n";
        let check = |symbol: &str, kind: LeanKind| {
            let entry = reference(&format!("{path}#{symbol}"), kind);
            lean_file_problems(path, source, &[&entry])
        };
        assert!(check("ok", LeanKind::Def).is_empty());
        assert!(check("A.ok", LeanKind::Def).is_empty());
        assert!(check("LightClientStore.upgrade_beacon", LeanKind::Theorem).is_empty());
        let fails = |problems: Vec<String>, needle: &str| {
            assert!(
                problems.len() == 1 && problems[0].contains(needle),
                "expected one problem with `{needle}`, got {problems:?}"
            );
        };
        fails(
            check("missing", LeanKind::Def),
            "no declaration of `missing`",
        );
        // A suffix of a name is not the name.
        fails(check("k", LeanKind::Def), "no declaration of `k`");
        fails(check("hidden", LeanKind::Def), "is private");
        fails(
            check("notATheorem", LeanKind::Theorem),
            "declared by `def` at line 6, and the manifest says `theorem`",
        );
        fails(check("upgrade_beacon", LeanKind::Theorem), "ambiguous");
        // An unproved step anywhere in the file fails every reference into it.
        let unsound = format!("{source}theorem later : True := by\n  sorry\n");
        let entry = reference(&format!("{path}#ok"), LeanKind::Def);
        assert_eq!(
            lean_file_problems(path, &unsound, &[&entry]),
            vec![format!(
                "{path}:11: `sorry` (a referenced file must hold no unproved step, assumed \
                 axiom or skipped kernel check)"
            )]
        );
    }

    const COMMIT: &str = "762332b7c3775b69d6207a2823232f6b5464044e";

    fn registry_naming(refs: &[(&str, &[&str])]) -> Registry {
        let mut text = String::from("schema = 1\n");
        for (id, references) in refs {
            let quoted: Vec<String> = references.iter().map(|r| format!("\"{r}\"")).collect();
            text.push_str(&format!(
                "[[invariant]]\nid = \"{id}\"\nmilestone = \"S0\"\nchain = \"beacon\"\n\
                 status = \"planned\"\ntitle = \"t\"\nsummary = \"s\"\nethlib_refs = [{}]\n",
                quoted.join(", ")
            ));
        }
        toml::from_str(&text).expect("the registry parses")
    }

    fn manifest_with(commit: &str, entries: &[(&str, &str, &str, &[&str])]) -> EthlibManifest {
        let mut text = format!("schema = 1\nethlib_commit = \"{commit}\"\n");
        for (reference, kind, role, invariants) in entries {
            let quoted: Vec<String> = invariants.iter().map(|id| format!("\"{id}\"")).collect();
            text.push_str(&format!(
                "[[reference]]\nref = \"{reference}\"\nkind = \"{kind}\"\nrole = \"{role}\"\n\
                 invariants = [{}]\nsummary = \"s\"\n",
                quoted.join(", ")
            ));
        }
        toml::from_str(&text).expect("the manifest parses")
    }

    #[test]
    fn the_manifest_mirrors_the_registry_both_ways() {
        let registry = registry_naming(&[
            ("NET-001", &["EthLib/A.lean#f", "EthLib/B.lean#t"]),
            ("NET-002", &["EthLib/A.lean#f"]),
        ]);
        let good = [
            (
                "EthLib/A.lean#f",
                "def",
                "spec",
                &["NET-001", "NET-002"][..],
            ),
            ("EthLib/B.lean#t", "theorem", "proof", &["NET-001"][..]),
        ];
        assert_eq!(
            ethlib_manifest_problems(&registry, &manifest_with(COMMIT, &good)),
            Vec::<String>::new()
        );
        let problems_of = |commit: &str, entries: &[(&str, &str, &str, &[&str])]| {
            ethlib_manifest_problems(&registry, &manifest_with(commit, entries))
        };
        let fails = |problems: Vec<String>, needle: &str| {
            assert!(
                problems.iter().any(|problem| problem.contains(needle)),
                "expected a problem with `{needle}`, got {problems:?}"
            );
        };
        // A reference the registry makes and the manifest leaves out.
        fails(
            problems_of(COMMIT, &good[..1]),
            "name `EthLib/B.lean#t`, which the EthLib manifest does not list",
        );
        // One the manifest lists and no invariant makes, whatever it says
        // names it.
        for claimed in [&["NET-001"][..], &[][..]] {
            let mut extra = good.to_vec();
            extra.push(("EthLib/C.lean#g", "def", "spec", claimed));
            fails(problems_of(COMMIT, &extra), "which no invariant names");
        }
        // Listed under fewer, or other, invariants than the ones naming it.
        for listed in [&["NET-001"][..], &["NET-001", "NET-003"][..]] {
            let mut misfiled = good.to_vec();
            misfiled[0].3 = listed;
            fails(problems_of(COMMIT, &misfiled), "the registry names it in");
        }
        // A theorem is a proof, and anything else a spec.
        let mut wrong_role = good.to_vec();
        wrong_role[1].2 = "spec";
        fails(
            problems_of(COMMIT, &wrong_role),
            "does not fit kind `theorem`",
        );
        wrong_role[1] = ("EthLib/B.lean#t", "def", "proof", &["NET-001"][..]);
        fails(problems_of(COMMIT, &wrong_role), "does not fit kind `def`");
        // Listed twice.
        let mut twice = good.to_vec();
        twice.push(good[1]);
        fails(problems_of(COMMIT, &twice), "lists `EthLib/B.lean#t` twice");
        // The pin is a full commit id.
        fails(problems_of("762332b7", &good), "40 lowercase hex digits");
        fails(
            problems_of(&COMMIT.to_uppercase(), &good),
            "40 lowercase hex digits",
        );
        // A kind or role outside the schema does not parse.
        for bad in [
            "kind = \"lemma\"\nrole = \"proof\"",
            "kind = \"def\"\nrole = \"fact\"",
        ] {
            let text = format!(
                "schema = 1\nethlib_commit = \"{COMMIT}\"\n[[reference]]\nref = \"EthLib/A.lean#f\"\n\
                 {bad}\ninvariants = [\"NET-001\"]\nsummary = \"s\"\n"
            );
            assert!(
                toml::from_str::<EthlibManifest>(&text).is_err(),
                "{bad} parsed"
            );
        }
    }

    #[test]
    fn a_checkout_that_cannot_be_read_is_a_problem() {
        let manifest = manifest_with(
            COMMIT,
            &[
                ("EthLib/A.lean#f", "def", "spec", &["NET-001"][..]),
                ("EthLib/A.lean#g", "def", "spec", &["NET-001"][..]),
                ("EthLib/B.lean#t", "theorem", "proof", &["NET-001"][..]),
            ],
        );
        let missing = Path::new("/nonexistent/ethlib-checkout");
        // Allowing a commit mismatch lets none of this pass.
        for allow_commit_mismatch in [false, true] {
            let checkout = check_ethlib_checkout(missing, &manifest, allow_commit_mismatch);
            assert_eq!(checkout.head, None);
            assert_eq!(checkout.files, 0);
            let problems = checkout.problems;
            assert_eq!(
                problems.len(),
                3,
                "the commit, then each file: {problems:?}"
            );
            assert!(problems[0].starts_with("cannot read the commit"));
            assert!(problems[1].starts_with("EthLib/A.lean: cannot list it at"));
            assert!(problems[2].starts_with("EthLib/B.lean: cannot list it at"));
        }
    }

    /// A new, empty directory under the system's temporary one, created
    /// atomically under a name no other test or process holds (`create_dir`
    /// fails on any existing path, which is then left alone and another name
    /// tried), deleted when dropped.
    struct ScratchDir(PathBuf);

    impl ScratchDir {
        fn new(label: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            for _ in 0..1000 {
                let nanos = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |elapsed| elapsed.as_nanos());
                let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                let dir = std::env::temp_dir().join(format!(
                    "soundness-{label}-{}-{number}-{nanos}",
                    std::process::id()
                ));
                match std::fs::create_dir(&dir) {
                    Ok(()) => return Self(dir),
                    Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {}
                    Err(err) => panic!("cannot create {}: {err}", dir.display()),
                }
            }
            panic!("no free scratch directory name for {label}");
        }
    }

    impl Drop for ScratchDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A scratch git repository in a [`ScratchDir`]. Its git commands run as
    /// [`git_command`] runs them, then with no global or system
    /// configuration, so no signing, hook or identity of the machine's own
    /// gets in. Nothing is written to it before git is known to resolve it as
    /// its own repository.
    struct ScratchRepo(ScratchDir);

    impl ScratchRepo {
        fn new(label: &str) -> Self {
            let repo = Self(ScratchDir::new(label));
            // No template, so no hook of the machine's, and SHA-1 whatever the
            // default object format is: a pin is 40 hex digits.
            repo.git(&["init", "--quiet", "--template=", "--object-format=sha1"]);
            let toplevel = repo.git(&["rev-parse", "--show-toplevel"]);
            let canonical = |path: &Path| std::fs::canonicalize(path).expect("canonical");
            assert_eq!(
                canonical(Path::new(toplevel.trim())),
                canonical(&repo.0.0),
                "git resolves the scratch directory to another repository"
            );
            repo
        }

        fn git(&self, args: &[&str]) -> String {
            let output = git_command(&self.0.0)
                .args(args)
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_AUTHOR_NAME", "scratch")
                .env("GIT_AUTHOR_EMAIL", "scratch@example.com")
                .env("GIT_COMMITTER_NAME", "scratch")
                .env("GIT_COMMITTER_EMAIL", "scratch@example.com")
                .output()
                .expect("git runs");
            assert!(
                output.status.success(),
                "git {args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            String::from_utf8(output.stdout).expect("UTF-8")
        }

        fn write(&self, path: &str, text: &str) {
            let path = self.0.0.join(path);
            std::fs::create_dir_all(path.parent().expect("a parent")).expect("created");
            std::fs::write(path, text).expect("written");
        }

        /// Commit everything, and return the commit.
        fn commit(&self, message: &str) -> String {
            self.git(&["add", "--all"]);
            self.git(&["commit", "--quiet", "--allow-empty", "-m", message]);
            self.git(&["rev-parse", "HEAD"]).trim().to_owned()
        }
    }

    const LEAN_A: &str = "module\n@[expose] public section\ndef f := 1\nend\n";
    const LEAN_B: &str = "module\n@[expose] public section\ntheorem t : True := trivial\nend\n";

    fn scratch_manifest(commit: &str) -> EthlibManifest {
        manifest_with(
            commit,
            &[
                ("EthLib/A.lean#f", "def", "spec", &["NET-001"][..]),
                ("EthLib/B.lean#t", "theorem", "proof", &["NET-001"][..]),
            ],
        )
    }

    fn fails_with(checkout: &EthlibCheckout, needle: &str) {
        assert!(
            checkout
                .problems
                .iter()
                .any(|problem| problem.contains(needle)),
            "expected a problem with `{needle}`, got {:?}",
            checkout.problems
        );
    }

    /// With `HEAD` at the pin, a referenced file still has to be its blob
    /// there: an edit fails whether git's index flags hide it from `git
    /// status` or not, and so does a referenced file the commit does not
    /// hold. Allowing a commit mismatch changes none of it.
    #[test]
    fn a_referenced_file_has_to_be_its_pinned_blob() {
        let repo = ScratchRepo::new("ethlib-blobs");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        let pinned = repo.commit("pin");
        let manifest = scratch_manifest(&pinned);
        let check = |allow| check_ethlib_checkout(&repo.0.0, &manifest, allow);

        let clean = check(false);
        assert_eq!(clean.problems, Vec::<String>::new());
        assert_eq!(clean.files, 2);
        assert_eq!(clean.head.as_deref(), Some(pinned.as_str()));
        assert!(clean.commit_mismatch.is_none());

        let edited = LEAN_A.replace(":= 1", ":= 2");
        repo.write("EthLib/A.lean", &edited);
        for allow in [false, true] {
            fails_with(&check(allow), "EthLib/A.lean: the copy in");
        }
        for (hide, show) in [
            ("--assume-unchanged", "--no-assume-unchanged"),
            ("--skip-worktree", "--no-skip-worktree"),
        ] {
            repo.git(&["update-index", hide, "EthLib/A.lean"]);
            assert_eq!(
                repo.git(&["status", "--porcelain", "--untracked-files=all"]),
                "",
                "{hide} hides the edit from git status"
            );
            for allow in [false, true] {
                let checkout = check(allow);
                fails_with(&checkout, "EthLib/A.lean: the copy in");
                assert_eq!(checkout.files, 1, "only B is read");
            }
            repo.git(&["update-index", show, "EthLib/A.lean"]);
        }
        repo.write("EthLib/A.lean", LEAN_A);
        assert_eq!(check(false).problems, Vec::<String>::new());

        // A referenced file that is on disk but untracked.
        repo.write("EthLib/C.lean", LEAN_A.replace("def f", "def g").as_str());
        let mut with_untracked = scratch_manifest(&pinned);
        with_untracked
            .references
            .push(reference("EthLib/C.lean#g", LeanKind::Def));
        for allow in [false, true] {
            let checkout = check_ethlib_checkout(&repo.0.0, &with_untracked, allow);
            fails_with(&checkout, "EthLib/C.lean: ");
            fails_with(&checkout, "holds 0 entries at this path, not one file");
            assert_eq!(checkout.files, 2);
        }
        // An edit that changes the file's size is refused before it is read.
        repo.write("EthLib/A.lean", &format!("{LEAN_A}-- a comment\n"));
        fails_with(&check(false), "bytes and its blob");
        repo.write("EthLib/A.lean", LEAN_A);
    }

    /// `git replace` swaps an object for another wherever git reads it, so the
    /// pinned commit could stand for one holding other files: `HEAD` names
    /// the pin, and the working tree holds the replacement's files.
    #[test]
    fn a_replaced_commit_is_read_as_itself() {
        let repo = ScratchRepo::new("ethlib-replace");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        let pinned = repo.commit("pin");
        let edited = LEAN_A.replace(":= 1", ":= 2");
        repo.write("EthLib/A.lean", &edited);
        let other = repo.commit("other");
        repo.git(&["replace", &pinned, &other]);
        repo.git(&["reset", "--hard", "--quiet", &pinned]);
        assert_eq!(repo.git(&["rev-parse", "HEAD"]).trim(), pinned);
        let on_disk = std::fs::read_to_string(repo.0.0.join("EthLib/A.lean")).expect("read");
        assert_eq!(on_disk, edited);
        let manifest = scratch_manifest(&pinned);
        for allow in [false, true] {
            let checkout = check_ethlib_checkout(&repo.0.0, &manifest, allow);
            assert_eq!(checkout.head.as_deref(), Some(pinned.as_str()));
            fails_with(&checkout, "EthLib/A.lean: the copy in");
            assert_eq!(checkout.files, 1, "only B is read");
        }
    }

    /// `allow_commit_mismatch` lets a checkout at another commit through with
    /// a warning, and only when every referenced file is still byte for byte
    /// its blob at the pinned commit.
    #[test]
    fn a_commit_mismatch_is_all_the_flag_lets_pass() {
        let repo = ScratchRepo::new("ethlib-mismatch");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        let pinned = repo.commit("pin");
        repo.write("README.md", "unrelated\n");
        let later = repo.commit("later");
        let manifest = scratch_manifest(&pinned);
        let check = |allow| check_ethlib_checkout(&repo.0.0, &manifest, allow);

        let strict = check(false);
        assert_eq!(strict.head.as_deref(), Some(later.as_str()));
        fails_with(
            &strict,
            &format!("is at {later}, and the manifest pins {pinned}"),
        );
        assert_eq!(strict.problems.len(), 1, "{:?}", strict.problems);
        assert!(strict.commit_mismatch.is_none());

        let allowed = check(true);
        assert_eq!(allowed.problems, Vec::<String>::new());
        assert_eq!(allowed.files, 2);
        assert!(
            allowed
                .commit_mismatch
                .as_deref()
                .is_some_and(|warning| warning.contains(&later))
        );

        // A working-tree edit at the other commit.
        repo.write("EthLib/A.lean", &LEAN_A.replace(":= 1", ":= 2"));
        fails_with(&check(true), "EthLib/A.lean: the copy in");
        // The same edit committed: the other commit's file is not the pin's.
        repo.commit("edit");
        fails_with(&check(true), "EthLib/A.lean: the copy in");
        // A pinned commit the checkout does not hold.
        let absent = scratch_manifest(&"0".repeat(40));
        let checkout = check_ethlib_checkout(&repo.0.0, &absent, true);
        fails_with(&checkout, "EthLib/A.lean: cannot list it at");
        fails_with(&checkout, "EthLib/B.lean: cannot list it at");
        assert_eq!(checkout.files, 0);
    }

    /// `end` closes one scope per component of its name, whichever commands
    /// opened them, as Lean does: `end A.B` after `namespace A` and
    /// `namespace B` leaves the next declaration at the root.
    #[test]
    fn lean_end_closes_one_scope_per_component() {
        let source = "namespace A\n\
            namespace B\n\
            def inner := 1\n\
            end A.B\n\
            def two := 2\n\
            namespace C.D\n\
            def deep := 3\n\
            end D\n\
            def middle := 4\n\
            end C\n\
            section S\n\
            namespace E\n\
            end E\n\
            end S\n\
            namespace F\n\
            section G\n\
            end F.G\n\
            def rooted := 5\n";
        let names: Vec<String> = lean_declarations(source)
            .into_iter()
            .map(|declaration| declaration.name)
            .collect();
        assert_eq!(
            names,
            ["A.B.inner", "two", "C.D.deep", "C.middle", "rooted"].map(str::to_owned)
        );
    }

    /// A command prefixed with `set_option ... in`, `open ... in` or another
    /// `in` prefix keeps the modifiers it is written with, on the prefix's
    /// line or the next: `private` there still makes it private.
    #[test]
    fn a_command_prefixed_with_in_keeps_its_modifiers() {
        let source = "module\n\
            @[expose] public section\n\
            set_option linter.all true in\n\
            private def nextLine := 1\n\
            set_option linter.all true in private def sameLine := 1\n\
            open Foo in\n\
            private theorem opened : True := trivial\n\
            attribute [local simp] f in\n\
            private def attributed := 1\n\
            set_option a true in\n\
            open Bar in\n\
            @[simp]\n\
            private def chained := 1\n\
            variable (n : Nat) in\n\
            def shown := n\n\
            set_option linter.all true in def visible := 1\n\
            end\n";
        let found: Vec<(String, bool)> = lean_declarations(source)
            .into_iter()
            .map(|declaration| (declaration.name, declaration.public))
            .collect();
        let expected = [
            ("nextLine", false),
            ("sameLine", false),
            ("opened", false),
            ("attributed", false),
            ("chained", false),
            ("shown", true),
            ("visible", true),
        ]
        .map(|(name, public)| (name.to_owned(), public));
        assert_eq!(found, expected);
        let path = "EthLib/A.lean";
        let entry = reference(&format!("{path}#sameLine"), LeanKind::Def);
        let problems = lean_file_problems(path, source, &[&entry]);
        assert!(
            problems.len() == 1 && problems[0].contains("is private (line 5)"),
            "{problems:?}"
        );
    }

    /// The ways a Lean 4.36 file takes what its kernel did not check: `stop` is `repeat sorry`, `native_decide`, `decide
    /// +native` and `bv_decide` assume compiled code's answer as an axiom, and
    /// the `debug.` options put `sorry` for a proof or skip the kernel.
    #[test]
    fn steps_the_kernel_does_not_check_are_forbidden() {
        for (text, word) in [
            ("theorem t : 1 = 2 := by stop trivial", "stop"),
            ("theorem t : p := by native_decide", "native_decide"),
            ("theorem t : p := by decide +native", "native"),
            (
                "theorem t : p := by decide (config := { native := true })",
                "native",
            ),
            ("theorem t : p := by bv_decide", "bv_decide"),
            ("theorem t : p := by bv_decide?", "bv_decide?"),
            ("theorem t : p := by bv_check \"t.lrat\"", "bv_check"),
            (
                "theorem t : p := Lean.ofReduceBool b true rfl",
                "ofReduceBool",
            ),
            ("theorem t : p := (ofReduceBool b true rfl)", "ofReduceBool"),
            ("theorem t : p := Lean.ofReduceNat m n rfl", "ofReduceNat"),
            ("def t : True := Lean.trustCompiler", "trustCompiler"),
            ("set_option debug.skipKernelTC true in", "skipKernelTC"),
            ("set_option debug.byAsSorry true", "byAsSorry"),
            ("set_option debug.proofAsSorry true", "proofAsSorry"),
            (
                "set_option debug.terminalTacticsAsSorry true",
                "terminalTacticsAsSorry",
            ),
        ] {
            assert_eq!(
                lean_forbidden_tokens(text),
                vec![(1, word.to_owned())],
                "{text}"
            );
        }
        let checked = "theorem stopped : p := by decide +kernel -- native_decide\n\
            def nativeSize := \"stop\"\n\
            def ofReduceBoolean := trustCompilers -- Lean.trustCompiler\n";
        assert!(lean_forbidden_tokens(checked).is_empty());
    }

    /// Lean reads the longest token first, so a `--` or `/-` right after
    /// another character may be the end of a token rather than a comment, and
    /// a `'` or `r` the end of one rather than a literal's start. The scan
    /// reads such a comment as code, so nothing after it is hidden, and
    /// refuses the file either way.
    #[test]
    fn an_opener_glued_to_a_token_refuses_the_file() {
        for (source, opener) in [
            // These three compile in Lean 4.36, given the instances `f` needs,
            // each with a `sorry`: `<--1` is `<-` and `-1`.
            ("def t : {x : Int //-1 < x} := by sorry", "/-"),
            ("example : False \\/-1 = (-1 : Int) := by sorry", "/-"),
            (
                "def f : Option Int := do\n  let x : Int <--1\n  sorry",
                "--",
            ),
            ("def x := y--1 sorry", "--"),
            ("def x := (/- c -/ sorry)", "/-"),
        ] {
            let line = 1 + source[..source.find(opener).unwrap()].matches('\n').count();
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(line, opener)],
                "{source}"
            );
            assert!(
                lean_forbidden_tokens(source)
                    .iter()
                    .any(|(_, word)| word == "sorry"),
                "{source}"
            );
        }
        // `]'` is one token (`xs[i]'h`), so this is a string and a `sorry` to
        // Lean, and a character literal and a string to the scan.
        let source = "def x : Nat := #[5][0]'\"' + \" + sorry + \"\".length";
        assert_eq!(lean_unsupported_syntax(source), vec![(1, "'")]);
        assert_eq!(
            lean_unsupported_syntax("def x := a ~r\"\\\" sorry \""),
            vec![(1, "r\"")]
        );
        assert_eq!(
            lean_file_problems("A.lean", "def x := y/- c -/\n", &[]),
            vec![
                "A.lean:1: `/-` glued to the token before it, which Lean may read as part of that \
                 token, is not supported by the source-level scanner"
                    .to_owned()
            ]
        );
        // After whitespace, a comment, a literal or an interpolation's brace,
        // and at the start of the source, one is what it looks like.
        for source in [
            "-- sorry",
            "/- sorry -/-- sorry",
            "def x := \"a\"-- sorry",
            "def x := 'a'/- sorry -/'b'",
            "def x := s!\"{/- sorry -/ y}\"/- sorry -/",
            "def x := r\"a\"r\"sorry\"",
            "def x := xs[i]'h",
            "def x := y - -1 / -1",
        ] {
            assert!(lean_unsupported_syntax(source).is_empty(), "{source}");
            assert!(lean_forbidden_tokens(source).is_empty(), "{source}");
        }
    }

    /// Lean takes the character after a `/-` with it, so `/-/-/` is a whole
    /// comment and `/--/` an open one; its character literals hold any
    /// character but `'` and `\`, or one of its escapes; and no identifier
    /// reaches back into a literal.
    #[test]
    fn comments_and_literals_end_where_lean_ends_them() {
        for exposed in [
            "theorem t : 1 = 2 := /-/-/ sorry",
            "def x := /- a /- b -/ c -/ sorry",
            "def x := /---/ sorry",
            "def x := f '\n'\"\" sorry",
            "def x := f 'a''\"' sorry \"\"",
            "def x := f '\\u0022' sorry",
            "def x := f 'a's!\"{sorry}\"",
            "def x := f \"a\"s!\"{sorry}\"",
        ] {
            assert!(lean_unsupported_syntax(exposed).is_empty(), "{exposed}");
            assert_eq!(
                lean_forbidden_tokens(exposed).len(),
                1,
                "`{exposed}` hid its sorry"
            );
        }
        for hidden in [
            "/--/ sorry -/ def x := 1",
            "/-!/ sorry -/ def x := 1",
            "/-- - -- \" -/ def x := 1",
            "/-",
            "def x := 1 /-/",
        ] {
            assert!(lean_unsupported_syntax(hidden).is_empty(), "{hidden}");
            assert!(lean_forbidden_tokens(hidden).is_empty(), "{hidden}");
        }
    }

    /// Lean 4.35 compiles the first three with the `sorry` in them, and 4.36
    /// reads each of those as one comment to its end: 4.35 skips the `-- /-`
    /// after a doc comment's opener as a comment of its own. The two agree on
    /// every other doc comment, `/---` (the opener and a `-`) among them, and
    /// on a plain comment, whose `/-` is no token.
    #[test]
    fn a_doc_comment_starting_with_a_comment_refuses_the_file() {
        for source in [
            "/-- -- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/-! -- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/--\n-- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/--\r\n \t-- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/---- /-\n-/\ntheorem t : 1 = 2 := sorry\n-- -/",
            "/-- /- -/ -/\ntheorem t : 1 = 2 := sorry",
            "/-! /- -/ -/\ntheorem t : 1 = 2 := sorry",
            "/--/- -/ -/\ntheorem t : 1 = 2 := sorry",
            "/-- -- \" -/ def x := 1",
            "/--\u{a0}-- -/ def x := 1",
            "/-- --",
        ] {
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(1, COMMENT_IN_DOC_COMMENT)],
                "{source}"
            );
        }
        // On the line of its opener, inside an interpolation too, and once
        // however many comments it nests.
        assert_eq!(
            lean_unsupported_syntax("def x := s!\"{\n/--\n/- /-- -- -/ -/ -/ y}\""),
            vec![(2, COMMENT_IN_DOC_COMMENT)]
        );
        assert_eq!(
            lean_file_problems("A.lean", "\n/-! -- a -/\n", &[]),
            vec![
                "A.lean:2: a doc comment that starts with a comment marker (`/-- --`), which may end \
                 elsewhere in Lean 4.35 than in 4.36, is not supported by the source-level scanner"
                    .to_owned()
            ]
        );
        for source in [
            "/-- doc -/",
            "/-! module doc -/",
            "/--doc -- /- nested -/ -/",
            "/-!\n# Title\n-- a line\n-/",
            "/-- - -- a list -/",
            "/-- -/",
            "/---/",
            "/--- doc -/",
            "/--",
            "/- -- plain -/",
            "/- /- plain -/ -/",
            "/- /-- -- nested -/ -/",
            "-- /-- -- text",
        ] {
            let source = format!("{source}\n");
            assert!(lean_unsupported_syntax(&source).is_empty(), "{source}");
            assert!(lean_code_only(&source).trim().is_empty(), "{source}");
        }
        assert!(lean_unsupported_syntax("def x := \"/-- -- \"").is_empty());
    }

    /// Lean 4.36 reads nothing after an `#exit`, and exits 0: a declaration
    /// there is none, whatever its text. The token ends where it does whatever
    /// is glued to it.
    #[test]
    fn an_exit_command_refuses_the_file() {
        for source in [
            "#exit",
            "theorem a : 1 = 1 := rfl\n#exit\ntheorem t : 1 = 2 := garbage",
            "theorem a : 1 = 1 := (rfl)#exit theorem t : 1 = 2 := garbage",
            "theorem a : 1 = 1 := rfl\n  #exitfoo",
        ] {
            let line = 1 + source[..source.find("#exit").unwrap()]
                .matches('\n')
                .count();
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(line, EXIT_COMMAND)],
                "{source}"
            );
        }
        assert_eq!(
            lean_file_problems("A.lean", "def f := 1\n#exit\n", &[]),
            vec![
                "A.lean:2: `#exit`, after which Lean reads nothing more of the file, is not \
                 supported by the source-level scanner"
                    .to_owned()
            ]
        );
        for source in [
            "-- #exit",
            "/-- see eip-8282#exit-requests -/",
            "def x := \"#exit\"",
            "def x := exit",
        ] {
            assert!(lean_unsupported_syntax(source).is_empty(), "{source}");
        }
    }

    /// Lean ends a `#` command's token where it does whatever is glued to it:
    /// Lean 4.36 compiles each of the first four, axiom and all, and no word of
    /// theirs is `axiom` to the scan.
    #[test]
    fn a_name_right_after_a_hash_refuses_the_file() {
        for source in [
            "#eval1.e5axiom bad : 1 = 2",
            "#eval1axiom bad : 1 = 2",
            "#whereaxiom bad : 1 = 2",
            "#versionaxiom bad : 1 = 2",
            // A `grind` anchor and a term.
            "#ab12sorry",
            // No vector literal without its `[`.
            "#vsorry",
            "#v1",
            "#v [1, 2]",
            "def x := s!\"{#ab12sorry}\"",
            "#ℕ",
            "#_x",
            // One token and a term or a name, refused all the same.
            "#eval 1",
            "#check x",
            "#print axioms x",
            "#guard_msgs in",
            "def x := 0#w",
        ] {
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(1, NAME_AFTER_HASH)],
                "{source}"
            );
            assert!(lean_forbidden_tokens(source).is_empty(), "{source}");
        }
        // A digit after the `#` starts a number, and a name glued to that one.
        for source in ["#0ab1sorry", "def x := 0#256sorry"] {
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(1, GLUED_NUMBER)],
                "{source}"
            );
        }
        assert_eq!(
            lean_file_problems("A.lean", "def f := 1\n#eval1axiom bad : 1 = 2\n", &[]),
            vec![
                "A.lean:2: a name right after a `#` (`#name`), which Lean may read as more than one \
                 token, is not supported by the source-level scanner"
                    .to_owned()
            ]
        );
        for source in [
            "def x := #[1, 2]",
            "def x := #[a, b]",
            "def x := #v[1, 2]",
            "def x := #v[a, b]",
            "def x := 0#256",
            "def x := 0#32",
            "def x := 0#(w)",
            "-- #eval",
            "/- #eval -/",
            "def x := \"#eval\"",
            "def x := r#\"#eval\"#",
            "def x := s!\"#eval{y}\"",
        ] {
            assert!(lean_unsupported_syntax(source).is_empty(), "{source}");
            assert!(lean_forbidden_tokens(source).is_empty(), "{source}");
        }
        // What a literal's brackets hold is read.
        for source in ["def x := #[sorry]", "def x := #v[sorry]"] {
            assert_eq!(
                lean_forbidden_tokens(source),
                vec![(1, "sorry".to_owned())],
                "{source}"
            );
        }
    }

    /// Lean ends a number at its last digit and reads what follows as another
    /// token: `iterate 0x1sorry` compiles in Lean 4.36, `sorry` and all.
    #[test]
    fn a_name_glued_to_a_number_refuses_the_file() {
        for source in [
            "theorem t : 1 = 2 := by iterate 0x1sorry",
            "theorem t : 1 = 2 := by iterate 1_0sorry",
            "def x := f 0xFs!\"{sorry}\"",
            "def x := f 0xF'\"' sorry \"\"",
            "def x := 1e5",
            "def x := 0b1",
            "def x := 1.5axiom",
            "def x := 1.0e5axiom",
            "def x := 1.e+5axiom",
            "def x := 1.e-5axiom",
        ] {
            assert_eq!(
                lean_unsupported_syntax(source),
                vec![(1, GLUED_NUMBER)],
                "{source}"
            );
        }
        for source in [
            "def x1 := 0x1F + 1_000 + a.1.2 + 2.5",
            "def h₁' := x₁",
            "def y0sorry := 1",
        ] {
            assert!(lean_unsupported_syntax(source).is_empty(), "{source}");
            assert!(lean_forbidden_tokens(source).is_empty(), "{source}");
        }
        assert_eq!(
            lean_file_problems("A.lean", "def x := 1e5\n", &[]),
            vec![
                "A.lean:1: a name glued to a number (`0x1name`), which Lean reads as two tokens, is \
                 not supported by the source-level scanner"
                    .to_owned()
            ]
        );
    }

    /// Lean takes an exponent right after a decimal number's point with the
    /// number and reads what follows its digits as another token: Lean 4.36
    /// compiles `def x : Float := 1.e5axiom bad : 1 = 2`, axiom and all.
    #[test]
    fn an_exponent_after_a_number_s_point_refuses_the_file() {
        for text in [
            "1.e5axiom bad : 1 = 2",
            "1.E5axiom bad : 1 = 2",
            "0.e5axiom bad : 1 = 2",
            "1.e5_0sorry",
            "1_0.e5sorry",
            "!1.e5sorry",
            "1.e5s!\"{sorry}\"",
            "1.e5'\"' sorry \"\"",
            "s!\"{1.e5sorry}\"",
            "1.e5",
            // A field after a `0x` number, a field's index or a number with
            // decimals in Lean, refused all the same.
            "0x1.e5",
            "a.1.e5",
            "1.5.e5",
        ] {
            assert_eq!(
                lean_unsupported_syntax(&format!("def x := {text}")),
                vec![(1, GLUED_NUMBER)],
                "{text}"
            );
        }
        assert_eq!(
            lean_file_problems("A.lean", "def x := 1.e5axiom bad : 1 = 2\n", &[]),
            vec![
                "A.lean:1: a name glued to a number (`0x1name`), which Lean reads as two tokens, is \
                 not supported by the source-level scanner"
                    .to_owned()
            ]
        );
        // A field of a name, one that ends in a digit or a subscript included,
        // a number with decimals, a range, and a name apart from the number.
        for text in [
            "x1.e5",
            "h₁.e5",
            "a.e5",
            "a.E5sorry",
            "1.5",
            "1..e5",
            "1. e5",
            "a.1.e",
            "e5",
        ] {
            let source = format!("def x := {text}");
            assert!(lean_unsupported_syntax(&source).is_empty(), "{text}");
            assert!(lean_forbidden_tokens(&source).is_empty(), "{text}");
        }
    }

    /// Lean takes a decimal number's point with it and refuses a name right
    /// after the two, so an interpolating form there is no field, whose string
    /// would be a plain one.
    #[test]
    fn an_interpolating_form_after_a_number_s_point_refuses_the_file() {
        for text in [
            "1.s!\"{sorry}\"",
            "1.m!\"{sorry}\"",
            "1.f!\"{sorry}\"",
            "1.dbg_trace \"{sorry}\"",
            "1.println! \"{sorry}\"",
            "1.trace[a] \"{sorry}\"",
            "1.s! \"{x}\"",
            "1_0.s!\"{sorry}\"",
            "!1.s!\"{sorry}\"",
            "f 1.5.s!\"{sorry}\"",
            "s!\"{1.s!\"{sorry}\"}\"",
            // A field after a `0x` number or a field's index in Lean, refused
            // all the same.
            "0x1.s!\"{sorry}\"",
            "a.1.s!\"{sorry}\"",
        ] {
            assert_eq!(
                lean_unsupported_syntax(&format!("def x := {text}")),
                vec![(1, INTERPOLATING_AFTER_NUMBER)],
                "{text}"
            );
        }
        assert_eq!(
            lean_file_problems("A.lean", "def x := 1.s!\"a\"\n", &[]),
            vec![
                "A.lean:1: an interpolating form right after a number's point (`1.s!`) is not \
                 supported by the source-level scanner"
                    .to_owned()
            ]
        );
        // A field of a name that ends in a digit or a subscript, a longer
        // name, a range, and a prefix apart from the number.
        for text in [
            "x1.s!\"{y}\"",
            "h₁.dbg_trace \"{y}\"",
            "a.1.s!x",
            "a.1.length",
            "1..s!\"{y}\"",
            "1. s!\"{y}\"",
            "1.5 + y",
        ] {
            let source = format!("def x := {text}");
            assert!(lean_unsupported_syntax(&source).is_empty(), "{text}");
        }
        // Apart from the number, the string is interpolated, as in Lean.
        assert_eq!(
            lean_forbidden_tokens("def x := f 1. s!\"{sorry}\""),
            vec![(1, "sorry".to_owned())]
        );
    }

    /// An interpolated string's `{...}` is code, so a `sorry` there is found;
    /// its text, an escaped `\{`, and a plain string's braces are not.
    #[test]
    fn interpolated_strings_expose_their_code() {
        let found = |text: &str| !lean_forbidden_tokens(&format!("def x := {text}\n")).is_empty();
        for exposed in [
            "s!\"hello {sorry}\"",
            "m!\"{sorry}\"",
            "f!\"{sorry}\"",
            "s! \"{sorry}\"",
            "s!\"{{sorry}}\"",
            "s!\"{f \"}\" ++ sorry}\"",
            "s!\"a {s!\"b {sorry}\"} c\"",
            "s!\"{x}\n{sorry}\"",
            "s!\"{sorry",
            "s!\"{ {a := 1}.b sorry }\"",
            // Comments between the prefix and its string are whitespace to
            // Lean, so the string is still interpolated.
            "s! /- doc -/ \"{sorry}\"",
            "s! -- note\n \"{sorry}\"",
            "s! /- a /- nested -/ b -/\"{sorry}\"",
            "m! -- one\n  -- two\n  /- three -/\n  \"{sorry}\"",
            // After a token that cannot start an identifier (`!`, a number),
            // a prefix starts a word of its own.
            "!s!\"{sorry}\"",
            "1 + 2s!\"{sorry}\"",
            // `..` and `...` are range tokens, not a field's dot.
            "a..s!\"{sorry}\"",
            "a...s!\"{sorry}\"",
        ] {
            assert!(found(exposed), "`{exposed}` hid its sorry");
        }
        // Lean reads a string after `panic!` or a log function as a plain
        // one, whose `{` opens nothing: the code after it is still code. So
        // does the scan after every interpolating form it does not follow
        // (`dbg_trace`, `trace[a]`, ...: each refuses the file on its own),
        // after a `trace` apart from its `[` (Lean's token is `trace[`), and
        // after a name inside a longer one.
        for call in [
            "panic! ",
            "logInfo ",
            "logWarning ",
            "logError ",
            "Lean.throwError ",
            "",
            "dbg_trace ",
            "throwErrorAt stx ",
            "trace[a] ",
            "trace [a] ",
            "trace /- c -/[a] ",
            "xtrace[a] ",
            "a.trace[a] ",
            "℘dbg_trace ",
        ] {
            let source =
                format!("def x := {call}\"{{\"\ntheorem t : False := sorry\ndef y := \"z\"\n");
            assert_eq!(
                lean_forbidden_tokens(&source),
                vec![(2, "sorry".to_owned())],
                "{call}"
            );
        }
        for hidden in [
            "\"{sorry}\"",
            "s!\"\\{sorry}\"",
            "xs!\"{sorry}\"",
            "a.s!\"{sorry}\"",
            // `...` and `.s!`, a name after its dot.
            "a....s!\"{sorry}\"",
            "s!\"{x} sorry\"",
            "s!\"{f \"sorry\"}\"",
            "s!\"é {x} sorry ü\"",
            // A `!` inside a comment is no prefix, and a string after an
            // interpolated one is a plain string.
            "s /- ! -/ \"{sorry}\"",
            "s!\"a\" \"{sorry}\"",
            "s! \"a\" -- c\n \"{sorry}\"",
            // Only the whole word is a prefix, and only for the string right
            // after it.
            "my_panic! \"{sorry}\"",
            "a.panic! \"{sorry}\"",
            // `panic!` takes a term and the log functions a value, so their
            // strings are plain ones (Lean 4.36).
            "panic! \"{sorry}\"",
            "panic! -- note\n \"{sorry}\"",
            "logInfo \"{sorry}\"",
            "logWarning \"{sorry}\"",
            "logError \"{sorry}\"",
            // `℘` and `ℓ` are letters to Lean (`isLetterLike`), so these are
            // longer names, not prefixes.
            "℘panic! \"{sorry}\"",
            "℘dbg_trace \"{sorry}\"",
            "ℓs!\"{sorry}\"",
            // A `trace` that is no `trace[` token is a name applied to a list
            // and a plain string.
            "xtrace[a] \"{sorry}\"",
            "trace [a] \"{sorry}\"",
            "a.trace[a] \"{sorry}\"",
            // An escaped identifier's braces are no interpolation's.
            "s!\"{«{»} sorry\"",
        ] {
            assert!(!found(hidden), "`{hidden}` exposed text as code");
        }
        let code = lean_code_only("def x := s!\"a {b} c\"\ndef y := 1");
        assert_eq!(code, "def x := s!   {b}   \ndef y := 1");
        let code = lean_code_only("def x := s! /- d -/ \"a {b} c\"\ndef y := 1");
        assert_eq!(
            code,
            format!("def x := s!{}{{b}}   \ndef y := 1", " ".repeat(12))
        );
    }

    /// A backquote before `s!`, `m!` or `f!` makes a name literal (`` `s! ``
    /// is the `Lean.Name` `s!`), not a prefix, so Lean 4.36 reads the string
    /// after it as a plain one: its `{` opens no interpolation, and the code
    /// after it is still code. ``` ``s! ``` (which Lean refuses, expecting an
    /// identifier after the two backquotes) is no prefix either.
    #[test]
    fn a_name_literal_is_no_interpolating_prefix() {
        for quote in ["`", "``"] {
            for prefix in INTERPOLATING_PREFIXES {
                let source = format!(
                    "import Lean\n\
                     def useName (_ : Lean.Name) (_ : String) := 0\n\
                     def value := useName {quote}{prefix} \"{{\"\n\
                     def «example» : Nat := sorry\n"
                );
                assert_eq!(
                    lean_forbidden_tokens(&source),
                    vec![(4, "sorry".to_owned())],
                    "{source}"
                );
                assert_eq!(
                    lean_unsupported_syntax(&source),
                    vec![(4, ESCAPED_IDENTIFIER)],
                    "{source}"
                );
                let problems = lean_file_problems("Example.lean", &source, &[]);
                assert!(
                    problems
                        .iter()
                        .any(|problem| problem.starts_with("Example.lean:4: escaped identifier")),
                    "{problems:?}"
                );
                assert!(
                    problems
                        .iter()
                        .any(|problem| problem.starts_with("Example.lean:4: `sorry`")),
                    "{problems:?}"
                );
                let text = format!("def x := useName {quote}{prefix} \"{{sorry}}\"\n");
                assert!(lean_forbidden_tokens(&text).is_empty(), "{text}");
            }
        }
        // A quoted `sorry` or `dbg_trace` is still found and refused: a name
        // literal hides no code, so reading one as a word is the safe side.
        assert_eq!(
            lean_forbidden_tokens("def x := `sorry\n"),
            vec![(1, "sorry".to_owned())]
        );
        assert_eq!(
            lean_unsupported_syntax("def x := `dbg_trace \"{x}\"\n"),
            vec![(1, "dbg_trace")]
        );
    }

    /// Every interpolating form but `s!`, `m!` and `f!` refuses the file, as a
    /// whole identifier anywhere in its code, an interpolation included, with
    /// or without a `sorry` after it: the scan reads its string as a plain
    /// one, so a `"{"` there would hide the code Lean reads after it.
    #[test]
    fn unsupported_interpolating_forms_refuse_the_file() {
        let refused =
            |text: &str| lean_unsupported_syntax(&format!("def x := {text}\ndef y := 1\n"));
        for (text, what) in [
            (
                "throwErrorAt s! /- ok -/ \"here\" \"{(sorry : Nat)}\"",
                "throwErrorAt",
            ),
            (
                "throwErrorAt (do throwErrorAt stx \"{(sorry : Nat)}\") \"...\"",
                "throwErrorAt",
            ),
            (
                "throwErrorAt (Syntax.mkStrLit s!\"here\") \"{(sorry : Nat)}\"",
                "throwErrorAt",
            ),
            ("trace[Meta.debug] \"{(sorry : Nat)}\"", "trace["),
            ("dbg_trace \"value {(sorry : Nat)}\"; 0", "dbg_trace"),
            ("println! \"{(sorry : Nat)}\"", "println!"),
            ("Macro.trace[a] \"{sorry}\"", "Macro.trace["),
            ("trace_goal[a] \"{sorry}\"", "trace_goal["),
            ("reportIssue! \"{sorry}\"", "reportIssue!"),
            // Inside an interpolation, and after a token that starts no
            // identifier.
            ("s!\"{dbg_trace \"a\"; 1}\"", "dbg_trace"),
            ("!dbg_trace \"{x}\"", "dbg_trace"),
            ("f (println! \"{x}\")", "println!"),
        ] {
            let found = refused(text);
            assert!(found.contains(&(1, what)), "`{text}`: {found:?}");
            assert!(
                found.iter().all(|&found| found == (1, what)),
                "`{text}`: {found:?}"
            );
        }
        for word in UNSUPPORTED_WORDS {
            assert_eq!(
                refused(&format!("{word} \"{{x}}\"")),
                vec![(1, *word)],
                "{word}"
            );
        }
        for token in UNSUPPORTED_BRACKETED {
            assert_eq!(
                refused(&format!("{token}a] \"{{x}}\"")),
                vec![(1, *token)],
                "{token}"
            );
        }
        // Refused when its message hides the `sorry` from the scan, and said
        // so whatever else the file holds.
        let source = "def x := throwErrorAt s! /- ok -/ \"here\" \"{(sorry : Nat)}\"\n";
        assert!(lean_forbidden_tokens(source).is_empty());
        assert_eq!(
            lean_file_problems("A.lean", source, &[]),
            vec![
                "A.lean:1: `throwErrorAt` takes an interpolated string, which the source-level \
                 scanner does not follow"
                    .to_owned()
            ]
        );
        // Not one of them: a longer name, a field or qualified name, a
        // `trace` apart from its `[`, a word in a comment or a literal.
        for text in [
            "xdbg_trace \"{sorry}\"",
            "a.dbg_trace \"{sorry}\"",
            "℘dbg_trace \"{sorry}\"",
            "dbg_trace' \"{sorry}\"",
            "xtrace[a] \"{sorry}\"",
            "a.trace[a] \"{sorry}\"",
            "℘trace[a] \"{sorry}\"",
            "Lean.Macro.trace[a] \"{sorry}\"",
            "trace [a] \"{\"",
            "trace /- c -/[a] \"{\"",
            "trace",
            "Lean.throwError \"{sorry}\"",
            "x.println! \"{sorry}\"",
            "throwErrorAtX stx \"{sorry}\"",
            "panic! \"{\"",
            "logInfo \"{\"",
            "1 -- dbg_trace \"{\"",
            "\"throwError trace[a] v!\"",
            "/- println! -/ 1",
        ] {
            assert_eq!(refused(text), vec![], "`{text}`");
        }
        // A plain string's `{` opens nothing, so the `sorry` after it is
        // still found.
        for call in ["trace [a] ", "panic! ", "xtrace[a] ", "℘dbg_trace "] {
            let source = format!("def x := {call}\"{{\"\n  sorry\n");
            assert!(lean_unsupported_syntax(&source).is_empty(), "{call}");
            assert_eq!(
                lean_forbidden_tokens(&source),
                vec![(2, "sorry".to_owned())],
                "{call}"
            );
        }
    }

    /// An escaped identifier refuses the file, wherever it stands in code and
    /// whatever it holds. The scan still keeps it as one token through its
    /// first `»`, as Lean reads it, so a `--`, `/-`, `"`, `'` or `r"` inside
    /// opens no comment or literal and the code after it is still read, a
    /// `sorry` there included. Unclosed, the rest is code.
    #[test]
    fn an_escaped_identifier_refuses_the_file() {
        let message = "A.lean:1: escaped identifier `«...»` is not supported by the source-level \
                       scanner"
            .to_owned();
        for name in [
            "«has--dash»",
            "«a\"b»",
            "«/-»",
            "«'»",
            "«r\"»",
            "«a b»",
            "«}»",
        ] {
            let source = format!("def {name} : Nat := sorry\ndef y := 1\n");
            assert_eq!(
                lean_unsupported_syntax(&source),
                vec![(1, ESCAPED_IDENTIFIER)],
                "{name}"
            );
            assert_eq!(
                lean_forbidden_tokens(&source),
                vec![(1, "sorry".to_owned())],
                "{name}"
            );
            assert!(lean_code_only(&source).contains(name), "{name}");
        }
        for source in [
            "def «has sorry» : Nat := 1\n",
            "def «has--dash» : Nat := sorry\n",
            "def x := { mainnet with Y := «(», X := 9, Z := «)» }\n",
            "def x := s!\"{«x»}\"\n",
            "def x := y»\n",
            "def «oops : Nat := 1 -- sorry\n",
        ] {
            let problems = lean_file_problems("A.lean", source, &[]);
            assert!(problems.contains(&message), "{source}: {problems:?}");
        }
        // Refused for it alone in a file with no other problem.
        assert_eq!(
            lean_file_problems("A.lean", "def «a b» : Nat := 1\n", &[]),
            vec![message]
        );
        assert_eq!(
            lean_forbidden_tokens("def «oops : Nat := 1 -- sorry\n"),
            vec![(1, "sorry".to_owned())]
        );
        assert_eq!(
            lean_forbidden_tokens("def x := s!\"{«}»} {sorry}\"\n"),
            vec![(1, "sorry".to_owned())]
        );
        // Outside code, a `«` is text: in a comment or a literal it opens
        // nothing and refuses nothing.
        let source = "-- «\ndef x := \"«\" -- sorry\n/- « -/\ndef c := '«'\ndef r := r\"»\"\n";
        assert!(lean_forbidden_tokens(source).is_empty());
        assert!(lean_unsupported_syntax(source).is_empty());
    }

    /// A malformed reference or commit is reported alone: nothing in the
    /// checkout is read, so the root, which does not exist, adds no problem
    /// of its own. `committed_file` refuses a path that is not plain before
    /// git runs.
    #[test]
    fn a_malformed_reference_is_refused_before_any_checkout_io() {
        let missing = Path::new("/nonexistent/ethlib-checkout");
        for bad in [
            "/EthLib/A.lean#f",
            "EthLib/../A.lean#f",
            "EthLib//A.lean#f",
            "EthLib/./A.lean#f",
            "EthLib/A\0.lean#f",
            "EthLib/A.txt#f",
            "EthLib/A.lean",
        ] {
            let mut manifest = scratch_manifest(COMMIT);
            manifest.references.push(reference(bad, LeanKind::Def));
            let checkout = check_ethlib_checkout(missing, &manifest, false);
            assert_eq!((checkout.head, checkout.files), (None, 0), "{bad:?}");
            assert!(
                checkout.problems.len() == 1 && checkout.problems[0].contains("is not shaped"),
                "{bad:?}: {:?}",
                checkout.problems
            );
        }
        let checkout = check_ethlib_checkout(missing, &scratch_manifest("--output=/tmp/x"), true);
        assert_eq!(checkout.files, 0);
        assert_eq!(
            checkout.problems,
            vec!["ethlib_commit `--output=/tmp/x` is not 40 lowercase hex digits".to_owned()]
        );
        for path in [
            "../A.lean",
            "/etc/passwd",
            "a//b.lean",
            "a/./b.lean",
            "a\0b.lean",
            "",
        ] {
            let err = committed_file(missing, COMMIT, path).expect_err(path);
            assert!(
                !err.contains("cannot list it"),
                "{path:?} reached git: {err}"
            );
        }
    }

    /// A symbolic link is refused wherever it stands below the root, even to a
    /// copy of the very bytes the commit holds, and a link the commit itself
    /// holds is no file. Each component is opened from its parent's
    /// descriptor with `O_NOFOLLOW` and nothing checks the path beforehand,
    /// so the open itself has to refuse the link, for the file and for a
    /// directory on the way.
    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_refused_even_to_identical_bytes() {
        use std::os::unix::fs::symlink;
        let repo = ScratchRepo::new("ethlib-links");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        symlink("A.lean", repo.0.0.join("EthLib/Link.lean")).expect("linked");
        let pinned = repo.commit("pin");
        let manifest = scratch_manifest(&pinned);
        let error = |path: &str| committed_file(&repo.0.0, &pinned, path).expect_err(path);
        assert!(error("EthLib/Link.lean").contains("a blob of mode 120000"));
        assert!(error("EthLib").contains("a tree of mode 040000"));
        assert_eq!(
            check_ethlib_checkout(&repo.0.0, &manifest, false).problems,
            Vec::<String>::new()
        );

        let elsewhere = ScratchDir::new("ethlib-elsewhere");
        let copy = elsewhere.0.join("A.lean");
        std::fs::write(&copy, LEAN_A).expect("copied");
        let file = repo.0.0.join("EthLib/A.lean");
        std::fs::remove_file(&file).expect("removed");
        symlink(&copy, &file).expect("linked");
        let opened = open_below_root(&repo.0.0, "EthLib/A.lean");
        assert!(
            opened
                .as_ref()
                .is_err_and(|err| err.contains("through no symbolic link")),
            "O_NOFOLLOW followed a link: {opened:?}"
        );
        assert!(error("EthLib/A.lean").contains("through no symbolic link"));
        fails_with(
            &check_ethlib_checkout(&repo.0.0, &manifest, true),
            "EthLib/A.lean: ",
        );
        std::fs::remove_file(&file).expect("removed");
        std::fs::write(&file, LEAN_A).expect("restored");
        assert!(open_below_root(&repo.0.0, "EthLib/A.lean").is_ok());

        // A directory on the way, swapped for a link to a copy of it.
        std::fs::create_dir(elsewhere.0.join("EthLib")).expect("created");
        std::fs::write(elsewhere.0.join("EthLib/A.lean"), LEAN_A).expect("copied");
        std::fs::write(elsewhere.0.join("EthLib/B.lean"), LEAN_B).expect("copied");
        std::fs::rename(repo.0.0.join("EthLib"), repo.0.0.join("moved")).expect("moved");
        symlink(elsewhere.0.join("EthLib"), repo.0.0.join("EthLib")).expect("linked");
        let opened = open_below_root(&repo.0.0, "EthLib/A.lean");
        assert!(
            opened
                .as_ref()
                .is_err_and(|err| err.contains("through no symbolic link")),
            "O_NOFOLLOW followed a directory link: {opened:?}"
        );
        assert!(error("EthLib/A.lean").contains("through no symbolic link"));
        let checkout = check_ethlib_checkout(&repo.0.0, &manifest, false);
        assert_eq!(checkout.files, 0);
        assert_eq!(checkout.problems.len(), 2, "{:?}", checkout.problems);
    }

    /// A FIFO where the commit holds a file is refused at once, not waited on
    /// for a writer that never comes, and so is a directory.
    #[cfg(unix)]
    #[test]
    fn a_fifo_or_a_directory_is_refused_without_blocking() {
        let repo = ScratchRepo::new("ethlib-fifo");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        let pinned = repo.commit("pin");
        let file = repo.0.0.join("EthLib/A.lean");
        for what in ["a FIFO", "a directory"] {
            std::fs::remove_file(&file).expect("removed");
            if what == "a FIFO" {
                let made = Command::new("mkfifo")
                    .arg(&file)
                    .status()
                    .expect("mkfifo runs");
                assert!(made.success(), "mkfifo failed");
            } else {
                std::fs::create_dir(&file).expect("created");
            }
            let (sender, receiver) = std::sync::mpsc::channel();
            let (root, commit) = (repo.0.0.clone(), pinned.clone());
            std::thread::spawn(move || {
                let _ = sender.send(committed_file(&root, &commit, "EthLib/A.lean"));
            });
            let outcome = receiver
                .recv_timeout(std::time::Duration::from_secs(10))
                .unwrap_or_else(|_| panic!("reading {what} waited"));
            let err = outcome.expect_err(what);
            assert!(err.contains("not a regular file"), "{what}: {err}");
            if file.is_dir() {
                std::fs::remove_dir(&file).expect("removed");
            } else {
                std::fs::remove_file(&file).expect("removed");
            }
            std::fs::write(&file, LEAN_A).expect("restored");
        }
    }

    /// `GIT_DIR`, `GIT_WORK_TREE` and the rest of [`GIT_ENVIRONMENT_OVERRIDES`]
    /// exported by whoever runs the checks would point git at another
    /// repository, index or configuration, and `GIT_TEMPLATE_DIR` and
    /// `GIT_DEFAULT_HASH` would give a scratch repository a failing hook and
    /// SHA-256 commits. The test runs itself again as a child process with
    /// them set for the whole process (setting them here would take
    /// `unsafe`), and there every git command still reads the directory it
    /// names.
    #[test]
    fn git_selection_variables_in_the_environment_are_ignored() {
        const CHILD: &str = "SOUNDNESS_GIT_ENVIRONMENT_CHILD";
        let hostile = [
            ("GIT_DIR", "/nonexistent"),
            ("GIT_WORK_TREE", "/nonexistent"),
            ("GIT_INDEX_FILE", "/nonexistent/index"),
            ("GIT_OBJECT_DIRECTORY", "/nonexistent/objects"),
            ("GIT_COMMON_DIR", "/nonexistent"),
            ("GIT_CONFIG_PARAMETERS", "'core.bare=true'"),
            ("GIT_GLOB_PATHSPECS", "1"),
            ("GIT_DEFAULT_HASH", "sha256"),
        ];
        if std::env::var_os(CHILD).is_none() {
            // A template whose pre-commit hook refuses every commit.
            let templates = ScratchDir::new("ethlib-templates");
            let hook = templates.0.join("hooks/pre-commit");
            std::fs::create_dir_all(hook.parent().expect("a parent")).expect("created");
            std::fs::write(&hook, "#!/bin/sh\nexit 1\n").expect("written");
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let executable = std::fs::Permissions::from_mode(0o755);
                std::fs::set_permissions(&hook, executable).expect("made executable");
            }
            let output = Command::new(std::env::current_exe().expect("the test binary"))
                .args([
                    "--exact",
                    "tests::git_selection_variables_in_the_environment_are_ignored",
                    "--test-threads=1",
                ])
                .env(CHILD, "1")
                .envs(hostile)
                .env("GIT_TEMPLATE_DIR", &templates.0)
                .output()
                .expect("the test binary runs");
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "the child run failed:\n{stdout}\n{}",
                String::from_utf8_lossy(&output.stderr)
            );
            return;
        }
        for (variable, value) in hostile {
            assert_eq!(
                std::env::var(variable).as_deref(),
                Ok(value),
                "{variable} is set"
            );
        }
        assert!(
            std::env::var_os("GIT_TEMPLATE_DIR").is_some(),
            "GIT_TEMPLATE_DIR is set"
        );
        let repo = ScratchRepo::new("ethlib-environment");
        repo.write("EthLib/A.lean", LEAN_A);
        repo.write("EthLib/B.lean", LEAN_B);
        let pinned = repo.commit("pin");
        let checkout = check_ethlib_checkout(&repo.0.0, &scratch_manifest(&pinned), false);
        assert_eq!(checkout.problems, Vec::<String>::new());
        assert_eq!(checkout.files, 2);
        assert_eq!(checkout.head.as_deref(), Some(pinned.as_str()));
        let root = repo_root().expect("this checkout's root");
        assert!(root.join(REGISTRY_PATH).is_file(), "{}", root.display());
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
