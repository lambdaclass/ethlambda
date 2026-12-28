//! `soundness-registry`: what `verify.sh` and `planted/run.sh` read out of the
//! registry, as tab-separated lines a POSIX shell loop can take apart.
//!
//! - `plan`: one line per test group of every enforced invariant:
//!   `id <TAB> crate <TAB> target <TAB> min_executed <TAB> names...` (names
//!   separated by spaces).
//! - `patches`: one line per planted patch: `file <TAB> id <TAB> expect`.
//! - `check-roadmap <file>`: fails unless the registry table in the roadmap
//!   lists every invariant with its milestone, chain and status, and nothing
//!   else.
//! - `check-changelog <file> <milestone>...`: fails unless, for each milestone
//!   named, the changelog's `### <milestone> invariants` table lists every
//!   enforced invariant of that milestone once, with its chain, and nothing
//!   else; and unless every milestone with an enforced invariant is named.
//! - `unsafe-scan`: the `unsafe` token count of every tracked Rust file that
//!   has any, as `path <TAB> count`, to review a baseline change against.
//! - `check-ethlib --ethlib-root <path> [--allow-commit-mismatch]`: a
//!   source-level check of the EthLib references, not a Lean elaboration.
//!   Fails unless `ethlib_manifest.toml` lists exactly the EthLib references
//!   the registry makes, the checkout at `<path>` has `HEAD` at the manifest's
//!   commit (`--allow-commit-mismatch` makes only that a warning), every
//!   referenced file there is byte for byte its blob at that commit, every
//!   reference names one declaration of its kind not marked private in that
//!   text, and no referenced file holds a word by which Lean takes what its
//!   kernel did not check (`sorry`, `axiom`, `native_decide`, ...;
//!   `LEAN_FORBIDDEN_TOKENS`) outside its comments and strings. When the
//!   manifest is malformed or disagrees with the registry, that is all it
//!   reports: nothing in the checkout is read.
//!
//! Arguments are read as the operating system gives them, so a path that is
//! not UTF-8 is still a path; a milestone has to be UTF-8.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ethlambda_soundness::{
    ETHLIB_MANIFEST_PATH, EthlibManifest, EthlibRole, LEAN_FORBIDDEN_TOKENS, PatchHeader, Registry,
    check_ethlib_checkout, ethlib_manifest_problems, patch_files, repo_root, tracked_files,
    unsafe_counts,
};

fn main() -> ExitCode {
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let result = match args.first().and_then(|command| command.to_str()) {
        Some("plan") => plan(),
        Some("patches") => patches(),
        Some("check-roadmap") => match args.get(1) {
            Some(path) => check_roadmap(Path::new(path)),
            None => Err("usage: soundness-registry check-roadmap <ROADMAP.md>".to_owned()),
        },
        Some("check-changelog") => match args.get(1..) {
            Some([path, milestones @ ..]) if !milestones.is_empty() => milestones
                .iter()
                .map(|milestone| {
                    milestone
                        .to_str()
                        .map(str::to_owned)
                        .ok_or_else(|| format!("milestone {milestone:?} is not UTF-8"))
                })
                .collect::<Result<Vec<String>, String>>()
                .and_then(|milestones| check_changelog(Path::new(path), &milestones)),
            _ => Err(
                "usage: soundness-registry check-changelog <CHANGELOG.md> <milestone>..."
                    .to_owned(),
            ),
        },
        Some("unsafe-scan") => unsafe_scan(),
        Some("check-ethlib") => check_ethlib(&args[1..]),
        _ => Err(
            "usage: soundness-registry plan | patches | check-roadmap <file> | \
             check-changelog <file> <milestone>... | unsafe-scan | \
             check-ethlib --ethlib-root <path> [--allow-commit-mismatch]"
                .to_owned(),
        ),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("soundness-registry: {err}");
            ExitCode::FAILURE
        }
    }
}

fn plan() -> Result<(), String> {
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    for invariant in registry.enforced() {
        if invariant.tests.is_empty() {
            return Err(format!("{} is enforced but names no test", invariant.id));
        }
        for group in &invariant.tests {
            // Validated here too, so a bad target fails the plan rather than
            // the shell loop that reads it.
            group.cargo_target_args()?;
            println!(
                "{}\t{}\t{}\t{}\t{}",
                invariant.id,
                group.krate,
                group.target,
                invariant.min_executed,
                group.names.join(" ")
            );
        }
    }
    Ok(())
}

fn patches() -> Result<(), String> {
    let root = repo_root()?;
    for file in patch_files(&root)? {
        let path = root.join(ethlambda_soundness::PATCHES_DIR).join(&file);
        let text = std::fs::read_to_string(&path)
            .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
        let header = PatchHeader::parse(&text).map_err(|err| format!("{file}: {err}"))?;
        println!("{file}\t{}\t{}", header.invariant, header.expect);
    }
    Ok(())
}

/// The roadmap's registry table is the rows whose first cell is an
/// invariant id in backticks:
/// `` | `NET-001` | S0 | Shared | enforced | ... | ``, the columns being id,
/// milestone, chain (`Beacon`, `Lean` or `Shared`) and status.
fn check_roadmap(path: &Path) -> Result<(), String> {
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let path = path.display();
    let mut rows: BTreeMap<String, RoadmapRow> = BTreeMap::new();
    for line in text.lines() {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        // A table row starts and ends with `|`, so the cells sit between two
        // empty ones.
        let Some(id) = cells
            .get(1)
            .and_then(|cell| cell.strip_prefix('`'))
            .and_then(|cell| cell.strip_suffix('`'))
        else {
            continue;
        };
        if !id.contains('-') {
            continue;
        }
        // id, milestone, chain, status and the title, between the two
        // empty cells.
        if cells.len() < 7 {
            return Err(format!(
                "{path} lists {id} with {} columns; the table has id, milestone, chain, status \
                 and invariant",
                cells.len().saturating_sub(2)
            ));
        }
        let row = RoadmapRow {
            milestone: cells[2].to_owned(),
            chain: cells[3].to_owned(),
            status: cells[4].to_owned(),
        };
        if rows.insert(id.to_owned(), row).is_some() {
            return Err(format!("{path} lists {id} twice"));
        }
    }
    let mut problems = Vec::new();
    for invariant in &registry.invariants {
        match rows.remove(&invariant.id) {
            None => problems.push(format!("{} is missing from {path}", invariant.id)),
            Some(row) => {
                let expected = RoadmapRow {
                    milestone: invariant.milestone.clone(),
                    chain: invariant.chain.label().to_owned(),
                    status: invariant.status.as_str().to_owned(),
                };
                if row != expected {
                    problems.push(format!(
                        "{path} lists {} as {}/{}/{}, the registry as {}/{}/{}",
                        invariant.id,
                        row.milestone,
                        row.chain,
                        row.status,
                        expected.milestone,
                        expected.chain,
                        expected.status,
                    ));
                }
            }
        }
    }
    for id in rows.keys() {
        problems.push(format!("{path} lists {id}, which the registry does not"));
    }
    if problems.is_empty() {
        println!(
            "{path}: registry table matches {} invariants",
            registry.invariants.len()
        );
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

/// [`check_changelog_table`] for each of `milestones`, which have to be all the
/// ones with an enforced invariant: a milestone left out here would have its
/// table drift unseen.
fn check_changelog(path: &Path, milestones: &[String]) -> Result<(), String> {
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    let text = std::fs::read_to_string(path)
        .map_err(|err| format!("cannot read {}: {err}", path.display()))?;
    let path = path.display().to_string();
    let path = path.as_str();
    let mut problems = Vec::new();
    for milestone in milestones {
        match check_changelog_table(&registry, &text, path, milestone) {
            Ok(summary) => println!("{summary}"),
            Err(err) => problems.push(err),
        }
    }
    let unchecked: BTreeSet<&str> = registry
        .enforced()
        .map(|invariant| invariant.milestone.as_str())
        .filter(|milestone| !milestones.iter().any(|named| named == milestone))
        .collect();
    for milestone in unchecked {
        problems.push(format!(
            "{milestone} has enforced invariants, and its table in {path} was not checked"
        ));
    }
    if problems.is_empty() {
        Ok(())
    } else {
        Err(problems.join("\n"))
    }
}

/// The changelog's `### <milestone> invariants` table: the rows, up to the
/// next heading, whose first cell is an invariant id in backticks:
/// `` | `NET-001` | Shared | <root cause> | <what holds now> | ``. Every
/// enforced invariant of the milestone must be there once with its chain
/// (`Beacon`, `Lean` or `Shared`), and no other id may be.
///
/// Returns the line to print when it does.
fn check_changelog_table(
    registry: &Registry,
    text: &str,
    path: &str,
    milestone: &str,
) -> Result<String, String> {
    let heading = format!("### {milestone} invariants");
    let mut lines = text.lines().skip_while(|line| line.trim() != heading);
    if lines.next().is_none() {
        return Err(format!("{path} has no `{heading}` section"));
    }
    let mut rows: BTreeMap<String, String> = BTreeMap::new();
    for line in lines.take_while(|line| !line.starts_with('#')) {
        let cells: Vec<&str> = line.split('|').map(str::trim).collect();
        let Some(id) = cells
            .get(1)
            .and_then(|cell| cell.strip_prefix('`'))
            .and_then(|cell| cell.strip_suffix('`'))
        else {
            continue;
        };
        // id, chain, root cause and what holds now, between the two empty
        // cells a table row starts and ends with.
        if cells.len() < 6 {
            return Err(format!(
                "{path} lists {id} with {} columns; the table has id, chain, root cause and \
                 what holds now",
                cells.len().saturating_sub(2)
            ));
        }
        if rows.insert(id.to_owned(), cells[2].to_owned()).is_some() {
            return Err(format!("{path} lists {id} twice under `{heading}`"));
        }
    }
    let mut problems = Vec::new();
    let mut expected = 0;
    for invariant in registry
        .enforced()
        .filter(|invariant| invariant.milestone == milestone)
    {
        expected += 1;
        match rows.remove(&invariant.id) {
            None => problems.push(format!(
                "{} is enforced in {milestone} but missing from `{heading}` in {path}",
                invariant.id
            )),
            Some(chain) if chain != invariant.chain.label() => problems.push(format!(
                "{path} lists {} as {chain}, the registry as {}",
                invariant.id,
                invariant.chain.label()
            )),
            Some(_) => {}
        }
    }
    for id in rows.keys() {
        problems.push(format!(
            "{path} lists {id} under `{heading}`, which is not an enforced {milestone} invariant"
        ));
    }
    if expected == 0 {
        problems.push(format!("the registry enforces no {milestone} invariant"));
    }
    if problems.is_empty() {
        Ok(format!(
            "{path}: `{heading}` matches the registry's {expected} enforced invariants"
        ))
    } else {
        Err(problems.join("\n"))
    }
}

/// One invariant's row in the roadmap's registry table, as written there.
#[derive(Debug, PartialEq, Eq)]
struct RoadmapRow {
    milestone: String,
    chain: String,
    status: String,
}

fn unsafe_scan() -> Result<(), String> {
    let root = repo_root()?;
    let tracked = tracked_files(&root)?;
    for (path, count) in unsafe_counts(&root, &tracked)? {
        println!("{path}\t{count}");
    }
    Ok(())
}

const CHECK_ETHLIB_USAGE: &str =
    "usage: soundness-registry check-ethlib --ethlib-root <path> [--allow-commit-mismatch]";

/// `check-ethlib`: the manifest against the registry, then every reference
/// against the EthLib checkout at `--ethlib-root`. Every problem of a step is
/// reported, not only the first, and a manifest with any problem stops the
/// command before anything in the checkout is read.
fn check_ethlib(args: &[OsString]) -> Result<(), String> {
    let mut ethlib_root = None;
    let mut allow_commit_mismatch = false;
    let mut args = args.iter();
    while let Some(arg) = args.next() {
        match arg.to_str() {
            Some("--ethlib-root") => match args.next() {
                Some(path) => ethlib_root = Some(PathBuf::from(path)),
                None => return Err(CHECK_ETHLIB_USAGE.to_owned()),
            },
            Some("--allow-commit-mismatch") => allow_commit_mismatch = true,
            _ => return Err(CHECK_ETHLIB_USAGE.to_owned()),
        }
    }
    let Some(ethlib_root) = ethlib_root else {
        return Err(CHECK_ETHLIB_USAGE.to_owned());
    };
    if ethlib_root.as_os_str() == OsStr::new("") {
        return Err(CHECK_ETHLIB_USAGE.to_owned());
    }
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    let manifest = EthlibManifest::load(&root)?;
    let problems = ethlib_manifest_problems(&registry, &manifest);
    if !problems.is_empty() {
        return Err(problems.join("\n"));
    }
    let checkout = check_ethlib_checkout(&ethlib_root, &manifest, allow_commit_mismatch);
    if let Some(mismatch) = &checkout.commit_mismatch {
        eprintln!("warning (--allow-commit-mismatch): {mismatch}");
    }
    if !checkout.problems.is_empty() {
        return Err(checkout.problems.join("\n"));
    }
    let pinned = &manifest.ethlib_commit;
    let head = match &checkout.commit_mismatch {
        None => "at the pinned commit".to_owned(),
        Some(_) => format!(
            "at {}, NOT the pinned commit",
            checkout.head.as_deref().unwrap_or("an unknown commit")
        ),
    };
    let proofs = manifest
        .references
        .iter()
        .filter(|entry| entry.role == EthlibRole::Proof)
        .count();
    let invariants: BTreeSet<&str> = manifest
        .references
        .iter()
        .flat_map(|entry| entry.invariants.iter().map(String::as_str))
        .collect();
    println!(
        "{ETHLIB_MANIFEST_PATH}: {} references ({} definitions, {proofs} theorems) of {} \
         invariants checked in the source of {} files of {} ({head}), each byte for byte its \
         blob at {pinned}: each names one declaration of its kind not marked private, and no \
         file holds {} outside comments and strings, nor syntax the scan does not read as Lean \
         does. A source-level check: Lean did not elaborate these files",
        manifest.references.len(),
        manifest.references.len() - proofs,
        invariants.len(),
        checkout.files,
        ethlib_root.display(),
        LEAN_FORBIDDEN_TOKENS.join(", "),
    );
    Ok(())
}
