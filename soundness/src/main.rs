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

use std::collections::{BTreeMap, BTreeSet};
use std::process::ExitCode;

use ethlambda_soundness::{
    PatchHeader, Registry, patch_files, repo_root, tracked_files, unsafe_counts,
};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("plan") => plan(),
        Some("patches") => patches(),
        Some("check-roadmap") => match args.get(1) {
            Some(path) => check_roadmap(path),
            None => Err("usage: soundness-registry check-roadmap <ROADMAP.md>".to_owned()),
        },
        Some("check-changelog") => match args.get(1..) {
            Some([path, milestones @ ..]) if !milestones.is_empty() => {
                check_changelog(path, milestones)
            }
            _ => Err(
                "usage: soundness-registry check-changelog <CHANGELOG.md> <milestone>..."
                    .to_owned(),
            ),
        },
        Some("unsafe-scan") => unsafe_scan(),
        _ => Err(
            "usage: soundness-registry plan | patches | check-roadmap <file> | \
             check-changelog <file> <milestone>... | unsafe-scan"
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
fn check_roadmap(path: &str) -> Result<(), String> {
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read {path}: {err}"))?;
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
fn check_changelog(path: &str, milestones: &[String]) -> Result<(), String> {
    let root = repo_root()?;
    let registry = Registry::load(&root)?;
    let text = std::fs::read_to_string(path).map_err(|err| format!("cannot read {path}: {err}"))?;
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
