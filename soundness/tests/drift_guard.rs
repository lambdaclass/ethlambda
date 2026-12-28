//! Holds `soundness/invariants.toml` to the tree it describes.
//!
//! The registry is only worth something while it is true: every file it says
//! an invariant covers exists, every test it names exists and can run, and
//! every planted patch is registered, names a test of its invariant and still
//! applies. Each of those can go stale silently (a file renamed, a test given
//! `#[ignore]`, a patch whose context moved), so each is checked here rather
//! than trusted. Whether the named tests actually run and pass, and whether
//! each patch makes its test fail, takes a build of the node and is checked
//! by `verify.sh` and `planted/run.sh`; this file needs only the sources.
//!
//! Every test here loads the registry first, and loading it is the check on
//! each entry's `chain`: the field is required and is `beacon`, `lean` or
//! `shared`, so a registry missing one, or naming another, fails them all.
//!
//! It also holds the tracked Rust sources to the reviewed `unsafe` baseline,
//! and `ethlib_manifest.toml` to the registry's `ethlib_refs`.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use ethlambda_soundness::{
    EthlibManifest, EthlibRole, LeanKind, MILESTONES, PATCHES_DIR, PatchHeader, Registry, SCHEMA,
    Status, TestGroup, UnsafeBaseline, crate_dirs, crate_sources, ethlib_manifest_problems,
    ethlib_ref_problem, git, glob_match, module_path_of, patch_files, repo_root,
    resolve_bin_target, resolve_lib_target, test_attributes_in_module, tracked_files,
    unsafe_counts,
};

fn root() -> PathBuf {
    repo_root().expect("the soundness crate lives in a git checkout")
}

fn registry(root: &Path) -> Registry {
    Registry::load(root).expect("the registry parses")
}

fn fail_on(problems: Vec<String>) {
    assert!(problems.is_empty(), "\n{}\n", problems.join("\n"));
}

#[test]
fn the_registry_is_well_formed() {
    let root = root();
    let registry = registry(&root);
    let mut problems = Vec::new();
    if registry.schema != SCHEMA {
        problems.push(format!("schema {} is not {SCHEMA}", registry.schema));
    }
    // The checks below are only worth their name if they refuse something.
    for malformed in [
        "bin",
        "bin:",
        "bin:a b",
        "bin:src/main",
        "bin:--lib",
        "test",
        "test:",
        "test:a b",
        "test:../x",
        "test:--lib",
        "test:foo*",
    ] {
        let group = TestGroup {
            krate: "ethlambda".to_owned(),
            target: malformed.to_owned(),
            names: Vec::new(),
        };
        if group.cargo_target_args().is_ok() {
            problems.push(format!("`{malformed}` passes for a test target"));
        }
    }
    for malformed in [
        "",
        " EthLib/A.lean#b",
        "EthLib/A.lean#b ",
        "EthLib/A.lean",
        "EthLib/A.lean#",
        "EthLib/A#b",
        ".lean#b",
        "EthLib/.lean#b",
        "EthLib/A.lean#b#c",
        "/EthLib/A.lean#b",
        "EthLib/../A.lean#b",
        "EthLib//A.lean#b",
        "EthLib/./A.lean#b",
        "EthLib/A\0.lean#b",
        "EthLib\\A.lean#b",
    ] {
        if ethlib_ref_problem(malformed).is_none() {
            problems.push(format!("`{malformed}` passes for an EthLib reference"));
        }
    }
    let mut ids = BTreeSet::new();
    for invariant in &registry.invariants {
        let id = &invariant.id;
        if !ids.insert(id.clone()) {
            problems.push(format!("{id} is registered twice"));
        }
        let shaped = id.split_once('-').is_some_and(|(area, number)| {
            !area.is_empty()
                && area.bytes().all(|byte| byte.is_ascii_uppercase())
                && number.len() == 3
                && number.bytes().all(|byte| byte.is_ascii_digit())
        });
        if !shaped {
            problems.push(format!("{id} is not shaped AREA-NNN"));
        }
        if !MILESTONES.contains(&invariant.milestone.as_str()) {
            problems.push(format!(
                "{id}: milestone {} is none of {MILESTONES:?}",
                invariant.milestone
            ));
        }
        if invariant.title.trim().is_empty() || invariant.summary.trim().is_empty() {
            problems.push(format!("{id} needs a title and a summary"));
        }
        let refs = &invariant.ethlib_refs;
        for problem in refs.iter().filter_map(|entry| ethlib_ref_problem(entry)) {
            problems.push(format!("{id}: {problem}"));
        }
        if refs.iter().collect::<BTreeSet<_>>().len() != refs.len() {
            problems.push(format!("{id} names an EthLib reference twice"));
        }
        for group in &invariant.tests {
            if let Err(err) = group.cargo_target_args() {
                problems.push(format!("{id}: {err}"));
            }
            if group.names.is_empty() {
                problems.push(format!(
                    "{id}: a test group in {} names no test",
                    group.krate
                ));
            }
        }
        if invariant.status != Status::Enforced {
            continue;
        }
        let named: usize = invariant.tests.iter().map(|group| group.names.len()).sum();
        if named == 0 {
            problems.push(format!("{id} is enforced but names no test"));
        }
        if invariant.min_executed == 0 || invariant.min_executed > named {
            problems.push(format!(
                "{id}: min_executed {} must be between 1 and the {named} tests named",
                invariant.min_executed
            ));
        }
        if invariant.covers.is_empty() {
            problems.push(format!("{id} is enforced but covers no file"));
        }
        if invariant.planted_patches.is_empty() {
            problems.push(format!("{id} is enforced but has no planted patch"));
        }
    }
    fail_on(problems);
}

#[test]
fn every_covered_path_names_a_tracked_file() {
    let root = root();
    let registry = registry(&root);
    let tracked = tracked_files(&root).expect("git lists the tree");
    let mut problems = Vec::new();
    for invariant in &registry.invariants {
        for pattern in &invariant.covers {
            if !tracked.iter().any(|path| glob_match(pattern, path)) {
                problems.push(format!(
                    "{}: `{pattern}` matches no tracked file",
                    invariant.id
                ));
            }
        }
    }
    fail_on(problems);
}

/// Each name resolves to a `#[test]` or `#[tokio::test]` function in a file
/// of its crate whose module path is a prefix of the name, the rest of the
/// name being the inline modules around the function in that file. Neither is
/// looked for among a macro's tokens. Nothing on the function may keep it from
/// running in a plain `cargo test`: no `#[ignore]`, `#[cfg]` or `#[cfg_attr]`. A
/// disabled enclosing module would get past this, which is why `verify.sh` also
/// requires every name to run.
#[test]
fn every_registered_test_exists_and_is_not_disabled() {
    let root = root();
    let registry = registry(&root);
    let tracked = tracked_files(&root).expect("git lists the tree");
    let dirs = crate_dirs(&root, &tracked).expect("the manifests parse");
    let all_dirs: BTreeSet<&str> = dirs.values().map(String::as_str).collect();
    let mut problems = Vec::new();
    // The check below is only worth its name if it refuses a target that is not
    // there, the library of a package without one included, and finds the one
    // that is.
    let node_dir = &dirs["ethlambda"];
    let node_sources = crate_sources(node_dir, &all_dirs, &tracked);
    for (target, exists) in [
        ("bin:ethlambda", true),
        ("bin:nonexistent", false),
        ("lib", false),
    ] {
        let sources = target_sources(&root, node_dir, &node_sources, target);
        if sources.is_ok() != exists {
            problems.push(format!("`{target}` of ethlambda: {sources:?}"));
        }
    }
    // And if a binary beside a library is not given the library's modules,
    // whose tests `--bin` never runs.
    let monitor_dir = &dirs["event-monitor"];
    let monitor_sources = crate_sources(monitor_dir, &all_dirs, &tracked);
    let library_module = format!("{monitor_dir}/src/collector.rs");
    let monitor_root = (format!("{monitor_dir}/src/main.rs"), String::new());
    if !monitor_sources.contains(&library_module.as_str()) {
        problems.push(format!("{library_module} is gone: check another module"));
    }
    match target_sources(&root, monitor_dir, &monitor_sources, "bin:event-monitor") {
        Ok(sources)
            if sources.contains(&monitor_root)
                && !sources.iter().any(|(file, _)| *file == library_module) => {}
        sources => problems.push(format!("`bin:event-monitor`: {sources:?}")),
    }
    for invariant in &registry.invariants {
        for group in &invariant.tests {
            let Some(crate_dir) = dirs.get(&group.krate) else {
                problems.push(format!(
                    "{}: no tracked Cargo.toml declares package {}",
                    invariant.id, group.krate
                ));
                continue;
            };
            let sources = crate_sources(crate_dir, &all_dirs, &tracked);
            let sources = match target_sources(&root, crate_dir, &sources, &group.target) {
                Ok(sources) => sources,
                Err(err) => {
                    problems.push(format!(
                        "{}: {} {}: {err}",
                        invariant.id, group.krate, group.target
                    ));
                    continue;
                }
            };
            for name in &group.names {
                match locate_test(&root, &sources, name) {
                    Ok(()) => {}
                    Err(err) => problems.push(format!(
                        "{}: {} {} `{name}`: {err}",
                        invariant.id, group.krate, group.target
                    )),
                }
            }
        }
    }
    fail_on(problems);
}

/// The files the tests of `target` can be in, relative to the root, each with
/// the module path it defines there. `sources` are the crate's own.
fn target_sources(
    root: &Path,
    crate_dir: &str,
    sources: &[&str],
    target: &str,
) -> Result<Vec<(String, String)>, String> {
    let prefix = if crate_dir.is_empty() {
        String::new()
    } else {
        format!("{crate_dir}/")
    };
    let files: Vec<&str> = sources
        .iter()
        .map(|source| source.strip_prefix(&prefix).unwrap_or(source))
        .collect();
    let read = |file: &str| {
        let path = format!("{prefix}{file}");
        std::fs::read_to_string(root.join(&path))
            .map_err(|err| format!("cannot read {path}: {err}"))
    };
    let own: Vec<(String, String)> = if target == "lib" {
        resolve_lib_target(&read("Cargo.toml")?, &files, read)?.sources
    } else if let Some(name) = target.strip_prefix("bin:") {
        resolve_bin_target(&read("Cargo.toml")?, &files, name, read)?.sources
    } else if let Some(test) = target.strip_prefix("test:") {
        let file = format!("tests/{test}.rs");
        let dir = format!("tests/{test}/");
        files
            .iter()
            .filter(|path| **path == file || path.starts_with(&dir))
            .filter_map(|file| Some((file.to_string(), module_path_of(file, "tests")?)))
            .collect()
    } else {
        return Err(format!("`{target}` is no test target"));
    };
    Ok(own
        .into_iter()
        .map(|(file, module)| (format!("{prefix}{file}"), module))
        .collect())
}

fn locate_test(root: &Path, sources: &[(String, String)], name: &str) -> Result<(), String> {
    let (module_path, function) = match name.rsplit_once("::") {
        Some((module_path, function)) => (module_path, function),
        None => ("", name),
    };
    let mut found = Vec::new();
    for (source, file_module) in sources {
        // The part of the name below the file's own module: the inline
        // modules around the function.
        let inline = if file_module.is_empty() {
            module_path
        } else if module_path == file_module.as_str() {
            ""
        } else if let Some(rest) = module_path.strip_prefix(&format!("{file_module}::")) {
            rest
        } else {
            continue;
        };
        let text = std::fs::read_to_string(root.join(source))
            .map_err(|err| format!("cannot read {source}: {err}"))?;
        if let Some(attributes) = test_attributes_in_module(&text, inline, function) {
            found.push((source.to_string(), attributes));
        }
    }
    match found.as_slice() {
        [] => Err("no such test function in the crate".to_owned()),
        [(file, attributes)] => {
            if !attributes.is_test {
                Err(format!("{file} defines it without #[test]/#[tokio::test]"))
            } else if !attributes.disabling.is_empty() {
                Err(format!(
                    "{file} disables it: {}",
                    attributes.disabling.join(", ")
                ))
            } else {
                Ok(())
            }
        }
        many => Err(format!(
            "ambiguous: defined in {}",
            many.iter()
                .map(|(file, _)| file.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )),
    }
}

#[test]
fn every_planted_patch_is_registered_and_names_its_invariant() {
    let root = root();
    let registry = registry(&root);
    let files = patch_files(&root).expect("the patches directory lists");
    let mut problems = Vec::new();
    let mut owners: BTreeMap<&str, &str> = BTreeMap::new();
    for invariant in &registry.invariants {
        for patch in &invariant.planted_patches {
            if let Some(other) = owners.insert(patch.as_str(), invariant.id.as_str()) {
                problems.push(format!(
                    "{patch} is registered by both {other} and {}",
                    invariant.id
                ));
            }
        }
    }
    for file in &files {
        let Some(owner) = owners.remove(file.as_str()) else {
            problems.push(format!(
                "{PATCHES_DIR}/{file} is registered by no invariant"
            ));
            continue;
        };
        let path = root.join(PATCHES_DIR).join(file);
        let text = std::fs::read_to_string(&path).expect("a listed patch reads");
        let header = match PatchHeader::parse(&text) {
            Ok(header) => header,
            Err(err) => {
                problems.push(format!("{file}: {err}"));
                continue;
            }
        };
        if header.invariant != owner {
            problems.push(format!(
                "{file} says it plants {}, but {owner} registers it",
                header.invariant
            ));
        }
        let invariant = registry
            .invariants
            .iter()
            .find(|invariant| invariant.id == owner)
            .expect("the owner is registered");
        let expected_is_registered = invariant
            .tests
            .iter()
            .any(|group| group.names.contains(&header.expect));
        if !expected_is_registered {
            problems.push(format!(
                "{file} expects `{}` to fail, which is not a test {owner} names",
                header.expect
            ));
        }
    }
    for (patch, owner) in owners {
        problems.push(format!(
            "{owner} registers {patch}, which is not in {PATCHES_DIR}"
        ));
    }
    fail_on(problems);
}

/// A patch whose context has moved no longer re-introduces anything; it only
/// fails to apply, which a kill run would read as an error rather than as the
/// bug it was meant to plant. Checked against the working tree.
#[test]
fn every_planted_patch_still_applies() {
    let root = root();
    let files = patch_files(&root).expect("the patches directory lists");
    let mut problems = Vec::new();
    for file in &files {
        let path = format!("{PATCHES_DIR}/{file}");
        if let Err(err) = git(&root, &["apply", "--check", &path]) {
            problems.push(format!("{file}: {err}"));
        }
    }
    fail_on(problems);
}

/// Every tracked Rust file holds exactly as many `unsafe` tokens as the
/// reviewed baseline says: a new file with one, or a file with one more,
/// fails until the baseline is updated alongside it (and reviewed). One
/// fewer fails too, so the baseline never claims more than the tree holds.
#[test]
fn unsafe_stays_within_the_reviewed_baseline() {
    let root = root();
    let tracked = tracked_files(&root).expect("git lists the tree");
    let counts = unsafe_counts(&root, &tracked).expect("the sources read");
    let baseline = UnsafeBaseline::load(&root).expect("the baseline parses");
    let mut problems = Vec::new();
    let mut reviewed = BTreeMap::new();
    for file in &baseline.files {
        if file.reason.trim().is_empty() {
            problems.push(format!("{}: the baseline gives no reason", file.path));
        }
        if reviewed.insert(file.path.as_str(), file.count).is_some() {
            problems.push(format!("{} is in the baseline twice", file.path));
        }
    }
    for (path, count) in &counts {
        match reviewed.remove(path.as_str()) {
            None => problems.push(format!("{path} has {count} unreviewed `unsafe` token(s)")),
            Some(allowed) if allowed != *count => problems.push(format!(
                "{path} has {count} `unsafe` token(s), the baseline {allowed}"
            )),
            Some(_) => {}
        }
    }
    for (path, allowed) in reviewed {
        problems.push(format!(
            "{path} is in the baseline with {allowed} `unsafe` token(s) but holds none"
        ));
    }
    fail_on(problems);
}

fn ethlib_manifest(root: &Path) -> EthlibManifest {
    EthlibManifest::load(root).expect("the EthLib manifest parses")
}

/// `ethlib_manifest.toml` describes exactly the EthLib references the registry
/// makes, each under exactly the invariants that name it. Needs no EthLib
/// checkout: whether each reference resolves there, to a declaration of its
/// kind in a file free of `sorry` and `axiom`, is `soundness-registry
/// check-ethlib`'s to say.
#[test]
fn the_ethlib_manifest_matches_the_registry() {
    let root = root();
    fail_on(ethlib_manifest_problems(
        &registry(&root),
        &ethlib_manifest(&root),
    ));
}

/// The check above is only worth its name if it refuses drift on either side,
/// so the real registry and manifest are drifted one way at a time.
#[test]
fn the_ethlib_manifest_check_refuses_a_drifted_copy() {
    type Drift = fn(&mut Registry, &mut EthlibManifest);
    let drifts: [(&str, Drift); 7] = [
        ("a manifest entry dropped", |_, manifest| {
            manifest.references.remove(0);
        }),
        ("an invariant added to an entry", |_, manifest| {
            manifest.references[0].invariants.push("NET-001".to_owned());
        }),
        ("an entry's invariants emptied", |_, manifest| {
            manifest.references[0].invariants.clear();
        }),
        ("an entry no invariant names", |_, manifest| {
            let mut extra = manifest.references[0].clone();
            extra.reference = "EthLib/Unnamed.lean#unnamed".to_owned();
            manifest.references.push(extra);
        }),
        ("a reference dropped from the registry", |registry, _| {
            let invariant = registry
                .invariants
                .iter_mut()
                .find(|invariant| !invariant.ethlib_refs.is_empty())
                .expect("an invariant names an EthLib reference");
            invariant.ethlib_refs.pop();
        }),
        ("a theorem filed as a spec", |_, manifest| {
            let theorem = manifest
                .references
                .iter_mut()
                .find(|entry| entry.kind == LeanKind::Theorem)
                .expect("the manifest lists a theorem");
            theorem.role = EthlibRole::Spec;
        }),
        ("the pinned commit shortened", |_, manifest| {
            manifest.ethlib_commit.truncate(12);
        }),
    ];
    let root = root();
    for (what, drift) in drifts {
        let mut registry = registry(&root);
        let mut manifest = ethlib_manifest(&root);
        drift(&mut registry, &mut manifest);
        assert!(
            !ethlib_manifest_problems(&registry, &manifest).is_empty(),
            "{what} went unnoticed"
        );
    }
}
