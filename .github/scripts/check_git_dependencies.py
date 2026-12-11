#!/usr/bin/env python3
"""Fail if cargo reads a git dependency's crate differently on its own than
`Cargo.lock` records it.

    make git-deps-check

`Cargo.lock` records each crate of a git dependency as cargo read it while
walking that repository once. Cargo finds a crate's workspace by going up from
the crate to the nearest manifest with a `[workspace]` table that does not
exclude it, but it asks the manifests it has already read first. In a
repository with a nested workspace, a crate that sits under the nested one and
belongs to the outer one is therefore read with either workspace's `version`
and inherited dependencies, depending on the order.

A build resolves once and gets the answer the lockfile has. `cargo install
--locked` resolves twice in one process (once to check for yanked crates, once
to build), gets the other answer the second time, and stops:

    failed to select a version for the requirement `ethrex-repl = "*"` (locked to 33.0.0)
    candidate versions found which didn't match: 4.0.0

That is how `cargo install --locked --features include-ethrex` came to fail on
v2.0.0, with nothing in this repository's CI to say so.

The check asks cargo about each such crate from the crate's own manifest, in a
process that has read nothing else, and compares what a resolution takes from
it with what the lockfile's own resolution says: the version, and for every
dependency its requirement and the package it names (the registry, the git
source, or the directory of a crate of the same repository). A difference is a
crate a second resolution reads differently.

So is an error from cargo, for a crate that inherits from a workspace: cargo
then could not say which workspace the crate reads from on its own. A crate
that inherits nothing reads the same under any workspace, so cargo refusing to
load the workspace around it (which `cargo metadata` does and a resolution does
not) says nothing about it, and it passes.

It needs the dependencies fetched, as any build does, and builds nothing.
"""

import json
import os
import re
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

# Crates known to fail, by name and the repository they come from, each with
# where the fix is. An entry none of whose crates fails any more is an error as
# well, so the list cannot outlive its reason: when the pin moves to a revision
# that carries the fix, the entry has to go.
KNOWN = {
    ("ethrex-monitor", "https://github.com/lambdaclass/ethrex"): "lambdaclass/ethrex#7741",
    ("ethrex-repl", "https://github.com/lambdaclass/ethrex"): "lambdaclass/ethrex#7741",
}

# A key a crate takes from its workspace: `version.workspace = true`,
# `foo = { workspace = true }`, `[lints] workspace = true`. Read off the text,
# so one inside a comment counts too, which only keeps a crate checked.
INHERITS = re.compile(r"\bworkspace\s*=\s*true\b")


def cargo_metadata(*args):
    """`cargo metadata` with `args`: the parsed output, or cargo's error text."""
    command = ["cargo", "metadata", "--format-version", "1", *args]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        lines = [line for line in done.stderr.splitlines() if line.strip()]
        return None, "\n".join(lines[-8:]) or f"cargo exited with status {done.returncode} and said nothing"
    return json.loads(done.stdout), None


def repository(package):
    """The repository a git package comes from, without the revision."""
    return package["source"][len("git+") :].split("#")[0].split("?")[0]


def known_entry(package):
    """What `KNOWN` names a package by."""
    return (package["name"], repository(package))


def label(package):
    return f"{package['name']} {package['version']} ({repository(package)})"


def requirements(package, crate_dirs=None):
    """What a resolution takes from a crate's dependency table: for each
    dependency, what is asked of it and the package it names, in one order.

    The two readings name a crate of the dependency's own repository in
    different ways: cargo reading the crate alone gives the crate's directory,
    and the lockfile's resolution gives the repository's source. `crate_dirs`,
    passed for the lockfile's reading, maps `(source, name)` to the directory
    of the crate that resolution chose, so both come out as a directory. A
    crate the resolution did not take (a dev-dependency of a dependency) has
    no directory there: `None`, which `differences` lets match any.
    """
    rows = []
    for dep in package["dependencies"]:
        asked = (
            dep["name"],
            dep["rename"] or "",
            dep["req"],
            dep["kind"] or "",
            dep["optional"],
            dep["uses_default_features"],
            tuple(sorted(dep["features"])),
            dep["target"] or "",
        )
        if dep.get("path"):
            named = ("directory", os.path.normpath(dep["path"]))
        elif crate_dirs is not None and dep["source"] == package["source"]:
            named = ("directory", crate_dirs.get((dep["source"], dep["name"])))
        else:
            named = ("source", " ".join(filter(None, (dep["source"], dep.get("registry")))) or "no source")
        rows.append((asked, named))
    return sorted(rows, key=lambda row: (row[0], str(row[1])))


def differences(alone, locked):
    """The dependencies the two readings disagree on, as lines to print."""
    asked_alone, asked_locked = [row[0] for row in alone], [row[0] for row in locked]
    if asked_alone != asked_locked:
        only_alone = sorted(set(asked_alone) - set(asked_locked))
        only_locked = sorted(set(asked_locked) - set(asked_alone))
        lines = [
            f'read with `{name} = "{req}"`, which the locked reading does not have'
            for name, _, req, *_ in only_alone
        ]
        lines += [
            f'locked with `{name} = "{req}"`, which the reading alone does not have'
            for name, _, req, *_ in only_locked
        ]
        return lines or ["read with the same dependencies a different number of times"]
    lines = []
    for (asked, named_alone), (_, named_locked) in zip(alone, locked):
        unresolved = named_locked == ("directory", None) and named_alone[0] == "directory"
        if named_alone != named_locked and not unresolved:
            lines.append(f"`{asked[0]}` read from {named_alone[1]}, locked from {named_locked[1]}")
    return lines


def inherits_nothing(manifest):
    """Whether the crate at `manifest` takes no key from a workspace."""
    with open(manifest, encoding="utf-8") as file:
        return INHERITS.search(file.read()) is None


def read_alone(locked, crate_dirs):
    """How cargo reads `locked`'s crate from its own manifest, against how the
    lockfile's resolution read it. `None` when the two agree."""
    manifest = locked["manifest_path"]
    alone, error = cargo_metadata("--no-deps", "--manifest-path", manifest)
    own = [package for package in alone["packages"] if package["manifest_path"] == manifest] if alone else []
    if not own:
        # Cargo did not get as far as the crate: it loads the whole workspace
        # around it first, which a resolution does not. See the module's text.
        if inherits_nothing(manifest):
            return None
        return error or "cargo places it in a workspace that does not list it"
    if own[0]["version"] != locked["version"]:
        return f"read at version {own[0]['version']}, locked at {locked['version']}"
    return "\n".join(differences(requirements(own[0]), requirements(locked, crate_dirs))) or None


def main():
    resolved, error = cargo_metadata("--locked", "--all-features")
    if error:
        print(f"ERROR: could not resolve the workspace:\n{error}", file=sys.stderr)
        return 1
    from_git = sorted(
        (package for package in resolved["packages"] if (package["source"] or "").startswith("git+")),
        key=lambda package: package["id"],
    )
    crate_dirs = {
        (package["source"], package["name"]): os.path.dirname(os.path.normpath(package["manifest_path"]))
        for package in from_git
    }
    with ThreadPoolExecutor(max_workers=8) as pool:
        findings = list(pool.map(lambda package: read_alone(package, crate_dirs), from_git))

    # One result per package, never per name: two packages may share a name
    # (two revisions, two repositories), and one reading well must not hide
    # the other.
    failing = [(package, finding) for package, finding in zip(from_git, findings) if finding]
    unexpected = [(package, finding) for package, finding in failing if known_entry(package) not in KNOWN]
    present = {known_entry(package) for package in from_git}
    still_failing = {known_entry(package) for package, _ in failing}
    stale = sorted(entry for entry in KNOWN if entry not in still_failing)

    for package, _ in failing:
        if known_entry(package) in KNOWN:
            print(f"known: {label(package)}: fixed by {KNOWN[known_entry(package)]}, not in the pinned revision yet")
    for package, finding in unexpected:
        print(f"ERROR: {label(package)}: on its own, cargo reads it differently from Cargo.lock:", file=sys.stderr)
        for line in finding.splitlines():
            print(f"    {line}", file=sys.stderr)
    for entry in stale:
        where = "reads the same both ways now" if entry in present else "is no longer a git dependency"
        print(f"ERROR: {entry[0]} ({entry[1]}) {where}: take it off KNOWN in {sys.argv[0]}", file=sys.stderr)

    if unexpected:
        print(
            "help: `cargo install --locked` fails on such a crate when it is in the build. The fix is in\n"
            "      the dependency's repository: its nested workspace has to exclude the crate, or the\n"
            "      crate has to leave the outer one. Once a fix is on its way, list the crate in KNOWN.",
            file=sys.stderr,
        )
    if unexpected or stale:
        return 1
    print(f"{len(from_git)} crates from git dependencies checked, {len(failing)} known to differ")
    return 0


if __name__ == "__main__":
    sys.exit(main())
