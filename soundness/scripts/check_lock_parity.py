#!/usr/bin/env python3
"""Check that the standalone workspaces' lockfiles agree with the root one.

`soundness/` and `fuzz/` keep lockfiles of their own, seeded from the root's.
A crate one of them shares with the root must resolve to exactly what the root
resolves it to (version, source and checksum), so neither tests anything
against a dependency the node does not ship with. A crate only the standalone
workspace uses (fuzz's libFuzzer bindings, say) is not compared.

A path package (no source) is allowed only for the root workspace's own
crates, read from the root `Cargo.toml`'s `[workspace] members`, and for the
standalone workspace's own package. Any other one is refused: a registry
crate swapped for a local path would have nothing to compare, and would test
against code the node does not ship.

`soundness/` must also stay out of the decoders whose nesting limits the node
keeps (see the Makefile's `prost-limit-check`): its lockfile may not contain
`prost` or `serde_json` at all.

Standard library only, and no TOML parser: `Cargo.lock` is written by cargo in
a fixed shape, and Python before 3.11 has no `tomllib`.

Usage: check_lock_parity.py [REPO_ROOT]   (defaults to the current directory)
Exit status 0 when every check passes, 1 otherwise.
"""

import re
import sys
from pathlib import Path

ROOT_LOCK = "Cargo.lock"
STANDALONE_LOCKS = ["soundness/Cargo.lock", "fuzz/Cargo.lock"]
# Crates the soundness lockfile must not contain at all.
FORBIDDEN_IN_SOUNDNESS = {"prost", "serde_json"}

FIELD = re.compile(r'^(name|version|source|checksum) = "(.*)"$')
QUOTED = re.compile(r'"([^"]+)"')
PACKAGE_NAME = re.compile(r'^name = "([^"]+)"$')


def package_name(manifest):
    """The `[package]` name a Cargo.toml declares, or None."""
    in_package = False
    for line in manifest.read_text().splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_package = stripped == "[package]"
            continue
        if in_package:
            match = PACKAGE_NAME.match(stripped)
            if match:
                return match.group(1)
    return None


def workspace_crates(repo):
    """The package names of the root workspace's members.

    Read from the `members = [...]` list of the root `Cargo.toml`'s
    `[workspace]` table, each member's own `[package] name`. A member that
    cannot be read fails the check rather than shrinking the allowed set.
    """
    text = (repo / "Cargo.toml").read_text()
    match = re.search(r"^\[workspace\]$(.*?)^\[", text, re.MULTILINE | re.DOTALL)
    if match is None:
        raise ValueError("the root Cargo.toml has no [workspace] table")
    members = re.search(r"^members = \[(.*?)\]", match.group(1), re.MULTILINE | re.DOTALL)
    if members is None:
        raise ValueError("the root [workspace] table lists no members")
    names = set()
    for member in QUOTED.findall(members.group(1)):
        if any(char in member for char in "*?["):
            raise ValueError(f"workspace member {member} is a glob; list it by path")
        name = package_name(repo / member / "Cargo.toml")
        if name is None:
            raise ValueError(f"workspace member {member} declares no [package] name")
        names.add(name)
    return names


def read_lock(path):
    """Every `[[package]]` of a Cargo.lock as (name, version, source, checksum).

    `source` and `checksum` are empty for a path package.
    """
    packages = []
    current = None
    for line in path.read_text().splitlines():
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {}
            continue
        if current is None:
            continue
        match = FIELD.match(line)
        if match:
            current[match.group(1)] = match.group(2)
    if current is not None:
        packages.append(current)
    resolved = []
    for package in packages:
        if "name" not in package or "version" not in package:
            raise ValueError(f"{path}: a [[package]] without a name or version")
        resolved.append(
            (
                package["name"],
                package["version"],
                package.get("source", ""),
                package.get("checksum", ""),
            )
        )
    if not resolved:
        raise ValueError(f"{path}: no [[package]] entries")
    return resolved


def by_name(packages):
    grouped = {}
    for name, version, source, checksum in packages:
        grouped.setdefault(name, set()).add((version, source, checksum))
    return grouped


def main():
    repo = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    root = by_name(read_lock(repo / ROOT_LOCK))
    members = workspace_crates(repo)
    problems = []
    for relative in STANDALONE_LOCKS:
        path = repo / relative
        if not path.exists():
            problems.append(f"{relative} does not exist")
            continue
        own = package_name(path.parent / "Cargo.toml")
        if own is None:
            problems.append(f"{path.parent / 'Cargo.toml'} declares no [package] name")
            continue
        packages = read_lock(path)
        shared = 0
        for name, entries in sorted(by_name(packages).items()):
            # Path packages carry no source to compare, so only the root
            # workspace's crates and this workspace's own package may be one.
            for version, source, _ in sorted(entries):
                if not source and name not in members and name != own:
                    problems.append(
                        f"{relative}: {name} {version} is a path package, but neither a root "
                        f"workspace member nor {own}"
                    )
            registry_entries = {entry for entry in entries if entry[1]}
            if name not in root or not registry_entries:
                continue
            shared += 1
            missing = registry_entries - root[name]
            for version, source, checksum in sorted(missing):
                root_versions = ", ".join(sorted(entry[0] for entry in root[name]))
                problems.append(
                    f"{relative}: {name} {version} ({source}, {checksum or 'no checksum'}) "
                    f"is not what the root resolves it to ({root_versions})"
                )
        print(
            f"{relative}: {shared} crates shared with {ROOT_LOCK}, compared; "
            f"path packages limited to {len(members)} workspace members and {own}"
        )
        if relative == "soundness/Cargo.lock":
            present = FORBIDDEN_IN_SOUNDNESS & {name for name, *_ in packages}
            for name in sorted(present):
                problems.append(f"{relative} contains {name}, which it must not depend on")
    if problems:
        print("Lockfile parity FAILED:", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    print("Lockfile parity OK")
    return 0


if __name__ == "__main__":
    sys.exit(main())
