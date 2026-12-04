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
process that has read nothing else, and compares the version and the dependency
requirements with what the lockfile's own resolution says. A difference, or an
error from cargo, is a crate a second resolution reads differently.

It needs the dependencies fetched, as any build does, and builds nothing.
"""

import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

# Crates known to fail, each with where the fix is. An entry whose crate no
# longer fails is an error as well, so the list cannot outlive its reason: when
# the pin moves to a revision that carries the fix, the entry has to go.
KNOWN = {
    "ethrex-monitor": "lambdaclass/ethrex#7741",
    "ethrex-repl": "lambdaclass/ethrex#7741",
}


def cargo_metadata(*args):
    """`cargo metadata` with `args`: the parsed output, or cargo's error text."""
    command = ["cargo", "metadata", "--format-version", "1", *args]
    done = subprocess.run(command, capture_output=True, text=True)
    if done.returncode != 0:
        lines = [line for line in done.stderr.splitlines() if line.strip()]
        return None, "\n".join(lines[-8:])
    return json.loads(done.stdout), None


def requirements(package):
    """What a resolution takes from a crate's dependency table, in one order."""
    return sorted(
        (
            dep["name"],
            dep["rename"] or "",
            dep["req"],
            dep["kind"] or "",
            dep["optional"],
            dep["uses_default_features"],
            tuple(sorted(dep["features"])),
            dep["target"] or "",
        )
        for dep in package["dependencies"]
    )


def read_alone(locked):
    """How cargo reads `locked`'s crate from its own manifest, against how the
    lockfile's resolution read it. `None` when the two agree."""
    manifest = locked["manifest_path"]
    alone, error = cargo_metadata("--no-deps", "--manifest-path", manifest)
    if error:
        return error
    own = [package for package in alone["packages"] if package["manifest_path"] == manifest]
    if not own:
        return "cargo places it in a workspace that does not list it"
    if own[0]["version"] != locked["version"]:
        return f"read at version {own[0]['version']}, locked at {locked['version']}"
    if requirements(own[0]) != requirements(locked):
        return "read with other dependency requirements than the locked ones"
    return None


def main():
    resolved, error = cargo_metadata("--locked", "--all-features")
    if error:
        print(f"ERROR: could not resolve the workspace:\n{error}", file=sys.stderr)
        return 1
    from_git = sorted(
        (package for package in resolved["packages"] if (package["source"] or "").startswith("git+")),
        key=lambda package: package["name"],
    )
    with ThreadPoolExecutor(max_workers=8) as pool:
        findings = dict(zip((package["name"] for package in from_git), pool.map(read_alone, from_git)))

    failing = {name: finding for name, finding in findings.items() if finding}
    unexpected = {name: finding for name, finding in failing.items() if name not in KNOWN}
    stale = sorted(name for name in KNOWN if name not in failing)

    for name, finding in sorted(failing.items()):
        if name in KNOWN:
            print(f"known: {name}: fixed by {KNOWN[name]}, not in the pinned revision yet")
    for name, finding in sorted(unexpected.items()):
        print(f"ERROR: {name}: on its own, cargo reads it differently from Cargo.lock:", file=sys.stderr)
        for line in finding.splitlines():
            print(f"    {line}", file=sys.stderr)
    for name in stale:
        where = "is no longer a git dependency" if name not in findings else "reads the same both ways now"
        print(f"ERROR: {name} {where}: take it off KNOWN in {sys.argv[0]}", file=sys.stderr)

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
