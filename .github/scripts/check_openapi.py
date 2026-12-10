#!/usr/bin/env python3
"""Verify ethlambda Beacon API and Keymanager API routes against pinned official OpenAPI specs.

Checks:
  1. Every production Axum `.route(...)` in `crates/net/rpc/src/beacon/` matches a path
     (including exact path parameter names) and allowed HTTP method(s) in the pinned
     `ethereum/beacon-APIs` OpenAPI JSON specification.
  2. Every production Axum `.route(...)` in `crates/validator/src/http_api/` matches a path
     and allowed HTTP method(s) in the pinned `ethereum/keymanager-APIs` OpenAPI JSON
     specification, and 100% of Keymanager paths remain covered.
  3. No duplicate `(path, method)` registrations exist across router files (which would
     panic at runtime in Axum).

Uses Python 3 stdlib only (no external pip dependencies). Downloaded OpenAPI JSON files
are verified against pinned SHA-256 digests before parsing.
"""

from __future__ import annotations

import argparse
import glob
import hashlib
import json
import os
import re
import sys
import tempfile
import urllib.request
from pathlib import Path

SPECS = {
    "beacon": {
        "name": "ethereum/beacon-APIs",
        "version": "v5.0.0-beta.0",
        "url": "https://github.com/ethereum/beacon-APIs/releases/download/v5.0.0-beta.0/beacon-node-oapi.json",
        "sha256": "c104d962349c5c1aba2099b72e84a81cb7a98f25bb297891b752761ab3056820",
        "filename": "beacon-node-oapi-v5.0.0-beta.0.json",
    },
    "keymanager": {
        "name": "ethereum/keymanager-APIs",
        "version": "v1.2.0-alpha.0",
        "url": "https://github.com/ethereum/keymanager-APIs/releases/download/v1.2.0-alpha.0/keymanager-oapi.json",
        "sha256": "e93bfe1f84a6388d1ddf7531dc0de528f406a6d7d08e2d76df921ff95ca98375",
        "filename": "keymanager-oapi-v1.2.0-alpha.0.json",
    },
}

HTTP_METHODS = ("get", "post", "put", "delete", "patch", "head", "options", "trace")
EXCLUDED_FILENAMES = {"mock_relay.rs", "scale_tests.rs", "tests.rs"}


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def load_spec(kind: str, cache_dir: Path) -> dict:
    meta = SPECS[kind]
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / meta["filename"]

    if not target.exists() or sha256_file(target) != meta["sha256"]:
        tmp = target.with_suffix(".tmp")
        req = urllib.request.Request(
            meta["url"],
            headers={"User-Agent": "ethlambda-openapi-check/1.0"},
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            tmp.write_bytes(resp.read())
        actual = sha256_file(tmp)
        if actual != meta["sha256"]:
            tmp.unlink(missing_ok=True)
            raise RuntimeError(
                f"SHA-256 mismatch for {meta['name']}@{meta['version']}: "
                f"expected {meta['sha256']}, got {actual}"
            )
        tmp.replace(target)

    with target.open("r", encoding="utf-8") as fh:
        return json.load(fh)


def _skip_rust_non_code(src: str, i: int) -> int:
    """If `src[i:]` begins a Rust comment, string, raw string, or char literal,
    return the index right after it; otherwise return `i`.
    """
    n = len(src)
    ch = src[i]

    # Line comment
    if ch == "/" and i + 1 < n and src[i + 1] == "/":
        nl = src.find("\n", i + 2)
        return n if nl == -1 else nl + 1

    # Nested block comment
    if ch == "/" and i + 1 < n and src[i + 1] == "*":
        depth = 1
        j = i + 2
        while j < n and depth > 0:
            if src[j] == "/" and j + 1 < n and src[j + 1] == "*":
                depth += 1
                j += 2
            elif src[j] == "*" and j + 1 < n and src[j + 1] == "/":
                depth -= 1
                j += 2
            else:
                j += 1
        return j

    # Raw string literal: r"...", r#"..."#, br#"..."#
    if ch in ("r", "b"):
        j = i + 1 if ch == "r" else (i + 2 if i + 1 < n and src[i + 1] == "r" else -1)
        if j != -1:
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                end_tok = '"' + "#" * hashes
                end = src.find(end_tok, j + 1)
                return n if end == -1 else end + len(end_tok)

    # Normal or byte string literal
    if ch == '"' or (ch == "b" and i + 1 < n and src[i + 1] == '"'):
        j = i + (2 if ch == "b" else 1)
        while j < n:
            if src[j] == "\\":
                j += 2
            elif src[j] == '"':
                return j + 1
            else:
                j += 1
        return n

    # Char literal (avoid lifetimes like `'a` or `'static`)
    if ch == "'" and i + 2 < n:
        if src[i + 1] == "\\" and i + 3 < n:
            end = src.find("'", i + 3)
            if end != -1 and end - i <= 12:
                return end + 1
        elif src[i + 2] == "'":
            return i + 3

    return i


def _find_matching(src: str, open_idx: int, open_ch: str, close_ch: str) -> int:
    """Find the index right after the delimiter matching `src[open_idx]`,
    skipping Rust comments, strings, raw strings, and char literals.
    """
    n = len(src)
    depth = 1
    i = open_idx + 1
    while i < n and depth > 0:
        nxt = _skip_rust_non_code(src, i)
        if nxt != i:
            i = nxt
            continue
        if src[i] == open_ch:
            depth += 1
        elif src[i] == close_ch:
            depth -= 1
        i += 1
    return i


def _split_top_level_commas(text: str) -> list[str]:
    """Split `text` on commas at delimiter depth 0 (outside strings/parens)."""
    parts: list[str] = []
    depth = 0
    start = 0
    i = 0
    n = len(text)
    while i < n:
        nxt = _skip_rust_non_code(text, i)
        if nxt != i:
            i = nxt
            continue
        ch = text[i]
        if ch in ("(", "[", "{"):
            depth += 1
        elif ch in (")", "]", "}"):
            depth = max(0, depth - 1)
        elif ch == "," and depth == 0:
            parts.append(text[start:i].strip())
            start = i + 1
        i += 1
    parts.append(text[start:].strip())
    return parts


def _is_test_only_cfg(code: str, start: int) -> int:
    """If `code[start:]` is a test-only `#[cfg(...)]` attribute (e.g., `#[cfg(test)]`
    or `#[cfg(all(test, ...))]`), return the index right after `]`; else -1.
    """
    if not code.startswith("#[cfg(", start):
        return -1
    end_paren = _find_matching(code, start + len("#[cfg"), "(", ")")
    if end_paren >= len(code) or code[end_paren] != "]":
        return -1
    inner = code[start + len("#[cfg(") : end_paren - 1].strip()
    if inner == "test":
        return end_paren + 1
    if inner.startswith("all(") and inner.endswith(")"):
        parts = _split_top_level_commas(inner[4:-1])
        if "test" in parts:
            return end_paren + 1
    return -1


def strip_comments_and_cfg_test(src: str) -> str:
    """Strip Rust comments and test-only `#[cfg(...)]` items while preserving string literals."""
    clean_parts: list[str] = []
    n = len(src)
    i = 0
    while i < n:
        ch = src[i]
        if ch == "/" and i + 1 < n and src[i + 1] in ("/", "*"):
            nxt = _skip_rust_non_code(src, i)
            clean_parts.append(" ")
            i = nxt
            continue
        nxt = _skip_rust_non_code(src, i)
        if nxt != i:
            clean_parts.append(src[i:nxt])
            i = nxt
            continue
        clean_parts.append(ch)
        i += 1
    code = "".join(clean_parts)

    out: list[str] = []
    m = len(code)
    i = 0
    while i < m:
        nxt = _skip_rust_non_code(code, i)
        if nxt != i:
            out.append(code[i:nxt])
            i = nxt
            continue
        after_attr = _is_test_only_cfg(code, i)
        if after_attr != -1:
            j = after_attr
            while j < m:
                sk = _skip_rust_non_code(code, j)
                if sk != j:
                    j = sk
                    continue
                if code[j] == ";":
                    j += 1
                    break
                if code[j] == "{":
                    j = _find_matching(code, j, "{", "}")
                    # Handle `#[cfg(test)] use foo::{a, b};` trailing semicolon
                    k = j
                    while k < m and code[k].isspace():
                        k += 1
                    if k < m and code[k] == ";":
                        j = k + 1
                    break
                j += 1
            i = j
            continue
        out.append(code[i])
        i += 1
    return "".join(out)


def _extract_top_level_methods(handler_expr: str) -> list[str]:
    """Extract Axum HTTP method-router calls (e.g. `get(...)`, `.post(...)`)
    at top-level expression depth only, ignoring calls inside handler closures.
    """
    methods: set[str] = set()
    n = len(handler_expr)
    i = 0
    while i < n:
        nxt = _skip_rust_non_code(handler_expr, i)
        if nxt != i:
            i = nxt
            continue
        ch = handler_expr[i]
        if ch in ("(", "{", "["):
            close = { "(": ")", "{": "}", "[": "]" }[ch]
            i = _find_matching(handler_expr, i, ch, close)
            continue
        if ch.isalpha() or ch == "_":
            j = i + 1
            while j < n and (handler_expr[j].isalnum() or handler_expr[j] == "_"):
                j += 1
            ident = handler_expr[i:j]
            k = j
            while k < n and handler_expr[k].isspace():
                k += 1
            if k < n and handler_expr[k] == "(":
                end = _find_matching(handler_expr, k, "(", ")")
                if ident in HTTP_METHODS:
                    methods.add(ident)
                elif ident == "merge":
                    # Handle `get(...).merge(post(...))` method-router composition.
                    methods.update(_extract_top_level_methods(handler_expr[k + 1 : end - 1]))
                # Skip the entire call argument list so nested calls like
                # `cache.get("k")` inside closures are never inspected.
                i = end
                continue
            i = j
            continue
        i += 1
    return sorted(methods)


def _parse_rust_string_at(code: str, i: int) -> tuple[str | None, int]:
    """Parse a Rust normal or raw string literal starting at `code[i]`.
    Returns `(value, next_index)` or `(None, i)`.
    """
    n = len(code)
    if i < n and code[i] == '"':
        end = _skip_rust_non_code(code, i)
        return code[i + 1 : end - 1], end
    if i < n and code[i] == "r":
        j = i + 1
        hashes = 0
        while j < n and code[j] == "#":
            hashes += 1
            j += 1
        if j < n and code[j] == '"':
            end = _skip_rust_non_code(code, i)
            return code[j + 1 : end - 1 - hashes], end
    return None, i


def _extract_str_consts(code: str) -> dict[str, str]:
    """Collect same-file `const NAME: &str = "...";` string constants."""
    consts: dict[str, str] = {}
    for m in re.finditer(
        r'\bconst\s+([A-Z0-9_]+)\s*:\s*&\s*(?:\'static\s+)?str\s*=\s*', code
    ):
        val, _ = _parse_rust_string_at(code, m.end())
        if val is not None:
            consts[m.group(1)] = val
    return consts


def extract_axum_routes(root_dir: Path, repo_root: Path) -> list[tuple[str, list[str], str]]:
    """Return `(path, sorted_methods, relative_file)` for every `.route(...)` call."""
    found: list[tuple[str, list[str], str]] = []
    pattern = str(root_dir / "**" / "*.rs")
    for raw_path in sorted(glob.glob(pattern, recursive=True)):
        file_path = Path(raw_path)
        name = file_path.name
        if name.endswith("_tests.rs") or name in EXCLUDED_FILENAMES:
            continue
        src = file_path.read_text(encoding="utf-8")
        prod = strip_comments_and_cfg_test(src)
        str_consts = _extract_str_consts(prod)

        n = len(prod)
        i = 0
        while i < n:
            nxt = _skip_rust_non_code(prod, i)
            if nxt != i:
                i = nxt
                continue
            if prod.startswith(".route", i):
                k = i + len(".route")
                while k < n and prod[k].isspace():
                    k += 1
                if k < n and prod[k] == "(":
                    end_after_paren = _find_matching(prod, k, "(", ")")
                    arg_start = k + 1
                    while arg_start < end_after_paren and prod[arg_start].isspace():
                        arg_start += 1
                    url, after_url = _parse_rust_string_at(prod, arg_start)
                    if url is None:
                        ident_match = re.match(r"([A-Za-z_][A-Za-z0-9_]*)", prod[arg_start:end_after_paren])
                        if ident_match and ident_match.group(1) in str_consts:
                            url = str_consts[ident_match.group(1)]
                            after_url = arg_start + ident_match.end()
                    rel = str(file_path.relative_to(repo_root))
                    if url is None:
                        snippet = prod[arg_start : min(end_after_paren - 1, arg_start + 40)].strip()
                        found.append((f"<non-literal:{snippet}>", [], rel))
                    else:
                        comma = after_url
                        while comma < end_after_paren and prod[comma].isspace():
                            comma += 1
                        if comma < end_after_paren and prod[comma] == ",":
                            handler_expr = prod[comma + 1 : end_after_paren - 1]
                            methods = _extract_top_level_methods(handler_expr)
                            found.append((url, methods, rel))
                        else:
                            found.append((url, [], rel))
                    i = end_after_paren
                    continue
            i += 1
    return found


def check_surface(
    label: str,
    routes: list[tuple[str, list[str], str]],
    spec: dict,
    require_full_coverage: bool = False,
) -> tuple[list[str], dict]:
    errors: list[str] = []
    spec_paths: dict[str, dict] = spec.get("paths", {})
    seen_pairs: dict[tuple[str, str], str] = {}
    matched_paths: set[str] = set()

    if not routes:
        errors.append(f"[{label}] No routes extracted — parser or directory layout may have changed")

    for url, methods, rel in routes:
        if not methods:
            errors.append(f"[{label}] {rel}: route `{url}` has no recognizable HTTP method")
            continue

        for method in methods:
            key = (url, method)
            if key in seen_pairs:
                errors.append(
                    f"[{label}] Duplicate route `{method.upper()} {url}` "
                    f"(registered in both `{seen_pairs[key]}` and `{rel}`)"
                )
            else:
                seen_pairs[key] = rel

        if url not in spec_paths:
            errors.append(
                f"[{label}] {rel}: route `{url}` ({', '.join(m.upper() for m in methods)}) "
                f"is not in the pinned OpenAPI specification"
            )
            continue

        spec_methods = sorted(m for m in spec_paths[url].keys() if m in HTTP_METHODS)
        unknown_methods = [m for m in methods if m not in spec_methods]
        if unknown_methods:
            errors.append(
                f"[{label}] {rel}: route `{url}` registers method(s) "
                f"{[m.upper() for m in unknown_methods]}, but spec allows "
                f"{[m.upper() for m in spec_methods]}"
            )
        else:
            matched_paths.add(url)

    missing_spec_paths = sorted(set(spec_paths.keys()) - matched_paths)
    if require_full_coverage and missing_spec_paths:
        for path in missing_spec_paths:
            errors.append(f"[{label}] Missing required OpenAPI path `{path}`")

    stats = {
        "spec_version": spec.get("info", {}).get("version", "unknown"),
        "implemented_paths": len(matched_paths),
        "total_spec_paths": len(spec_paths),
        "total_operations": len(seen_pairs),
        "unimplemented_paths": missing_spec_paths,
    }
    return errors, stats


def write_summary(summary_path: str, beacon_stats: dict, km_stats: dict, errors: list[str]) -> None:
    lines = [
        "## OpenAPI Route Conformance",
        "",
        "| API Surface | Pinned Spec | Implemented Paths | Operations | Status |",
        "| :--- | :--- | ---: | ---: | :--- |",
        (
            f"| Beacon API | `ethereum/beacon-APIs@{SPECS['beacon']['version']}` "
            f"| {beacon_stats['implemented_paths']} / {beacon_stats['total_spec_paths']} "
            f"| {beacon_stats['total_operations']} "
            f"| {'PASS' if not any(e.startswith('[beacon]') for e in errors) else 'FAIL'} |"
        ),
        (
            f"| Keymanager API | `ethereum/keymanager-APIs@{SPECS['keymanager']['version']}` "
            f"| {km_stats['implemented_paths']} / {km_stats['total_spec_paths']} "
            f"| {km_stats['total_operations']} "
            f"| {'PASS' if not any(e.startswith('[keymanager]') for e in errors) else 'FAIL'} |"
        ),
        "",
    ]
    unimpl = beacon_stats["unimplemented_paths"]
    if unimpl:
        lines.append(
            f"<details><summary>Unimplemented Beacon API paths ({len(unimpl)})</summary>\n"
        )
        for p in unimpl:
            lines.append(f"- `{p}`")
        lines.append("\n</details>\n")
    if errors:
        lines.append("### Errors\n")
        for err in errors:
            lines.append(f"- {err}")
        lines.append("")

    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[2],
        help="Path to the ethlambda repository root",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(os.environ.get("OPENAPI_CACHE_DIR", Path(tempfile.gettempdir()) / "ethlambda-openapi")),
        help="Directory to cache downloaded OpenAPI JSON files",
    )
    args = parser.parse_args()

    beacon_spec = load_spec("beacon", args.cache_dir)
    km_spec = load_spec("keymanager", args.cache_dir)

    beacon_routes = extract_axum_routes(args.repo_root / "crates/net/rpc/src/beacon", args.repo_root)
    km_routes = extract_axum_routes(args.repo_root / "crates/validator/src/http_api", args.repo_root)

    beacon_errors, beacon_stats = check_surface("beacon", beacon_routes, beacon_spec)
    km_errors, km_stats = check_surface(
        "keymanager", km_routes, km_spec, require_full_coverage=True
    )

    all_errors = beacon_errors + km_errors

    print(
        f"Beacon API ({SPECS['beacon']['version']}): "
        f"{beacon_stats['implemented_paths']}/{beacon_stats['total_spec_paths']} paths, "
        f"{beacon_stats['total_operations']} operations"
    )
    print(
        f"Keymanager API ({SPECS['keymanager']['version']}): "
        f"{km_stats['implemented_paths']}/{km_stats['total_spec_paths']} paths, "
        f"{km_stats['total_operations']} operations"
    )

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        write_summary(summary_path, beacon_stats, km_stats, all_errors)

    if all_errors:
        print("\nOpenAPI conformance FAILED:", file=sys.stderr)
        for err in all_errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print("OpenAPI route conformance: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
