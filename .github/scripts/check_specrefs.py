#!/usr/bin/env python3
"""Verify `spec-ref:` annotations in the beacon state transition against the pinned consensus specs.

An annotation is a line comment on a line of its own:

    // spec-ref: phase0/beacon-chain.md#process_slots
    /// spec-ref: fulu/das-core.md#get_custody_groups

naming a markdown file under the `specs/` directory of `ethereum/consensus-specs` and a
symbol in it. Checks:
  1. The Makefile's `CONSENSUS_SPEC_TESTS_VERSION` equals `SPEC_VERSION` below, so bumping
     the fixture release forces the anchors to be checked against the new specs.
  2. The pinned release tarball matches its SHA-256 digest.
  3. Every annotation is well formed: any line containing `spec-ref:` that is not exactly
     one annotation fails.
  4. The named file exists in the tarball's `specs/` tree.
  5. The symbol is a top-level Python `def`/`class` inside a fenced python block of that
     file, or the GitHub anchor slug of one of its headings. HTML comments outside code
     fences are dropped first, so a commented-out heading never resolves. A block is read
     with `ast`, so a `def` inside a docstring or comment is not a definition; a block that
     is not valid Python on its own falls back to a line scan that skips string and
     comment text.
  6. At least one annotation exists.

Before any of that, the script runs its own parser self-checks (`self_test`), so every run
also proves the cases above still behave.

Uses Python 3 stdlib only. The tarball is verified before it is read, and read in memory
(nothing is extracted to disk).
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import os
import re
import sys
import tarfile
import tempfile
import urllib.request
from dataclasses import dataclass
from pathlib import Path

SPEC_VERSION = "v1.7.0-beta.5"
SPEC_URL = f"https://github.com/ethereum/consensus-specs/archive/refs/tags/{SPEC_VERSION}.tar.gz"
SPEC_SHA256 = "1d01b8e1e6e1633f50a4bfcb54044949728b882cdadd5f7cd77da66435064c50"

REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SRC_DIR = Path("crates/blockchain/state_transition/src/beacon")

# `// spec-ref: <fork>/<doc>.md#<symbol>`, optionally `///`, alone on its line. The
# document may sit in a subdirectory (`fulu/partial-columns/p2p-interface.md`).
ANNOTATION = re.compile(
    r"^\s*///?\s*spec-ref:\s*"
    r"(?P<path>[a-z0-9_]+(?:/[A-Za-z0-9_-]+(?:\.[A-Za-z0-9_-]+)*)*\.md)"
    r"#(?P<symbol>[A-Za-z0-9_-]+)\s*$"
)
MARKER = "spec-ref:"
MAKEFILE_VERSION = re.compile(r"^CONSENSUS_SPEC_TESTS_VERSION\s*[?:]?=\s*(\S+)\s*$", re.M)
PY_DEFINITION = re.compile(r"^(?:async\s+)?(?:def|class)\s+([A-Za-z_][A-Za-z0-9_]*)\s*[(:]")
# CommonMark: a fence marker has at most three spaces of indentation, never a tab.
FENCE = re.compile(r"^( {0,3})(```+|~~~+)\s*([A-Za-z0-9_+-]*)")
HEADING = re.compile(r"^\s{0,3}(#{1,6})\s+(.*?)\s*#*\s*$")
CODE_SPAN = re.compile(r"(`+)(.+?)(?<!`)\1(?!`)")
LINK = re.compile(r"\[([^\]]*)\]\([^)]*\)")
# `_em_`, `__strong__`, `___both___` as emphasis delimiters: never intraword, so the
# underscores of `process_slots` or `get_ptc_assignments` are kept.
UNDERSCORE_EMPHASIS = re.compile(r"(?<![A-Za-z0-9_])(_{1,3})(?=[^\s_])(.+?)(?<=[^\s_])\1(?![A-Za-z0-9_])")
ESCAPED_UNDERSCORE = "\x00"
HTML_COMMENT_OPEN = "<!--"
HTML_COMMENT_CLOSE = "-->"


@dataclass
class Annotation:
    file: Path
    line: int
    path: str
    symbol: str


@dataclass
class Result:
    annotation: Annotation
    error: str | None


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def makefile_version(root: Path) -> str:
    makefile = root / "Makefile"
    match = MAKEFILE_VERSION.search(makefile.read_text(encoding="utf-8"))
    if not match:
        raise SystemExit(f"error: CONSENSUS_SPEC_TESTS_VERSION not found in {makefile}")
    return match.group(1)


def load_tarball(cache_dir: Path) -> bytes:
    """Return the pinned tarball's bytes, downloading it when the cache misses."""
    cache_dir.mkdir(parents=True, exist_ok=True)
    target = cache_dir / f"consensus-specs-{SPEC_VERSION}.tar.gz"
    if target.exists():
        data = target.read_bytes()
        if sha256_bytes(data) == SPEC_SHA256:
            return data

    request = urllib.request.Request(SPEC_URL, headers={"User-Agent": "ethlambda-specrefs-check/1.0"})
    with urllib.request.urlopen(request, timeout=60) as response:
        data = response.read()
    actual = sha256_bytes(data)
    if actual != SPEC_SHA256:
        raise SystemExit(
            f"error: SHA-256 mismatch for consensus-specs {SPEC_VERSION}: expected {SPEC_SHA256}, "
            f"got {actual}. GitHub generates tag archives on request and does not promise they "
            f"stay byte-identical; if the tag itself did not move, recompute the digest with "
            f"`curl -sSfL {SPEC_URL} | sha256sum` and update SPEC_SHA256."
        )
    tmp = target.with_suffix(".tmp")
    tmp.write_bytes(data)
    tmp.replace(target)
    return data


def spec_documents(tarball: bytes) -> dict[str, str]:
    """Map `<fork>/<doc>.md` (relative to `specs/`) to its text, read in memory."""
    documents: dict[str, str] = {}
    with tarfile.open(fileobj=io.BytesIO(tarball), mode="r:gz") as archive:
        for member in archive:
            if not member.isfile() or not member.name.endswith(".md"):
                continue
            # `consensus-specs-<version>/specs/<path>`
            parts = member.name.split("/")
            if len(parts) < 3 or parts[1] != "specs" or ".." in parts:
                continue
            handle = archive.extractfile(member)
            if handle is None:
                continue
            documents["/".join(parts[2:])] = handle.read().decode("utf-8")
    if not documents:
        raise SystemExit("error: the spec tarball holds no specs/**/*.md files")
    return documents


def _strip_inline_formatting(text: str) -> str:
    """Rendered text of prose outside code spans: link targets and `_` emphasis dropped."""
    # An escaped `\_` is a literal underscore, never an emphasis delimiter.
    text = text.replace("\\_", ESCAPED_UNDERSCORE)
    text = LINK.sub(r"\1", text)
    previous = None
    while previous != text:
        previous = text
        text = UNDERSCORE_EMPHASIS.sub(r"\2", text)
    return text.replace(ESCAPED_UNDERSCORE, "_")


def github_slug(text: str) -> str:
    """GitHub's heading anchor: rendered text, lowercased, punctuation dropped, spaces to hyphens.

    A code span keeps its content literally (`` `__init__` `` -> `__init__`); outside code
    spans, emphasis delimiters go (`__init__` renders as bold `init`). `*` and backticks are
    punctuation, which the last step drops anyway.
    """
    rendered: list[str] = []
    position = 0
    for span in CODE_SPAN.finditer(text):
        rendered.append(_strip_inline_formatting(text[position : span.start()]))
        content = span.group(2)
        # CommonMark strips one space from each side of `` ` foo ` ``.
        if len(content) > 2 and content.startswith(" ") and content.endswith(" ") and content.strip():
            content = content[1:-1]
        rendered.append(content)
        position = span.end()
    rendered.append(_strip_inline_formatting(text[position:]))
    slug = "".join(rendered).strip().lower()
    slug = re.sub(r"[^\w\- ]", "", slug)
    return slug.replace(" ", "-")


def _string_delimiter_after(line: str, open_delimiter: str | None) -> str | None:
    """The triple-quote delimiter still open at the end of `line`, if any.

    Tracks `\"\"\"`/`'''` strings across lines, single-quoted strings within the line, and
    `#` comments (whose quotes open nothing).
    """
    delimiter = open_delimiter
    index = 0
    while index < len(line):
        if delimiter is None:
            char = line[index]
            if char == "#":
                break
            if line.startswith('"""', index) or line.startswith("'''", index):
                delimiter = line[index : index + 3]
                index += 3
            elif char in "\"'":
                delimiter = char
                index += 1
            else:
                index += 1
        elif line[index] == "\\":
            index += 2
        elif line.startswith(delimiter, index):
            index += len(delimiter)
            delimiter = None
        else:
            index += 1
    # A single-quoted string cannot run past its line.
    return delimiter if delimiter is not None and len(delimiter) == 3 else None


def _scan_definitions(source: str) -> set[str]:
    """Fallback for a block that is not valid Python on its own: column-0 `def`/`class`
    lines, skipping any inside a triple-quoted string."""
    names: set[str] = set()
    open_delimiter: str | None = None
    for line in source.splitlines():
        if open_delimiter is None:
            definition = PY_DEFINITION.match(line)
            if definition:
                names.add(definition.group(1))
        open_delimiter = _string_delimiter_after(line, open_delimiter)
    return names


def python_definitions(source: str) -> set[str]:
    """Top-level `def`/`class` names of one fenced python block."""
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError):
        return _scan_definitions(source)
    return {
        node.name
        for node in tree.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
    }


def _without_html_comments(line: str, in_comment: bool) -> tuple[str, bool]:
    """`line` with HTML comment text removed, and whether a comment is still open after it."""
    kept: list[str] = []
    index = 0
    while index <= len(line):
        if in_comment:
            end = line.find(HTML_COMMENT_CLOSE, index)
            if end == -1:
                return "".join(kept), True
            index = end + len(HTML_COMMENT_CLOSE)
            in_comment = False
        else:
            start = line.find(HTML_COMMENT_OPEN, index)
            if start == -1:
                kept.append(line[index:])
                break
            kept.append(line[index:start])
            index = start + len(HTML_COMMENT_OPEN)
            in_comment = True
    return "".join(kept), in_comment


def _is_closing_fence(line: str, fence: str) -> bool:
    """CommonMark closing fence: at most three spaces of indentation (never a tab), the
    opening fence's character at least as many times as it opened with, then only spaces
    or tabs. Anything else, a four-space-indented marker included, is content."""
    pattern = rf" {{0,3}}{re.escape(fence[0])}{{{len(fence)},}}[ \t]*"
    return re.fullmatch(pattern, line) is not None


def _dedent(line: str, width: int) -> str:
    """Remove up to `width` leading spaces, as CommonMark does inside an indented fence."""
    removable = len(line) - len(line.lstrip(" "))
    return line[min(removable, width) :]


def document_symbols(text: str) -> set[str]:
    """Top-level python definitions in fenced python blocks, plus every heading's anchor slug.

    One pass tracks fences and HTML comments together: a `<!--` inside a fence is code, and
    a fence marker or heading inside a comment is neither.
    """
    symbols: set[str] = set()
    slug_counts: dict[str, int] = {}
    # Heading anchors only: a python definition sharing a name does not shift a suffix.
    used_anchors: set[str] = set()
    fence: str | None = None
    fence_indent = 0
    python_block: list[str] | None = None
    in_comment = False
    for raw_line in text.splitlines():
        if fence is not None:
            if _is_closing_fence(raw_line, fence):
                if python_block is not None:
                    symbols |= python_definitions("\n".join(python_block))
                fence = None
                python_block = None
            elif python_block is not None:
                python_block.append(_dedent(raw_line, fence_indent))
            continue
        line, in_comment = _without_html_comments(raw_line, in_comment)
        fence_match = FENCE.match(line)
        if fence_match:
            fence = fence_match.group(2)
            fence_indent = len(fence_match.group(1))
            python_block = [] if fence_match.group(3).lower() in ("python", "py") else None
            continue
        heading = HEADING.match(line)
        if heading:
            slug = github_slug(heading.group(2))
            # GitHub disambiguates a repeated heading with `-1`, `-2`, ..., skipping any
            # suffix an earlier heading already took as its own anchor (`## section-1`).
            anchor = slug
            suffix = slug_counts.get(slug, 0)
            while anchor in used_anchors:
                suffix += 1
                anchor = f"{slug}-{suffix}"
            slug_counts[slug] = suffix
            used_anchors.add(anchor)
            symbols.add(anchor)
    # An unclosed fence runs to the end of the document.
    if python_block is not None:
        symbols |= python_definitions("\n".join(python_block))
    return symbols


def self_test() -> tuple[list[str], int]:
    """Parser checks run before every real check. Returns the failed cases' descriptions."""
    py = "```python\n{}\n```\n"
    incomplete = 'def real_fallback(x):\n    """\ndef fake_fallback():\n    """\n    if x\n'
    cases: list[tuple[str, str, set[str], set[str]]] = [
        (
            "a heading inside a multi-line HTML comment does not resolve or bump the repeat count",
            "<!--\n## hidden_heading\n## repeated\n-->\n## repeated\n",
            {"repeated"},
            {"hidden_heading", "repeated-1"},
        ),
        (
            "a heading inside a one-line HTML comment does not resolve",
            "<!-- ## hidden_inline -->\n## shown\n",
            {"shown"},
            {"hidden_inline"},
        ),
        (
            "a `<!--` inside a fence is code and does not hide later headings",
            "```python\nx = '<!--'\n```\n## after_fence\n",
            {"after_fence"},
            set(),
        ),
        (
            "a fence marker inside an HTML comment opens no fence",
            "<!--\n```python\n-->\n## after_comment\n",
            {"after_comment"},
            set(),
        ),
        (
            "`def` inside a docstring of a valid block is not a definition (ast path)",
            py.format('def real_ast():\n    """\ndef fake_ast():\n    """\n    return 1\n# def fake_comment():'),
            {"real_ast"},
            {"fake_ast", "fake_comment"},
        ),
        (
            "`def` inside a docstring of an incomplete block is not a definition (fallback path)",
            py.format(incomplete),
            {"real_fallback"},
            {"fake_fallback"},
        ),
        (
            "methods are not top-level definitions",
            py.format("class Outer:\n    def method(self):\n        pass"),
            {"Outer"},
            {"method"},
        ),
        (
            "a code span keeps its underscores",
            "## `__init__`\n",
            {"__init__"},
            {"init"},
        ),
        (
            "escaped underscores are literal",
            "## \\_\\_post\\_init\\_\\_\n",
            {"__post_init__"},
            {"post_init"},
        ),
        (
            "intraword underscores are kept and bold underscores dropped",
            "## modified_process_epoch\n## __bold__ [link](#target)\n",
            {"modified_process_epoch", "bold-link"},
            set(),
        ),
        (
            "a fence marker indented four spaces inside a fence is content and does not close it",
            "```text\n    ```\n## hidden_indented\n```\n## shown_indented\n",
            {"shown_indented"},
            {"hidden_indented"},
        ),
        (
            "a tab-indented fence marker inside a fence does not close it",
            "```text\n\t```\n## hidden_tab\n```\n## shown_tab\n",
            {"shown_tab"},
            {"hidden_tab"},
        ),
        (
            "a closing fence needs the opening character, at least as many times, and nothing after",
            "````text\n```\n~~~~\n```` text\n## hidden_fence\n````\n## shown_fence\n",
            {"shown_fence"},
            {"hidden_fence"},
        ),
        (
            "a fence marker indented three spaces closes; one indented four spaces opens nothing",
            "```text\n   ```  \n## shown_three\n    ```text\n## shown_four\n",
            {"shown_three", "shown_four"},
            set(),
        ),
        (
            "a repeated heading skips a suffix an earlier heading already took",
            "## section\n## section-1\n## section\n",
            {"section", "section-1", "section-2"},
            set(),
        ),
    ]
    failures: list[str] = []
    try:
        ast.parse(incomplete)
        failures.append("the fallback case parses as Python, so it does not exercise the fallback")
    except SyntaxError:
        pass
    for description, document, present, absent in cases:
        symbols = document_symbols(document)
        missing = present - symbols
        unexpected = absent & symbols
        if missing or unexpected:
            failures.append(
                f"{description}: missing {sorted(missing)}, unexpected {sorted(unexpected)} "
                f"(got {sorted(symbols)})"
            )
    return failures, len(cases) + 1


def scan_annotations(src_dir: Path, root: Path) -> tuple[list[Annotation], list[str]]:
    annotations: list[Annotation] = []
    malformed: list[str] = []
    for file in sorted(src_dir.rglob("*.rs")):
        relative = file.relative_to(root)
        for number, line in enumerate(file.read_text(encoding="utf-8").splitlines(), start=1):
            if MARKER not in line:
                continue
            match = ANNOTATION.match(line)
            if not match:
                malformed.append(
                    f"{relative}:{number}: malformed spec-ref (expected "
                    f"`// spec-ref: <fork>/<doc>.md#<symbol>` alone on its line): {line.strip()}"
                )
                continue
            annotations.append(Annotation(relative, number, match.group("path"), match.group("symbol")))
    return annotations, malformed


def check(annotations: list[Annotation], documents: dict[str, str]) -> list[Result]:
    symbols_by_doc: dict[str, set[str]] = {}
    results = []
    for annotation in annotations:
        text = documents.get(annotation.path)
        if text is None:
            results.append(Result(annotation, f"specs/{annotation.path} does not exist in {SPEC_VERSION}"))
            continue
        symbols = symbols_by_doc.setdefault(annotation.path, document_symbols(text))
        if annotation.symbol not in symbols:
            results.append(
                Result(
                    annotation,
                    f"`{annotation.symbol}` is neither a python def/class nor a heading anchor "
                    f"in specs/{annotation.path} at {SPEC_VERSION}",
                )
            )
            continue
        results.append(Result(annotation, None))
    return results


def write_summary(results: list[Result], malformed: list[str], version_error: str | None) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    passed = sum(1 for result in results if result.error is None)
    lines = [
        f"## Consensus spec-ref check ({SPEC_VERSION})",
        "",
        f"{passed} of {len(results)} annotations resolve; {len(malformed)} malformed.",
        "",
    ]
    if version_error:
        lines += [f"**{version_error}**", ""]
    for entry in malformed:
        lines.append(f"- :x: {entry}")
    if malformed:
        lines.append("")
    if results:
        lines += ["| Status | Location | Reference |", "| --- | --- | --- |"]
        for result in results:
            a = result.annotation
            status = ":white_check_mark:" if result.error is None else f":x: {result.error}"
            lines.append(f"| {status} | `{a.file}:{a.line}` | `{a.path}#{a.symbol}` |")
    with open(summary_path, "a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--root", type=Path, default=REPO_ROOT, help="repository root (holds the Makefile)")
    parser.add_argument(
        "--src-dir",
        type=Path,
        default=None,
        help=f"directory scanned for annotations (default: <root>/{DEFAULT_SRC_DIR})",
    )
    parser.add_argument(
        "--cache-dir",
        type=Path,
        default=Path(os.environ.get("SPECREFS_CACHE_DIR", Path(tempfile.gettempdir()) / "ethlambda-specrefs")),
        help="where the pinned spec tarball is cached (env: SPECREFS_CACHE_DIR)",
    )
    args = parser.parse_args()

    failures, total = self_test()
    for failure in failures:
        print(f"error: parser self-test failed: {failure}", file=sys.stderr)
    if failures:
        print(f"\nFAIL: {len(failures)} of {total} parser self-tests failed", file=sys.stderr)
        return 1
    print(f"self-test: {total}/{total} parser checks PASS")

    root = args.root.resolve()
    src_dir = (args.src_dir or root / DEFAULT_SRC_DIR).resolve()
    if not src_dir.is_dir():
        print(f"error: {src_dir} is not a directory", file=sys.stderr)
        return 1

    version_error = None
    version = makefile_version(root)
    if version != SPEC_VERSION:
        version_error = (
            f"Makefile pins CONSENSUS_SPEC_TESTS_VERSION {version}, but the spec-ref check is pinned "
            f"to {SPEC_VERSION}: update SPEC_VERSION and SPEC_SHA256 in .github/scripts/"
            f"check_specrefs.py and re-check every spec-ref anchor against the new release"
        )
        print(f"error: {version_error}", file=sys.stderr)
        write_summary([], [], version_error)
        return 1

    annotations, malformed = scan_annotations(src_dir, root)
    documents = spec_documents(load_tarball(args.cache_dir))
    results = check(annotations, documents)

    for entry in malformed:
        print(f"error: {entry}", file=sys.stderr)
    for result in results:
        a = result.annotation
        if result.error is None:
            print(f"ok    {a.file}:{a.line}  {a.path}#{a.symbol}")
        else:
            print(f"error: {a.file}:{a.line}: {result.error}", file=sys.stderr)

    failures = [result for result in results if result.error is not None]
    if not annotations and not malformed:
        version_error = f"no `spec-ref:` annotations found under {src_dir}"
        print(f"error: {version_error}", file=sys.stderr)
    write_summary(results, malformed, version_error)

    if failures or malformed or not annotations:
        print(
            f"\nFAIL: {len(failures)} unresolved, {len(malformed)} malformed, "
            f"{len(annotations)} annotations checked against consensus-specs {SPEC_VERSION}",
            file=sys.stderr,
        )
        return 1
    print(f"\nPASS: {len(annotations)} spec-ref annotations resolve in consensus-specs {SPEC_VERSION}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
