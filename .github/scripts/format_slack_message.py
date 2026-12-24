#!/usr/bin/env python3
"""
Builds the Slack payloads ethlambda's CI posts, so every card shares one
layout, one color code and one set of escaping and size rules.

Kinds (the first argument):

  workflow-failure    A monitored run failed: trigger, commit, duration and
                      job counts, each failed job linked with the step it
                      failed at, optional detail lines.
  workflow-success    A monitored run passed: one title line and one context
                      line.
  release-prerelease  A release candidate's GitHub pre-release and images.
  release-final       A promoted release, its images and `latest` tags.
  daily-perf          The nightly benchmark summary, read from the results
                      directory nightly_perf.yml writes.
  sample              One of the cards above built from made-up data and
                      marked as a sample, to preview the layout in Slack.

The run and its jobs come from files (`gh api .../runs/<id>` and
`gh api --paginate .../jobs --jq '.jobs[]'`), never from the command line of a
shell step, so a commit subject or job name is only ever handled here. Both
are optional: a run file that is missing or unreadable is replaced by the
fallback flags (`--event`, `--branch`, `--sha`, `--repository`, `--run-url`,
...), and unreadable lines of the jobs file are skipped, so a failed API call
costs the card its details, never the card itself.

Every card's fallback `text` starts with `[ethlambda]`, and every mrkdwn text
object is `verbatim`, so a plain `@here` or `#channel` in a commit subject or
a log line is shown as written rather than parsed.

Layout: the title is a top-level block, which makes the top-level `text` the
notification fallback only, so the title is not rendered twice. Everything
else sits in one attachment, whose `color` is the bar beside it.

Standard library only, and Python 3.9 compatible: runners and self-hosted
machines ship different interpreters.

Usage: format_slack_message.py <kind> [options] --output <payload.json>
"""

from __future__ import annotations

import argparse
import json
import math
import re
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import quote, urlsplit

PROJECT = "[ethlambda]"

COLOR_FAILURE = "#D93025"
COLOR_TIMEOUT = "#F9AB00"
COLOR_SUCCESS = "#1E8E3E"
COLOR_INFO = "#1A73E8"

# Slack's own limits are 150 (header), 3000 (section text), 2000 (a field),
# 10 fields per section and 10 context elements. The section budget keeps a
# margin for the title line a section starts with.
HEADER_LIMIT = 150
SECTION_LIMIT = 2900
FIELD_LIMIT = 2000
MAX_FIELDS = 10
MAX_CONTEXT_ELEMENTS = 10
TEXT_LIMIT = 300

MAX_FAILED_JOBS = 8
SUBJECT_LIMIT = 72
DETAIL_LINE_LIMIT = 600
NAME_LIMIT = 120

FAILED_CONCLUSIONS = ("failure", "timed_out")
FAILURE_RUN_CONCLUSIONS = ("failure", "timed_out", "startup_failure")


# --- Text helpers -----------------------------------------------------------


def escape(text: str) -> str:
    """Escapes the three characters Slack's mrkdwn treats as control
    characters, so untrusted text cannot open a link or a mention."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def truncate(text: str, limit: int) -> str:
    """Shortens plain text (before it is escaped) to `limit` characters."""
    if len(text) <= limit:
        return text
    return text[: max(limit - 1, 0)].rstrip() + "…"


# What is left of `&amp;`, `&lt;` or `&gt;` when a cut falls inside one.
PARTIAL_ENTITY = re.compile(r"&(?:a|am|amp|l|lt|g|gt)?$")


def clip(mrkdwn: str, limit: int) -> str:
    """Shortens mrkdwn that is already escaped to `limit` characters. Slack
    counts the escaped text, where one `&` is five characters, so a budget
    kept on the plain text can still be exceeded. The cut never leaves half
    an entity or an unclosed link: escaped text has no bare `&` or `<` other
    than those."""
    if len(mrkdwn) <= limit:
        return mrkdwn
    cut = PARTIAL_ENTITY.sub("", mrkdwn[: max(limit - 1, 0)])
    opened = cut.rfind("<")
    if opened > cut.rfind(">"):
        cut = cut[:opened]
    return cut.rstrip() + "…"


def warn(message: str) -> None:
    print(f"::warning::{message}", file=sys.stderr)


def as_dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def one_line(text: str) -> str:
    """The first non-empty line, whitespace collapsed."""
    for line in str(text or "").splitlines():
        line = " ".join(line.split())
        if line:
            return line
    return ""


def safe_url(url: str) -> str:
    """An http(s) URL with a host, with the characters that would end a Slack
    link percent-encoded, or "" for anything else (another scheme, no host,
    a control character anywhere, whitespace in the host)."""
    url = str(url or "").strip()
    if any(ord(char) < 32 or ord(char) == 127 for char in url):
        return ""
    try:
        parts = urlsplit(url)
        host = parts.hostname
    except ValueError:
        return ""
    if parts.scheme not in ("http", "https") or not host or any(char.isspace() for char in parts.netloc):
        return ""
    return quote(url, safe=":/?#[]@!$&'()*+,;=%~-._")


def link(url: str, label: str) -> str:
    """A mrkdwn link, or the bare (escaped) label when the URL is unusable."""
    target = safe_url(url)
    if not target:
        return escape(label)
    return f"<{target.replace('&', '&amp;')}|{escape(label)}>"


def code(text: str) -> str:
    """Inline code. Backticks would end the span, so they become quotes."""
    cleaned = " ".join(str(text).replace("`", "'").split())
    return f"`{escape(truncate(cleaned, NAME_LIMIT))}`"


def fence_line(text: str) -> str:
    """One escaped line of a ``` block. Its backticks become quotes, so the
    line cannot close the block early, alone or with the next line's."""
    return escape(str(text).replace("`", "'"))


def code_block(lines: str) -> str:
    """A ``` block around lines already made with fence_line."""
    return f"```{lines}```"


def bullets_within(lines: list[str], limit: int, more: str = "…and {} more") -> str:
    """Joins whole lines while they fit in `limit` characters. Lines that do
    not fit are counted, never cut, so a link or an entity is never split."""
    kept: list[str] = []
    used = 0
    for index, line in enumerate(lines):
        remaining = len(lines) - index - 1
        tail = len(more.format(remaining)) + 1 if remaining else 0
        cost = len(line) + (1 if kept else 0)
        if used + cost + tail > limit:
            kept.append(more.format(len(lines) - index))
            break
        kept.append(line)
        used += cost
    return "\n".join(kept)


def format_duration(seconds: float) -> str:
    seconds = max(int(seconds), 0)
    if seconds < 60:
        return f"{seconds}s"
    if seconds < 3600:
        return f"{seconds // 60}m {seconds % 60:02d}s"
    return f"{seconds // 3600}h {seconds % 3600 // 60:02d}m"


def parse_time(value) -> datetime | None:
    """GitHub's ISO 8601 timestamps. `fromisoformat` takes a trailing `Z`
    only from Python 3.11, so it is replaced first."""
    if not value or not isinstance(value, str):
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    # Fractional seconds of any length; fromisoformat before 3.11 takes 3 or 6.
    text = re.sub(r"\.\d+", "", text)
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def utc_stamp(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")


def with_v(version: str) -> str:
    version = str(version).strip()
    return version if version.startswith("v") else f"v{version}"


def without_v(version: str) -> str:
    version = str(version).strip()
    return version[1:] if version.startswith("v") else version


# --- Block Kit helpers ------------------------------------------------------


def header_block(text: str) -> dict:
    return {
        "type": "header",
        "text": {"type": "plain_text", "text": truncate(text, HEADER_LIMIT), "emoji": True},
    }


def mrkdwn(text: str) -> dict:
    """A mrkdwn text object. `verbatim` keeps Slack from parsing what the
    escaping leaves as plain text: a bare `@here`, `@channel` or `#channel`
    stays text, and bare URLs are not turned into links."""
    return {"type": "mrkdwn", "text": text, "verbatim": True}


def section_block(text: str) -> dict:
    return {"type": "section", "text": mrkdwn(clip(text, SECTION_LIMIT))}


def fields_blocks(fields: list[tuple[str, str]]) -> list[dict]:
    """Two-column sections of `*Title*\\nvalue` fields, at most ten each.
    Each field is held to Slack's limit as rendered: escaped, title included."""
    rendered = [
        mrkdwn(clip(f"*{escape(title)}*\n{value}", FIELD_LIMIT))
        for title, value in fields
        if value
    ]
    return [
        {"type": "section", "fields": rendered[start : start + MAX_FIELDS]}
        for start in range(0, len(rendered), MAX_FIELDS)
    ]


def context_block(parts: list[str]) -> dict:
    text = " · ".join(part for part in parts if part)
    return {"type": "context", "elements": [mrkdwn(clip(text, FIELD_LIMIT))]}


def card(text: str, title_block: dict, color: str, blocks: list[dict]) -> dict:
    """The payload: `text` is plain, starts with the project tag, and is
    escaped here, after it is shortened, so an entity is never cut in half."""
    return {
        "text": escape(truncate(f"{PROJECT} {text}", TEXT_LIMIT)),
        "blocks": [title_block],
        "attachments": [{"color": color, "blocks": blocks}],
    }


def check_limits(payload: dict) -> None:
    """Raises ValueError when a payload breaks a Slack limit. The builders
    clamp by construction, so a violation here is a bug, caught before Slack
    rejects the post."""
    if not str(payload.get("text", "")).strip():
        raise ValueError("payload has no fallback text")
    if not str(payload["text"]).startswith(PROJECT):
        raise ValueError(f"fallback text does not start with {PROJECT}")
    blocks = list(payload.get("blocks", []))
    for attachment in payload.get("attachments", []):
        if not re.match(r"^#[0-9A-Fa-f]{6}$", attachment.get("color", "")):
            raise ValueError(f"bad attachment color {attachment.get('color')!r}")
        blocks += attachment.get("blocks", [])
    if len(blocks) > 50:
        raise ValueError("more than 50 blocks")
    for block in blocks:
        kind = block.get("type")
        if kind == "header" and len(block["text"]["text"]) > HEADER_LIMIT:
            raise ValueError("header longer than 150 characters")
        if kind == "section":
            if "text" in block and len(block["text"]["text"]) > SECTION_LIMIT:
                raise ValueError("section text longer than the section budget")
            fields = block.get("fields", [])
            if len(fields) > MAX_FIELDS:
                raise ValueError("more than 10 fields in a section")
            if any(len(field["text"]) > FIELD_LIMIT for field in fields):
                raise ValueError("field longer than 2000 characters")
            if "text" not in block and not fields:
                raise ValueError("empty section")
        if kind == "context":
            elements = block.get("elements", [])
            if not elements or len(elements) > MAX_CONTEXT_ELEMENTS:
                raise ValueError("context needs 1 to 10 elements")
            if any(len(element["text"]) > FIELD_LIMIT for element in elements):
                raise ValueError("context element longer than 2000 characters")
    json.dumps(payload)


# --- Runs and jobs ----------------------------------------------------------


def load_run(path: str | None) -> dict:
    """The run object, or {} when no file was given or it cannot be read, in
    which case the card is built from the fallback flags alone."""
    if path is None:
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            run = json.load(handle)
    except (OSError, ValueError) as error:
        warn(f"cannot read the run from {path} ({error}); the card is built from the command line")
        return {}
    if not isinstance(run, dict):
        warn(f"{path} does not hold a run object; the card is built from the command line")
        return {}
    return run


# Where decoding resumes after unreadable jobs data: the next line that starts
# a top-level value. Lines that start indented belong to a pretty-printed
# document, so a job's own steps are never mistaken for jobs.
NEXT_TOP_LEVEL_LINE = re.compile(r"\n(?=[\[{])")


def load_jobs(path: str | None) -> list[dict] | None:
    """Jobs from `gh api --paginate ... --jq '.jobs[]'` (one object per
    line), a JSON array, or one or more `{"jobs": [...]}` pages. None when no
    file was given or it cannot be read, so "no data" and "no jobs" stay
    distinct. Unreadable data (a page cut short) is skipped up to the next
    line, with a warning, and the jobs around it are kept."""
    if path is None:
        return None
    try:
        text = Path(path).read_text(encoding="utf-8", errors="replace").strip()
    except OSError as error:
        warn(f"cannot read the jobs from {path} ({error}); the card has no job list")
        return None
    if not text:
        return []
    decoder = json.JSONDecoder()
    jobs: list[dict] = []
    position = 0
    while position < len(text):
        try:
            value, position = decoder.raw_decode(text, position)
        except json.JSONDecodeError as error:
            warn(f"skipping unreadable jobs data in {path} at line {error.lineno}")
            resume = NEXT_TOP_LEVEL_LINE.search(text, position)
            position = resume.end() if resume else len(text)
            continue
        while position < len(text) and text[position].isspace():
            position += 1
        if isinstance(value, list):
            jobs.extend(item for item in value if isinstance(item, dict))
        elif isinstance(value, dict) and isinstance(value.get("jobs"), list):
            jobs.extend(item for item in value["jobs"] if isinstance(item, dict))
        elif isinstance(value, dict):
            jobs.append(value)
    return jobs


def with_fallbacks(
    run: dict,
    *,
    event: str | None = None,
    branch: str | None = None,
    sha: str | None = None,
    repository: str | None = None,
    server_url: str = "https://github.com",
    run_url: str | None = None,
) -> dict:
    """The run, with what it lacks filled in from what the calling workflow
    knows itself. The run's own values win: they come from the API."""
    run = dict(run)
    for key, value in (("event", event), ("head_branch", branch), ("head_sha", sha), ("html_url", run_url)):
        if value and not run.get(key):
            run[key] = value
    repo = as_dict(run.get("repository"))
    if repository and not repo.get("html_url"):
        run["repository"] = {**repo, "html_url": f"{server_url.rstrip('/')}/{repository}"}
    return run


def with_commit(run: dict, path: str | None) -> dict:
    """The run, naming the commit object in `path` instead of its own: for a
    workflow that tested another commit than the one it was started for."""
    if path is None:
        return run
    try:
        commit = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as error:
        warn(f"cannot read the commit from {path} ({error}); the card names the run's own")
        return run
    sha = as_dict(commit).get("sha")
    if not sha:
        warn(f"{path} does not hold a commit object; the card names the run's own")
        return run
    return {**run, "head_sha": sha, "head_commit": as_dict(as_dict(commit).get("commit"))}


def describe_trigger(run: dict) -> str:
    event = run.get("event") or "unknown"
    branch = run.get("head_branch") or ""
    if event == "schedule":
        return "schedule"
    if event == "workflow_dispatch":
        return f"manual · {branch}" if branch else "manual"
    return f"{event} · {branch}" if branch else event


class RunContext:
    """What every workflow card reads from a run object."""

    def __init__(self, run: dict, now: datetime, workflow: str | None = None, trigger: str | None = None):
        repo_url = str(as_dict(run.get("repository")).get("html_url") or "")
        self.workflow = truncate(one_line(workflow or run.get("name") or "workflow"), NAME_LIMIT)
        self.sha = str(run.get("head_sha") or "")
        self.sha7 = self.sha[:7] or "unknown"
        self.commit_url = f"{repo_url}/commit/{self.sha}" if repo_url and self.sha else ""
        self.subject = one_line(as_dict(run.get("head_commit")).get("message", ""))
        self.run_url = str(run.get("html_url") or "")
        self.attempt = run.get("run_attempt") or 1
        self.event = str(run.get("event") or "")
        # A manual input can name a trigger of any length; the card's budget
        # is kept on the plain text, before escaping multiplies it.
        self.trigger = truncate(one_line(trigger or describe_trigger(run)), NAME_LIMIT)
        actor = as_dict(run.get("triggering_actor")) or as_dict(run.get("actor"))
        # A scheduled run's actor is whoever last edited the cron line.
        self.actor = "" if self.event == "schedule" else one_line(actor.get("login", ""))
        completed = run.get("status") == "completed"
        started = parse_time(run.get("run_started_at")) or parse_time(run.get("created_at"))
        ended = parse_time(run.get("updated_at")) if completed else None
        self.ended = ended or now
        self.duration = format_duration((self.ended - started).total_seconds()) if started else ""

    def commit_text(self) -> str:
        sha = link(self.commit_url, f"`{self.sha7}`") if self.commit_url else code(self.sha7)
        subject = escape(truncate(self.subject, SUBJECT_LIMIT))
        return f"{sha} {subject}".strip()

    def footer(self) -> dict:
        return context_block([
            link(self.run_url, "View workflow run") if self.run_url else "",
            link(self.commit_url, "View commit") if self.commit_url else "",
            escape(self.actor),
            utc_stamp(self.ended),
        ])


def completed_jobs(jobs: list[dict]) -> list[dict]:
    """Jobs that ran to an end. A notify job reading its own run sees itself
    in progress, and a skipped job did not run."""
    return [
        job for job in jobs
        if job.get("status", "completed") == "completed" and job.get("conclusion") not in (None, "skipped")
    ]


def job_counts(jobs: list[dict]) -> tuple[int, int]:
    ran = completed_jobs(jobs)
    return sum(1 for job in ran if job.get("conclusion") == "success"), len(ran)


def failed_step(job: dict) -> str:
    steps = job.get("steps") or []
    for conclusions in (FAILED_CONCLUSIONS, ("cancelled",)):
        for step in steps:
            if step.get("conclusion") in conclusions:
                return one_line(step.get("name", ""))
    return ""


def failed_jobs(jobs: list[dict]) -> list[dict]:
    """The jobs that failed. A run that failed with no failed job (a timeout
    can end a job as cancelled) reports its cancelled jobs instead."""
    ran = completed_jobs(jobs)
    failed = [job for job in ran if job.get("conclusion") in FAILED_CONCLUSIONS]
    return failed or [job for job in ran if job.get("conclusion") == "cancelled"]


def failed_job_lines(failed: list[dict]) -> list[str]:
    """One bullet per failed job, its link and the step it stopped at."""
    lines = []
    for job in failed:
        name = truncate(one_line(job.get("name", "")) or "unnamed job", NAME_LIMIT)
        line = "• " + link(job.get("html_url", ""), name)
        conclusion = job.get("conclusion")
        step = truncate(failed_step(job), NAME_LIMIT)
        verb = {"timed_out": "timed out", "cancelled": "cancelled"}.get(conclusion, "failed")
        if step:
            line += f" — {verb} at {code(step)}"
        elif conclusion != "failure":
            line += f" — {verb}"
        lines.append(line)
    if len(lines) > MAX_FAILED_JOBS:
        hidden = len(lines) - MAX_FAILED_JOBS
        lines = lines[:MAX_FAILED_JOBS] + [f"…and {hidden} more"]
    return lines


def summary_text(jobs: list[dict] | None, attempt) -> str:
    attempt_text = f"attempt #{attempt}"
    if jobs is None:
        return attempt_text
    passed, total = job_counts(jobs)
    if total == 0:
        return f"no jobs ran · {attempt_text}"
    return f"{passed}/{total} jobs passed · {attempt_text}"


# --- Workflow cards ---------------------------------------------------------


def workflow_failure(
    run: dict,
    jobs: list[dict] | None,
    now: datetime,
    *,
    workflow: str | None = None,
    conclusion: str | None = None,
    trigger: str | None = None,
    details: list[str] | None = None,
    detail_title: str = "Details",
) -> dict:
    ctx = RunContext(run, now, workflow, trigger)
    conclusion = conclusion or run.get("conclusion") or "failure"
    if conclusion == "timed_out":
        emoji, verb, color = "⏱️", "timed out", COLOR_TIMEOUT
    elif conclusion == "startup_failure":
        emoji, verb, color = "❌", "failed to start", COLOR_FAILURE
    else:
        emoji, verb, color = "❌", "failed", COLOR_FAILURE

    failed = failed_jobs(jobs or [])
    blocks = fields_blocks([
        ("Trigger", escape(ctx.trigger)),
        ("Commit", ctx.commit_text()),
        ("Duration", ctx.duration),
        ("Summary", summary_text(jobs, ctx.attempt)),
    ])
    if failed:
        lines = failed_job_lines(failed)
        blocks.append(section_block("*Failed jobs*\n" + bullets_within(lines, SECTION_LIMIT - 20)))
    elif conclusion == "startup_failure":
        blocks.append(section_block(
            "No job started: the workflow file, its permissions or a referenced action could not be loaded."
        ))
    detail_lines = [
        "• " + escape(truncate(one_line(detail), DETAIL_LINE_LIMIT))
        for detail in details or []
        if one_line(detail)
    ]
    if detail_lines:
        title = f"*{escape(truncate(one_line(detail_title), NAME_LIMIT))}*\n"
        blocks.append(section_block(title + bullets_within(detail_lines, SECTION_LIMIT - len(title))))
    blocks.append(ctx.footer())

    text = f"{emoji} {ctx.workflow} {verb} · {ctx.trigger} · {ctx.sha7}"
    if failed:
        text += f" · {len(failed)} failed job{'s' if len(failed) > 1 else ''}"
    title = header_block(f"{emoji} {PROJECT} {ctx.workflow} {verb}")
    return card(text, title, color, blocks)


def workflow_success(
    run: dict,
    jobs: list[dict] | None,
    now: datetime,
    *,
    workflow: str | None = None,
    trigger: str | None = None,
    note: str | None = None,
) -> dict:
    ctx = RunContext(run, now, workflow, trigger)
    jobs_text = ""
    if jobs is not None:
        passed, total = job_counts(jobs)
        jobs_text = f"{passed}/{total} jobs" if total else ""
    parts = [
        escape(truncate(one_line(note), DETAIL_LINE_LIMIT)) if note else "",
        escape(ctx.trigger),
        ctx.commit_text(),
        jobs_text,
        ctx.duration,
        link(ctx.run_url, "View run") if ctx.run_url else "",
    ]
    title = section_block(f"✅ *{escape(PROJECT)} {escape(ctx.workflow)}* passed")
    text = f"✅ {ctx.workflow} passed · {ctx.trigger} · {ctx.sha7}"
    return card(text, title, COLOR_SUCCESS, [context_block(parts)])


# --- Release cards ----------------------------------------------------------


def repo_links(server_url: str, repository: str) -> tuple[str, str]:
    """The repository's web URL and its GHCR image name."""
    base = f"{server_url.rstrip('/')}/{repository}"
    return base, f"ghcr.io/{repository.lower()}"


def release_prerelease(
    *, tag: str, image_tag: str, sha: str, repository: str, server_url: str, run_url: str, binaries: int | None = None
) -> dict:
    base, image = repo_links(server_url, repository)
    tag = with_v(tag)
    image_tag = without_v(image_tag or tag)
    release_url = f"{base}/releases/tag/{quote(tag)}"
    commit_url = f"{base}/commit/{sha}"
    blocks = fields_blocks([
        ("Release", link(release_url, "GitHub Pre-release")),
        ("Commit", link(commit_url, f"`{sha[:7]}`")),
        ("Docker", code(f"{image}:{image_tag}")),
    ])
    assets = f"{binaries} attested binaries" if binaries else "attested binaries"
    blocks.append(context_block([
        escape(f"Multi-arch (amd64/arm64) + {assets} & SHA256SUMS"),
        link(run_url, "Build run"),
    ]))
    text = f"🧪 Pre-release {tag} · {image}:{image_tag}"
    title = header_block(f"🧪 {PROJECT} Pre-release {tag}")
    return card(text, title, COLOR_INFO, blocks)


def release_final(*, version: str, rc_tag: str, repository: str, server_url: str, run_url: str) -> dict:
    base, image = repo_links(server_url, repository)
    tag = with_v(version)
    plain = without_v(version)
    release_url = f"{base}/releases/tag/{quote(tag)}"
    blocks = fields_blocks([
        ("Release", link(release_url, "GitHub Release")),
        ("Promoted from", code(with_v(rc_tag))),
        ("Docker", f"{code(':' + plain)}, {code(':latest')}"),
    ])
    blocks.append(context_block([
        code(image),
        escape("Attested & verified on GHCR (amd64/arm64)"),
        link(run_url, "Promotion run"),
    ]))
    text = f"🚀 Release {tag} · {image}:{plain} (latest)"
    title = header_block(f"🚀 {PROJECT} Release {tag}")
    return card(text, title, COLOR_SUCCESS, blocks)


# --- Nightly benchmarks -----------------------------------------------------

LOG_NOISE = re.compile(
    r"^\s*(Compiling|Finished|Running|Downloading|Downloaded|Locking|Updating|Blocking|Fresh|Doc-tests|"
    r"warning|note|test result:|running \d+ tests?)"
)
# libtest under --nocapture prints a test's first output line right after
# `test <name> ... `, and its verdict after the last one.
TEST_PREFIX = re.compile(r"^test \S+ \.\.\. ?")
DURATION = re.compile(r"\d+(?:\.\d+)?\s?(?:ns|µs|μs|us|ms|s|min)\b")
SECTION_HEADER = re.compile(r"^=== (.+?) ===\s*$")
MAX_LINES_PER_BENCH = 5
BENCH_LINE_LIMIT = 100
LOGS = (
    ("crypto-consensus.log", "Crypto & consensus"),
    ("validator-storage.log", "Validator & storage"),
)


def ms(seconds) -> str:
    if not isinstance(seconds, (int, float)) or isinstance(seconds, bool) or not math.isfinite(seconds):
        return "n/a"
    return f"{seconds * 1e3:.2f} ms"


def stat_text(stats) -> str:
    if not isinstance(stats, dict):
        return ""
    return f"p50 {ms(stats.get('p50_seconds'))} · p90 {ms(stats.get('p90_seconds'))}"


def load_synthetic(path: Path):
    """The synthetic report, or None when it is missing, empty or not JSON
    (a run of another suite, or a benchmark that died mid-write)."""
    try:
        report = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return report if isinstance(report, dict) else None


def synthetic_blocks(report) -> list[dict]:
    if report is None:
        return [section_block("*Synthetic block building*\n_no result in this run_")]
    summary = as_dict(report.get("summary"))
    wall = as_dict(summary.get("wall"))
    cv = wall.get("cv")
    count = wall.get("count")
    spread = []
    if isinstance(cv, (int, float)) and not isinstance(cv, bool) and math.isfinite(cv):
        spread.append(f"CV {cv * 100:.1f}%")
    if isinstance(count, int) and not isinstance(count, bool):
        spread.append(f"{count} samples")
    blocks = fields_blocks([
        ("Block build (wall)", stat_text(wall)),
        ("Import", stat_text(summary.get("import"))),
        ("Overhead", stat_text(summary.get("overhead"))),
        ("Spread", " · ".join(spread)),
    ])
    phases = as_dict(summary.get("phases"))
    rows = [
        (str(name), stats) for name, stats in sorted(phases.items()) if isinstance(stats, dict)
    ]
    if rows:
        width = min(max(len(name) for name, _ in rows), 32)
        lines = [f"{'phase':<{width}}  {'p50':>10}  {'p90':>10}"]
        lines += [
            f"{truncate(name, width):<{width}}  {ms(stats.get('p50_seconds')):>10}  {ms(stats.get('p90_seconds')):>10}"
            for name, stats in rows
        ]
        table = bullets_within([fence_line(line) for line in lines], SECTION_LIMIT - 60, "… {} more phases")
        blocks.append(section_block(f"*Synthetic phases*\n{code_block(table)}"))
    if not blocks:
        blocks.append(section_block("*Synthetic block building*\n_report has no summary_"))
    return blocks


def parse_bench_log(text: str) -> list[tuple[str, str, list[str]]]:
    """(benchmark, status, timing lines) per `=== name ===` section. Summary
    lines (not indented) are preferred over per-item ones, and both are
    capped, so one chatty benchmark cannot crowd out the rest."""
    sections: list[tuple[str, list[str]]] = []
    for raw in text.splitlines():
        line = TEST_PREFIX.sub("", raw.rstrip())
        header = SECTION_HEADER.match(line.strip())
        if header:
            sections.append((header.group(1), []))
        elif sections:
            sections[-1][1].append(line)
    parsed = []
    for name, lines in sections:
        body = "\n".join(lines)
        if re.search(r"test result: FAILED|panicked at|^error", body, re.MULTILINE):
            status = "❌"
        elif re.search(r"test result: ok\. [1-9]", body):
            status = "✅"
        else:
            status = "⚠️"
        timings = [line for line in lines if DURATION.search(line) and not LOG_NOISE.match(line)]
        top_level = [line for line in timings if not line[:1].isspace()]
        chosen = top_level or timings
        kept = [truncate(" ".join(line.split()), BENCH_LINE_LIMIT) for line in chosen[:MAX_LINES_PER_BENCH]]
        parsed.append((name, status, kept))
    return parsed


def bench_log_block(path: Path, title: str) -> dict | None:
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    benches = parse_bench_log(text)
    if not benches:
        return section_block(f"*{escape(title)}*\n_no benchmark output_")
    lines = []
    for name, status, timings in benches:
        lines.append(fence_line(f"{status} {name}"))
        lines += [fence_line(f"   {timing}") for timing in timings] or ["   (no timing lines)"]
    table = bullets_within(lines, SECTION_LIMIT - 80, "… {} more lines")
    return section_block(f"*{escape(title)}*\n{code_block(table)}")


def daily_perf(*, results_dir: str, sha: str, repository: str, server_url: str, run_url: str, now: datetime) -> dict:
    base, _ = repo_links(server_url, repository)
    directory = Path(results_dir)
    report = load_synthetic(directory / "synthetic.json")
    blocks = synthetic_blocks(report)
    for filename, title in LOGS:
        block = bench_log_block(directory / filename, title)
        if block:
            blocks.append(block)

    params = as_dict(as_dict(report).get("params"))
    environment = as_dict(as_dict(report).get("environment"))
    setup = []
    if params.get("num_validators"):
        crypto = "mock" if params.get("mock_crypto") else "real"
        setup.append(f"{params['num_validators']} validators · {crypto} crypto")
    if environment.get("available_parallelism"):
        setup.append(f"{environment['available_parallelism']} threads")
    blocks.append(context_block([
        escape(" · ".join(str(part) for part in setup)),
        link(f"{base}/commit/{sha}", f"`{sha[:7]}`"),
        link(run_url, "Step summary"),
        link(f"{run_url}#artifacts", "Artifacts"),
        now.strftime("%Y-%m-%d"),
    ]))

    wall = as_dict(as_dict(as_dict(report).get("summary")).get("wall"))
    headline = f"block build p50 {ms(wall['p50_seconds'])}" if "p50_seconds" in wall else "benchmarks done"
    text = f"⚡ Nightly Performance Benchmarks · {headline} · {sha[:7]}"
    title = header_block(f"⚡ {PROJECT} Nightly Performance Benchmarks")
    return card(text, title, COLOR_INFO, blocks)


# --- Samples ----------------------------------------------------------------

SAMPLE_KINDS = ("failure", "success", "prerelease", "release")


def sample_run(repository: str, server_url: str, run_url: str, sha: str, conclusion: str, now: datetime) -> dict:
    return {
        # `&` shows how a workflow name is escaped in the title and the text.
        "name": "Security & Supply-Chain Audit",
        "event": "push",
        "head_branch": "main",
        "head_sha": sha,
        "head_commit": {"message": "Rework <Slack> & CI notifications for `main`\n\nBody text is never shown."},
        "html_url": run_url,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": conclusion,
        "run_started_at": (now - timedelta(minutes=12, seconds=34)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "updated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "repository": {"html_url": f"{server_url.rstrip('/')}/{repository}"},
        "triggering_actor": {"login": "example-user"},
    }


def sample_jobs(run_url: str, failing: bool) -> list[dict]:
    def job(name, conclusion, step=None):
        steps = [{"name": "Set up job", "conclusion": "success"}]
        if step:
            steps.append({"name": step, "conclusion": conclusion})
        return {"name": name, "status": "completed", "conclusion": conclusion, "html_url": run_url, "steps": steps}

    jobs = [job("cargo-deny", "success"), job("cargo-audit", "success"), job("Notify", "skipped")]
    if failing:
        jobs += [
            job("Test (node)", "failure", "Run node tests"),
            job("Docker image scan (amd64)", "failure", "Scan the image for <critical> CVEs"),
        ]
    else:
        jobs += [job("Test (node)", "success"), job("Docker image scan (amd64)", "success")]
    return jobs


def mark_sample(payload: dict) -> dict:
    payload["text"] = f"{PROJECT} [sample]" + payload["text"][len(PROJECT):]
    payload["attachments"][0]["blocks"].append(
        context_block(["_Sample message: a layout preview, not a real event._"])
    )
    return payload


def sample(kind: str, *, repository: str, server_url: str, run_url: str, sha: str, now: datetime) -> dict:
    if kind == "failure":
        run = sample_run(repository, server_url, run_url, sha, "failure", now)
        payload = workflow_failure(
            run,
            sample_jobs(run_url, failing=True),
            now,
            details=["Extra detail lines (failed Assertoor tests, a tripwire's reason) land here."],
        )
    elif kind == "success":
        run = sample_run(repository, server_url, run_url, sha, "success", now)
        payload = workflow_success(run, sample_jobs(run_url, failing=False), now)
    elif kind == "prerelease":
        payload = release_prerelease(
            tag="v0.0.0-rc.0", image_tag="0.0.0-rc.0", sha=sha, repository=repository,
            server_url=server_url, run_url=run_url, binaries=6,
        )
    elif kind == "release":
        payload = release_final(
            version="0.0.0", rc_tag="0.0.0-rc.0", repository=repository, server_url=server_url, run_url=run_url
        )
    else:
        raise ValueError(f"unknown sample kind {kind!r}")
    return mark_sample(payload)


# --- Command line -----------------------------------------------------------


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    kinds = parser.add_subparsers(dest="kind", required=True)

    def add_output(sub):
        sub.add_argument("--output", required=True, help="where to write the payload JSON")

    def add_repo(sub):
        sub.add_argument("--repository", required=True, help="owner/name")
        sub.add_argument("--server-url", default="https://github.com")
        sub.add_argument("--run-url", required=True)

    for name in ("workflow-failure", "workflow-success"):
        sub = kinds.add_parser(name)
        sub.add_argument("--run", help="run object (gh api .../actions/runs/<id>); may be missing")
        sub.add_argument("--jobs", help="jobs of the attempt (gh api --paginate .../jobs --jq '.jobs[]'); may be missing")
        sub.add_argument("--commit", help="commit object (gh api .../commits/<sha>) to name instead of the run's own")
        sub.add_argument("--workflow", "--workflow-name", dest="workflow", help="workflow name, default the run's")
        sub.add_argument("--trigger", help="trigger text, default derived from the run")
        # What the calling workflow knows without the API, used where the run
        # object is missing or lacks the value.
        sub.add_argument("--event", help="fallback: the triggering event")
        sub.add_argument("--branch", help="fallback: the run's branch or tag")
        sub.add_argument("--sha", help="fallback: the run's commit")
        sub.add_argument("--repository", help="fallback: owner/name, for the commit link")
        sub.add_argument("--server-url", default="https://github.com")
        sub.add_argument("--run-url", help="fallback: the run's web URL")
        if name == "workflow-failure":
            sub.add_argument("--conclusion", choices=FAILURE_RUN_CONCLUSIONS)
            sub.add_argument("--detail", action="append", default=[], help="extra detail line (repeatable)")
            sub.add_argument("--detail-title", default="Details")
        else:
            # Accepted so both kinds take the same fallback flags.
            sub.add_argument("--conclusion", choices=("success",))
            sub.add_argument("--note", help="leading text of the context line")
        add_output(sub)

    sub = kinds.add_parser("release-prerelease")
    sub.add_argument("--tag", required=True)
    sub.add_argument("--image-tag", default="")
    sub.add_argument("--sha", required=True)
    sub.add_argument("--binaries", type=int)
    add_repo(sub)
    add_output(sub)

    sub = kinds.add_parser("release-final")
    sub.add_argument("--version", required=True)
    sub.add_argument("--rc-tag", required=True)
    add_repo(sub)
    add_output(sub)

    sub = kinds.add_parser("daily-perf")
    sub.add_argument("--results-dir", required=True)
    sub.add_argument("--sha", required=True)
    add_repo(sub)
    add_output(sub)

    sub = kinds.add_parser("sample")
    sub.add_argument("--kind", dest="sample_kind", required=True, choices=SAMPLE_KINDS)
    sub.add_argument("--sha", required=True)
    add_repo(sub)
    add_output(sub)

    return parser.parse_args(argv)


def run_from_args(args: argparse.Namespace) -> dict:
    run = with_fallbacks(
        load_run(args.run),
        event=args.event, branch=args.branch, sha=args.sha,
        repository=args.repository, server_url=args.server_url, run_url=args.run_url,
    )
    return with_commit(run, args.commit)


def build(args: argparse.Namespace, now: datetime) -> dict:
    if args.kind == "workflow-failure":
        return workflow_failure(
            run_from_args(args), load_jobs(args.jobs), now,
            workflow=args.workflow, conclusion=args.conclusion, trigger=args.trigger,
            details=args.detail, detail_title=args.detail_title,
        )
    if args.kind == "workflow-success":
        return workflow_success(
            run_from_args(args), load_jobs(args.jobs), now,
            workflow=args.workflow, trigger=args.trigger, note=args.note,
        )
    if args.kind == "release-prerelease":
        return release_prerelease(
            tag=args.tag, image_tag=args.image_tag, sha=args.sha, repository=args.repository,
            server_url=args.server_url, run_url=args.run_url, binaries=args.binaries,
        )
    if args.kind == "release-final":
        return release_final(
            version=args.version, rc_tag=args.rc_tag, repository=args.repository,
            server_url=args.server_url, run_url=args.run_url,
        )
    if args.kind == "daily-perf":
        return daily_perf(
            results_dir=args.results_dir, sha=args.sha, repository=args.repository,
            server_url=args.server_url, run_url=args.run_url, now=now,
        )
    return sample(
        args.sample_kind, repository=args.repository, server_url=args.server_url,
        run_url=args.run_url, sha=args.sha, now=now,
    )


def write_payload(payload: dict, output: str) -> None:
    check_limits(payload)
    Path(output).write_text(json.dumps(payload, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    write_payload(build(args, datetime.now(timezone.utc)), args.output)
    return 0


if __name__ == "__main__":
    sys.exit(main())
