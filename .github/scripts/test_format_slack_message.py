#!/usr/bin/env python3
"""
Tests for format_slack_message.py, the Slack card of generate_loc_report.py,
and the notification wiring of the workflows that use them.

Run: python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
"""

from __future__ import annotations

import contextlib
import io
import itertools
import json
import re
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

SCRIPTS = Path(__file__).resolve().parent
WORKFLOWS = SCRIPTS.parent / "workflows"
sys.path.insert(0, str(SCRIPTS))

import format_slack_message as fsm  # noqa: E402
import generate_loc_report as loc  # noqa: E402

NOW = datetime(2026, 12, 21, 12, 30, tzinfo=timezone.utc)
SHA = "0123456789abcdef0123456789abcdef01234567"
REPO_URL = "https://github.com/lambdaclass/ethlambda"
RUN_URL = f"{REPO_URL}/actions/runs/42"


def make_run(**overrides) -> dict:
    run = {
        "name": "CI",
        "event": "push",
        "head_branch": "main",
        "head_sha": SHA,
        "head_commit": {"message": "Fix the thing\n\nLonger body that never shows."},
        "html_url": RUN_URL,
        "run_attempt": 1,
        "status": "completed",
        "conclusion": "failure",
        "run_started_at": "2026-12-21T12:00:00Z",
        "updated_at": "2026-12-21T12:12:34Z",
        "repository": {"html_url": REPO_URL},
        "triggering_actor": {"login": "example-user"},
        "actor": {"login": "example-user"},
    }
    run.update(overrides)
    return run


def make_job(name: str, conclusion: str | None, step: str | None = None, status: str = "completed", index: int = 1) -> dict:
    steps = [{"name": "Set up job", "conclusion": "success", "number": 1}]
    if step:
        steps.append({"name": step, "conclusion": conclusion, "number": 2})
        steps.append({"name": "Upload logs", "conclusion": "skipped", "number": 3})
    return {
        "name": name,
        "status": status,
        "conclusion": conclusion,
        "html_url": f"{RUN_URL}/job/{index}",
        "steps": steps,
    }


def attachment_blocks(payload: dict) -> list[dict]:
    return payload["attachments"][0]["blocks"]


def all_mrkdwn(payload: dict) -> str:
    """Every mrkdwn string of a payload, joined."""
    texts = [payload["text"]]
    for block in payload["blocks"] + attachment_blocks(payload):
        if "text" in block and block["text"]["type"] == "mrkdwn":
            texts.append(block["text"]["text"])
        texts += [field["text"] for field in block.get("fields", [])]
        texts += [element["text"] for element in block.get("elements", [])]
    return "\n".join(texts)


def field_map(payload: dict) -> dict[str, str]:
    fields = {}
    for block in attachment_blocks(payload):
        for field in block.get("fields", []):
            title, _, value = field["text"].partition("\n")
            fields[title.strip("*")] = value
    return fields


def section_texts(payload: dict) -> list[str]:
    return [block["text"]["text"] for block in attachment_blocks(payload) if block["type"] == "section" and "text" in block]


def context_text(payload: dict) -> str:
    return " ".join(
        element["text"]
        for block in attachment_blocks(payload)
        if block["type"] == "context"
        for element in block["elements"]
    )


def link_targets(text: str) -> list[str]:
    return re.findall(r"<([^|>]+)\|", text)


class TextHelpers(unittest.TestCase):
    def test_escape_neutralizes_mrkdwn_control_characters(self):
        self.assertEqual(fsm.escape("a & b <!channel> <@U123|x>"), "a &amp; b &lt;!channel&gt; &lt;@U123|x&gt;")

    def test_link_encodes_characters_that_would_end_the_link(self):
        rendered = fsm.link("https://example.com/a b|c>d?x=1&y=2", "label <x> & y")
        self.assertEqual(rendered, "<https://example.com/a%20b%7Cc%3Ed?x=1&amp;y=2|label &lt;x&gt; &amp; y>")

    def test_link_drops_non_http_targets(self):
        self.assertEqual(fsm.link("javascript:alert(1)", "<label>"), "&lt;label&gt;")
        self.assertEqual(fsm.link("", "plain"), "plain")

    def test_code_cannot_be_closed_early(self):
        self.assertEqual(fsm.code("run `make test` & <go>"), "`run 'make test' &amp; &lt;go&gt;`")

    def test_truncate_and_one_line(self):
        self.assertEqual(fsm.truncate("abcdef", 4), "abc…")
        self.assertEqual(fsm.truncate("abc", 4), "abc")
        self.assertEqual(fsm.one_line("\n  first   line \nsecond"), "first line")
        self.assertEqual(fsm.one_line(None), "")

    def test_bullets_within_keeps_whole_lines_and_counts_the_rest(self):
        lines = [f"• line {index} " + "x" * 40 for index in range(100)]
        text = fsm.bullets_within(lines, 500)
        self.assertLessEqual(len(text), 500)
        kept = text.split("\n")
        self.assertTrue(all(line in lines for line in kept[:-1]))
        hidden = int(re.match(r"…and (\d+) more", kept[-1]).group(1))
        self.assertEqual(len(kept) - 1 + hidden, 100)

    def test_bullets_within_keeps_everything_that_fits(self):
        self.assertEqual(fsm.bullets_within(["a", "b"], 100), "a\nb")
        self.assertEqual(fsm.bullets_within([], 100), "")

    def test_format_duration(self):
        cases = {0: "0s", 59: "59s", 60: "1m 00s", 754: "12m 34s", 3720: "1h 02m", -5: "0s"}
        for seconds, expected in cases.items():
            self.assertEqual(fsm.format_duration(seconds), expected)

    def test_parse_time_accepts_githubs_forms(self):
        self.assertEqual(fsm.parse_time("2026-12-21T12:00:00Z"), datetime(2026, 12, 21, 12, tzinfo=timezone.utc))
        self.assertEqual(fsm.parse_time("2026-12-21T12:00:00.1234567Z"), datetime(2026, 12, 21, 12, tzinfo=timezone.utc))
        self.assertEqual(fsm.parse_time("2026-12-21T12:00:00"), datetime(2026, 12, 21, 12, tzinfo=timezone.utc))
        self.assertIsNone(fsm.parse_time("yesterday"))
        self.assertIsNone(fsm.parse_time(None))


class LoadJobs(unittest.TestCase):
    def write(self, text: str) -> str:
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        handle.write(text)
        handle.close()
        self.addCleanup(Path(handle.name).unlink)
        return handle.name

    def test_one_object_per_line_across_pages(self):
        first = [json.dumps(make_job(f"job {i}", "success", index=i)) for i in range(100)]
        second = [json.dumps(make_job("job 100", "failure", "Build", index=100))]
        jobs = fsm.load_jobs(self.write("\n".join(first + second) + "\n"))
        self.assertEqual(len(jobs), 101)
        self.assertEqual(jobs[-1]["conclusion"], "failure")

    def test_array_and_concatenated_pages(self):
        array = json.dumps([make_job("a", "success"), make_job("b", "success")])
        self.assertEqual(len(fsm.load_jobs(self.write(array))), 2)
        pages = json.dumps({"jobs": [make_job("a", "success")]}) + json.dumps({"jobs": [make_job("b", "failure")]})
        self.assertEqual([job["name"] for job in fsm.load_jobs(self.write(pages))], ["a", "b"])

    def test_empty_file_and_no_file(self):
        self.assertEqual(fsm.load_jobs(self.write("  \n")), [])
        self.assertIsNone(fsm.load_jobs(None))


class WorkflowFailure(unittest.TestCase):
    def jobs(self) -> list[dict]:
        jobs = [make_job(f"Lint {i}", "success", index=i) for i in range(12)]
        jobs.append(make_job("Test (node)", "failure", "Run node tests", index=20))
        jobs.append(make_job("Test (consensus)", "failure", "Run consensus tests", index=21))
        jobs.append(make_job("Detect changes", "skipped", index=22))
        return jobs

    def test_card_layout(self):
        payload = fsm.workflow_failure(make_run(run_attempt=2), self.jobs(), NOW)
        fsm.check_limits(payload)
        self.assertEqual(payload["blocks"][0]["type"], "header")
        self.assertEqual(payload["blocks"][0]["text"]["text"], "❌ [ethlambda] CI failed")
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_FAILURE)
        fields = field_map(payload)
        self.assertEqual(fields["Trigger"], "push · main")
        self.assertEqual(fields["Commit"], f"<{REPO_URL}/commit/{SHA}|`0123456`> Fix the thing")
        self.assertEqual(fields["Duration"], "12m 34s")
        # The skipped job is not counted.
        self.assertEqual(fields["Summary"], "12/14 jobs passed · attempt #2")
        failed = next(text for text in section_texts(payload) if text.startswith("*Failed jobs*"))
        self.assertIn(f"• <{RUN_URL}/job/20|Test (node)> — failed at `Run node tests`", failed)
        self.assertIn(f"• <{RUN_URL}/job/21|Test (consensus)> — failed at `Run consensus tests`", failed)
        footer = context_text(payload)
        self.assertIn(f"<{RUN_URL}|View workflow run>", footer)
        self.assertIn(f"<{REPO_URL}/commit/{SHA}|View commit>", footer)
        self.assertIn("example-user", footer)
        self.assertIn("2026-12-21 12:12 UTC", footer)
        self.assertEqual(payload["text"], "[ethlambda] ❌ CI failed · push · main · 0123456 · 2 failed jobs")

    def test_timeout_is_amber(self):
        payload = fsm.workflow_failure(make_run(conclusion="timed_out"), self.jobs(), NOW)
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_TIMEOUT)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "⏱️ [ethlambda] CI timed out")
        self.assertTrue(payload["text"].startswith("[ethlambda] ⏱️ CI timed out"))

    def test_timed_out_job_names_its_step(self):
        jobs = [make_job("Replay mainnet:290", "timed_out", "Replay", index=3)]
        payload = fsm.workflow_failure(make_run(name="Era replay"), jobs, NOW)
        self.assertIn("— timed out at `Replay`", all_mrkdwn(payload))

    def test_startup_failure_has_no_jobs(self):
        payload = fsm.workflow_failure(make_run(conclusion="startup_failure"), [], NOW)
        fsm.check_limits(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "❌ [ethlambda] CI failed to start")
        self.assertEqual(field_map(payload)["Summary"], "no jobs ran · attempt #1")
        self.assertTrue(any("No job started" in text for text in section_texts(payload)))

    def test_failed_jobs_are_capped(self):
        jobs = [make_job(f"mainnet era {i}", "failure", "Replay", index=i) for i in range(20)]
        payload = fsm.workflow_failure(make_run(name="Era replay"), jobs, NOW)
        failed = next(text for text in section_texts(payload) if text.startswith("*Failed jobs*"))
        self.assertEqual(failed.count("\n• "), fsm.MAX_FAILED_JOBS)
        self.assertTrue(failed.endswith("…and 12 more"))
        self.assertIn("20 failed jobs", payload["text"])
        self.assertEqual(field_map(payload)["Summary"], "0/20 jobs passed · attempt #1")

    def test_cancelled_jobs_stand_in_when_nothing_failed(self):
        jobs = [make_job("Assertoor", "cancelled", "Wait for the assertoor tests", index=5), make_job("Image", "success")]
        payload = fsm.workflow_failure(make_run(), jobs, NOW)
        self.assertIn("— cancelled at `Wait for the assertoor tests`", all_mrkdwn(payload))

    def test_failed_job_without_a_failed_step(self):
        payload = fsm.workflow_failure(make_run(), [make_job("Lint", "failure", index=7)], NOW)
        self.assertIn(f"• <{RUN_URL}/job/7|Lint>\n", all_mrkdwn(payload) + "\n")

    def test_untrusted_strings_cannot_inject_markup(self):
        run = make_run(
            name="Evil <!channel> & co",
            head_commit={"message": "Merge <@U123|someone> & <!here> `code`"},
            triggering_actor={"login": "<!everyone>"},
        )
        jobs = [make_job("job <!channel>|x>", "failure", "step `with` <tick>", index=9)]
        payload = fsm.workflow_failure(run, jobs, NOW, details=["detail <!subteam^ABC> & more"])
        fsm.check_limits(payload)
        text = all_mrkdwn(payload)
        for raw in ("<!channel>", "<!here>", "<@U123", "<!everyone>", "<!subteam"):
            self.assertNotIn(raw, text)
        self.assertIn("&lt;!channel&gt;", text)
        self.assertIn("`step 'with' &lt;tick&gt;`", text)
        # The plain-text header is shown as written: Slack does not parse it.
        self.assertEqual(payload["blocks"][0]["text"]["text"], "❌ [ethlambda] Evil <!channel> & co failed")
        # Every link still points where it should.
        for target in link_targets(text):
            self.assertTrue(target.startswith("https://github.com/lambdaclass/ethlambda"), target)

    def test_long_inputs_stay_within_slack_limits(self):
        run = make_run(name="W" * 300, head_commit={"message": "S" * 5000})
        jobs = [make_job("J" * 500, "failure", "T" * 500, index=i) for i in range(30)]
        payload = fsm.workflow_failure(run, jobs, NOW, details=["D" * 5000] * 40, detail_title="X" * 500)
        fsm.check_limits(payload)
        self.assertLessEqual(len(payload["blocks"][0]["text"]["text"]), 150)
        for text in section_texts(payload):
            self.assertLessEqual(len(text), fsm.SECTION_LIMIT)
        self.assertIn("…", field_map(payload)["Commit"])

    def test_schedule_omits_the_cron_owner(self):
        payload = fsm.workflow_failure(make_run(event="schedule"), self.jobs(), NOW)
        self.assertEqual(field_map(payload)["Trigger"], "schedule")
        self.assertNotIn("example-user", context_text(payload))
        self.assertIn("· schedule ·", payload["text"])

    def test_in_progress_run_reading_its_own_jobs(self):
        run = make_run(status="in_progress", conclusion=None, updated_at="2026-12-21T12:01:00Z")
        jobs = [
            make_job("Build", "success"),
            make_job("Publish", "failure", "Push", index=2),
            make_job("Post release result to Slack", None, status="in_progress", index=3),
        ]
        payload = fsm.workflow_failure(run, jobs, NOW, trigger="tag · v3.0.0-rc.4")
        fields = field_map(payload)
        self.assertEqual(fields["Summary"], "1/2 jobs passed · attempt #1")
        # Measured up to now, not to the run's last update.
        self.assertEqual(fields["Duration"], "30m 00s")
        self.assertEqual(fields["Trigger"], "tag · v3.0.0-rc.4")
        self.assertIn("2026-12-21 12:30 UTC", context_text(payload))

    def test_details_section(self):
        payload = fsm.workflow_failure(
            make_run(name="Kurtosis Assertoor"),
            [make_job("Assertoor", "failure", "Wait for the assertoor tests")],
            NOW,
            details=["Assertoor: stability-check, block-proposal-check", "", "Commit-Boost: no builder block"],
            detail_title="Failed checks",
        )
        details = next(text for text in section_texts(payload) if text.startswith("*Failed checks*"))
        self.assertEqual(
            details,
            "*Failed checks*\n• Assertoor: stability-check, block-proposal-check\n• Commit-Boost: no builder block",
        )

    def test_no_job_data(self):
        payload = fsm.workflow_failure(make_run(), None, NOW, details=["latest did not move"])
        self.assertEqual(field_map(payload)["Summary"], "attempt #1")
        self.assertFalse(any(text.startswith("*Failed jobs*") for text in section_texts(payload)))

    def test_workflow_and_conclusion_overrides(self):
        payload = fsm.workflow_failure(make_run(conclusion=None), [], NOW, workflow="Release", conclusion="timed_out")
        self.assertEqual(payload["blocks"][0]["text"]["text"], "⏱️ [ethlambda] Release timed out")


class WorkflowSuccess(unittest.TestCase):
    def test_compact_card(self):
        jobs = [make_job("A", "success"), make_job("B", "success"), make_job("C", "skipped")]
        payload = fsm.workflow_success(make_run(conclusion="success"), jobs, NOW)
        fsm.check_limits(payload)
        self.assertEqual(payload["blocks"], [fsm.section_block("✅ *[ethlambda] CI* passed")])
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_SUCCESS)
        self.assertEqual(len(attachment_blocks(payload)), 1)
        self.assertEqual(
            context_text(payload),
            f"push · main · <{REPO_URL}/commit/{SHA}|`0123456`> Fix the thing · 2/2 jobs · 12m 34s · <{RUN_URL}|View run>",
        )
        self.assertEqual(payload["text"], "[ethlambda] ✅ CI passed · push · main · 0123456")

    def test_note_leads_the_context_line(self):
        payload = fsm.workflow_success(
            make_run(name="Kurtosis Assertoor", conclusion="success"), None, NOW, note="Assertoor & Commit-Boost passed"
        )
        self.assertTrue(context_text(payload).startswith("Assertoor &amp; Commit-Boost passed · push · main"))
        self.assertIn("✅ *[ethlambda] Kurtosis Assertoor* passed", payload["blocks"][0]["text"]["text"])

    def test_workflow_name_is_escaped_in_mrkdwn(self):
        payload = fsm.workflow_success(make_run(name="Security & Supply-Chain Audit", conclusion="success"), [], NOW)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "✅ *[ethlambda] Security &amp; Supply-Chain Audit* passed")
        self.assertIn("Security &amp; Supply-Chain Audit passed", payload["text"])


class ReleaseCards(unittest.TestCase):
    def test_prerelease(self):
        payload = fsm.release_prerelease(
            tag="v3.0.0-rc.4", image_tag="3.0.0-rc.4", sha=SHA, repository="lambdaclass/ethlambda",
            server_url="https://github.com", run_url=RUN_URL, binaries=3,
        )
        fsm.check_limits(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "🧪 [ethlambda] Pre-release v3.0.0-rc.4")
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_INFO)
        fields = field_map(payload)
        self.assertEqual(fields["Release"], f"<{REPO_URL}/releases/tag/v3.0.0-rc.4|GitHub Pre-release>")
        self.assertEqual(fields["Commit"], f"<{REPO_URL}/commit/{SHA}|`0123456`>")
        self.assertEqual(fields["Docker"], "`ghcr.io/lambdaclass/ethlambda:3.0.0-rc.4`")
        self.assertEqual(
            context_text(payload),
            f"Multi-arch (amd64/arm64) + 3 attested binaries &amp; SHA256SUMS · <{RUN_URL}|Build run>",
        )
        self.assertEqual(payload["text"], "[ethlambda] 🧪 Pre-release v3.0.0-rc.4 · ghcr.io/lambdaclass/ethlambda:3.0.0-rc.4")

    def test_prerelease_without_a_binary_count_or_image_tag(self):
        payload = fsm.release_prerelease(
            tag="3.0.0-rc.4", image_tag="", sha=SHA, repository="LambdaClass/ethlambda",
            server_url="https://github.com/", run_url=RUN_URL,
        )
        self.assertIn("+ attested binaries", context_text(payload))
        self.assertEqual(field_map(payload)["Docker"], "`ghcr.io/lambdaclass/ethlambda:3.0.0-rc.4`")
        self.assertEqual(payload["blocks"][0]["text"]["text"], "🧪 [ethlambda] Pre-release v3.0.0-rc.4")

    def test_final_release(self):
        for version, rc_tag in (("3.0.0", "3.0.0-rc.4"), ("v3.0.0", "v3.0.0-rc.4")):
            payload = fsm.release_final(
                version=version, rc_tag=rc_tag, repository="lambdaclass/ethlambda",
                server_url="https://github.com", run_url=RUN_URL,
            )
            fsm.check_limits(payload)
            self.assertEqual(payload["blocks"][0]["text"]["text"], "🚀 [ethlambda] Release v3.0.0")
            self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_SUCCESS)
            fields = field_map(payload)
            self.assertEqual(fields["Release"], f"<{REPO_URL}/releases/tag/v3.0.0|GitHub Release>")
            self.assertEqual(fields["Promoted from"], "`v3.0.0-rc.4`")
            self.assertEqual(fields["Docker"], "`:3.0.0`, `:latest`")
            self.assertEqual(
                context_text(payload),
                f"`ghcr.io/lambdaclass/ethlambda` · Attested &amp; verified on GHCR (amd64/arm64) · <{RUN_URL}|Promotion run>",
            )


SYNTHETIC = {
    "schema_version": 1,
    "environment": {"client_version": "ethlambda/v0.0.0", "available_parallelism": 4},
    "params": {"num_validators": 64, "mock_crypto": True, "iterations": 20},
    "samples": [],
    "summary": {
        "phases": {
            "build_block": {"p50_seconds": 0.0123, "p90_seconds": 0.0151},
            "select_attestations": {"p50_seconds": 0.0021, "p90_seconds": 0.0025},
        },
        "overhead": {"p50_seconds": 0.0004, "p90_seconds": 0.0006},
        "wall": {"count": 20, "p50_seconds": 0.0150, "p90_seconds": 0.0180, "cv": 0.031},
        "aggregate": {"p50_seconds": 0.0, "p90_seconds": 0.0},
        "import": {"p50_seconds": 0.0042, "p90_seconds": 0.0049},
    },
}

CRYPTO_LOG = """\
=== bls::fast_aggregate_verify_key_validation_timing ===
   Compiling ethlambda-crypto v0.1.0
    Finished `release-fast` profile [optimized] target(s) in 1m 02s
     Running unittests src/lib.rs (target/release-fast/deps/ethlambda_crypto-1)

running 1 test
test bls::tests::fast_aggregate_verify_key_validation_timing ... fast_aggregate_verify, 512 signers, cold cache: 1.234ms
fast_aggregate_verify, 512 signers, warm cache: 456.7µs
ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 41 filtered out; finished in 0.52s
=== fast_confirmation::fast_confirmation_timing ===
running 1 test
setup 1.5s
validators 1000, 4 epochs, head slot 128, confirmed slot 120
slot of epoch: get_head mean | rule mean (max)
   0: 1.1ms | 2.2ms (3.3ms)
   1: 1.1ms | 2.2ms (3.3ms)
   2: 1.1ms | 2.2ms (3.3ms)
overall: get_head mean 1.1ms | rule mean 2.2ms
test beacon::fast_confirmation::tests::fast_confirmation_timing ... ok

test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 900 filtered out; finished in 9.10s
"""

STORAGE_LOG = """\
=== validator::duties_at_scale (1000 keys) ===
running 1 test
1000 keys, 3 epochs (96 slots): 1 committee(s) per slot, a proposal every slot, 512 sync committee duties
  one signature:                    1.2 ms before the run, 1.1 ms after
  key setup (no keystores):         2.50 s
  slashing protection open:         3.1 ms (writes the 12.0 KiB record)
epoch, first / then
  duty refresh:                     40.0 ms / 12.0 ms
  subnet subscriptions, epoch 2:   10.0 ms for 1000 duties (12 aggregating, 0 proofs past the signing budget)
  registrations, epoch 2:           20.0 ms
thread 'scale_tests::duties_at_scale' panicked at crates/validator/src/scale_tests.rs:1:1:
test result: FAILED. 0 passed; 1 failed; 0 ignored; 0 measured; 0 filtered out
"""


class DailyPerf(unittest.TestCase):
    def results(self, files: dict[str, str]) -> str:
        directory = tempfile.mkdtemp()
        for name, contents in files.items():
            Path(directory, name).write_text(contents, encoding="utf-8")
        return directory

    def build(self, files: dict[str, str]) -> dict:
        payload = fsm.daily_perf(
            results_dir=self.results(files), sha=SHA, repository="lambdaclass/ethlambda",
            server_url="https://github.com", run_url=RUN_URL, now=NOW,
        )
        fsm.check_limits(payload)
        return payload

    def test_full_results(self):
        payload = self.build({
            "synthetic.json": json.dumps(SYNTHETIC),
            "crypto-consensus.log": CRYPTO_LOG,
            "validator-storage.log": STORAGE_LOG,
        })
        self.assertEqual(payload["blocks"][0]["text"]["text"], "⚡ [ethlambda] Nightly Performance Benchmarks")
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_INFO)
        self.assertEqual(payload["text"], "[ethlambda] ⚡ Nightly Performance Benchmarks · block build p50 15.00 ms · 0123456")
        fields = field_map(payload)
        self.assertEqual(fields["Block build (wall)"], "p50 15.00 ms · p90 18.00 ms")
        self.assertEqual(fields["Import"], "p50 4.20 ms · p90 4.90 ms")
        self.assertEqual(fields["Spread"], "CV 3.1% · 20 samples")
        sections = "\n".join(section_texts(payload))
        self.assertIn("build_block", sections)
        # The first output line glued to `test <name> ... ` is kept.
        self.assertIn("✅ bls::fast_aggregate_verify_key_validation_timing", sections)
        self.assertIn("cold cache: 1.234ms", sections)
        self.assertIn("warm cache: 456.7µs", sections)
        # Summary lines win over per-slot lines.
        self.assertIn("overall: get_head mean 1.1ms", sections)
        self.assertNotIn("0: 1.1ms", sections)
        # Indented lines are used when nothing else has a timing.
        self.assertIn("❌ validator::duties_at_scale (1000 keys)", sections)
        self.assertIn("key setup (no keystores): 2.50 s", sections)
        self.assertNotIn("Compiling", sections)
        self.assertNotIn("finished in", sections)
        footer = context_text(payload)
        self.assertIn("64 validators · mock crypto · 4 threads", footer)
        self.assertIn(f"<{RUN_URL}#artifacts|Artifacts>", footer)
        self.assertIn(f"<{RUN_URL}|Step summary>", footer)
        self.assertIn("2026-12-21", footer)

    def test_lines_per_benchmark_are_capped(self):
        log = "=== chatty ===\n" + "\n".join(f"step {i}: {i}.0ms" for i in range(50))
        sections = "\n".join(section_texts(self.build({"crypto-consensus.log": log})))
        self.assertEqual(sections.count("step "), fsm.MAX_LINES_PER_BENCH)

    def test_missing_results(self):
        payload = self.build({})
        self.assertIn("no result in this run", "\n".join(section_texts(payload)))
        self.assertIn("benchmarks done", payload["text"])

    def test_invalid_and_partial_synthetic_reports(self):
        for contents in ("{not json", "[]", json.dumps({"schema_version": 1}), json.dumps({"summary": {"wall": []}})):
            payload = self.build({"synthetic.json": contents})
            self.assertTrue(payload["text"].startswith("[ethlambda] ⚡ Nightly Performance Benchmarks"))

    def test_log_without_sections(self):
        payload = self.build({"crypto-consensus.log": "error: could not compile\n"})
        self.assertIn("no benchmark output", "\n".join(section_texts(payload)))

    def test_huge_logs_stay_within_limits(self):
        log = "".join(f"=== bench {i} ===\nresult {i}: {'x' * 300} 1.0ms\n" for i in range(200))
        self.build({"crypto-consensus.log": log, "validator-storage.log": log})


class Samples(unittest.TestCase):
    def test_every_sample_is_valid_and_marked(self):
        for kind in fsm.SAMPLE_KINDS:
            payload = fsm.sample(
                kind, repository="lambdaclass/ethlambda", server_url="https://github.com", run_url=RUN_URL, sha=SHA, now=NOW
            )
            fsm.check_limits(payload)
            self.assertTrue(payload["text"].startswith("[ethlambda] [sample] "), kind)
            self.assertEqual(payload["text"].count("[ethlambda]"), 1, kind)
            self.assertIn("Sample message", context_text(payload))

    def test_failure_sample_shows_escaping(self):
        payload = fsm.sample(
            "failure", repository="lambdaclass/ethlambda", server_url="https://github.com", run_url=RUN_URL, sha=SHA, now=NOW
        )
        self.assertEqual(payload["blocks"][0]["text"]["text"], "❌ [ethlambda] Security & Supply-Chain Audit failed")
        self.assertIn("Security &amp; Supply-Chain Audit", payload["text"])
        self.assertIn("&lt;Slack&gt; &amp; CI", field_map(payload)["Commit"])


class Limits(unittest.TestCase):
    def payload(self, blocks: list[dict]) -> dict:
        return fsm.card("text", fsm.header_block("title"), fsm.COLOR_INFO, blocks)

    def test_violations_are_reported(self):
        long_header = {"type": "header", "text": {"type": "plain_text", "text": "x" * 151}}
        with self.assertRaises(ValueError):
            fsm.check_limits(fsm.card("text", long_header, fsm.COLOR_INFO, []))
        long_section = {"type": "section", "text": {"type": "mrkdwn", "text": "x" * 3000}}
        with self.assertRaises(ValueError):
            fsm.check_limits(self.payload([long_section]))
        too_many = {"type": "section", "fields": [{"type": "mrkdwn", "text": "f"}] * 11}
        with self.assertRaises(ValueError):
            fsm.check_limits(self.payload([too_many]))
        for text in ("", "   ", "text without the tag", "❌ [ethlambda] tag not first"):
            with self.assertRaises(ValueError, msg=text):
                fsm.check_limits({**self.payload([]), "text": text})
        with self.assertRaises(ValueError):
            fsm.check_limits(fsm.card("text", fsm.header_block("title"), "red", []))
        too_long_field = {"type": "section", "fields": [{"type": "mrkdwn", "text": "x" * 2001}]}
        with self.assertRaises(ValueError):
            fsm.check_limits(self.payload([too_long_field]))

    def test_fields_split_past_ten(self):
        blocks = fsm.fields_blocks([(f"F{i}", "v") for i in range(23)])
        self.assertEqual([len(block["fields"]) for block in blocks], [10, 10, 3])

    def test_empty_field_values_are_dropped(self):
        blocks = fsm.fields_blocks([("A", "x"), ("B", "")])
        self.assertEqual(len(blocks[0]["fields"]), 1)


class CommandLine(unittest.TestCase):
    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        (self.directory / "run.json").write_text(json.dumps(make_run()))
        jobs = [make_job("A", "success"), make_job("B", "failure", "Step", index=2)]
        (self.directory / "jobs.jsonl").write_text("\n".join(json.dumps(job) for job in jobs) + "\n")

    def run_cli(self, *args: str) -> dict:
        output = self.directory / "out.json"
        self.assertEqual(fsm.main([*args, "--output", str(output)]), 0)
        return json.loads(output.read_text(encoding="utf-8"))

    def test_every_kind(self):
        run, jobs = str(self.directory / "run.json"), str(self.directory / "jobs.jsonl")
        repo = ["--repository", "lambdaclass/ethlambda", "--run-url", RUN_URL]
        failure = self.run_cli(
            "workflow-failure", "--run", run, "--jobs", jobs, "--detail", "one", "--detail", "two",
            "--detail-title", "Checks", "--trigger", "tag · v1.0.0-rc.1",
        )
        self.assertEqual(field_map(failure)["Trigger"], "tag · v1.0.0-rc.1")
        self.assertIn("*Checks*\n• one\n• two", section_texts(failure))
        success = self.run_cli("workflow-success", "--run", run, "--jobs", jobs, "--note", "all good")
        self.assertTrue(context_text(success).startswith("all good"))
        pre = self.run_cli("release-prerelease", "--tag", "v1.0.0-rc.1", "--image-tag", "1.0.0-rc.1", "--sha", SHA, "--binaries", "6", *repo)
        self.assertIn("Pre-release v1.0.0-rc.1", pre["text"])
        final = self.run_cli("release-final", "--version", "1.0.0", "--rc-tag", "1.0.0-rc.1", *repo)
        self.assertIn("Release v1.0.0", final["text"])
        perf = self.run_cli("daily-perf", "--results-dir", str(self.directory), "--sha", SHA, *repo)
        self.assertIn("Nightly Performance Benchmarks", perf["text"])
        for kind in fsm.SAMPLE_KINDS:
            self.assertIn("[sample]", self.run_cli("sample", "--kind", kind, "--sha", SHA, *repo)["text"])

    def test_unknown_conclusion_is_refused(self):
        with self.assertRaises(SystemExit), contextlib.redirect_stderr(io.StringIO()):
            fsm.parse_args(["workflow-failure", "--run", "r", "--conclusion", "cancelled", "--output", "o"])


class LocReport(unittest.TestCase):
    ROWS = [
        {"path": "crates/blockchain/state_transition", "main": 123456, "tests": 40000},
        {"path": "bin/ethlambda", "main": 23456, "tests": 1000},
        {"path": "crates/storage", "main": 9000, "tests": 3000},
        {"path": "crates/common/test-fixtures", "main": 0, "tests": 900},
    ]
    OLD = {
        "total_main": 155000,
        "total_with_tests": 199000,
        "crates": [
            {"path": "crates/blockchain/state_transition", "main": 123000},
            {"path": "bin/ethlambda", "main": 23500},
            {"path": "crates/storage", "main": 9000},
        ],
    }
    COMMIT_URL = f"{REPO_URL}/commit/{SHA}"

    def render(self, rows=None, old=OLD) -> dict[str, str]:
        return loc.render(rows or self.ROWS, old, SHA, "2026-12-21", self.COMMIT_URL)

    def test_slack_card_puts_totals_first(self):
        payload = json.loads(self.render()["loc_report_slack.json"])
        fsm.check_limits(payload)
        self.assertEqual(payload["blocks"][0]["text"]["text"], "📊 [ethlambda] Daily LoC Report")
        self.assertEqual(payload["attachments"][0]["color"], fsm.COLOR_INFO)
        blocks = attachment_blocks(payload)
        self.assertIn("fields", blocks[0])
        self.assertEqual(
            field_map(payload),
            {"Total (no tests)": "`155,912`  (+912)", "Total (with tests)": "`200,812`  (+1,812)"},
        )
        self.assertEqual(payload["text"], "[ethlambda] 📊 Daily LoC Report · 155,912 LoC (no tests), +912 · 2026-12-21")
        self.assertIn(f"<{self.COMMIT_URL}|`0123456`>", context_text(payload))
        self.assertIn("2026-12-21", context_text(payload))

    def test_crate_table_is_aligned(self):
        payload = json.loads(self.render()["loc_report_slack.json"])
        table = next(text for text in section_texts(payload) if text.startswith("*Per crate (no tests)*"))
        rows = table.split("```")[1].split("\n")
        self.assertEqual(rows[0], "blockchain/state_transition  123,456  +456")
        self.assertEqual(rows[1], "bin/ethlambda                 23,456  -44")
        self.assertEqual(rows[2], "storage                        9,000")
        # Numbers end in the same column; the test-only crate is left out.
        ends = {len(re.match(r"^.*?[\d,]+(?=  [+-]|$)", row).group(0)) for row in rows}
        self.assertEqual(len(ends), 1)
        self.assertNotIn("test-fixtures", table)

    def test_first_run_and_unchanged_totals(self):
        first = json.loads(self.render(old=None)["loc_report_slack.json"])
        self.assertEqual(field_map(first)["Total (no tests)"], "`155,912`")
        self.assertEqual(first["text"], "[ethlambda] 📊 Daily LoC Report · 155,912 LoC (no tests) · 2026-12-21")
        same = {"total_main": 155912, "total_with_tests": 200812, "crates": []}
        unchanged = json.loads(self.render(old=same)["loc_report_slack.json"])
        self.assertEqual(field_map(unchanged)["Total (no tests)"], "`155,912`  (no change)")

    def test_many_crates_stay_within_limits(self):
        rows = [{"path": f"crates/some/very/long/crate/path/number_{i}", "main": 1000 + i, "tests": 0} for i in range(200)]
        payload = json.loads(self.render(rows=rows, old=None)["loc_report_slack.json"])
        fsm.check_limits(payload)
        table = next(text for text in section_texts(payload) if text.startswith("*Per crate"))
        self.assertIn("more crates", table)

    def test_github_summary_and_telegram_keep_their_format(self):
        outputs = self.render()
        self.assertEqual(
            outputs["loc_report_github.txt"],
            "```\n"
            "ethlambda lines of code  (2026-12-21, 0123456)\n"
            "============================================\n"
            "\n"
            "Per-crate (no tests)\n"
            "--------------------\n"
            "crates/blockchain/state_transition: 123456 (+456)\n"
            "bin/ethlambda: 23456 (-44)\n"
            "crates/storage: 9000\n"
            "\n"
            "Total Rust LoC (no tests):   155912 (+912)\n"
            "Total Rust LoC (with tests): 200812 (+1812)\n"
            "```\n",
        )
        telegram = outputs["loc_report_telegram.txt"]
        self.assertTrue(telegram.startswith("<b>Weekly ethlambda LoC Report</b>\nDate: 2026-12-21 • Commit: <code>0123456</code>\n"))
        self.assertIn("<b>crates/storage</b>: 9000\n", telegram)
        self.assertIn("<b>Total Rust LoC (with tests):</b> 200812 (+1812)\n", telegram)
        report = json.loads(outputs["loc_report.json"])
        self.assertEqual((report["total_main"], report["total_tests"]), (155912, 44900))


def every_card(run: dict, jobs: list[dict]) -> list[dict]:
    """One payload of every kind this repository posts, samples included."""
    repo = {"repository": "lambdaclass/ethlambda", "server_url": "https://github.com", "run_url": RUN_URL}
    results = tempfile.mkdtemp()
    try:
        Path(results, "synthetic.json").write_text(json.dumps(SYNTHETIC), encoding="utf-8")
        Path(results, "crypto-consensus.log").write_text(CRYPTO_LOG, encoding="utf-8")
        loc_files = loc.render(LocReport.ROWS, LocReport.OLD, SHA, "2026-12-21", f"{REPO_URL}/commit/{SHA}")
        cards = [
            fsm.workflow_failure(run, jobs, NOW, details=["a detail"]),
            fsm.workflow_success({**run, "conclusion": "success"}, jobs, NOW, note="a note"),
            fsm.release_prerelease(tag="v3.0.0-rc.4", image_tag="3.0.0-rc.4", sha=SHA, binaries=3, **repo),
            fsm.release_final(version="3.0.0", rc_tag="3.0.0-rc.4", **repo),
            fsm.daily_perf(results_dir=results, sha=SHA, now=NOW, **repo),
            json.loads(loc_files["loc_report_slack.json"]),
        ]
        cards += [fsm.sample(kind, sha=SHA, now=NOW, **repo) for kind in fsm.SAMPLE_KINDS]
    finally:
        shutil.rmtree(results)
    return cards


def mrkdwn_objects(payload: dict) -> list[dict]:
    objects = []
    for block in payload["blocks"] + attachment_blocks(payload):
        candidates = [block.get("text")] + block.get("fields", []) + block.get("elements", [])
        objects += [item for item in candidates if isinstance(item, dict) and item.get("type") == "mrkdwn"]
    return objects


class Hardening(unittest.TestCase):
    """Untrusted text against Slack's parser and size limits."""

    def test_safe_url_needs_an_http_scheme_and_a_host(self):
        for url in (
            "https://", "http://", "https:///path", "//example.com/x", "ftp://example.com/x",
            "https://exa mple.com/x", "https://example.com/\x07", "https://example.com/a\nb", "https://[::1/x",
        ):
            self.assertEqual(fsm.safe_url(url), "", repr(url))
            self.assertEqual(fsm.link(url, "<label>"), "&lt;label&gt;", repr(url))
        self.assertEqual(fsm.safe_url(" https://example.com/a b\n"), "https://example.com/a%20b")

    def test_clip_never_cuts_an_entity_or_a_link(self):
        escaped = fsm.escape("&" * 1000)
        for limit in range(1990, 2001):
            clipped = fsm.clip(escaped, limit)
            self.assertLessEqual(len(clipped), limit)
            self.assertTrue(clipped.endswith("&amp;…"), clipped[-12:])
        with_link = "x" * 1990 + "<https://example.com/long|label>"
        self.assertEqual(fsm.clip(with_link, 2000), "x" * 1990 + "…")
        self.assertEqual(fsm.clip("short", 2000), "short")

    def test_fields_hold_slacks_limit_after_escaping(self):
        blocks = fsm.fields_blocks([("Trigger & more", fsm.escape("&" * 1000))])
        text = blocks[0]["fields"][0]["text"]
        self.assertLessEqual(len(text), fsm.FIELD_LIMIT)
        self.assertTrue(text.startswith("*Trigger &amp; more*\n&amp;"))
        self.assertTrue(text.endswith("&amp;…"))
        self.assertLessEqual(len(fsm.section_block("<" * 1000)["text"]["text"]), fsm.SECTION_LIMIT)

    def test_an_ampersand_trigger_from_the_command_line_fits(self):
        # release_promote.yaml hands its manual inputs to --trigger.
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        (directory / "run.json").write_text(json.dumps(make_run(status="in_progress", conclusion=None)))
        output = directory / "out.json"
        trigger = "manual · " + "&" * 500 + " → " + "&" * 500
        fsm.main(["workflow-failure", "--run", str(directory / "run.json"), "--trigger", trigger, "--output", str(output)])
        payload = json.loads(output.read_text(encoding="utf-8"))
        fsm.check_limits(payload)
        field = field_map(payload)["Trigger"]
        self.assertTrue(field.startswith("manual · &amp;&amp;"))
        self.assertTrue(field.endswith("&amp;…"))
        success = fsm.workflow_success(make_run(conclusion="success"), [], NOW, trigger=trigger, note="&" * 2000)
        fsm.check_limits(success)
        self.assertLessEqual(len(context_text(success)), fsm.FIELD_LIMIT)

    def test_mrkdwn_is_verbatim_so_bare_mentions_stay_text(self):
        run = make_run(head_commit={"message": "Ping @here and @channel about #general"})
        jobs = [make_job("Notify @channel", "failure", "Tell @everyone")]
        for payload in every_card(run, jobs):
            objects = mrkdwn_objects(payload)
            self.assertTrue(objects, payload["text"])
            for item in objects:
                self.assertIs(item.get("verbatim"), True, item["text"][:80])
        failure = fsm.workflow_failure(run, jobs, NOW)
        self.assertIn("Ping @here and @channel about #general", field_map(failure)["Commit"])

    def test_triple_backticks_cannot_close_a_code_block(self):
        directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, directory)
        (directory / "crypto-consensus.log").write_text("=== bench ``` <!here> ===\nresult ``` 1.0ms ``\n", encoding="utf-8")
        phases = {"phase```x": {"p50_seconds": 0.001, "p90_seconds": 0.002}}
        (directory / "synthetic.json").write_text(json.dumps({"summary": {"phases": phases}}), encoding="utf-8")
        payload = fsm.daily_perf(
            results_dir=str(directory), sha=SHA, repository="lambdaclass/ethlambda",
            server_url="https://github.com", run_url=RUN_URL, now=NOW,
        )
        fsm.check_limits(payload)
        fenced = [text for text in section_texts(payload) if "```" in text]
        self.assertEqual(len(fenced), 2)
        for text in fenced:
            self.assertEqual(text.count("`"), 6, text)
            self.assertTrue(text.endswith("```"), text)
        self.assertIn("bench ''' &lt;!here&gt;", "\n".join(fenced))
        rows = [{"path": "crates/evil```crate", "main": 10, "tests": 0}]
        files = loc.render(rows, None, SHA, "2026-12-21", f"{REPO_URL}/commit/{SHA}")
        table = next(text for text in section_texts(json.loads(files["loc_report_slack.json"])) if text.startswith("*Per crate"))
        self.assertEqual(table.count("`"), 6, table)
        self.assertIn("evil'''crate", table)

    def test_every_card_starts_with_the_project_tag(self):
        for payload in every_card(make_run(), [make_job("A", "failure", "Build")]):
            fsm.check_limits(payload)
            self.assertTrue(payload["text"].startswith("[ethlambda] "), payload["text"])


class RunFallbacks(unittest.TestCase):
    """A card when the API did not answer: built from the fallback flags."""

    FALLBACK = [
        "--workflow", "Release", "--event", "push", "--branch", "v3.0.0-rc.4", "--sha", SHA,
        "--repository", "lambdaclass/ethlambda", "--run-url", RUN_URL,
    ]

    def setUp(self):
        self.directory = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.directory)
        jobs = [json.dumps(make_job("Build", "success")), json.dumps(make_job("Publish", "failure", "Push", index=2))]
        (self.directory / "jobs.jsonl").write_text("\n".join(jobs) + '\n{"name": "cut sh', encoding="utf-8")

    def build(self, *args: str) -> tuple[dict, str]:
        output = self.directory / "out.json"
        warnings = io.StringIO()
        with contextlib.redirect_stderr(warnings):
            self.assertEqual(fsm.main([*args, "--output", str(output)]), 0)
        payload = json.loads(output.read_text(encoding="utf-8"))
        fsm.check_limits(payload)
        return payload, warnings.getvalue()

    def test_missing_run_and_truncated_jobs(self):
        payload, warnings = self.build(
            "workflow-failure", "--run", str(self.directory / "run.json"),
            "--jobs", str(self.directory / "jobs.jsonl"), "--conclusion", "failure", *self.FALLBACK,
        )
        self.assertEqual(payload["blocks"][0]["text"]["text"], "❌ [ethlambda] Release failed")
        self.assertEqual(payload["text"], "[ethlambda] ❌ Release failed · push · v3.0.0-rc.4 · 0123456 · 1 failed job")
        fields = field_map(payload)
        self.assertEqual(fields["Trigger"], "push · v3.0.0-rc.4")
        self.assertEqual(fields["Commit"], f"<{REPO_URL}/commit/{SHA}|`0123456`>")
        self.assertEqual(fields["Summary"], "1/2 jobs passed · attempt #1")
        self.assertIn(f"• <{RUN_URL}/job/2|Publish> — failed at `Push`", "\n".join(section_texts(payload)))
        self.assertIn(f"<{RUN_URL}|View workflow run>", context_text(payload))
        self.assertIn("cannot read the run", warnings)
        self.assertIn("skipping unreadable jobs data", warnings)

    def test_every_fallback_flag_is_accepted_by_both_kinds(self):
        flags = [
            "--workflow-name", "Release", "--event", "push", "--branch", "v3.0.0-rc.4", "--sha", SHA,
            "--repository", "lambdaclass/ethlambda", "--server-url", "https://github.com", "--run-url", RUN_URL,
        ]
        failure, _ = self.build("workflow-failure", *flags, "--conclusion", "timed_out")
        self.assertEqual(failure["blocks"][0]["text"]["text"], "⏱️ [ethlambda] Release timed out")
        success, _ = self.build("workflow-success", *flags, "--conclusion", "success")
        self.assertEqual(success["text"], "[ethlambda] ✅ Release passed · push · v3.0.0-rc.4 · 0123456")

    def test_unparseable_run_missing_jobs_and_no_run_at_all(self):
        (self.directory / "run.json").write_text('{"name": "Rel', encoding="utf-8")
        missing_jobs = ["--jobs", str(self.directory / "missing.jsonl")]
        for run_args in (["--run", str(self.directory / "run.json")], ["--run", str(self.directory)], []):
            payload, _ = self.build("workflow-success", *run_args, *missing_jobs, *self.FALLBACK)
            self.assertEqual(payload["text"], "[ethlambda] ✅ Release passed · push · v3.0.0-rc.4 · 0123456")

    def test_the_runs_own_values_win(self):
        run = fsm.with_fallbacks(
            make_run(), event="schedule", branch="other", sha="f" * 40,
            repository="someone/else", run_url="https://example.com/run",
        )
        self.assertEqual(run, make_run())
        filled = fsm.with_fallbacks({"head_sha": "", "repository": "not a dict"}, sha=SHA, repository="lambdaclass/ethlambda")
        self.assertEqual(filled["head_sha"], SHA)
        self.assertEqual(filled["repository"], {"html_url": REPO_URL})

    def test_a_tested_commit_replaces_the_runs_own_everywhere(self):
        other = "f" * 40
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "commit.json")
            path.write_text(json.dumps({"sha": other, "commit": {"message": "Later one\n\nBody"}}), encoding="utf-8")
            run = fsm.with_commit(make_run(event="schedule"), str(path))
        for payload in (fsm.workflow_failure(run, [], NOW), fsm.workflow_success(run, [], NOW)):
            text = json.dumps(payload)
            self.assertIn(other[:7], payload["text"])
            self.assertNotIn(SHA[:7], text)
            self.assertNotIn("Fix the thing", text)

    def test_an_unreadable_tested_commit_keeps_the_runs_own(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
            path = Path(directory, "commit.json")
            self.assertEqual(fsm.with_commit(make_run(), str(path)), make_run())
            for content in ("", "[]", '{"message": "Not Found"}'):
                path.write_text(content, encoding="utf-8")
                self.assertEqual(fsm.with_commit(make_run(), str(path)), make_run(), content)
        self.assertEqual(fsm.with_commit(make_run(), None), make_run())


# --- Workflow wiring ---------------------------------------------------------

MONITORED = {
    "CI",
    "Daily CI Test",
    "Daily Lines of Code Report",
    "Docker Security",
    "Era replay",
    "Fuzz",
    "Kurtosis Minimal Devnet",
    "Multi-EL Interop",
    "Nightly Performance Benchmarks",
    "OpenAPI Conformance",
    "Consensus Spec Refs",
    "Publish ethlambda docs to GitHub Pages",
    "Release",
    "Security & Supply-Chain Audit",
    "verify-lockfile",
}
# Listed in the central workflow for their startup failures only: their own
# notify jobs report everything else.
STARTUP_ONLY = {"Kurtosis Assertoor", "Release promotion"}

INTERNO = "ETHLAMBDA_INTERNO_SLACK_WEBHOOK"
NOTIFICATIONS = "ETHLAMBDA_NOTIFICATIONS_SLACK_WEBHOOK"
GENERAL = "ETHLAMBDA_GENERAL_SLACK_WEBHOOK"
TEST = "ETHLAMBDA_TEST_SLACK_WEBHOOK"
# The variable publish_slack.sh reads each secret from.
SECRET_OF_VARIABLE = {
    "WEBHOOK_INTERNO": INTERNO,
    "WEBHOOK_NOTIFICATIONS": NOTIFICATIONS,
    "WEBHOOK_GENERAL": GENERAL,
    "WEBHOOK_TEST": TEST,
}


def workflow_files() -> list[Path]:
    return sorted(WORKFLOWS.glob("*.y*ml"))


def workflow_text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def job_block(text: str, job: str) -> str:
    match = re.search(rf"^  {re.escape(job)}:\n((?:(?:    .*)?\n)*)", text, re.MULTILINE)
    assert match, job
    return match.group(1)


def step_block(text: str, step: str) -> str:
    match = re.search(rf"^      - name: {re.escape(step)}\n((?:(?:        .*)?\n)*)", text, re.MULTILINE)
    assert match, step
    return match.group(1)


def yaml_value(block: str, key: str, indent: str) -> str:
    """A key's value at one indentation: one line, or a folded `>-` block."""
    match = re.search(rf"^{indent}{re.escape(key)}: *(.*)\n((?:{indent}  .*\n)*)", block, re.MULTILINE)
    assert match, key
    value = match.group(1).strip()
    if value in (">-", ">"):
        value = " ".join(line.strip() for line in match.group(2).splitlines())
    return value


def expression(value: str) -> str:
    value = value.strip()
    if value.startswith("${{") and value.endswith("}}"):
        value = value[3:-2]
    return value


def env_secrets(block: str) -> dict[str, str]:
    """The step's WEBHOOK_* variables and the secret each is read from."""
    return dict(re.findall(r"^\s+(WEBHOOK_\w+): \$\{\{ secrets\.(\w+) \}\}$", block, re.MULTILINE))


def secret_expressions(text: str) -> list[str]:
    """Every `${{ }}` that reads a secret in any form but alone, so one that
    could choose between secrets. Folded across lines or not."""
    found = []
    for match in re.finditer(r"\$\{\{(.*?)\}\}", text, re.DOTALL):
        inner = " ".join(match.group(1).split())
        if "secrets." in inner and not re.fullmatch(r"secrets\.[A-Za-z0-9_]+", inner):
            found.append(inner)
    return found


def truthy(value) -> bool:
    return value is not None and value is not False and value != "" and value != 0


def same(left, right) -> bool:
    if isinstance(left, str) and isinstance(right, str):
        return left.lower() == right.lower()
    return left == right


class Expression:
    """Evaluates the GitHub Actions expressions the workflows route with:
    string literals, context paths, `!`, `==`, `!=`, `&&`, `||`, parentheses,
    contains(), fromJSON() and the status functions (looked up in the context
    as `cancelled()` and so on). As in GitHub, comparisons ignore case, a
    missing path is null, and `&&`/`||` return one of their operands."""

    TOKEN = re.compile(r"\s*(?:(?P<string>'(?:[^']|'')*')|(?P<op>==|!=|&&|\|\||[!(),])|(?P<name>[A-Za-z_][\w.\-]*))")

    def __init__(self, source: str):
        self.tokens: list[tuple[str, str]] = []
        source = source.strip()
        position = 0
        while position < len(source):
            match = self.TOKEN.match(source, position)
            if not match:
                raise ValueError(f"cannot read {source[position:]!r}")
            self.tokens.append((match.lastgroup, match.group(match.lastgroup)))
            position = match.end()

    def evaluate(self, context: dict):
        self.context, self.index = context, 0
        value = self.either()
        if self.index != len(self.tokens):
            raise ValueError(f"unexpected {self.tokens[self.index][1]!r}")
        return value

    def peek(self) -> str | None:
        return self.tokens[self.index][1] if self.index < len(self.tokens) else None

    def take(self, expected: str | None = None) -> tuple[str, str]:
        if self.index >= len(self.tokens) or (expected is not None and self.peek() != expected):
            raise ValueError(f"expected {expected!r}, found {self.peek()!r}")
        self.index += 1
        return self.tokens[self.index - 1]

    def either(self):
        value = self.both()
        while self.peek() == "||":
            self.take()
            right = self.both()
            value = value if truthy(value) else right
        return value

    def both(self):
        value = self.comparison()
        while self.peek() == "&&":
            self.take()
            right = self.comparison()
            value = right if truthy(value) else value
        return value

    def comparison(self):
        left = self.negation()
        if self.peek() in ("==", "!="):
            operator = self.take()[1]
            equal = same(left, self.negation())
            return equal if operator == "==" else not equal
        return left

    def negation(self):
        if self.peek() == "!":
            self.take()
            return not truthy(self.negation())
        return self.primary()

    def primary(self):
        kind, text = self.take()
        if text == "(":
            value = self.either()
            self.take(")")
            return value
        if kind == "string":
            return text[1:-1].replace("''", "'")
        if kind != "name":
            raise ValueError(f"unexpected {text!r}")
        if self.peek() == "(":
            self.take("(")
            args = []
            if self.peek() != ")":
                args.append(self.either())
                while self.peek() == ",":
                    self.take()
                    args.append(self.either())
            self.take(")")
            return self.call(text, args)
        if text in ("true", "false"):
            return text == "true"
        if text == "null":
            return None
        return self.context.get(text)

    def call(self, name: str, args: list):
        if name == "fromJSON":
            return json.loads(args[0])
        if name == "contains":
            haystack, needle = args
            if isinstance(haystack, list):
                return any(same(item, needle) for item in haystack)
            return str(needle).lower() in str(haystack).lower()
        if name in ("cancelled", "success", "failure", "always"):
            return self.context[f"{name}()"]
        raise ValueError(f"unknown function {name}")


class ExpressionEvaluator(unittest.TestCase):
    """The evaluator the wiring tests trust, against GitHub's documented
    semantics, including the one this wiring exists to avoid."""

    def test_semantics(self):
        context = {"a": "", "b": "B", "list": None}
        self.assertEqual(Expression("true && a || b").evaluate(context), "B")
        self.assertEqual(Expression("'X' == 'x'").evaluate({}), True)
        self.assertEqual(Expression("!(missing.path == 'x') && 'yes'").evaluate({}), "yes")
        self.assertEqual(Expression("contains(fromJSON('[\"a\",\"b\"]'), 'B')").evaluate({}), True)
        self.assertEqual(Expression("!cancelled() && 'it''s'").evaluate({"cancelled()": False}), "it's")
        with self.assertRaises(ValueError):
            Expression("a == 'x' 'y'").evaluate({})


class Wiring(unittest.TestCase):
    """The routing contract, read from the workflow files themselves."""

    NAMES = sorted(MONITORED | STARTUP_ONLY)
    EVENTS = ("push", "schedule", "pull_request", "merge_group", "workflow_dispatch", "release")
    BRANCHES = ("main", "v3.0.0-rc.4", "v3.0.0", "feature/x")
    CONCLUSIONS = (
        "success", "failure", "timed_out", "startup_failure", "cancelled", "skipped", "action_required", "neutral",
    )

    def central(self) -> str:
        return workflow_text("ci_slack_notifications.yml")

    def listed(self) -> list[str]:
        block = re.search(r"^    workflows:\n((?:      .+\n)+)", self.central(), re.MULTILINE).group(1)
        return [json.loads(line.strip()[2:]) for line in block.splitlines() if line.strip().startswith("- ")]

    def central_posts(self, name: str, event: str, branch: str, conclusion: str) -> bool:
        condition = Expression(expression(yaml_value(job_block(self.central(), "notify"), "if", "    ")))
        return truthy(condition.evaluate({
            "github.event_name": "workflow_run",
            "github.event.workflow_run.name": name,
            "github.event.workflow_run.event": event,
            "github.event.workflow_run.head_branch": branch,
            "github.event.workflow_run.conclusion": conclusion,
        }))

    @staticmethod
    def reports_itself(name: str, event: str, branch: str) -> bool:
        """Whether a run's own notify job reports it, provided the run starts."""
        if name == "Kurtosis Assertoor":
            return event == "push" and branch == "main"
        if name == "Release":
            return event == "push" and branch != "main"
        if name == "Release promotion":
            return event in ("release", "workflow_dispatch")
        return False

    def test_listed_workflows_exist(self):
        names = {}
        for path in workflow_files():
            match = re.search(r"^name: *(.+?) *$", path.read_text(encoding="utf-8"), re.MULTILINE)
            names[match.group(1).strip("\"'")] = path.name
        listed = self.listed()
        self.assertEqual(len(listed), len(set(listed)))
        self.assertEqual(set(listed), MONITORED | STARTUP_ONLY)
        for name in listed:
            self.assertIn(name, names, f"{name!r} is not the name of any workflow")
        self.assertNotIn("CI Slack Notifications", listed)

    def test_no_branch_filter_keeps_tag_and_release_runs_out(self):
        on = re.search(r"^on:\n((?:(?:  .*)?\n)+)", self.central(), re.MULTILINE).group(1)
        self.assertNotIn("branches", on)

    def test_every_run_is_reported_once(self):
        for name, event, branch, conclusion in itertools.product(self.NAMES, self.EVENTS, self.BRANCHES, self.CONCLUSIONS):
            case = (name, event, branch, conclusion)
            posts = self.central_posts(*case)
            monitored = (
                name in MONITORED and branch == "main" and event in ("push", "schedule")
                and conclusion in ("success", "failure", "timed_out", "startup_failure")
            )
            unstarted = conclusion == "startup_failure" and self.reports_itself(name, event, branch)
            self.assertEqual(posts, monitored or unstarted, case)
            if self.reports_itself(name, event, branch) and conclusion != "startup_failure":
                self.assertFalse(posts, f"posted twice: {case}")

    def test_startup_failures_of_workflows_that_report_themselves(self):
        cases = {
            ("Kurtosis Assertoor", "push", "main"): True,
            ("Kurtosis Assertoor", "pull_request", "feature/x"): False,
            ("Release", "push", "v3.0.0-rc.4"): True,
            ("Release", "workflow_dispatch", "feature/x"): False,
            ("Release promotion", "release", "v3.0.0"): True,
            ("Release promotion", "workflow_dispatch", "main"): True,
        }
        for (name, event, branch), expected in cases.items():
            self.assertEqual(self.central_posts(name, event, branch, "startup_failure"), expected, (name, event, branch))
            for conclusion in ("success", "failure", "timed_out", "cancelled"):
                self.assertFalse(self.central_posts(name, event, branch, conclusion), (name, event, branch, conclusion))

    def test_central_job_routes_by_conclusion(self):
        post = step_block(job_block(self.central(), "notify"), "Post to Slack")
        self.assertEqual(env_secrets(post), {"WEBHOOK_INTERNO": INTERNO, "WEBHOOK_NOTIFICATIONS": NOTIFICATIONS})
        choose = Expression(expression(yaml_value(post, "SLACK_WEBHOOK_NAME", "          ")))
        for conclusion, secret in (
            ("success", NOTIFICATIONS), ("failure", INTERNO), ("timed_out", INTERNO), ("startup_failure", INTERNO),
        ):
            self.assertEqual(choose.evaluate({"github.event.workflow_run.conclusion": conclusion}), secret, conclusion)
        # The run's own commit is never checked out: only main's scripts run.
        self.assertNotIn("head_sha", self.central())

    def test_samples_only_ever_reach_the_test_channel(self):
        text = self.central()
        dispatch = re.search(r"^  workflow_dispatch:\n((?:(?:    .*)?\n)+)", text, re.MULTILINE).group(1)
        self.assertNotIn("target", dispatch)
        self.assertNotIn("inputs.target", text)
        samples = job_block(text, "samples")
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", samples)), {TEST})
        self.assertIn(f"SLACK_WEBHOOK_NAME: {TEST}", samples)

    def test_general_channel_only_gets_releases(self):
        users = sorted(path.name for path in workflow_files() if GENERAL in path.read_text(encoding="utf-8"))
        self.assertEqual(users, ["release.yaml", "release_promote.yaml"])

    def test_secrets_are_never_chosen_by_an_expression(self):
        # `cond && secrets.A || secrets.B` evaluates to secrets.B whenever A
        # is empty, which sends to the wrong channel or chat.
        folded = "X: >-\n  ${{ (a || b)\n      && secrets.ONE\n      || secrets.TWO }}\nY: ${{ secrets.THREE }}\n"
        self.assertEqual(secret_expressions(folded), ["(a || b) && secrets.ONE || secrets.TWO"])
        for path in workflow_files() + sorted((SCRIPTS.parent / "actions").glob("*/action.y*ml")):
            self.assertEqual(secret_expressions(path.read_text(encoding="utf-8")), [], path.name)

    def test_webhook_variables_come_from_their_own_secret(self):
        for path in workflow_files():
            text = path.read_text(encoding="utf-8")
            for variable, value in re.findall(r"^\s+(WEBHOOK_\w+): *(.*)$", text, re.MULTILINE):
                self.assertEqual(value, f"${{{{ secrets.{SECRET_OF_VARIABLE[variable]} }}}}", f"{path.name}: {variable}")
            # The old interface, which took whatever URL a workflow computed.
            self.assertNotRegex(text, r"(?m)^\s+SLACK_WEBHOOK:", path.name)

    def test_era_replay_leaves_slack_to_the_central_workflow(self):
        text = workflow_text("era_replay.yml")
        self.assertNotIn("publish_slack.sh", text)
        self.assertNotIn("SLACK", text)
        # The artifact its card's commit comes from.
        self.assertIn("name: replayed-commit\n", text)
        self.assertIn("-n replayed-commit ", self.central())
        # The exit code that tells a failed download from a failed replay.
        era = (SCRIPTS.parents[1] / "bin/ethlambda/src/era/mod.rs").read_text(encoding="utf-8")
        code = re.search(r"const DOWNLOAD_FAILED: i32 = (\d+);", era).group(1)
        self.assertIn(f'if [[ "${{code:-0}}" == {code} ]]; then', text)
        # The step whose jobs its card counts as skipped.
        self.assertIn("name: Skip Sepolia, era files not downloaded\n", text)
        self.assertIn('.name == "Skip Sepolia, era files not downloaded"', self.central())

    def test_daily_ci_posts_manual_runs_to_the_test_channel_only(self):
        text = workflow_text("daily_ci.yml")
        self.assertEqual(set(re.findall(r"secrets\.(\w+)", text)), {TEST})
        notify = job_block(text, "notify")
        self.assertIn(f"SLACK_WEBHOOK_NAME: {TEST}", notify)
        condition = Expression(expression(yaml_value(notify, "if", "    ")))
        cases = {
            ("schedule", None, False): False,
            ("push", None, False): False,
            ("workflow_dispatch", "none", False): False,
            ("workflow_dispatch", "test", False): True,
            ("workflow_dispatch", "test", True): False,
        }
        for (event, target, cancelled), expected in cases.items():
            context = {"github.event_name": event, "inputs.target": target, "cancelled()": cancelled}
            self.assertEqual(truthy(condition.evaluate(context)), expected, (event, target, cancelled))

    def test_daily_reports_post_to_interno(self):
        steps = (("daily_loc_report.yml", "Post to Slack"), ("nightly_perf.yml", "Post daily benchmark report to Slack"))
        for name, step in steps:
            block = step_block(workflow_text(name), step)
            self.assertEqual(env_secrets(block), {"WEBHOOK_INTERNO": INTERNO, "WEBHOOK_TEST": TEST}, name)
            choose = Expression(expression(yaml_value(block, "SLACK_WEBHOOK_NAME", "          ")))
            for event, target, secret in (
                ("schedule", None, INTERNO), ("workflow_dispatch", "prod", INTERNO), ("workflow_dispatch", "test", TEST),
            ):
                self.assertEqual(choose.evaluate({"github.event_name": event, "inputs.target": target}), secret, (name, target))

    def test_dedicated_notify_jobs_route_both_ways(self):
        expectations = {
            ("kurtosis_assertoor.yml", "notify"): (NOTIFICATIONS, INTERNO),
            ("release.yaml", "notify-release"): (GENERAL, INTERNO),
            ("release_promote.yaml", "notify-promotion"): (GENERAL, INTERNO),
        }
        for (name, job), (on_success, on_failure) in expectations.items():
            block = job_block(workflow_text(name), job)
            post = step_block(block, "Post to Slack")
            self.assertEqual(set(env_secrets(post).values()), {on_success, on_failure}, name)
            choose = Expression(expression(yaml_value(post, "SLACK_WEBHOOK_NAME", "          ")))
            self.assertEqual(choose.evaluate({"steps.message.outputs.outcome": "success"}), on_success, name)
            self.assertEqual(choose.evaluate({"steps.message.outputs.outcome": "failure"}), on_failure, name)
            self.assertIn("format_slack_message.py", block, name)
        tripwire = job_block(workflow_text("release_promote.yaml"), "assert-latest-promoted")
        alert = step_block(tripwire, "Alert Slack")
        self.assertEqual(env_secrets(alert), {"WEBHOOK_INTERNO": INTERNO})
        self.assertIn(f"SLACK_WEBHOOK_NAME: {INTERNO}", alert)

    def test_run_metadata_is_never_fatal(self):
        # A notify job that knows a run failed must post even when the API
        # does not answer: every call is guarded, and every card has the
        # fallback flags to stand in for what the call would have read.
        for path in workflow_files():
            text = path.read_text(encoding="utf-8")
            if "format_slack_message.py" not in text:
                continue
            for line in text.splitlines():
                if "gh api" in line and not line.lstrip().startswith("#"):
                    self.assertTrue(line.lstrip().startswith("if !"), f"{path.name}: {line.strip()}")
        jobs = (
            ("kurtosis_assertoor.yml", "notify"),
            ("release.yaml", "notify-release"),
            ("release_promote.yaml", "notify-promotion"),
            ("release_promote.yaml", "assert-latest-promoted"),
            ("daily_ci.yml", "notify"),
        )
        for name, job in jobs:
            block = job_block(workflow_text(name), job)
            for flag in ('--sha "$SHA"', '--repository "$REPOSITORY"', '--run-url "$RUN_URL"', '--workflow "$WORKFLOW"'):
                self.assertIn(flag, block, (name, job))

    @unittest.skipUnless(shutil.which("bash"), "needs bash")
    def test_only_release_candidates_are_announced(self):
        block = job_block(workflow_text("release.yaml"), "notify-release")
        regex = re.search(r'\[\[ "\$TAG" =~ (\S+) \]\]', block).group(1)
        self.assertIn("is not a release candidate tag", block)
        script = 'if [[ "$1" =~ ' + regex + " ]]; then echo yes; else echo no; fi"
        cases = {
            "v3.0.0-rc.4": True, "v10.20.30-rc.12": True,
            "v2.0.1-beta.1": False, "v3.0.0-rc1": False, "v3.0.0-rc.1.2": False, "v3.0.0": False,
            "3.0.0-rc.1": False, "v3.0.0-rc.": False, "v3.0-rc.1": False, "xv3.0.0-rc.1": False, "v3.0.0-rc.1x": False,
        }
        for tag, expected in cases.items():
            result = subprocess.run(["bash", "-c", script, "bash", tag], capture_output=True, text=True, check=True)
            self.assertEqual(result.stdout.strip() == "yes", expected, tag)


if __name__ == "__main__":
    unittest.main()
