#!/usr/bin/env python3
"""
Tests for publish_slack.sh against a local HTTP server standing in for
Slack: which webhook it reads, what it sends, which answers count as
delivered, which it retries, and what it says on failure. Needs bash and
curl, like the workflows that run the script.

Run: python3 -m unittest discover -s .github/scripts -p 'test_*.py' -v
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import unquote, urlsplit

SCRIPT = Path(__file__).resolve().parent / "publish_slack.sh"

# Each secret name and the variable the script reads it from.
WEBHOOK_VARIABLES = {
    "ETHLAMBDA_INTERNO_SLACK_WEBHOOK": "WEBHOOK_INTERNO",
    "ETHLAMBDA_NOTIFICATIONS_SLACK_WEBHOOK": "WEBHOOK_NOTIFICATIONS",
    "ETHLAMBDA_GENERAL_SLACK_WEBHOOK": "WEBHOOK_GENERAL",
    "ETHLAMBDA_TEST_SLACK_WEBHOOK": "WEBHOOK_TEST",
}


class FakeSlack(BaseHTTPRequestHandler):
    """Answers by the last segment of the request path: a status code (with
    Slack's body for it), or one of the named behaviors below."""

    requests: list[dict] = []
    lock = threading.Lock()

    def do_POST(self):  # noqa: N802 (http.server's naming)
        length = int(self.headers.get("Content-Length", 0))
        path = urlsplit(self.path).path
        with FakeSlack.lock:
            FakeSlack.requests.append({
                "path": self.path,
                "content_type": self.headers.get("Content-Type"),
                "body": self.rfile.read(length).decode("utf-8"),
            })
            seen = sum(1 for request in FakeSlack.requests if urlsplit(request["path"]).path == path)
        behavior = path.strip("/").split("/")[-1]
        if behavior == "slow":
            time.sleep(3)
            self.answer(200, b"ok")
        elif behavior == "429-then-ok":
            if seen == 1:
                self.answer(429, b"rate_limited", {"Retry-After": "1"})
            else:
                self.answer(200, b"ok")
        elif behavior == "redirect":
            self.answer(302, b"", {"Location": "/hook/redirect-target"})
        elif behavior == "redirect-target":
            self.answer(200, b"ok")
        elif behavior == "not-ok":
            self.answer(200, b"invalid_payload")
        elif behavior == "ok-then-more":
            self.answer(200, b"ok" + b" " * 500 + b"error")
        else:
            status = int(behavior)
            body = {200: b"ok", 404: b"no_active_hooks", 500: b"internal_error"}.get(status, b"error")
            self.answer(status, body)

    def answer(self, status: int, body: bytes, headers: dict[str, str] | None = None):
        try:
            self.send_response(status)
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass  # The client gave up first (the timeout test).

    def log_message(self, *args):
        pass


def closed_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


@unittest.skipUnless(shutil.which("bash") and shutil.which("curl"), "needs bash and curl")
class PublishSlack(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), FakeSlack)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.server.server_address[1]}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def setUp(self):
        FakeSlack.requests = []
        self.payload = {"text": "[ethlambda] test", "blocks": []}
        handle = tempfile.NamedTemporaryFile("w", suffix=".json", delete=False)
        json.dump(self.payload, handle, indent=2)
        handle.close()
        self.payload_file = handle.name
        self.addCleanup(Path(handle.name).unlink)

    def publish(
        self,
        webhook: str | None,
        name: str = "ETHLAMBDA_TEST_SLACK_WEBHOOK",
        payload_file: str | None = None,
        others: dict[str, str] | None = None,
        max_time: int | None = None,
    ):
        """Runs the script with `webhook` in the variable `name` reads (unset
        when None) and `others` set as given."""
        # curl looks for a .curlrc in CURL_HOME and XDG_CONFIG_HOME before
        # HOME, so neither is passed on.
        env = {
            key: value for key, value in os.environ.items()
            if not key.startswith(("SLACK_", "WEBHOOK_")) and key not in ("CURL_HOME", "XDG_CONFIG_HOME")
        }
        env["SLACK_WEBHOOK_NAME"] = name
        if webhook is not None and name in WEBHOOK_VARIABLES:
            env[WEBHOOK_VARIABLES[name]] = webhook
        env.update(others or {})
        if max_time is not None:
            env["SLACK_MAX_TIME"] = str(max_time)
        return subprocess.run(
            ["bash", str(SCRIPT), payload_file or self.payload_file],
            env=env, capture_output=True, text=True, timeout=60,
        )

    def paths(self) -> list[str]:
        return [urlsplit(request["path"]).path for request in FakeSlack.requests]

    def test_200_ok_is_delivered(self):
        result = self.publish(f"{self.base}/hook/200")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(FakeSlack.requests), 1)
        request = FakeSlack.requests[0]
        self.assertEqual(json.loads(request["body"]), self.payload)
        self.assertEqual(request["content_type"], "application/json; charset=utf-8")
        self.assertIn("Posted to ETHLAMBDA_TEST_SLACK_WEBHOOK", result.stdout)

    def test_200_with_another_answer_is_not_delivered(self):
        result = self.publish(f"{self.base}/hook/not-ok")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 1)
        self.assertIn("HTTP 200, answer 'invalid_payload'", result.stdout)

    def test_only_a_whole_body_of_ok_is_delivered(self):
        # `ok` followed by more than the 500 bytes shown in messages.
        result = self.publish(f"{self.base}/hook/ok-then-more")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 1)
        self.assertNotIn("Posted to", result.stdout)
        self.assertIn("HTTP 200, answer 'ok' (first 500 of 507 bytes)", result.stdout)

    def test_redirects_are_refused_and_not_followed(self):
        result = self.publish(f"{self.base}/hook/redirect")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.paths(), ["/hook/redirect"])
        self.assertIn("with a redirect (HTTP 302), which is not followed", result.stdout)

    def test_a_curlrc_cannot_change_redirects_or_retries(self):
        home = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, home)
        Path(home, ".curlrc").write_text("location\nretry = 2\n")
        others = {"HOME": home}

        result = self.publish(f"{self.base}/hook/redirect", others=others)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(self.paths(), ["/hook/redirect"])

        FakeSlack.requests = []
        result = self.publish(f"{self.base}/hook/500", others=others)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 3)

    def test_429_is_retried_after_retry_after(self):
        started = time.monotonic()
        result = self.publish(f"{self.base}/hook/429-then-ok")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(len(FakeSlack.requests), 2)
        self.assertGreaterEqual(time.monotonic() - started, 1)
        self.assertIn("HTTP 429, answer 'rate_limited'); retrying in 1s", result.stdout)

    def test_client_errors_fail_at_once_with_slacks_answer(self):
        result = self.publish(f"{self.base}/hook/404", name="ETHLAMBDA_INTERNO_SLACK_WEBHOOK")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 1)
        self.assertIn("::error::Slack did not accept the post to ETHLAMBDA_INTERNO_SLACK_WEBHOOK", result.stdout)
        self.assertIn("HTTP 404, answer 'no_active_hooks'", result.stdout)

    def test_server_errors_are_retried_twice(self):
        result = self.publish(f"{self.base}/hook/500")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 3)
        self.assertIn("after 3 attempts: HTTP 500", result.stdout)

    def test_a_timeout_after_sending_is_not_retried(self):
        result = self.publish(f"{self.base}/hook/slow", max_time=1)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(len(FakeSlack.requests), 1)
        self.assertIn("timed out after 1s waiting for Slack's answer", result.stdout)
        self.assertIn("may or may not have posted the card", result.stdout)

    def test_a_refused_connection_is_retried(self):
        result = self.publish(f"http://127.0.0.1:{closed_port()}/hook/200")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.count("retrying in"), 2)
        self.assertIn("after 3 attempts: curl exit 7 before the request was sent", result.stdout)

    def test_a_failure_that_sent_nothing_says_so(self):
        # An unsupported scheme fails in curl before anything is sent, and is
        # not one of the network failures worth another try.
        result = self.publish("unsupported://127.0.0.1/hook/200")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("retrying in", result.stdout)
        self.assertIn("failed before the request was sent", result.stdout)
        self.assertIn("nothing was posted", result.stdout)
        self.assertNotIn("may or may not", result.stdout)

    def test_an_empty_secret_never_falls_back_to_another(self):
        others = {"WEBHOOK_NOTIFICATIONS": f"{self.base}/hook/200", "WEBHOOK_GENERAL": f"{self.base}/hook/200"}
        for webhook in (None, ""):
            result = self.publish(webhook, name="ETHLAMBDA_INTERNO_SLACK_WEBHOOK", others=others)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("::error::ETHLAMBDA_INTERNO_SLACK_WEBHOOK resolved to an empty value", result.stdout)
        self.assertEqual(FakeSlack.requests, [])

    def test_each_name_reads_its_own_variable(self):
        everything = {variable: f"{self.base}/{variable}/200" for variable in WEBHOOK_VARIABLES.values()}
        for name, variable in WEBHOOK_VARIABLES.items():
            FakeSlack.requests = []
            result = self.publish(None, name=name, others=everything)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(self.paths(), [f"/{variable}/200"], name)

    def test_unknown_names_are_refused(self):
        for name in ("", "SLACK_WEBHOOK", "GH_TOKEN", "WEBHOOK_TEST"):
            result = self.publish(None, name=name, others={name or "UNUSED": f"{self.base}/hook/200"})
            self.assertNotEqual(result.returncode, 0, name)
            self.assertIn("which is not one of the Slack webhook secrets", result.stdout)
        self.assertEqual(FakeSlack.requests, [])

    def test_missing_payload(self):
        result = self.publish(f"{self.base}/hook/200", payload_file="/nonexistent/payload.json")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is missing or empty", result.stdout)
        self.assertEqual(FakeSlack.requests, [])

    def test_webhook_with_config_metacharacters_is_passed_intact(self):
        # `"` and `\\` are escapes in curl's config syntax, which the URL goes through.
        result = self.publish(f'{self.base}/hook/200?q="a\\b"')
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(unquote(FakeSlack.requests[0]["path"]), '/hook/200?q="a\\b"')


if __name__ == "__main__":
    unittest.main()
