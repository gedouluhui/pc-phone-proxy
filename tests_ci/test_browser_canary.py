"""Headless browser canaries for ambiguous anti-bot and login pages."""
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from browser_canary import _terminate_browser, find_browser, run_canary
from site_health import SITE_SPECS


class BrowserCanaryTests(unittest.TestCase):
    def spec(self, key):
        return next(item for item in SITE_SPECS if item.key == key)

    def test_missing_browser_is_explicit(self):
        with mock.patch("browser_canary.BROWSER_CANDIDATES", []):
            self.assertIsNone(find_browser())

    def test_x_login_marker_passes(self):
        html = b"<title>X</title><h1>Sign in to X</h1>"
        with mock.patch("browser_canary.subprocess.Popen") as popen:
            popen.return_value.communicate.return_value = (html, b"")
            popen.return_value.returncode = 0
            result = run_canary(self.spec("x"), "g0", 29001, Path("msedge.exe"))
        self.assertTrue(result.ok)
        self.assertEqual(result.title, "X")

    def test_cloudflare_challenge_fails(self):
        html = b"<title>Just a moment...</title><h1>claude.ai</h1>"
        with mock.patch("browser_canary.subprocess.Popen") as popen:
            popen.return_value.communicate.return_value = (html, b"")
            popen.return_value.returncode = 0
            result = run_canary(self.spec("claude"), "g0", 29001, Path("msedge.exe"))
        self.assertFalse(result.ok)
        self.assertEqual(result.marker, "challenge")

    def test_region_block_page_is_not_success(self):
        html = (b"<title>App unavailable in region | Claude by Anthropic</title>"
                b"<h1>Claude</h1>")
        with mock.patch("browser_canary.subprocess.Popen") as popen:
            popen.return_value.communicate.return_value = (html, b"")
            popen.return_value.returncode = 0
            result = run_canary(self.spec("claude"), "g0", 29001, Path("msedge.exe"))
        self.assertFalse(result.ok)
        self.assertEqual(result.marker, "region_blocked")

    def test_timeout_terminates_browser_process_tree(self):
        process = mock.Mock(pid=123, returncode=None)
        process.poll.return_value = None
        with mock.patch("browser_canary.subprocess.run") as run:
            _terminate_browser(process)
        command = run.call_args.args[0]
        self.assertEqual(command[:4], ["taskkill", "/PID", "123", "/T"])
        self.assertIn("/F", command)
        if os.name == "nt":
            self.assertEqual(run.call_args.kwargs.get("creationflags"), 0x08000000)
            self.assertEqual(run.call_args.kwargs["startupinfo"].wShowWindow, 0)

    def test_browser_failure_is_not_silently_skipped(self):
        with mock.patch("browser_canary.subprocess.Popen") as popen:
            popen.return_value.communicate.return_value = (b"", b"ERR_TIMED_OUT")
            popen.return_value.returncode = 1
            result = run_canary(self.spec("grok"), "g0", 29001, Path("msedge.exe"))
        self.assertFalse(result.ok)
        self.assertIn("ERR_TIMED_OUT", result.error)


if __name__ == "__main__":
    unittest.main()
