"""Headless browser canaries for ambiguous anti-bot and login pages."""
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from browser_canary import find_browser, run_canary
from site_health import SITE_SPECS


class BrowserCanaryTests(unittest.TestCase):
    def spec(self, key):
        return next(item for item in SITE_SPECS if item.key == key)

    def test_missing_browser_is_explicit(self):
        with mock.patch("browser_canary.BROWSER_CANDIDATES", []):
            self.assertIsNone(find_browser())

    def test_x_login_marker_passes(self):
        html = b"<title>X</title><h1>Sign in to X</h1>"
        with mock.patch("browser_canary.subprocess.run") as run:
            run.return_value.stdout = html
            run.return_value.stderr = b""
            run.return_value.returncode = 0
            result = run_canary(self.spec("x"), "g0", 29001, Path("msedge.exe"))
        self.assertTrue(result.ok)
        self.assertEqual(result.title, "X")

    def test_cloudflare_challenge_fails(self):
        html = b"<title>Just a moment...</title><h1>claude.ai</h1>"
        with mock.patch("browser_canary.subprocess.run") as run:
            run.return_value.stdout = html
            run.return_value.stderr = b""
            run.return_value.returncode = 0
            result = run_canary(self.spec("claude"), "g0", 29001, Path("msedge.exe"))
        self.assertFalse(result.ok)
        self.assertEqual(result.marker, "challenge")

    def test_browser_failure_is_not_silently_skipped(self):
        with mock.patch("browser_canary.subprocess.run") as run:
            run.return_value.stdout = b""
            run.return_value.stderr = b"ERR_TIMED_OUT"
            run.return_value.returncode = 1
            result = run_canary(self.spec("grok"), "g0", 29001, Path("msedge.exe"))
        self.assertFalse(result.ok)
        self.assertIn("ERR_TIMED_OUT", result.error)


if __name__ == "__main__":
    unittest.main()
