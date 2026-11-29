"""Seven-site health classification and maintenance config validation."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from site_health import SITE_SPECS, ProbeResult, classify, load_config


class SiteHealthTests(unittest.TestCase):
    def spec(self, key):
        return next(item for item in SITE_SPECS if item.key == key)

    def result(self, site, status=200, body=b"ok", tls_ok=True, final_url="https://example.com/"):
        return ProbeResult(site, "g0", tls_ok, status, final_url, body, 100)

    def test_all_seven_sites_are_registered(self):
        self.assertEqual({item.key for item in SITE_SPECS},
                         {"chatgpt", "codex", "claude", "gemini", "aistudio", "grok", "x"})

    def test_chatgpt_challenge_is_blocked(self):
        self.assertEqual(classify(self.spec("chatgpt"),
                                  self.result("chatgpt", body=b"Just a moment...")),
                         "blocked")

    def test_claude_challenge_is_only_reachable(self):
        self.assertEqual(classify(self.spec("claude"),
                                  self.result("claude", status=403,
                                              body=b"Just a moment...")),
                         "reachable")

    def test_tls_failure_is_failed(self):
        self.assertEqual(classify(self.spec("grok"),
                                  self.result("grok", tls_ok=False)),
                         "failed")

    def test_grok_login_page_is_usable(self):
        self.assertEqual(classify(self.spec("grok"),
                                  self.result("grok", body=b"Sign in to Grok")),
                         "usable")

    def test_claude_generic_large_body_is_not_usable(self):
        self.assertNotEqual(classify(self.spec("claude"),
                                     self.result("claude", body=b"x" * 60000,
                                                 final_url="https://claude.ai/")),
                            "usable")

    def test_gemini_generic_google_page_is_not_usable(self):
        self.assertNotEqual(classify(self.spec("gemini"),
                                     self.result("gemini", body=b"x" * 60000,
                                                 final_url="https://gemini.google.com/app")),
                            "usable")

    def test_google_403_is_blocked(self):
        self.assertEqual(classify(self.spec("gemini"),
                                  self.result("gemini", status=403,
                                              final_url="https://gemini.google.com/app")),
                         "blocked")

    def test_chatgpt_generic_large_body_is_not_usable(self):
        body = b"x" * 60000
        self.assertNotEqual(classify(self.spec("chatgpt"),
                                     self.result("chatgpt", body=body,
                                                 final_url="https://chatgpt.com/")),
                            "usable")

    def test_chatgpt_marked_page_is_usable(self):
        body = b"ChatGPT OpenAI " + b"x" * 60000
        self.assertEqual(classify(self.spec("chatgpt"),
                                  self.result("chatgpt", body=body,
                                              final_url="https://chatgpt.com/")),
                         "usable")

    def test_partial_timeout_with_marked_body_is_usable(self):
        body = b"ChatGPT OpenAI " + b"x" * 60000
        result = ProbeResult("chatgpt", "g0", True, 200, "https://chatgpt.com/",
                             body, 19000,
                             error="curl: (28) Operation timed out after 19000 ms")
        self.assertEqual(classify(self.spec("chatgpt"), result), "usable")

    def test_partial_timeout_without_enough_body_is_failed(self):
        result = ProbeResult("chatgpt", "g0", True, 200, "https://chatgpt.com/",
                             b"ChatGPT", 19000,
                             error="curl: (28) Operation timed out after 19000 ms")
        self.assertEqual(classify(self.spec("chatgpt"), result), "failed")

    def test_non_timeout_error_with_marked_body_is_failed(self):
        body = b"ChatGPT OpenAI " + b"x" * 60000
        result = ProbeResult("chatgpt", "g0", True, 200, "https://chatgpt.com/",
                             body, 1000, error="connection reset")
        self.assertEqual(classify(self.spec("chatgpt"), result), "failed")

    def test_claude_region_page_is_blocked(self):
        body = b"App unavailable in region | Claude by Anthropic"
        self.assertEqual(classify(self.spec("claude"),
                                  self.result("claude", body=body,
                                              final_url="https://claude.ai/")),
                         "blocked")

    def test_http_500_is_failed(self):
        self.assertEqual(classify(self.spec("x"), self.result("x", status=500)), "failed")

    def test_config_defaults_and_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "maintenance.json"
            path.write_text(json.dumps({
                "schema": 1,
                "intervals_seconds": {"live_probe": 60, "candidate_probe": 900,
                                      "harvest": 21600, "deep_test": 43200,
                                      "browser_canary": 21600},
                "limits": {"min_candidates_per_site": 2, "probe_workers": 4,
                           "site_timeout": 8, "deep_node_timeout": 65,
                           "failure_strikes": 2,
                           "browser_verified_failure_strikes": 5,
                           "browser_verified_ttl_seconds": 21600,
                           "lock_wait": 90,
                           "hot_switch_target": 2, "long_operation_notice": 15},
                "backoff_seconds": [10, 30, 60, 120, 300],
            }), encoding="utf-8")
            config = load_config(path)
            self.assertEqual(config["intervals_seconds"]["live_probe"], 60)
            path.write_text('{"schema": 2}', encoding="utf-8")
            with self.assertRaises(ValueError):
                load_config(path)


if __name__ == "__main__":
    unittest.main()
