"""Per-site Selector control through the authenticated loopback Clash API."""
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from pool_manager import Candidate
from route_controller import RouteController


class RouteControllerTests(unittest.TestCase):
    def candidate(self, node, verdict="usable", download=100.0, latency=100.0):
        return Candidate(node, {"tag": node}, "example/24", {"grok": verdict},
                         download, 20.0, 0.0, latency_ms=latency)

    def test_blocked_candidate_is_not_selected_for_grok(self):
        candidate = self.candidate("g4", "blocked")
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g4"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertIsNone(controller.choose("grok", [candidate]))

    def test_current_accepts_single_proxy_response_shape(self):
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"name": "site-grok", "type": "Selector",
                                    "now": "g0"}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.current("grok"), "g0")

    def test_current_records_api_error_for_diagnostics(self):
        from control_api import ControlApiError
        with mock.patch("route_controller.json_request",
                        side_effect=ControlApiError("fixture")):
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.current("grok"), "")
            self.assertIn("ControlApiError", controller.last_error)

    def test_best_usable_candidate_is_selected(self):
        slow = self.candidate("g0", download=100.0, latency=900.0)
        fast = self.candidate("g1", download=300.0, latency=200.0)
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.choose("grok", [slow, fast]), "g1")

    def test_browser_verified_candidate_is_preferred_over_faster_unverified(self):
        verified = Candidate("g0", {"tag": "g0"}, "example/24",
                             {"claude": "usable"}, 100.0, 20.0, 0.0,
                             browser_verified=True, browser_verified_at=time.time())
        faster = Candidate("g1", {"tag": "g1"}, "example/24",
                           {"claude": "usable"}, 900.0, 20.0, 0.0)
        controller = RouteController("http://127.0.0.1:19092", {})
        self.assertEqual(controller.choose("claude", [faster, verified]), "g0")

    def test_expired_browser_verification_is_not_preferred(self):
        expired = Candidate("g0", {"tag": "g0"}, "example/24",
                            {"claude": "usable"}, 100.0, 20.0, 0.0,
                            browser_verified=True,
                            browser_verified_at=time.time() - 100000)
        faster = Candidate("g1", {"tag": "g1"}, "example/24",
                           {"claude": "usable"}, 900.0, 20.0, 0.0)
        controller = RouteController("http://127.0.0.1:19092", {})
        self.assertEqual(controller.choose("claude", [expired, faster]), "g1")

    def test_claude_reachable_is_last_resort_but_blocked_is_not(self):
        reachable = Candidate("g0", {"tag": "g0"}, "example/24",
                              {"claude": "reachable"}, 100.0, 20.0, 0.0)
        blocked = Candidate("g1", {"tag": "g1"}, "example/24",
                            {"claude": "blocked"}, 100.0, 20.0, 0.0)
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"site-claude": {"now": "g0"}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.choose("claude", [blocked, reachable]), "g0")

    def test_switch_uses_put_and_exact_group(self):
        with mock.patch("route_controller.json_request", return_value={}) as request:
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertTrue(controller.switch("grok", "g0"))
        self.assertEqual(request.call_args.args[0], "PUT")
        self.assertTrue(request.call_args.args[1].endswith("/proxies/site-grok"))
        self.assertEqual(request.call_args.kwargs["json_body"], {"name": "g0"})

    def test_failover_excludes_failed_node_and_tries_alternatives(self):
        candidates = [self.candidate("g0"), self.candidate("g1"), self.candidate("g2")]
        with mock.patch("route_controller.json_request") as request:
            request.side_effect = [
                {}, {"name": "site-grok", "type": "Selector", "now": "g1"},
            ]
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", candidates), "g1")
        put_calls = [call for call in request.call_args_list if call.args[0] == "PUT"]
        self.assertEqual(len(put_calls), 1)
        self.assertEqual(put_calls[0].kwargs["json_body"], {"name": "g1"})


if __name__ == "__main__":
    unittest.main()
