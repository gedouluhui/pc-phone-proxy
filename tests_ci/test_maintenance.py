"""Continuous maintenance orchestration and failover state."""
import contextlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from dataclasses import asdict
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from maintenance import MaintenanceRunner, _api_base, _curl_live
from browser_canary import BrowserResult
from pool_manager import Candidate, PoolManager
from site_health import SITE_SPECS, ProbeResult

SITE_SPECS_BY_KEY = {spec.key: spec for spec in SITE_SPECS}


class MaintenanceTests(unittest.TestCase):
    def config(self):
        return {
            "schema": 1,
            "intervals_seconds": {"live_probe": 60, "candidate_probe": 900,
                                  "harvest": 21600, "deep_test": 43200,
                                  "browser_canary": 21600},
            "limits": {"min_candidates_per_site": 2, "probe_workers": 4,
                       "site_timeout": 8, "deep_node_timeout": 65,
                       "failure_strikes": 2,
                       "browser_verified_failure_strikes": 5,
                       "browser_verified_ttl_seconds": 21600,
                       "lock_wait": 1,
                       "hot_switch_target": 2, "long_operation_notice": 15},
            "backoff_seconds": [1, 2, 3],
        }

    def candidate(self):
        return Candidate("g1", {"tag": "g1", "type": "vless"}, "example/24",
                         {"grok": "usable"}, 300.0, 50.0, 0.0)

    def test_two_live_failures_trigger_failover(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), self.config())
            failed = ProbeResult("grok", "g0", False, 0, "https://grok.com/",
                                 b"", 0.0, error="fixture failure")
            switched = {}

            def probe(spec):
                if spec.key == "grok":
                    return failed
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"ok", 10.0)

            def fake_failover(site, node, candidates, avoid=()):
                switched[site] = "g1"
                return "g1"

            with mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                    mock.patch.object(runner.route, "current",
                                      side_effect=lambda s: switched.get(s, "g0")), \
                    mock.patch.object(runner.pool, "load_snapshot",
                                      return_value=(self.candidate(),)), \
                    mock.patch.object(runner.route, "failover",
                                      side_effect=fake_failover) as failover:
                first = runner.run_once("live")
                second = runner.run_once("live")
            self.assertFalse(first.changed)
            self.assertTrue(second.changed)
            failover.assert_called_once()

    def test_live_probe_never_switches_guarded_ai_sites(self):
        """Gemini/AI Studio/ChatGPT/Claude 由真页面 pin 守卫独占切换，live_probe 永不改它们。"""
        for guarded in ("gemini", "aistudio", "chatgpt", "claude"):
            with self.subTest(site=guarded), tempfile.TemporaryDirectory() as directory:
                runner = MaintenanceRunner(Path(directory), self.config())
                failed = ProbeResult(guarded, "g0", True, 403,
                                     SITE_SPECS_BY_KEY[guarded].probe_url,
                                     b"Just a moment", 100.0, error="")

                def probe(spec):
                    if spec.key == guarded:
                        return failed
                    return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                       b"site marker", 10.0)

                with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                        mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                        mock.patch.object(runner, "_browser_recheck", return_value="negative"), \
                        mock.patch.object(runner.route, "current", return_value="g0"), \
                        mock.patch.object(runner.route, "switch", return_value=True) as switch, \
                        mock.patch.object(runner.route, "failover", return_value="other") as failover, \
                        mock.patch.object(runner.route, "release", return_value=True) as release, \
                        mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                    for _ in range(10):
                        runner.run_once("live")
                switch.assert_not_called()
                failover.assert_not_called()
                release.assert_not_called()

    def test_browser_verified_current_gets_longer_failure_grace(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), self.config())
            candidate = Candidate("verified", {"tag": "verified", "type": "vless"},
                                  "example/24", {"grok": "usable"},
                                  100.0, 20.0, 0.0, browser_verified=True, browser_verified_at=time.time())
            failed = ProbeResult("grok", "verified", False, 0,
                                 "https://grok.com/", b"", 0.0,
                                 error="fixture failure")
            switched = {}

            def probe(spec):
                if spec.key == "grok":
                    return failed
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)

            def fake_failover(site, node, candidates, avoid=()):
                switched[site] = "other"
                return "other"

            with mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                    mock.patch.object(runner.route, "current",
                                      side_effect=lambda s: switched.get(s, "verified")), \
                    mock.patch.object(runner.pool, "load_snapshot",
                                      return_value=(candidate,)), \
                    mock.patch.object(runner.route, "failover",
                                      side_effect=fake_failover) as failover:
                for _ in range(4):
                    runner.run_once("live")
                failover.assert_not_called()
                runner.run_once("live")
                failover.assert_called_once()

    def test_route_state_browser_verification_grants_failure_grace(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "route-state.json").write_text(json.dumps({
                "browser_verified": {"verified": time.time()}}), encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            candidate = Candidate("verified", {"tag": "verified", "type": "vless"},
                                  "example/24", {"grok": "usable"},
                                  100.0, 20.0, 0.0)
            failed = ProbeResult("grok", "verified", False, 0,
                                 "https://grok.com/", b"", 0.0,
                                 error="fixture failure")
            switched = {}

            def probe(spec):
                if spec.key == "grok":
                    return failed
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)

            def fake_failover(site, node, candidates, avoid=()):
                switched[site] = "other"
                return "other"

            with mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                    mock.patch.object(runner.route, "current",
                                      side_effect=lambda s: switched.get(s, "verified")), \
                    mock.patch.object(runner.pool, "load_snapshot",
                                      return_value=(candidate,)), \
                    mock.patch.object(runner.route, "failover",
                                      side_effect=fake_failover) as failover:
                for _ in range(4):
                    runner.run_once("live")
                failover.assert_not_called()
                runner.run_once("live")
                failover.assert_called_once()

    def test_fresh_browser_verification_upgrades_reachable_health(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "route-state.json").write_text(json.dumps({
                "browser_verified": {"g0": time.time()}}), encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            challenged = ProbeResult("claude", "g0", True, 403,
                                     "https://claude.ai/", b"Just a moment", 100)
            def probe(spec):
                if spec.key == "claude":
                    return challenged
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)
            with mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                runner.run_once("live")
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertEqual(health["sites"]["claude"]["verdict"], "usable")

    def test_candidate_probe_upgrades_reachable_with_browser(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            candidate = Candidate("g0", {"tag": "g0", "type": "vless"},
                                  "example/24", {"claude": "reachable"},
                                  100.0, 20.0, 0.0)
            results = []
            for spec in SITE_SPECS:
                if spec.key == "claude":
                    results.append(ProbeResult(spec.key, "g0", True, 403,
                                               spec.probe_url, b"Just a moment", 100))
                else:
                    results.append(ProbeResult(spec.key, "g0", True, 200,
                                               spec.probe_url, b"site marker", 100))
            with mock.patch.object(runner.pool, "load_snapshot", return_value=(candidate,)), \
                    mock.patch("maintenance.probe_node", return_value=results), \
                    mock.patch("maintenance.find_browser", return_value=Path("msedge.exe")), \
                    mock.patch.object(runner, "_shadow_for",
                                      side_effect=lambda outbound: contextlib.nullcontext(29001)), \
                    mock.patch("maintenance.run_canary",
                               return_value=BrowserResult("claude", "g0", True, "Claude", "claude")):
                runner.candidate_probe()
            updated = runner.pool.load_snapshot()[0]
            self.assertEqual(updated.site_verdicts["claude"], "usable")
            self.assertTrue(updated.browser_verified)

    def test_candidate_probe_rotates_bounded_batches(self):
        config = self.config()
        config["limits"]["candidate_probe_batch"] = 2
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            candidates = tuple(
                Candidate("n%d" % index, {"tag": "n%d" % index, "type": "vless"},
                          "example/24", {}, 100.0 + index, 20.0, 0.0)
                for index in range(5))
            (root / "pool-candidate.json").write_text(json.dumps({
                "schema": 1, "generation": 1, "created_at": 0,
                "candidates": [asdict(item) for item in candidates]}), encoding="utf-8")
            runner = MaintenanceRunner(root, config)
            seen = []

            def fake_probe(outbound, specs, **kwargs):
                seen.append(outbound["tag"])
                return [ProbeResult(spec.key, outbound["tag"], True, 200,
                                    spec.probe_url, b"site marker", 10.0)
                        for spec in specs]

            with mock.patch("maintenance.probe_node", side_effect=fake_probe), \
                    mock.patch("maintenance.find_browser", return_value=None):
                runner.candidate_probe()
                self.assertEqual(len(seen), 2)
                route = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
                self.assertEqual(route["candidate_cursor"], 2)
                self.assertEqual(route["candidate_order"],
                                 ["n4", "n3", "n2", "n1", "n0"])
                seen.clear()
                runner.candidate_probe()
                self.assertEqual(len(seen), 2)
                self.assertEqual(set(seen), {"n2", "n1"})

    def test_candidate_probe_preserves_existing_browser_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            candidate = Candidate("g0", {"tag": "g0", "type": "vless"},
                                  "example/24", {}, 100.0, 20.0, 0.0,
                                  browser_verified=True, browser_verified_at=time.time())
            (root / "pool-candidate.json").write_text(json.dumps({
                "schema": 1, "generation": 1, "created_at": 0,
                "candidates": [asdict(candidate)]}), encoding="utf-8")
            results = [ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0) for spec in SITE_SPECS]
            with mock.patch.object(runner.pool, "load_snapshot", return_value=(candidate,)), \
                    mock.patch("maintenance.probe_node", return_value=results), \
                    mock.patch("maintenance.find_browser", return_value=None):
                runner.candidate_probe()
            self.assertTrue(runner.pool.load_snapshot()[0].browser_verified)

    def test_candidate_probe_expires_stale_browser_verification(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            candidate = Candidate("g0", {"tag": "g0", "type": "vless"},
                                  "example/24", {}, 100.0, 20.0, 0.0,
                                  browser_verified=True,
                                  browser_verified_at=time.time() - 100000)
            (root / "pool-candidate.json").write_text(json.dumps({
                "schema": 1, "generation": 1, "created_at": 0,
                "candidates": [asdict(candidate)]}), encoding="utf-8")
            results = [ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0) for spec in SITE_SPECS]
            with mock.patch.object(runner.pool, "load_snapshot", return_value=(candidate,)), \
                    mock.patch("maintenance.probe_node", return_value=results), \
                    mock.patch("maintenance.find_browser", return_value=None):
                runner.candidate_probe()
            self.assertFalse(runner.pool.load_snapshot()[0].browser_verified)

    def test_reachable_claude_does_not_auto_switch_away_from_guarded_pin(self):
        # 「reachable（403/挑战页）+ 池里有 browser_verified 节点」也不再由 live_probe 升级换点：
        # 那正是用户明明能用、后台却因探测到挑战页自动换到另一颗节点的根源。
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), self.config())
            candidate = Candidate("verified", {"tag": "verified", "type": "vless"},
                                  "example/24", {"claude": "usable"},
                                  100.0, 20.0, 0.0, browser_verified=True, browser_verified_at=time.time())
            challenged = ProbeResult("claude", "g0", True, 403,
                                     "https://claude.ai/", b"Just a moment", 100)
            def probe(spec):
                if spec.key == "claude":
                    return challenged
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site", side_effect=probe), \
                    mock.patch.object(runner, "_browser_recheck", return_value="inconclusive"), \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.route, "switch", return_value=True) as switch, \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=(candidate,)):
                result = runner.run_once("live")
            self.assertFalse(result.changed)
            switch.assert_not_called()

    def test_candidate_probe_merges_latest_route_state(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            candidate = Candidate("g0", {"tag": "g0", "type": "vless"},
                                  "example/24", {}, 100.0, 20.0, 0.0)
            (root / "pool-candidate.json").write_text(json.dumps({
                "schema": 1, "generation": 1, "created_at": 0,
                "candidates": [asdict(candidate)]}), encoding="utf-8")
            results = [ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0) for spec in SITE_SPECS]
            latest = {"preferred": {"claude": "g1"},
                      "browser_verified": {"g1": time.time()}}
            with mock.patch.object(runner.pool, "load_snapshot", return_value=(candidate,)), \
                    mock.patch("maintenance.probe_node", return_value=results), \
                    mock.patch("maintenance.find_browser", return_value=None), \
                    mock.patch.object(runner, "_route_state",
                                      side_effect=[{}, latest]):
                runner.candidate_probe()
            saved = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
            self.assertEqual(saved["preferred"], {"claude": "g1"})
            self.assertIn("g1", saved["browser_verified"])

    def test_pool_refresh_uses_single_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "TUN_ACTIVE").write_text("active", encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            # TUN 开着时必须有 2103 当 bootstrap，否则重扫会走隧道（2026-12-10 的
            # 600 秒超时就是这么来的）。这里模拟分流栈在跑，保持本用例只测「单一路径刷新」。
            with mock.patch("socket.socket.connect_ex", return_value=0), \
                    mock.patch.object(runner.pool, "refresh",
                                      return_value=mock.Mock(generation=2, candidates=())) as refresh:
                result = runner.run_once("pool")
            self.assertTrue(result.changed)
            refresh.assert_called_once()

    def test_pool_refresh_degrades_under_tun_without_bootstrap(self):
        """TUN 开着、2103 不在：不跳过，改走精简模式。

        2026-12-10 我先写成「跳过」，结果 TUN 一开就永远不刷新，池子从
        2194 KB/s 一路干到 88 KB/s → 0，用户完全不知道发生了什么。
        跳过等于慢性死亡，宁可这一轮只收到一部分来源。
        """
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "TUN_ACTIVE").write_text("active", encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            os.environ.pop("HARVEST_FAST", None)
            with mock.patch("socket.socket.connect_ex", return_value=111), \
                    mock.patch.object(runner.pool, "refresh",
                                      return_value=mock.Mock(generation=3, candidates=())) as refresh:
                result = runner.run_once("pool")
            self.assertTrue(result.changed)
            refresh.assert_called_once()
            # 2026-12-13：不再强压精简模式（那会把源列表砍半，另一位把扫描改成
            # 不设限也白改）；改由 harvest 自己按时间预算控总量。
            self.assertNotIn("HARVEST_FAST", os.environ)

    def test_auto_runs_due_live_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            (root / "site-health.json").write_text(json.dumps({
                "schema": 1, "checked_at": 0, "sites": {}}), encoding="utf-8")
            with mock.patch.object(runner, "live_probe",
                                   return_value={"verdicts": {}, "changed": False}) as live, \
                    mock.patch.object(runner.pool, "due", return_value=None):
                runner.run_once("auto")
            live.assert_called_once()

    def test_supervisor_wires_auto_maintenance(self):
        source = (ROOT / "pc/_proxy/tun_supervisor.py").read_text(encoding="utf-8")
        self.assertIn("def spawn_maintenance", source)
        self.assertIn('"maintenance.py"', source)
        self.assertIn('"--once", "auto"', source)
        self.assertIn("spawn_maintenance()", source)

    def test_watchdog_delegates_auto_maintenance(self):
        source = (ROOT / "pc/_proxy/watchdog.py").read_text(encoding="utf-8")
        self.assertIn('spawn_script("maintenance.py", "--once", "auto"', source)

    def test_supervisor_does_not_run_heavy_maintain_inline(self):
        source = (ROOT / "pc/_proxy/tun_supervisor.py").read_text(encoding="utf-8")
        self.assertNotIn("maintain(time.time())", source)
        self.assertIn("def spawn_maintenance", source)

    def test_watchdog_does_not_precommit_pool_refresh(self):
        source = (ROOT / "pc/_proxy/watchdog.py").read_text(encoding="utf-8")
        self.assertNotIn('"--once", "pool"', source)
        self.assertNotIn('st["last_refresh"] = now', source)

    def test_api_fallback_uses_current_control_port(self):
        with tempfile.TemporaryDirectory() as directory:
            self.assertEqual(_api_base(Path(directory)), "http://127.0.0.1:19092")

    def test_api_base_normalizes_schemeless_controller(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "TUN_ACTIVE").write_text("active", encoding="utf-8")
            (root / "singbox_tun.json").write_text(json.dumps({
                "experimental": {"clash_api": {
                    "external_controller": "127.0.0.1:19092"}}}), encoding="utf-8")
            self.assertEqual(_api_base(root), "http://127.0.0.1:19092")

    def test_live_curl_runs_without_a_console_window(self):
        with tempfile.TemporaryDirectory() as directory:
            body = Path(directory) / "body.bin"
            def fake_run(args, **kwargs):
                body.write_bytes(b"marker")
                return subprocess.CompletedProcess(args, 0,
                                                   stdout="200|https://chatgpt.com/|0.1",
                                                   stderr="")
            with mock.patch("maintenance.subprocess.run", side_effect=fake_run) as run:
                _curl_live(SITE_SPECS[0], None, body, 1)
            self.assertEqual(run.call_args.kwargs.get("creationflags"),
                             0x08000000 if os.name == "nt" else 0)
            startup = run.call_args.kwargs.get("startupinfo")
            if os.name == "nt":
                self.assertEqual(startup.wShowWindow, 0)
            else:
                self.assertIsNone(startup)

    def test_pool_pipeline_scripts_run_without_a_console_window(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = PoolManager(Path(directory), self.config())
            with mock.patch("pool_manager.subprocess.run",
                            return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                manager._run_script("harvest.py", [], 1)
            self.assertEqual(run.call_args.kwargs.get("creationflags"),
                             0x08000000 if os.name == "nt" else 0)
            startup = run.call_args.kwargs.get("startupinfo")
            if os.name == "nt":
                self.assertEqual(startup.wShowWindow, 0)
            else:
                self.assertIsNone(startup)

    def test_missing_browser_is_reported_not_skipped(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), self.config())
            with mock.patch("maintenance.find_browser", return_value=None):
                result = runner.run_once("browser")
            self.assertFalse(result.changed)
            self.assertIn("browser_unavailable", result.message)


if __name__ == "__main__":
    unittest.main()
