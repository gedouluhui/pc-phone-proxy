"""Fault injection for long-term maintenance guarantees."""
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from pool_manager import PoolManager
from route_controller import ESCAPE_TAG, RouteController
from update_manager import StagedUpdate, UpdateManager


class MaintenanceFaultTests(unittest.TestCase):
    def test_all_grok_nodes_fail_without_touching_other_sites(self):
        # 候选池为空时 failover 返回 ESCAPE_TAG（旧版返回 None）。None 会被调用方
        # 当成「没换」，站点于是继续钉在坏节点上；ESCAPE_TAG 明确要求调用方释放。
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", []), ESCAPE_TAG)
        self.assertTrue(all(call.args[1].endswith("/proxies/site-grok")
                            for call in request.call_args_list))

    def test_scan_crash_preserves_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, {"schema": 1, "limits": {"lock_wait": 1},
                                         "backoff_seconds": [1]})
            snapshot = root / "pool-candidate.json"
            snapshot.write_bytes(b"previous")
            with mock.patch.object(manager, "_run_probe_pipeline",
                                   side_effect=RuntimeError("fixture failure")):
                with self.assertRaises(RuntimeError):
                    manager.refresh("fault")
            self.assertEqual(snapshot.read_bytes(), b"previous")

    def test_update_failure_preserves_current(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("1\n", encoding="utf-8")
            candidate_dir = root / "candidate"
            candidate_dir.mkdir()
            (candidate_dir / "phoneproxy-selftest.json").write_text(
                '{"ok": false}', encoding="utf-8")
            staged = StagedUpdate(2, candidate_dir, {"version": 2, "artifacts": []})
            manager = UpdateManager(root, 1)
            self.assertFalse(manager.activate(staged, requires_tun_restart=True))
            self.assertEqual((root / "CURRENT").read_text(), "1\n")

    def test_credential_bearing_maintenance_state_is_ignored(self):
        ignored = (ROOT / ".gitignore").read_text(encoding="utf-8").splitlines()
        for name in ("pool-candidate.json", "pool-state.json", "site-health.json",
                     "route-state.json", "maintenance.pid*", "updates/"):
            self.assertIn(name, ignored)

    def test_failover_never_uses_unverified_fallback(self):
        from pool_manager import Candidate
        candidate = Candidate("old", {"tag": "old"}, "example/24",
                              {"grok": "usable"}, 900.0, 900.0, 0.0,
                              fallback_unverified=True)
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            # 未验证兜底节点永远不许被自动切上去；此时只能交还通用组（ESCAPE_TAG）
            self.assertEqual(controller.failover("grok", "g0", [candidate]), ESCAPE_TAG)
            self.assertFalse(any(call.args[0] == "PUT" for call in request.call_args_list))


if __name__ == "__main__":
    unittest.main()
