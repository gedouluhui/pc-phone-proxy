"""Persistent, locked node-pool snapshots with fail-closed refresh."""
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from pool_manager import Candidate, PoolManager


class PoolManagerTests(unittest.TestCase):
    def config(self):
        return {
            "schema": 1,
            "intervals_seconds": {"live_probe": 60, "candidate_probe": 900,
                                  "harvest": 21600, "deep_test": 43200,
                                  "browser_canary": 21600},
            "limits": {"min_candidates_per_site": 2, "probe_workers": 4,
                       "site_timeout": 8, "deep_node_timeout": 65,
                       "failure_strikes": 2, "lock_wait": 1,
                       "hot_switch_target": 2, "long_operation_notice": 15},
            "backoff_seconds": [1, 2, 3],
        }

    def candidate(self):
        return Candidate("g0", {"tag": "g0", "type": "vless"}, "example/24",
                         {"grok": "usable", "x": "usable"}, 100.0, 20.0, 123.0)

    def test_refresh_uses_shared_writer_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = PoolManager(Path(directory), self.config())
            with mock.patch("pool_manager.write_lock") as lock:
                with manager.lock():
                    pass
            lock.assert_called_once()

    def test_failed_refresh_preserves_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, self.config())
            snapshot = root / "pool-candidate.json"
            snapshot.write_bytes(b"previous")
            with mock.patch.object(manager, "_run_probe_pipeline",
                                   side_effect=RuntimeError("fixture failure")):
                with self.assertRaises(RuntimeError):
                    manager.refresh("fault")
            self.assertEqual(snapshot.read_bytes(), b"previous")
            self.assertIn("fixture failure", manager.state()["last_error"])

    def test_success_replaces_snapshot_and_advances_generation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, self.config())
            with mock.patch.object(manager, "_run_probe_pipeline",
                                   return_value=(self.candidate(),)):
                report = manager.refresh("startup")
            self.assertEqual(report.generation, 1)
            self.assertEqual(manager.load_snapshot()[0].node_id, "g0")
            self.assertEqual(manager.state()["generation"], 1)
            self.assertNotIn("last_error", manager.state())

    def test_due_respects_failure_backoff(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, self.config())
            state = {"schema": 1, "last_try_at": 100.0, "last_error": "x", "backoff_index": 1}
            (root / "pool-state.json").write_text(json.dumps(state), encoding="utf-8")
            self.assertIsNone(manager.due(101.0))
            self.assertIsNotNone(manager.due(103.0))


if __name__ == "__main__":
    unittest.main()
