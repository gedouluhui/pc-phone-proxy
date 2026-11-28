"""Staged updates must verify, activate atomically and roll back on failure."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from update_manager import StagedUpdate, UpdateManager


def staged_update(root, *, ok=True, bad_hash=False):
    directory = root / "candidate"
    (directory / "_proxy").mkdir(parents=True)
    (directory / "_proxy/start_proxy.py").write_text("# new\n", encoding="utf-8")
    (directory / "phoneproxy-selftest.json").write_text(
        json.dumps({"ok": ok}), encoding="utf-8")
    artifact = directory / "payload.bin"
    artifact.write_bytes(b"x")
    manifest = {"version": 2, "commit": "a" * 40,
                "artifacts": [{"name": "payload.bin", "size": 1,
                               "sha256": "0" * 64 if bad_hash else "1" * 64,
                               "url": "https://example.com/payload.bin"}]}
    if not bad_hash:
        import hashlib
        manifest["artifacts"][0]["sha256"] = hashlib.sha256(b"x").hexdigest()
    return StagedUpdate(2, directory, manifest)


class UpdateManagerTests(unittest.TestCase):
    def test_bad_hash_never_activates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = UpdateManager(root, 1)
            with self.assertRaises(ValueError):
                manager.validate_candidate(staged_update(root, bad_hash=True))

    def test_failed_selftest_keeps_current_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("1\n", encoding="utf-8")
            manager = UpdateManager(root, 1)
            self.assertFalse(manager.activate(staged_update(root, ok=False),
                                              requires_tun_restart=False))
            self.assertEqual((root / "CURRENT").read_text(), "1\n")

    def test_code_update_switches_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("1\n", encoding="utf-8")
            (root / "_proxy").mkdir()
            (root / "_proxy/start_proxy.py").write_text("# old\n", encoding="utf-8")
            manager = UpdateManager(root, 1)
            self.assertTrue(manager.activate(staged_update(root),
                                             requires_tun_restart=False))
            self.assertEqual((root / "CURRENT").read_text().strip(), "2")
            self.assertEqual((root / "_proxy/start_proxy.py").read_text(), "# new\n")

    def test_binary_update_refuses_while_tun_is_active(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("1\n", encoding="utf-8")
            (root / "TUN_ACTIVE").write_text("active", encoding="utf-8")
            manager = UpdateManager(root, 1)
            self.assertFalse(manager.activate(staged_update(root),
                                              requires_tun_restart=True))
            self.assertEqual((root / "CURRENT").read_text(), "1\n")


if __name__ == "__main__":
    unittest.main()
