"""The local control secret must be encrypted, user-bound and fail closed."""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

PROXY = Path(__file__).resolve().parents[1] / "pc" / "_proxy"
sys.path.insert(0, str(PROXY))

import control_secret


@unittest.skipUnless(sys.platform == "win32", "DPAPI is Windows-only")
class ControlSecretTests(unittest.TestCase):
    def test_secret_round_trips_and_is_not_stored_in_plaintext(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "nested", "control-secret.bin")
            first = control_secret.get_or_create(path)
            second = control_secret.get_or_create(path)
            raw = Path(path).read_bytes()
            self.assertEqual(first, second)
            self.assertGreaterEqual(len(first), 32)
            self.assertNotIn(first.encode("ascii"), raw)
            self.assertNotIn(b"synthetic", raw)

    def test_corrupt_or_empty_store_fails_closed_without_overwriting(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "control-secret.bin")
            for damaged in (b"not DPAPI ciphertext", b""):
                Path(path).write_bytes(damaged)
                with self.assertRaises(control_secret.ControlSecretError):
                    control_secret.get_or_create(path)
                self.assertEqual(Path(path).read_bytes(), damaged)

    def test_entropy_is_bound_to_this_application(self):
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "control-secret.bin")
            secret = control_secret.get_or_create(path)
            raw = Path(path).read_bytes()
            with self.assertRaises(control_secret.ControlSecretError):
                control_secret._unprotect(raw, b"another-application")
            self.assertEqual(control_secret._unprotect(raw, control_secret._ENTROPY), secret.encode("ascii"))

    def test_acl_removes_inheritance_and_grants_only_current_user(self):
        # icacls 的输出是系统本地编码（中文 Windows 是 GBK），而 Python 3.13 默认按
        # UTF-8 解码；解码失败发生在读取线程里，异常被吞掉，stdout 直接变成 None，
        # 于是这条测试报 `'NoneType' object has no attribute 'splitlines'` ——
        # 看起来像 ACL 逻辑坏了，其实只是测试没声明编码。这里只关心 ASCII 的
        # 权限标记与返回码，用 errors="replace" 就够。
        icacls = dict(capture_output=True, text=True, errors="replace",
                      creationflags=0x08000000, timeout=15)
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "control-secret.bin")
            control_secret.get_or_create(path)
            listing = subprocess.run(["icacls", path], **icacls)
            self.assertEqual(listing.returncode, 0, listing.stderr)
            entries = [line.strip() for line in (listing.stdout or "").splitlines()
                       if ":" in line and "(" in line]
            self.assertTrue(entries, listing.stdout)
            for line in entries:
                self.assertNotIn("(I)", line)
            found = subprocess.run(
                ["icacls", path, "/findsid", "*" + control_secret._current_sid()],
                **icacls)
            self.assertEqual(found.returncode, 0, found.stderr)

    def test_current_sid_does_not_depend_on_whoami_path(self):
        from unittest import mock
        with mock.patch.object(control_secret.subprocess, "run",
                               side_effect=AssertionError("external whoami must not run")):
            self.assertTrue(control_secret._current_sid().startswith("S-1-"))

    def test_default_store_is_inside_current_user_local_appdata(self):
        expected = os.path.join(os.environ["LOCALAPPDATA"], "PhoneProxy",
                                "control-secret.bin")
        self.assertEqual(control_secret.default_path().lower(), expected.lower())


if __name__ == "__main__":
    unittest.main()
