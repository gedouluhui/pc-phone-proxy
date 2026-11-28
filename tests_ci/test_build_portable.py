"""Reproducible portable packaging keeps runtime and user state separate."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc"))

from build_portable import build


def fake_file(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fixture")
    return path


def fake_python(path):
    path.mkdir(parents=True, exist_ok=True)
    fake_file(path / "python.exe")
    return path


def fake_source(path):
    (path / "pc/_proxy").mkdir(parents=True)
    (path / "pc/_proxy/start_proxy.py").write_text("# fixture\n", encoding="utf-8")
    (path / "pc/_proxy/maintenance.json").write_text('{"schema": 1}', encoding="utf-8")
    (path / "pc/_proxy/rulesets").mkdir()
    fake_file(path / "pc/_proxy/rulesets/geoip-cn.srs")
    (path / "shared").mkdir()
    (path / "shared/routing-policy.json").write_text("{}", encoding="utf-8")
    (path / "pc/version.txt").write_text("4\n", encoding="utf-8")
    return path


class BuildPortableTests(unittest.TestCase):
    def test_build_writes_manifest_and_launchers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = build(fake_source(root / "src"), root / "out",
                           runtime_python=fake_python(root / "python"),
                           sing_box=fake_file(root / "sing-box.exe"),
                           wintun=fake_file(root / "wintun.dll"))
            self.assertTrue((root / "out/build-manifest.json").is_file())
            self.assertTrue((root / "out/启动代理.bat").is_file())
            self.assertEqual(result["version"], "4.0.0")
            manifest = json.loads((root / "out/build-manifest.json").read_text(encoding="utf-8"))
            self.assertIn("_proxy/maintenance.json", manifest["files"])

    def test_state_copy_is_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = fake_source(root / "src")
            state = root / "state"
            state.mkdir()
            (state / "pinned.json").write_text("{}", encoding="utf-8")
            build(source, root / "out", runtime_python=fake_python(root / "python"),
                  sing_box=fake_file(root / "sing-box.exe"),
                  wintun=fake_file(root / "wintun.dll"))
            self.assertFalse((root / "out/_proxy/pinned.json").exists())
            build(source, root / "out2", runtime_python=fake_python(root / "python"),
                  sing_box=fake_file(root / "sing-box.exe"),
                  wintun=fake_file(root / "wintun.dll"), state_from=state)
            self.assertTrue((root / "out2/_proxy/pinned.json").is_file())

    def test_sha256sums_uses_lf(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build(fake_source(root / "src"), root / "out",
                  runtime_python=fake_python(root / "python"),
                  sing_box=fake_file(root / "sing-box.exe"),
                  wintun=fake_file(root / "wintun.dll"))
            self.assertNotIn(b"\r", (root / "out/SHA256SUMS.txt").read_bytes())

    def test_launchers_are_gbk_crlf(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build(fake_source(root / "src"), root / "out",
                  runtime_python=fake_python(root / "python"),
                  sing_box=fake_file(root / "sing-box.exe"),
                  wintun=fake_file(root / "wintun.dll"))
            data = (root / "out/启动代理.bat").read_bytes()
            self.assertIn(b"\r\n", data)
            self.assertIn("PhoneProxy V4.0".encode("gbk"), data)


if __name__ == "__main__":
    unittest.main()
