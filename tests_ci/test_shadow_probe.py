"""Shadow probing must isolate candidates and clean temporary credentials."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from shadow_probe import probe_node, wait_port, write_temp_config
from site_health import SITE_SPECS


class ShadowProbeTests(unittest.TestCase):
    def test_temp_config_uses_candidate_and_private_dns(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            node = {"tag": "g0", "type": "vless", "server": "127.0.0.1",
                    "server_port": 443, "uuid": "synthetic"}
            write_temp_config(node, 29001, path)
            config = json.loads(path.read_text(encoding="utf-8"))
            self.assertEqual(config["outbounds"][0]["tag"], "g0")
            self.assertEqual(config["inbounds"][0]["listen_port"], 29001)
            self.assertEqual(config["dns"]["servers"][0]["detour"], "g0")

    def test_wait_port_stops_when_process_exits(self):
        process = mock.Mock()
        process.poll.return_value = 1
        with mock.patch("shadow_probe.socket.create_connection",
                        side_effect=OSError("closed")):
            self.assertFalse(wait_port(29001, process, timeout=0.01))

    def test_probe_returns_real_http_result_without_logging_uri(self):
        node = {"tag": "g0", "type": "vless", "server": "example.invalid",
                "server_port": 443, "uuid": "synthetic-secret"}

        run_calls = []

        def fake_run(args, **kwargs):
            run_calls.append(kwargs)
            body_path = Path(args[args.index("-o") + 1])
            body_path.write_bytes(b"Sign in to Grok")
            return subprocess.CompletedProcess(args, 0,
                                               stdout="200|https://grok.com/|0.125",
                                               stderr="")

        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch("shadow_probe._free_port", return_value=29001), \
                mock.patch("shadow_probe.subprocess.Popen", return_value=process) as popen, \
                mock.patch("shadow_probe.wait_port", return_value=True), \
                mock.patch("shadow_probe.subprocess.run", side_effect=fake_run):
            results = probe_node(node, [SITE_SPECS[5]], sing_box=Path("sing-box.exe"), timeout=1)
        self.assertEqual(run_calls[0].get("creationflags"),
                         0x08000000 if os.name == "nt" else 0)
        startup = run_calls[0].get("startupinfo")
        if os.name == "nt":
            self.assertEqual(startup.wShowWindow, 0)
        else:
            self.assertIsNone(startup)
        self.assertEqual(popen.call_args.kwargs.get("creationflags"),
                         0x00000008 if os.name == "nt" else 0)
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].status, 200)
        self.assertEqual(results[0].body, b"Sign in to Grok")
        self.assertEqual(results[0].latency_ms, 125)
        self.assertNotIn("synthetic-secret", results[0].error)
        process.terminate.assert_called_once()


if __name__ == "__main__":
    unittest.main()
