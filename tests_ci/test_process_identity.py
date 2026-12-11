"""Process termination must require a stable, rechecked identity."""
import contextlib
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROXY = Path(__file__).resolve().parents[1] / "pc" / "_proxy"
sys.path.insert(0, str(PROXY))

import process_identity as identity


BASE = {
    "pid": 123,
    "created_at": "2026-11-27T10:00:00Z",
    "exe_path": r"C:\PhoneProxy\sing-box.exe",
    "exe_sha256": "a" * 64,
    "command_line": "sing-box run -c config.json",
    "owner_sid": "S-1-5-21-test",
    "config_path": "config.json",
    "config_sha256": "b" * 64,
}


class ProcessIdentityTests(unittest.TestCase):
    def test_inspect_forces_utf8_for_unicode_process_paths(self):
        with mock.patch.object(identity.subprocess, "run") as run:
            run.return_value.stdout = "null"
            identity.inspect(123)
        script = run.call_args.args[0][-1]
        self.assertIn("[Console]::OutputEncoding=[Text.Encoding]::UTF8", script)
        self.assertIn("$OutputEncoding=[Text.Encoding]::UTF8", script)

    def test_pid_reuse_is_rejected(self):
        changed = dict(BASE, created_at="2026-11-27T10:01:00Z")
        with mock.patch.object(identity, "inspect", return_value=changed):
            self.assertFalse(identity.matches(BASE))

    def test_config_change_alone_does_not_disown_the_process(self):
        """配置内容变了，但只要命令行逐字一致，仍然认定是自己的进程。

        2026-12-08：config_transaction 提交时把暂存名原子重命名为正式名，命令行里
        还留着已消失的暂存名；回滚时又会把正式名写回旧内容。只按 config_sha256 判定
        的结果是「关闭代理」认不出自己启动的 sing-box，端口一直占着，之后 TUN 起不来。
        """
        changed = dict(BASE, config_sha256="c" * 64)
        with mock.patch.object(identity, "inspect", return_value=changed):
            self.assertTrue(identity.matches(BASE, expected_config="config.json"))

    def test_different_command_line_is_still_rejected(self):
        # 命令行不同 = 不是我们启动的那颗；此时旧的逐项比对必须继续生效。
        changed = dict(BASE, command_line="sing-box run -c other.json",
                       config_sha256="c" * 64)
        with mock.patch.object(identity, "inspect", return_value=changed):
            self.assertFalse(identity.matches(BASE, expected_config="config.json"))

    def test_owner_change_is_rejected(self):
        changed = dict(BASE, owner_sid="S-1-5-21-other")
        with mock.patch.object(identity, "inspect", return_value=changed):
            self.assertFalse(identity.matches(BASE))

    def test_atomic_rename_keeps_identity_when_final_hash_matches(self):
        launched = dict(BASE, config_path="config.new")
        renamed = dict(launched, config_sha256="")
        with mock.patch.object(identity, "inspect", return_value=renamed), \
             mock.patch.object(identity, "_sha256", return_value="b" * 64):
            self.assertTrue(identity.matches(launched, expected_config="config.json"))

    def test_record_tracks_staged_path_after_final_promotion(self):
        launched = dict(BASE, config_path="config.new")
        with mock.patch.object(identity, "inspect", return_value=launched), \
             mock.patch.object(identity, "_sha256", return_value="b" * 64):
            record = identity.record(123, "config.json")
        self.assertEqual(record["config_path"], os.path.abspath("config.json"))
        self.assertEqual(record["launched_config_path"], os.path.abspath("config.new"))
        current = dict(launched, config_sha256="")
        with mock.patch.object(identity, "inspect", return_value=current), \
             mock.patch.object(identity, "_sha256", return_value="b" * 64):
            self.assertTrue(identity.matches(record, expected_config="config.json"))

    def test_unknown_identity_is_not_terminated(self):
        with tempfile.TemporaryDirectory() as directory:
            record_path = os.path.join(directory, "missing.json")
            with mock.patch.object(identity, "inspect", return_value=None), \
                 mock.patch.object(identity.subprocess, "run") as run:
                self.assertFalse(identity.terminate_if_owned(123, record_path=record_path))
                run.assert_not_called()

    def test_matching_identity_is_terminated_once(self):
        with tempfile.TemporaryDirectory() as directory:
            record_path = os.path.join(directory, "process.json")
            Path(record_path).write_text(json.dumps(BASE), encoding="utf-8")
            with mock.patch.object(identity, "inspect", return_value=copy.deepcopy(BASE)), \
                 mock.patch.object(identity.subprocess, "run") as run:
                run.return_value.returncode = 0
                self.assertTrue(identity.terminate_if_owned(123, record_path=record_path))
                self.assertEqual(run.call_args.args[0][:3], ["taskkill", "/PID", "123"])

    def test_record_is_written_atomically(self):
        with tempfile.TemporaryDirectory() as directory:
            record_path = os.path.join(directory, "process.json")
            with mock.patch.object(identity, "inspect", return_value=copy.deepcopy(BASE)):
                identity.record(123, "config.json", record_path)
            self.assertEqual(json.loads(Path(record_path).read_text(encoding="utf-8"))["pid"], 123)
            self.assertFalse(Path(record_path + ".tmp").exists())

    def test_proxyctl_does_not_kill_legacy_pid_only_record(self):
        import proxyctl
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pinned_pids.json")
            Path(path).write_text(json.dumps([123]), encoding="utf-8")
            with mock.patch.object(proxyctl, "PIN_PIDS", path), \
                 mock.patch.object(proxyctl, "pid_image", return_value="sing-box.exe"), \
                 mock.patch.object(proxyctl, "pid_cmdline", return_value="singbox_pinned.json"), \
                 mock.patch.object(proxyctl.subprocess, "run") as run:
                proxyctl.stop_pinned()
                run.assert_not_called()

    def test_proxyctl_kills_only_matching_identity_record(self):
        import proxyctl
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pinned_pids.json")
            config_path = os.path.join(proxyctl.HERE, "singbox_pinned.json")
            record = dict(BASE, config_path=config_path,
                          command_line="sing-box run -c " + config_path)
            Path(path).write_text(json.dumps([record]), encoding="utf-8")
            with mock.patch.object(proxyctl, "PIN_PIDS", path), \
                 mock.patch.object(identity, "inspect", return_value=copy.deepcopy(record)), \
                 mock.patch.object(identity, "_sha256", return_value="b" * 64), \
                 mock.patch.object(identity.subprocess, "run") as run:
                run.returncode.returncode = 0
                proxyctl.stop_pinned()
                self.assertEqual(run.call_args.args[0][:3], ["taskkill", "/PID", "123"])

    def test_pacroute_stop_server_ignores_legacy_pid(self):
        import pacroute
        with tempfile.TemporaryDirectory() as directory:
            path = os.path.join(directory, "pac_server.pid")
            Path(path).write_text("123", encoding="utf-8")
            with mock.patch.object(pacroute, "PID_PATH", path), \
                 mock.patch.object(pacroute.I, "inspect", return_value=None), \
                 mock.patch.object(pacroute.subprocess, "run") as run:
                pacroute.stop_server()
                run.assert_not_called()

    def test_stop_proxy_kill_tree_requires_identity(self):
        import stop_proxy
        with mock.patch.object(stop_proxy.P, "pid_image", return_value="python.exe"), \
             mock.patch.object(stop_proxy.subprocess, "run") as run:
            self.assertFalse(stop_proxy.kill_tree(123))
            run.assert_not_called()

    def test_stop_proxy_process_scan_excludes_current_and_parent(self):
        import stop_proxy
        rows = [
            {"ProcessId": os.getpid(), "Name": "python.exe", "CommandLine": "_proxy\\tun_mode.py"},
            {"ProcessId": os.getppid(), "Name": "python.exe", "CommandLine": "_proxy\\tun_mode.py"},
            {"ProcessId": 999, "Name": "python.exe", "CommandLine": "_proxy\\watchdog.py"},
            {"ProcessId": 1000, "Name": "powershell.exe", "CommandLine": "_proxy\\tun_mode.py"},
        ]
        result = subprocess.CompletedProcess([], 0, stdout=json.dumps(rows).encode("utf-8"), stderr=b"")
        with mock.patch.object(stop_proxy.subprocess, "run", return_value=result):
            found = stop_proxy.our_processes()
        self.assertEqual([pid for pid, _, _ in found], [999])

    def test_stop_proxy_can_skip_foreign_tun_during_split_cleanup(self):
        import stop_proxy
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(stop_proxy, "TUN_ACTIVE",
                                                  os.path.join(directory, "missing")))
            stop_tun = stack.enter_context(mock.patch.object(stop_proxy, "stop_tun"))
            stack.enter_context(mock.patch.object(stop_proxy, "kill_foreign_copies", return_value=[]))
            stack.enter_context(mock.patch.object(stop_proxy, "stop_watchdog", return_value=False))
            stack.enter_context(mock.patch.object(stop_proxy.pacroute, "clear_pac"))
            stack.enter_context(mock.patch.object(stop_proxy.P, "stop_gateway"))
            stack.enter_context(mock.patch.object(stop_proxy, "kill_our_stack", return_value=[]))
            stack.enter_context(mock.patch.object(stop_proxy, "stop_pinned", return_value=[]))
            stack.enter_context(mock.patch.object(stop_proxy, "free_ports", return_value=[]))
            stack.enter_context(mock.patch.object(stop_proxy.sysstate, "restore_all"))
            stack.enter_context(mock.patch.object(stop_proxy, "drop_stale_ours", return_value=[]))
            stack.enter_context(mock.patch.object(stop_proxy, "curl_direct", return_value="200"))
            stack.enter_context(mock.patch.object(stop_proxy.P, "listen_ok", return_value=False))
            stack.enter_context(mock.patch.object(stop_proxy, "our_processes", return_value=[
                (61108, "sing-box.exe", "sing-box run -c old\\singbox_tun.json")]))
            stack.enter_context(mock.patch.object(stop_proxy.sysstate, "current", return_value={
                "pac": "", "proxy_enable": 0, "proxy_server": "", "env": {}}))
            rc = stop_proxy.main(skip_tun=True)
        self.assertEqual(rc, 0)
        stop_tun.assert_not_called()

    def test_stop_tun_non_admin_uses_elevation_wrapper(self):
        import stop_proxy
        import tun_mode
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "TUN_ACTIVE"
            marker.write_text("active", encoding="utf-8")
            with mock.patch.object(stop_proxy, "TUN_ACTIVE", str(marker)), \
                    mock.patch.object(stop_proxy.os.path, "isfile", return_value=True), \
                    mock.patch.object(tun_mode, "is_admin", return_value=False), \
                    mock.patch.object(stop_proxy.subprocess, "run") as run:
                run.return_value.returncode = 0
                stop_proxy.stop_tun()
            args = run.call_args.args[0]
            self.assertNotIn("--admin", args)
            self.assertIn("--result", args)

    def test_stop_tun_admin_runs_directly(self):
        import stop_proxy
        import tun_mode
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / "TUN_ACTIVE"
            marker.write_text("active", encoding="utf-8")
            with mock.patch.object(stop_proxy, "TUN_ACTIVE", str(marker)), \
                    mock.patch.object(stop_proxy.os.path, "isfile", return_value=True), \
                    mock.patch.object(tun_mode, "is_admin", return_value=True), \
                    mock.patch.object(stop_proxy.subprocess, "run") as run:
                run.return_value.returncode = 0
                stop_proxy.stop_tun()
            self.assertIn("--admin", run.call_args.args[0])

    def test_tun_stop_stack_kills_unrecorded_own_tunnel(self):
        """登记表丢了也要能停干净。

        2026-12-12：旧契约是「身份记录对不上就不动」，实际后果是 25808 一直占着
        19092，新隧道 bind 失败 → 事务回滚 → 用户整晚没网。现在按端口和本目录
        判定，属于本安装的 sing-box 一律收掉。
        """
        import tun_mode
        with mock.patch.object(tun_mode, "tun_pids", return_value=[25808]), \
             mock.patch.object(tun_mode.P, "port_pids", return_value=[25808]), \
             mock.patch.object(tun_mode.P, "pid_image", return_value="sing-box.exe"), \
             mock.patch.object(tun_mode.P, "kill_pid", return_value=True) as kill, \
             mock.patch.object(tun_mode.I, "inspect", return_value=None):
            tun_mode.stop_stack()
        self.assertIn(25808, [c.args[0] for c in kill.call_args_list])

    def test_tun_stop_stack_never_kills_a_stranger(self):
        """端口被别人占着但不是 sing-box：不能杀。"""
        import tun_mode
        with mock.patch.object(tun_mode, "tun_pids", return_value=[]), \
             mock.patch.object(tun_mode.P, "port_pids", return_value=[999]), \
             mock.patch.object(tun_mode.P, "pid_image", return_value="chrome.exe"), \
             mock.patch.object(tun_mode.P, "kill_pid", return_value=True) as kill, \
             mock.patch.object(tun_mode.I, "inspect", return_value=None):
            tun_mode.stop_stack()
        self.assertNotIn(999, [c.args[0] for c in kill.call_args_list])

    def test_start_proxy_does_not_spawn_over_unknown_live_watchdog(self):
        import start_proxy
        with tempfile.TemporaryDirectory() as directory:
            pid_path = os.path.join(directory, "watchdog.pid")
            Path(pid_path).write_text("123", encoding="utf-8")
            with mock.patch.object(start_proxy, "WATCH_PID", pid_path), \
                 mock.patch.object(start_proxy.P, "pid_alive", return_value=True), \
                 mock.patch.object(start_proxy.P, "pid_image", return_value="python.exe"), \
                 mock.patch.object(start_proxy.I, "load_record", return_value={}), \
                 mock.patch.object(start_proxy.subprocess, "Popen") as popen:
                start_proxy.ensure_watchdog()
                popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
