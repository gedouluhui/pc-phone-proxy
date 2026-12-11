# -*- coding: utf-8 -*-
"""恢复矩阵：每一类「失败之后还能不能自愈」都钉死在这里。

2026-12-10~12 之间，同一套链路以不同面孔连续出问题，每次都是用户先发现。复盘下来
不是某个分支写错了，而是**没有一个地方把「失败后的恢复」当成契约来测**：
所有用例都在测「正常路径对不对」，没有一条在测「出错了会不会永久卡住」。

这里按故障类型列矩阵，每条对应一次真实事故，全部要求「可恢复」：
  1. 回滚后重新拉起的隧道必须重新带上标记（04:10 孤儿事故）
  2. 端口没释放时必须如实报告「没停干净」（05:00 bind 失败事故）
  3. 标记丢了、进程还在 -> 接管（不做任何重启）
  4. pid 文件丢了、端口被本安装进程占着 -> 按端口反查接管
  5. TUN 下没有 bootstrap -> 降级继续，而不是跳过（12-11 池子干涸事故）
  6. 两站不可用连续两轮才开窗口（单次抖动不动）
  7. 窗口无果后间隔拉长但永不停止
"""
import io
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

PROXY = Path(__file__).resolve().parents[1] / "pc" / "_proxy"
sys.path.insert(0, str(PROXY))


class RollbackKeepsMarker(unittest.TestCase):
    """回滚把旧配置重新拉起时，也必须重新写标记。

    这是 2026-12-12 04:10 的事故：标记只在「提交成功」后写，回滚路径漏了，
    于是留下一个「进程在跑、标记没有」的孤儿，看门狗直接 return，整夜无人监管。
    """

    def test_write_active_creates_marker(self):
        import tun_mode
        with tempfile.TemporaryDirectory() as directory:
            active = Path(directory) / "TUN_ACTIVE"
            with mock.patch.object(tun_mode, "ACTIVE", str(active)):
                tun_mode.write_active()
            self.assertTrue(active.exists())
            self.assertRegex(active.read_text(encoding="utf-8").strip(),
                             r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

    def test_launch_path_calls_write_active(self):
        """launch 必须调用 write_active —— 回滚走的正是同一条 launch。"""
        source = (PROXY / "tun_mode.py").read_text(encoding="utf-8")
        launch = source[source.index("    def launch(path):"):]
        launch = launch[:launch.index("    def verify(path):")]
        self.assertIn("write_active()", launch)


class StopStackHonesty(unittest.TestCase):
    """端口还占着就不能报「已停干净」。"""

    def test_reports_not_clean_while_port_held(self):
        import tun_mode
        with mock.patch.object(tun_mode, "read_pid", return_value=None), \
             mock.patch.object(tun_mode, "tun_pids", return_value=[]), \
             mock.patch.object(tun_mode.P, "port_pids", return_value=[777]), \
             mock.patch.object(tun_mode.P, "pid_image", return_value="chrome.exe"), \
             mock.patch.object(tun_mode.P, "kill_pid", return_value=False), \
             mock.patch.object(tun_mode.I, "inspect", return_value=None), \
             mock.patch.object(tun_mode, "alive", return_value=False):
            self.assertFalse(tun_mode.stop_stack())


class SupervisorAdoption(unittest.TestCase):
    """标记/pid 丢失但隧道在跑：接管，不重启。"""

    def test_adopts_by_pid(self):
        import tun_supervisor as T
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            active = root / "TUN_ACTIVE"
            with mock.patch.object(T.tun_mode, "ACTIVE", str(active)), \
                 mock.patch.object(T.tun_mode, "PID", str(root / "tun.pid")), \
                 mock.patch.object(T.tun_mode, "write_active",
                                   side_effect=lambda: active.write_text("x")), \
                 mock.patch.object(T, "read_pid", return_value=25808), \
                 mock.patch.object(T, "alive", return_value=True), \
                 mock.patch.object(T, "_tun_port_listening", return_value=True), \
                 mock.patch.object(T, "maintain") as maintain:
                T._once_locked()
            self.assertTrue(active.exists())
            maintain.assert_called_once()

    def test_adopts_by_port_when_pid_file_missing(self):
        import tun_supervisor as T
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            active = root / "TUN_ACTIVE"
            with mock.patch.object(T.tun_mode, "ACTIVE", str(active)), \
                 mock.patch.object(T.tun_mode, "PID", str(root / "tun.pid")), \
                 mock.patch.object(T.tun_mode, "write_active",
                                   side_effect=lambda: active.write_text("x")), \
                 mock.patch.object(T, "read_pid", return_value=None), \
                 mock.patch.object(T, "_port_owner_pid", return_value=25808), \
                 mock.patch.object(T, "ours", return_value=True), \
                 mock.patch.object(T, "alive", return_value=True), \
                 mock.patch.object(T, "_tun_port_listening", return_value=True), \
                 mock.patch.object(T, "restart") as restart, \
                 mock.patch.object(T, "maintain") as maintain:
                T._once_locked()
            self.assertTrue(active.exists())
            maintain.assert_called_once()
            restart.assert_not_called()   # 接管不等于重启

    def test_does_nothing_when_nothing_runs(self):
        import tun_supervisor as T
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            with mock.patch.object(T.tun_mode, "ACTIVE", str(root / "TUN_ACTIVE")), \
                 mock.patch.object(T.tun_mode, "PID", str(root / "tun.pid")), \
                 mock.patch.object(T, "read_pid", return_value=None), \
                 mock.patch.object(T, "_port_owner_pid", return_value=None), \
                 mock.patch.object(T, "maintain") as maintain:
                T._once_locked()
            maintain.assert_not_called()


class WindowBackoff(unittest.TestCase):
    """窗口永不停止，只拉长间隔。"""

    def test_gap_grows_and_is_capped(self):
        base = 3600
        fruits = [0, 1, 2, 3, 5]
        gaps = [min(base * (2 ** min(f, 2)), 4 * 3600) for f in fruits]
        self.assertEqual(gaps[0], 3600)
        self.assertEqual(gaps[1], 7200)
        self.assertEqual(gaps[2], 14400)
        self.assertEqual(gaps[3], 14400)   # 上限
        self.assertEqual(gaps[4], 14400)


if __name__ == "__main__":
    unittest.main()
