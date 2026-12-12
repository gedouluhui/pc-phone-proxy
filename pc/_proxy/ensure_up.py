# -*- coding: utf-8 -*-
"""端口守护：由 Windows 计划任务每 2 分钟跑一次，端口掉了就把出口栈拉起来。

为什么要独立于 watchdog.py：
2026-12-12 实测，看门狗进程里启动 sing-box 会稳定拿到 rc=5（访问被拒、零输出），
而同样的 exe、同样的配置、同样的参数，从普通进程启动就正常；看门狗自己的
`sing-box check` 又是 rc=0。查不到根因，但可以绕开：计划任务由系统调度器启动，
是完全独立的进程树，不受那个限制影响。

它只做一件最保守的事：三个端口都在 → 什么都不做；缺任何一个 → 直接拉起
singbox_pinned.json（不跑 sing-box check，那一步在异常环境下也会失败）。
不重建、不改配置、不换节点，避免和看门狗抢活。
"""
import io
import os
import socket
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import app_paths as A  # noqa: E402

PORTS = (2090, 2101, 2103)
LOG = A.data("logs", "ensure_up.log")


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with io.open(LOG, "a", encoding="utf-8") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except OSError:
        pass


def up(port):
    s = socket.socket()
    s.settimeout(0.4)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


def clean_env():
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
            "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE", "OS", "PATHEXT",
            "USERNAME", "USERDOMAIN")
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def tun_alive():
    """TUN 标记还在，隧道进程真的活着吗？

    重启之后 `TUN_ACTIVE` / `tun.pid` 会留在磁盘上，但进程早没了。2026-12-12 20:00
    实测：这种情况下 ensure_up 直接返回，分流栈也不拉，用户看到的就是「重启之后
    什么都打不开」。所以先验活，标记是残留就清掉，按分流模式接管。
    """
    try:
        with io.open(A.data("tun.pid"), encoding="utf-8") as f:
            pid = int(f.read().strip() or 0)
    except (OSError, ValueError):
        pid = 0
    if pid:
        try:
            import proxyctl
            if proxyctl.pid_alive(pid):
                return True
        except Exception:
            pass
    # pid 文件可能和实际进程对不上，控制口在听也算活着
    s = socket.socket()
    s.settimeout(0.4)
    try:
        return s.connect_ex(("127.0.0.1", 19092)) == 0
    finally:
        s.close()


def main():
    # 用户点了"关闭代理"就别管了
    if not os.path.isfile(A.data("ENABLED")):
        return 0
    # 2026-12-12：TUN 模式没有 2090/2101/2103 这三个端口（它只有一个 tun 入站），
    # 而且重建隧道要建虚拟网卡、必须管理员权限 —— 这条非提权通道做不了。
    # 如果这里不做判断，TUN 开着的时候会被误判成"端口全灭"，然后在隧道上面
    # 又拉一套分流栈，两套抢路由，直接断网。TUN 的自愈归 tun_supervisor.py。
    if os.path.isfile(A.data("TUN_ACTIVE")):
        if tun_alive():
            return 0
        for name in ("TUN_ACTIVE", "tun.pid", "tun_supervisor.pid"):
            try:
                os.remove(A.data(name))
            except OSError:
                pass
        log("TUN 标记是重启前的残留（隧道进程已不在），按分流模式接管")
    # TUN 正在启动的那 1~2 分钟最危险：TUN_ACTIVE 还没写，分流端口已经被它关掉了，
    # 这时候按「端口全灭」去拉分流栈，就会和正在建的隧道抢默认路由。
    # tun_started.txt 由提权子进程一开始就写，用它的时间戳当「启动中」判据。
    try:
        started = A.data("tun_started.txt")
        if os.path.isfile(started) and time.time() - os.path.getmtime(started) < 300:
            return 0
    except OSError:
        pass
    missing = [p for p in PORTS if not up(p)]
    if not missing:
        return 0
    log("ports missing %s -> relaunch" % missing)
    exe = A.data("bin", "sing-box.exe")
    cfg = A.data("singbox_pinned.json")
    if not (os.path.isfile(exe) and os.path.isfile(cfg)):
        log("exe/config missing, abort")
        return 1
    logp = A.data("logs", "singbox_pinned.log")
    try:
        with open(logp, "ab") as lf:
            proc = subprocess.Popen([exe, "run", "-c", cfg], cwd=HERE,
                                    stdout=lf, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, env=clean_env(),
                                    creationflags=0x00000008 | 0x00000200)
    except Exception as e:
        log("launch error: %r" % (e,))
        return 1
    for _ in range(60):
        if all(up(p) for p in PORTS):
            log("relaunched ok pid=%s" % proc.pid)
            # PAC 也顺手确认一下：端口换了进程，PAC 表不用变，但服务可能死了
            try:
                import pacroute
                if not pacroute.server_alive(8891):
                    pacroute.apply_pac("127.0.0.1:2101", "127.0.0.1:2103", gai=None)
                    log("PAC re-applied")
            except Exception as e:
                log("PAC re-apply skipped: %r" % (e,))
            return 0
        if proc.poll() is not None:
            log("sing-box exited rc=%s before ports came up" % proc.returncode)
            return 1
        time.sleep(0.5)
    log("ports still down after 30s")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
