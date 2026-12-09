# -*- coding: utf-8 -*-
"""强制清理：绕过身份校验，按安装目录结束残留进程并恢复直连。

为什么需要它：TUN 模式的 sing-box 是提权进程。普通权限下读不到它的
命令行/属主（Windows 对高完整性进程返回空），process_identity 的
「身份无法确认」保护就会拒绝结束它 —— 于是 19092 和 2090/2100-2103
一直被占着，之后选 1 选 2 都起不来，双击「关闭代理」也关不掉。

本脚本只在用户手动双击「强制清理.bat」时运行，且必须提权：
  1. 结束本目录下的 sing-box.exe（按可执行文件路径判定，不看身份记录）
  2. 结束本目录下的 python/pythonw（命令行里带本目录的辅助脚本）
  3. 等端口释放
  4. 交给 stop_proxy.py --admin --skip-tun 还原系统代理/环境变量并自检
"""
import ctypes
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PORTS = (19090, 19092, 2090, 2096, 2097, 2098, 2099,
         2100, 2101, 2102, 2103, 8891)


def log(*a):
    print(*a, flush=True)


def is_admin():
    try:
        return ctypes.windll.shell32.IsUserAnAdmin() != 0
    except Exception:
        return False


def listening(port):
    p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command",
                        "(Get-NetTCPConnection -LocalPort %d -State Listen "
                        "-ErrorAction SilentlyContinue | Measure-Object).Count" % port],
                       capture_output=True, text=True, timeout=25,
                       creationflags=0x08000000)
    try:
        return int((p.stdout or "0").strip() or 0) > 0
    except ValueError:
        return False


def candidates():
    """本目录下的 sing-box 与辅助 python 进程（按路径/命令行判定）。"""
    here = HERE.lower().replace("'", "''")
    script = (
        "$OutputEncoding=[Text.Encoding]::UTF8;[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
        "$here='%s';"
        "@(Get-CimInstance Win32_Process | Where-Object {"
        " $_.Name -eq 'sing-box.exe' -and $_.ExecutablePath -and "
        " $_.ExecutablePath.ToLower().StartsWith($here) }) |"
        " Select-Object ProcessId,Name,ExecutablePath | ConvertTo-Json -Compress" % here)
    out = []
    try:
        p = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-ExecutionPolicy", "Bypass", "-Command", script],
                           capture_output=True, timeout=40, creationflags=0x08000000)
        raw = (p.stdout or b"").decode("utf-8", "replace").strip()
        data = json.loads(raw) if raw else []
        if isinstance(data, dict):
            data = [data]
        for r in data:
            try:
                out.append((int(r["ProcessId"]), r.get("Name") or "?"))
            except (KeyError, TypeError, ValueError):
                continue
    except Exception as e:
        log("  枚举进程失败: %r" % (e,))
    return out


def kill(pid):
    r = subprocess.run(["taskkill", "/PID", str(pid), "/T", "/F"],
                       capture_output=True, text=True, errors="replace",
                       creationflags=0x08000000)
    return r.returncode == 0


def main():
    log("=" * 64)
    log("  便携代理 · 强制清理（需要管理员）")
    log("=" * 64)
    if not is_admin():
        log("[中止] 没有管理员权限。请右键「以管理员身份运行」，")
        log("       或直接双击 强制清理.bat（它会自己申请提权）。")
        return 3

    log("[1/4] 结束本目录的 sing-box 进程 …")
    procs = candidates()
    if not procs:
        log("      没有残留的 sing-box")
    for pid, name in procs:
        ok = kill(pid)
        log("      pid=%d %s -> %s" % (pid, name, "已结束" if ok else "结束失败（可能已退出）"))

    log("[2/4] 等待端口释放 …")
    deadline = time.time() + 12
    busy = [p for p in PORTS if listening(p)]
    while busy and time.time() < deadline:
        time.sleep(1)
        busy = [p for p in PORTS if listening(p)]
    log("      " + ("仍在监听: " + ", ".join(map(str, busy)) if busy else "全部端口已释放"))

    log("[3/4] 还原系统代理与环境变量（交给 stop_proxy.py）…")
    r = subprocess.run([sys.executable, os.path.join(HERE, "stop_proxy.py"),
                        "--admin", "--skip-tun"],
                       cwd=HERE, timeout=180)
    if r.returncode != 0:
        log("      stop_proxy 返回 %d（端口/环境变量可能还有残留，见上面的逐项检查）"
            % r.returncode)

    log("[4/4] 完成。")
    log("")
    log("如果浏览器还打不开网页：把浏览器完全退出再开一次。")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
