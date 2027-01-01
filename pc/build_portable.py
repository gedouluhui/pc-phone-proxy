#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Build a reproducible PhoneProxy portable package without user state."""
import argparse
import hashlib
import json
import os
import shutil
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE_FILES = (
    "pinned.json", "singbox_pinned.json", "singbox_pinned.good.json",
    "node_deep.json", "node_good_history.json", "nodes_alive2.json",
    "google_gate.json", "google_bad.json", "sources.json", "pinned_health.json",
    "pool.json", "route_map.json", "pool-candidate.json", "pool-state.json",
    "site-health.json", "route-state.json",
)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_gbk_bat(path, text):
    path.write_bytes(text.replace("\n", "\r\n").encode("gbk"))


def write_launchers(root):
    bats = {
        "启动代理.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Select mode
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
echo ================================================================
echo   PhoneProxy V4.2 便携版 - 启动代理
echo ----------------------------------------------------------------
echo   [1] 分流模式（推荐）：PAC 按站点自动选出口，无需管理员权限
echo   [2] TUN 全局模式：接管整机流量（含 AI 出口自动守护），需授权
echo ----------------------------------------------------------------
echo   提示：12 秒不选择将自动进入 [1]；想直接进 TUN 也可双击 启动TUN.bat
echo ================================================================
choice /c 12 /n /t 12 /d 1 /m "请输入 1 或 2（回车默认 1）: "
if errorlevel 2 goto tun
if errorlevel 1 goto split

:tun
"%PY%" -u "_proxy\tun_mode.py" start
set "RC=%ERRORLEVEL%"
if "%RC%"=="0" echo [完成] TUN 全局模式已启动，后台会自动维护节点池与 AI 出口。
if not "%RC%"=="0" echo [失败] TUN 退出码 %RC%，详情见 _proxy\logs\tun.log
pause
goto :eof

:split
"%PY%" -u "_proxy\start_proxy.py"
set "RC=%ERRORLEVEL%"
if "%RC%"=="0" echo [完成] 分流代理已启动，PAC 与系统代理已生效。
if "%RC%"=="2" echo [提示] 代理已在运行，但本次 ChatGPT 地区门禁未通过，后台会继续自动换节点。
if not "%RC%"=="0" if not "%RC%"=="2" echo [失败] 退出码 %RC%，详情见 _proxy\logs\
pause
''',
        "关闭代理.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Stop and verify direct
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -u "_proxy\stop_proxy.py"
echo.
pause
''',
        "体检.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Health check
cd /d "%~dp0"
echo ================================================================
echo   PhoneProxy V4.2 - 链路体检（详细网页报告可双击 查看代理报告.bat）
echo ================================================================
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -u "_proxy\doctor.py"
echo.
pause
''',
        "命令行代理.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - CLI proxy 127.0.0.1:2090
cd /d "%~dp0"
set "HTTP_PROXY=http://127.0.0.1:2090"
set "HTTPS_PROXY=http://127.0.0.1:2090"
set "ALL_PROXY=http://127.0.0.1:2090"
set "http_proxy=http://127.0.0.1:2090"
set "https_proxy=http://127.0.0.1:2090"
set "all_proxy=http://127.0.0.1:2090"
echo PhoneProxy V4.2 - 命令行代理环境已设置
echo   当前窗口 HTTP_PROXY / HTTPS_PROXY / ALL_PROXY = http://127.0.0.1:2090
echo   国内与敏感域名仍保持直连；关闭此窗口不影响系统代理。
echo.
cmd /k
''',
        "查看代理报告.bat": r'''@echo off
setlocal
cd /d "%~dp0"
start "" "_proxy\report.html"
''',
        "重新扫描节点.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Rescan public nodes
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -u "_proxy\rescan.py"
echo.
pause
''',
        "修复AI出口.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Repair Google AI exit
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
if exist "_proxy\TUN_ACTIVE" (
  echo TUN mode has its own AI exit. Stop TUN before using split mode.
  pause
  exit /b 0
)
"%PY%" -u "_proxy\start_proxy.py" --gai-only
echo.
pause
''',
        # 2026-12-08：菜单有 12 秒自动选 1 的坑，给一个直达 TUN 的入口。
        "启动TUN.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - TUN global mode (admin / UAC)
cd /d "%~dp0"
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
echo ================================================================
echo   PhoneProxy V4.2 - TUN 全局模式
echo ----------------------------------------------------------------
echo   所有应用流量都会经过虚拟网卡；后台自动抓取节点、维护 AI 合格出口
echo   稍后会弹出一次系统管理员授权（UAC），请点击「是」继续
echo ================================================================
"%PY%" -u "_proxy\tun_mode.py" start
set "RC=%ERRORLEVEL%"
if "%RC%"=="0" echo [OK] TUN global mode is running.
if not "%RC%"=="0" echo [FAIL] TUN exit code %RC%; see _proxy\logs\tun.log
pause
''',
        # 2026-12-08：提权进程关不掉时，按安装目录强杀并恢复直连。
        "强制清理.bat": r'''@echo off
chcp 936 >nul
setlocal
title PhoneProxy V4.2 - Force clean (admin required)
cd /d "%~dp0"
net session >nul 2>&1
if not "%errorlevel%"=="0" (
  echo 正在请求管理员权限，请在弹窗中点击「是」...
  powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
  exit /b
)
set "PY=%~dp0runtime\python\python.exe"
if not exist "%PY%" set "PY=python"
"%PY%" -u "_proxy\force_clean.py"
echo.
pause
''',
    }
    for name, text in bats.items():
        write_gbk_bat(root / name, text)


def build(source_root, output, *, runtime_python, sing_box, wintun, state_from=None):
    source_root = Path(source_root)
    output = Path(output)
    runtime_python = Path(runtime_python)
    sing_box = Path(sing_box)
    wintun = Path(wintun)
    if output.exists():
        raise FileExistsError(output)
    for path in (runtime_python / "python.exe", sing_box, wintun):
        if not path.is_file():
            raise FileNotFoundError(path)
    output.mkdir(parents=True)
    proxy = output / "_proxy"
    proxy.mkdir()
    for source in (source_root / "pc/_proxy").glob("*.py"):
        shutil.copy2(source, proxy / source.name)
    for name in ("maintenance.json", "requirements.txt"):
        source = source_root / "pc/_proxy" / name
        if source.is_file():
            shutil.copy2(source, proxy / name)
    shutil.copytree(source_root / "pc/_proxy/rulesets", proxy / "rulesets")
    (proxy / "bin").mkdir()
    shutil.copy2(sing_box, proxy / "bin/sing-box.exe")
    shutil.copy2(wintun, proxy / "bin/wintun.dll")
    shutil.copytree(runtime_python, output / "runtime/python")
    shutil.copytree(source_root / "shared", output / "shared")
    shutil.copy2(source_root / "pc/version.txt", output / "VERSION.txt")
    copied_state = []
    if state_from is not None:
        state_from = Path(state_from)
        for name in STATE_FILES:
            source = state_from / name
            if source.is_file():
                json.loads(source.read_text(encoding="utf-8"))
                shutil.copy2(source, proxy / name)
                copied_state.append(name)
    write_launchers(output)
    (output / "VERSION.txt").write_text(
        "PhoneProxy portable V4.2.0\nsource branch main\n", encoding="utf-8", newline="\n")
    # 说明文本单独放 pc/usage.txt：它经常改，混在代码里每次都要小心转义。
    usage = (Path(__file__).with_name("usage.txt")).read_text(encoding="utf-8")
    (output / "使用说明.txt").write_text(usage, encoding="utf-8-sig", newline="\r\n")
    hashes = {str(path.relative_to(output)).replace("\\", "/"): sha256(path)
              for path in sorted(output.rglob("*")) if path.is_file()
              and path.name not in set(STATE_FILES)}
    (output / "build-manifest.json").write_text(
        json.dumps({"schema": 1, "version": "4.2.0", "files": hashes},
                   ensure_ascii=False, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n")
    sums = ["%s  %s" % (sha256(output / relative), relative)
            for relative in ("runtime/python/python.exe", "_proxy/bin/sing-box.exe",
                             "_proxy/bin/wintun.dll")]
    (output / "SHA256SUMS.txt").write_text("\n".join(sums) + "\n", encoding="utf-8", newline="\n")
    files = [path for path in output.rglob("*") if path.is_file()]
    return {"output": str(output), "version": "4.2.0", "files": len(files),
            "bytes": sum(path.stat().st_size for path in files),
            "migrated_state": copied_state}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", default=str(ROOT))
    parser.add_argument("--output", required=True)
    parser.add_argument("--runtime-python")
    parser.add_argument("--sing-box")
    parser.add_argument("--wintun")
    parser.add_argument("--state-from")
    args = parser.parse_args(argv)
    source = Path(args.source_root)
    try:
        result = build(source, Path(args.output),
                       runtime_python=Path(args.runtime_python) if args.runtime_python else source / "pc/runtime/python",
                       sing_box=Path(args.sing_box) if args.sing_box else source / "pc/_proxy/bin/sing-box.exe",
                       wintun=Path(args.wintun) if args.wintun else source / "pc/_proxy/bin/wintun.dll",
                       state_from=Path(args.state_from) if args.state_from else None)
    except (OSError, ValueError) as error:
        parser.error(str(error))
    print(json.dumps(result, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
