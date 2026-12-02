#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Reject releases that would ship credentials, keystores or prebuilt binaries.

2026-12-02：Windows 安装版（Inno Setup 脚本、托盘、broker/updater）已整体移除，
所以这里不再有 PE / Authenticode 校验，也不再接受 `--installers` 参数。
仓库里仍然不允许出现凭据、密钥库、APK 或 Windows 二进制 —— 这条检查保留，
它拦的是「把本机密钥或产物误提交」这类事故，和发不发 exe 无关。
"""
import sys
from pathlib import Path, PurePosixPath

ROOT = Path(__file__).resolve().parents[1]
PHONE = ROOT / "phone"
sys.path.insert(0, str(PHONE))
import check_release as phone_guard  # noqa: E402

FORBIDDEN_SUFFIXES = (".exe", ".dll")


def tracked_sensitive():
    tracked = []
    for name in phone_guard.git_tracked():
        parts = PurePosixPath(name.replace("\\", "/").lower()).parts
        if phone_guard.sensitive_path(name) or any(part.endswith(FORBIDDEN_SUFFIXES)
                                                   for part in parts):
            tracked.append(name)
    return tracked


def main(argv=None):
    try:
        tracked = tracked_sensitive()
    except Exception as error:
        print("FAIL: cannot inspect git tracked files: %s" % error)
        return 1
    if tracked:
        print("FAIL: credential or binary files are tracked by git:")
        for name in tracked:
            print("  " + repr(name))
        return 1
    print("OK: git tracks no node credentials, keystores, APKs or Windows binaries")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
