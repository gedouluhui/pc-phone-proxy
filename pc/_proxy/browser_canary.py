# -*- coding: utf-8 -*-
"""Headless Edge/Chrome canaries for anti-bot and region-gated pages."""
import os
import re
import subprocess
import tempfile
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class BrowserResult:
    site: str
    node: str
    ok: bool
    title: str
    marker: str
    error: str = ""


def _candidate_paths():
    program_files = os.environ.get("ProgramFiles", r"C:\Program Files")
    program_files_x86 = os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local_appdata = os.environ.get("LOCALAPPDATA", "")
    paths = [
        Path(program_files_x86) / "Microsoft/Edge/Application/msedge.exe",
        Path(program_files) / "Microsoft/Edge/Application/msedge.exe",
        Path(program_files_x86) / "Google/Chrome/Application/chrome.exe",
        Path(program_files) / "Google/Chrome/Application/chrome.exe",
    ]
    if local_appdata:
        paths.insert(2, Path(local_appdata) / "Microsoft/Edge/Application/msedge.exe")
        paths.insert(4, Path(local_appdata) / "Google/Chrome/Application/chrome.exe")
    return tuple(paths)


BROWSER_CANDIDATES = _candidate_paths()
_MARKERS = {
    "chatgpt": (b"chatgpt", b"openai"),
    "codex": (b"codex", b"chatgpt"),
    "claude": (b"claude", b"anthropic"),
    "gemini": (b"gemini", b"google"),
    "aistudio": (b"aistudio", b"google ai studio", b"makersuite"),
    "grok": (b"grok",),
    "x": (b"<title>x", b"sign in to x", b"log in to x"),
}
_CHALLENGE = (b"just a moment", b"challenge-platform", b"cf-chl-",
              b"__cf_chl", b"attention required")


def find_browser():
    for path in BROWSER_CANDIDATES:
        if path.is_file():
            return path
    return None


def _title(html):
    match = re.search(br"<title[^>]*>(.*?)</title>", html, re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return re.sub(r"\s+", " ", match.group(1).decode("utf-8", "replace")).strip()


def run_canary(spec, node_tag, proxy_port, browser, timeout=30.0):
    with tempfile.TemporaryDirectory(prefix="phoneproxy-browser-") as directory:
        command = [
            str(browser), "--headless=new", "--disable-gpu", "--no-first-run",
            "--no-default-browser-check", "--user-data-dir=" + directory,
            "--proxy-server=http://127.0.0.1:%d" % int(proxy_port),
            "--dump-dom", spec.probe_url,
        ]
        try:
            result = subprocess.run(command, capture_output=True, timeout=timeout)
        except subprocess.TimeoutExpired:
            return BrowserResult(spec.key, node_tag, False, "", "timeout",
                                 "browser canary timed out")
        except OSError as error:
            return BrowserResult(spec.key, node_tag, False, "", "browser_error",
                                 str(error)[:200])
    html = (result.stdout or b"")[:2 * 1024 * 1024]
    lowered = html.lower()
    title = _title(html)
    if result.returncode != 0:
        error = (result.stderr or b"").decode("utf-8", "replace")[-200:]
        return BrowserResult(spec.key, node_tag, False, title, "browser_exit", error)
    if any(marker in lowered for marker in _CHALLENGE):
        return BrowserResult(spec.key, node_tag, False, title, "challenge")
    if not any(marker in lowered for marker in _MARKERS[spec.key]):
        return BrowserResult(spec.key, node_tag, False, title, "missing_marker")
    return BrowserResult(spec.key, node_tag, True, title, spec.key)
