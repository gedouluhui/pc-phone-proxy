# -*- coding: utf-8 -*-
"""Probe candidate nodes through isolated temporary local sing-box instances."""
import json
import os
import socket
import subprocess
import tempfile
import time
from pathlib import Path

from site_health import ProbeResult
from singbox_compat import normalize_outbound

_USER_AGENT = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
               "AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36")
_MAX_BODY = 2 * 1024 * 1024


def _hidden_startupinfo():
    if os.name != "nt":
        return None
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    return startup


def _free_port():
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])
    finally:
        sock.close()


def write_temp_config(node, port, path):
    tag = str(node.get("tag") or "candidate")
    # 每个候选都单独起一个 sing-box，所以一个坏字段只会让这一个探针起不来；但探针
    # 起不来会被记成「节点不通」，好节点就这么被刷掉了。能修的先修（见 singbox_compat），
    # 修不动的保持原样 —— 由 probe_node 提前短路成明确错误。
    outbound, _ = normalize_outbound(node)
    config = {
        "log": {"level": "error", "timestamp": False},
        "dns": {
            "servers": [{"type": "https", "server": "1.1.1.1",
                         "tag": "doh", "detour": tag}],
            "final": "doh",
        },
        "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1",
                      "listen_port": int(port)}],
        "outbounds": [outbound if outbound is not None else dict(node)],
        "route": {"final": tag},
    }
    Path(path).write_text(json.dumps(config, ensure_ascii=False),
                          encoding="utf-8")


def wait_port(port, process, timeout=5.0):
    deadline = time.time() + max(0.0, float(timeout))
    while time.time() < deadline:
        if process.poll() is not None:
            return False
        try:
            connection = socket.create_connection(("127.0.0.1", int(port)), timeout=0.2)
            connection.close()
            return True
        except OSError:
            time.sleep(0.05)
    return False


def _curl(spec, proxy_port, body_path, timeout):
    command = [
        "curl", "-sS", "-L", "--proxy", "http://127.0.0.1:%d" % proxy_port,
        "--noproxy", "", "--connect-timeout", str(max(1, int(timeout))),
        "--max-time", str(max(2, int(timeout) + 2)), "--max-filesize", str(_MAX_BODY),
        "-A", _USER_AGENT, "-o", str(body_path),
        "-w", "%{http_code}|%{url_effective}|%{time_total}", spec.probe_url,
    ]
    result = subprocess.run(command, capture_output=True, text=True,
                            encoding="utf-8", errors="replace", timeout=timeout + 5,
                            creationflags=0x08000000 if os.name == "nt" else 0,
                            startupinfo=_hidden_startupinfo())
    parts = (result.stdout or "").strip().split("|")
    status = int(parts[0]) if len(parts) >= 3 and parts[0].isdigit() else 0
    final_url = parts[1] if len(parts) >= 3 else spec.probe_url
    try:
        latency = float(parts[2]) * 1000.0 if len(parts) >= 3 else 0.0
    except ValueError:
        latency = 0.0
    try:
        body = body_path.read_bytes()[:_MAX_BODY]
    except OSError:
        body = b""
    stderr = (result.stderr or "").strip()
    tls_ok = not ("schannel" in stderr.lower() or "ssl" in stderr.lower()
                  or "tls" in stderr.lower())
    error = "" if result.returncode == 0 else stderr[-200:] or "curl_rc_%d" % result.returncode
    return status, final_url, latency, body, tls_ok, error


def probe_node(node, specs, *, sing_box, timeout=8.0):
    tag = str(node.get("tag") or "candidate")
    results = []
    fixed, _ = normalize_outbound(node)
    if fixed is None:
        # 兼容层都救不了：不用起进程，直接按「这条节点不可用」返回，省一次启动超时
        error = "singbox_incompatible_outbound"
        for spec in specs:
            results.append(ProbeResult(spec.key, tag, False, 0, spec.probe_url,
                                       b"", 0.0, error=error))
        return results
    with tempfile.TemporaryDirectory(prefix="phoneproxy-shadow-") as directory:
        root = Path(directory)
        port = _free_port()
        config_path = root / "config.json"
        write_temp_config(fixed, port, config_path)
        # DETACHED_PROCESS prevents a fresh conhost window when the caller
        # itself was launched hidden.
        flags = 0x00000008 if os.name == "nt" else 0
        process = subprocess.Popen([str(sing_box), "run", "-c", str(config_path)],
                                   cwd=str(root), stdin=subprocess.DEVNULL,
                                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                   creationflags=flags)
        try:
            if not wait_port(port, process, timeout=5.0):
                error = "shadow_proxy_not_ready"
                for spec in specs:
                    results.append(ProbeResult(spec.key, tag, False, 0, spec.probe_url,
                                               b"", 0.0, error=error))
                return results
            for index, spec in enumerate(specs):
                body_path = root / ("body-%d.bin" % index)
                status, final_url, latency, body, tls_ok, error = _curl(
                    spec, port, body_path, timeout)
                results.append(ProbeResult(spec.key, tag, tls_ok, status, final_url,
                                           body, latency, error=error))
        finally:
            if process.poll() is None:
                process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
    return results
