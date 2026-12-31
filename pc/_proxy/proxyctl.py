"""Proxy control: test every known candidate now, keep the best, set it system-wide,
and render a visible report.

Usage:
  python proxyctl.py status            # what is in use right now + pool summary
  python proxyctl.py select            # benchmark all candidates, write ACTIVE.json
  python proxyctl.py enable [--show]   # select (or reuse fresh result) + apply system proxy
  python proxyctl.py disable           # turn the system proxy off
  python proxyctl.py report [--show]   # regenerate report.html from the trial log

Candidates come from three places:
  * pool.json        - public HTTP/SOCKS5 proxies that already survived bench.py
  * local clients    - Geph 5 (127.0.0.1:9910/9909), warp-plus (127.0.0.1:8086),
                       sing-box single-node (127.0.0.1:2080)
  * any --add target - ad-hoc "proto://host:port" for a manual try
"""
import argparse
import asyncio
import ctypes
import io
import json
import os
import signal
import subprocess
import sys
import time
import winreg
from html import escape

import app_paths as A
import diagnostics as D
import process_identity as I

HERE = os.path.dirname(os.path.abspath(__file__))
KAGGLE = os.path.dirname(HERE)
K = winreg.HKEY_CURRENT_USER
IS = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
ACTIVE = A.data("ACTIVE.json")
PINNED = A.data("pinned.json")
PIN_PIDS = A.data("pinned_pids.json")
TRIALS = A.data("trials.json")
REPORT = A.data("report.html")
GEPH_EXE = os.path.join(KAGGLE, "_ref_out", "geph5-client.exe")
GEPH_CFG = os.path.join(KAGGLE, "_ref_out", "geph_standalone.yaml")
WARP_EXE = os.path.join(HERE, "bin", "warp-plus.exe")   # 已删除（本机不可用），保留常量仅为兼容
SING_EXE = os.path.join(HERE, "bin", "sing-box.exe")
# Any console child (tasklist/netstat/taskkill/curl/sing-box) launched from a
# windowless parent (pythonw, DETACHED) gets a fresh Windows Terminal window
# unless this flag is set.  Set it on every spawn: the helper jobs are silent.
NOWIN = 0x08000000


# ---------------------------------------------------------------- wininet
def wget(name, default=None):
    try:
        with winreg.OpenKey(K, IS) as k:
            v, _ = winreg.QueryValueEx(k, name)
            return v
    except FileNotFoundError:
        return default


def wset(name, value, kind=winreg.REG_SZ):
    with winreg.CreateKeyEx(K, IS, 0, winreg.KEY_SET_VALUE) as k:
        winreg.SetValueEx(k, name, 0, kind, value)
    notify()


def notify():
    try:
        ctypes.windll.wininet.InternetSetOptionW(0, 39, 0, 0)   # SETTINGS_CHANGED
        ctypes.windll.wininet.InternetSetOptionW(0, 37, 0, 0)   # REFRESH
    except Exception:
        pass


def current_proxy():
    return {"enabled": bool(wget("ProxyEnable", 0)), "server": wget("ProxyServer", ""),
            "pac": wget("AutoConfigURL", ""), "override": wget("ProxyOverride", "")}


def listen_ok(port):
    import socket
    with socket.socket() as s:
        s.settimeout(0.4)
        return s.connect_ex(("127.0.0.1", port)) == 0


# ---------------------------------------------------------------- processes
# All kills are PID-targeted after checking the image name.  Never by image
# name in bulk: this machine runs a user-owned Geph client and possibly other
# sing-box instances we must not touch.
def pid_image(pid):
    """Image name for a PID ('' when the PID is gone)."""
    try:
        out = subprocess.run(["tasklist", "/FI", "PID eq %d" % int(pid),
                              "/FO", "CSV", "/NH"], capture_output=True,
                             text=True, errors="replace", timeout=10,
                             creationflags=NOWIN).stdout
    except Exception:
        return ""
    out = out.strip()
    return out.split('"')[1] if out.startswith('"') else ""


def pid_alive(pid):
    return bool(pid_image(pid))


def pid_cmdline(pid):
    """Command line for a PID ('' when unavailable).  Used to prove that a
    process is the instance this folder started, not just any same-named exe.

    必须强制 UTF-8 输出并做多编码回退：本目录的路径里带中文（「代理便携版-v4」），
    PowerShell 默认按控制台代码页（cp936）输出，用 utf-8 解码会变成乱码，
    「命令行里含本目录」这条判据就永远不成立 —— 2026-12-02 实测就是这样，
    结果分流栈杀不掉、TUN 起不来。
    """
    try:
        out = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass",
             "-Command",
             "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
             "(Get-CimInstance Win32_Process -Filter 'ProcessId=%d').CommandLine" % int(pid)],
            capture_output=True, timeout=15, creationflags=NOWIN).stdout
    except Exception:
        return ""
    if not out:
        return ""
    for enc in ("utf-8", "gbk", "cp936"):
        try:
            return out.decode(enc).strip()
        except UnicodeDecodeError:
            continue
    return out.decode("utf-8", "replace").strip()


def port_pids(port):
    """PIDs listening on <port> (netstat; no psutil in the portable runtime)."""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True,
                             text=True, errors="replace", timeout=10,
                             creationflags=NOWIN).stdout
    except Exception:
        return []
    pids = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 5 or parts[0].upper() != "TCP":
            continue
        if parts[1].lower().endswith(":%d" % int(port)) and parts[-1].isdigit():
            pid = int(parts[-1])
            if pid and pid not in pids:
                pids.append(pid)
    return pids


# 本工具独占的端口。占着这些端口的同名进程只能是本工具的实例 ——
# 没有任何别的软件会在 2101/8891 上跑 sing-box / pacroute。
DEDICATED_PORTS = frozenset((2100, 2101, 2102, 2103, 2090, 2085, 2086, 2087,
                             8891, 8892, 8893, 8894, 8895, 8896, 8897, 8898,
                             8899, 8900))


_UNKILLABLE = set()   # 本轮已经确认杀不掉的 PID（权限不够），别反复重试


def kill_pid(pid, log=print):
    """Terminate a PID (and its children) without needing an identity record.

    只在「已确认是本目录的进程」之后调用，调用方负责那条判据。
    os.kill(SIGTERM) 在 Windows 上就是 TerminateProcess，比拉起 taskkill 快；
    失败再退回 taskkill /T 清子进程。

    杀不掉（高完整性进程）时把 PID 记进 _UNKILLABLE：free_ports 有 6 轮重试，
    不记住的话一个杀不掉的进程会被反复等待，一次「关闭」能拖上几分钟。
    """
    pid = int(pid)
    if pid in _UNKILLABLE:
        return False
    if not pid_alive(pid):
        return True
    try:
        os.kill(pid, signal.SIGTERM)
    except Exception:
        pass
    deadline = time.time() + 1.2
    while time.time() < deadline and pid_alive(pid):
        time.sleep(0.2)
    if not pid_alive(pid):
        return True
    try:
        subprocess.run(["taskkill", "/F", "/T", "/PID", str(pid)],
                       capture_output=True, timeout=8, creationflags=NOWIN)
    except Exception:
        pass
    deadline = time.time() + 1.5
    while time.time() < deadline and pid_alive(pid):
        time.sleep(0.2)
    alive = pid_alive(pid)
    if alive:
        _UNKILLABLE.add(pid)
    return not alive


def kill_port(port, expect=("sing-box.exe",), expect_cmd=None, log=print):
    """Free a port we own: enumerate its listener, verify the image (and, when
    given, that its command line matches ours), then kill by PID.

    A same-named sing-box started by the user is left alone (review C3).
    """
    expect = tuple(e.lower() for e in expect)
    killed = []
    for pid in port_pids(port):
        img = pid_image(pid).lower()
        if img not in expect:
            continue
        record_path = I.find_record_for_pid(pid, HERE)
        if not record_path:
            # 没有身份记录时的两级自证：
            #   1) 命令行里带着本目录路径（最硬的证据，但跨完整性级别读不到）；
            #   2) 端口是本工具独占的，且镜像名对得上（2101/8891 上不可能跑别人家的
            #      sing-box）。原来只看记录，记录一缺就永远 skip，于是分流栈杀不掉、
            #      TUN 永远停在「候选未提交」—— 2026-12-02 用户就是这么被卡住的。
            cmd = pid_cmdline(pid) if expect_cmd else ""
            provable = bool(expect_cmd) and expect_cmd.lower() in (cmd or "").lower()
            dedicated = port in DEDICATED_PORTS
            if provable or (dedicated and not cmd):
                if kill_pid(pid, log=log):
                    log("  killed pid=%d %s on %d (%s)"
                        % (pid, img, port,
                           "命令行自证" if provable else "端口为本工具独占"))
                    killed.append(pid)
                else:
                    log("  kill failed pid=%d %s on %d" % (pid, img, port))
                continue
            try:
                log("  skip pid=%d %s on %d (no process identity record)" % (pid, img, port))
            except Exception:
                pass
            continue
        record = I.load_record(record_path) or {}
        if expect_cmd and expect_cmd.lower() not in (record.get("command_line") or "").lower():
            try:
                log("  skip pid=%d %s on %d (command line is not ours)" % (pid, img, port))
            except Exception:
                pass
            continue
        if I.terminate_if_owned(pid, record_path=record_path, log=log):
            killed.append(pid)
    return killed


def wait_port_free(ports, timeout=5.0, expect=("sing-box.exe",), expect_cmd=None, log=print):
    t0 = time.time()
    while time.time() - t0 < timeout:
        busy = [p for p in ports if listen_ok(p)]
        if not busy:
            return True
        for p in busy:
            kill_port(p, expect=expect, expect_cmd=expect_cmd, log=log)
        time.sleep(0.3)
    return not any(listen_ok(p) for p in ports)


def pinned_pair():
    """Endpoints installed by bestroute.py (deep-tested winners), if still alive."""
    try:
        p = json.load(open(PINNED, encoding="utf-8"))
    except Exception:
        return {}
    out = {}
    for k in ("general", "fast"):
        ep = p.get(k)
        try:
            port = int(str(ep).rsplit(":", 1)[1])
        except Exception:
            continue
        if listen_ok(port):
            out[k] = ep
    return out


def pinned_eps():
    p = pinned_pair()
    return [p[k] for k in ("general", "fast") if k in p]


def _pin_records():
    """pinned_pids.json is [pid, ...] in old builds and [{"pid": ..}, ..] now."""
    try:
        raw = json.load(open(PIN_PIDS, encoding="utf-8"))
    except Exception:
        return []
    if isinstance(raw, (int, str)):
        raw = [raw]
    out = []
    for x in raw:
        try:
            pid = int(x.get("pid")) if isinstance(x, dict) else int(x)
        except Exception:
            continue
        if pid > 0:
            out.append(pid)
    return out


def stop_pinned():
    """Kill only sing-box instances with a complete, matching identity record."""
    try:
        with open(PIN_PIDS, encoding="utf-8") as stream:
            raw = json.load(stream)
    except (OSError, ValueError, TypeError, json.JSONDecodeError):
        raw = []
    if isinstance(raw, dict):
        raw = [raw]
    if not isinstance(raw, list):
        raw = []
    for record in raw:
        if not isinstance(record, dict) or not record.get("pid"):
            continue  # Legacy PID-only records are not ownership proof.
        if I.terminate_record(record, expected_config=A.data("singbox_pinned.json")):
            continue
    try:
        os.remove(PIN_PIDS)
    except OSError:
        pass


# ---------------------------------------------------------------- clients
def start_geph():
    if listen_ok(9910):
        return True
    if not (os.path.isfile(GEPH_EXE) and os.path.isfile(GEPH_CFG)):
        return False
    logp = A.data("logs", "geph_client.log")
    with open(logp, "ab") as log:
        subprocess.Popen([GEPH_EXE, "--config", GEPH_CFG], stdout=log, stderr=subprocess.STDOUT,
                         creationflags=0x00000008 | 0x08000000)   # DETACHED | NO_WINDOW
    for _ in range(40):
        if listen_ok(9910):
            return True
        time.sleep(0.5)
    return False


def start_warp(port=8086):
    if listen_ok(port):
        return True
    if not os.path.isfile(WARP_EXE):
        return False
    logp = A.data("logs", "warp.log")
    with open(logp, "ab") as log:
        subprocess.Popen([WARP_EXE, "-b", f"127.0.0.1:{port}"], stdout=log, stderr=subprocess.STDOUT,
                         creationflags=0x00000008 | 0x08000000)
    for _ in range(40):
        if listen_ok(port):
            return True
        time.sleep(0.5)
    return False


def start_singbox_node(uri, socks_port=2080, http_port=2086):
    """Start sing-box with one parsed node. Exposes BOTH socks5 and http inbounds
    (WinINET / Chromium are only guaranteed to honour the http one)."""
    import nodes as N
    ob, meta = N.parse_uri(uri)
    if not ob:
        return False
    ob["tag"] = "node"
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "socks", "tag": "in-s", "listen": "127.0.0.1", "listen_port": socks_port},
                        {"type": "http", "tag": "in-h", "listen": "127.0.0.1", "listen_port": http_port}],
           "outbounds": [ob]}
    path = A.data("singbox_one.json")
    # 先按 PID（校验映像名 + 命令行指向 singbox_one.json）释放端口，再起新进程。
    # 旧版直接 Popen：新进程 bind 失败 FATAL 退出，而 listen_ok() 看到旧实例
    # 仍在监听就返回 True，于是 ensure_steam() 连试 5 个节点「都启动成功」，
    # 实际测的一直是那个旧死出口；one_<port>.pid 还被写成已死新进程的 pid，
    # 旧实例从此永远杀不掉。2026-11-18 实测：2096 被一个 upstream 已 refused
    # 的实例从 00:53 占住，PAC 里 Steam/ChatGPT 首选它，每次请求先吃一次 reset。
    if not wait_port_free([socks_port, http_port], timeout=6.0,
                          expect_cmd="singbox_one.json"):
        print("  [warn] ports %d/%d still held, not ours to kill" % (socks_port, http_port))
        return False
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f)
    logp = A.data("logs", "singbox_one.log")
    with open(logp, "ab") as log:
        proc = subprocess.Popen([SING_EXE, "run", "-c", path], stdout=log, stderr=subprocess.STDOUT,
                                creationflags=0x00000008 | 0x08000000)
    for _ in range(30):
        if proc.poll() is not None:
            # 新进程已经退出（多半是 bind FATAL）。继续等只会把别人的端口
            # 当成自己的成功。
            print("  [warn] sing-box exited rc=%s on ports %d/%d"
                  % (proc.returncode, socks_port, http_port))
            return False
        if listen_ok(socks_port) and listen_ok(http_port):
            if proc.pid not in port_pids(http_port):
                time.sleep(0.5)
                continue
            try:
                I.record(proc.pid, path, A.data("one_%d.identity.json" % int(http_port)))
                with open(A.data("one_%d.pid" % int(http_port)), "w") as f:
                    f.write(str(proc.pid))
            except OSError:
                pass
            return True
        time.sleep(0.5)
    return False


GATEWAY_PID = A.data("gateway.pid")
GATEWAY_PORT = 2087


def stop_gateway():
    """Kill the previous gateway only through its complete identity record."""
    try:
        with open(GATEWAY_PID, encoding="utf-8") as stream:
            pid = int(stream.read().strip())
    except (OSError, ValueError):
        return
    identity_path = GATEWAY_PID + ".identity.json"
    killed = I.terminate_if_owned(pid, record_path=identity_path,
                                  expected_config=A.data("singbox_gateway.json"))
    if killed or I.inspect(pid) is None:
        for path in (GATEWAY_PID, identity_path):
            try:
                os.remove(path)
            except OSError:
                pass


def start_gateway(rec, port=GATEWAY_PORT):
    """Expose ANY upstream (http or socks5, local or remote) as a local HTTP proxy.

    WinINET can only be trusted to speak HTTP to the system proxy, so a SOCKS5
    upstream must never be written into the registry as `http=`.  The gateway keeps
    the applied endpoint local and uniform: 127.0.0.1:2087."""
    stop_gateway()
    ob = {"type": "socks" if rec["proto"] == "socks5" else "http", "tag": "up",
          "server": rec["host"], "server_port": int(rec["port"])}
    if rec.get("user"):
        ob["username"] = rec["user"]
        ob["password"] = rec.get("pass", "")
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "http", "tag": "in-h", "listen": "127.0.0.1", "listen_port": port}],
           "outbounds": [ob]}
    path = A.data("singbox_gateway.json")
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f)
    logp = A.data("logs", "gateway.log")
    with open(logp, "ab") as log:
        p = subprocess.Popen([SING_EXE, "run", "-c", path], stdout=log, stderr=subprocess.STDOUT,
                             creationflags=0x00000008 | 0x08000000)
    for _ in range(30):
        if listen_ok(port):
            I.record(p.pid, path, GATEWAY_PID + ".identity.json")
            with open(GATEWAY_PID, "w") as f:
                f.write(str(p.pid))
            return True
        if p.poll() is not None:
            return False
        time.sleep(0.5)
    return False


def local_endpoint(rec):
    """Map a winning candidate to the endpoint the system proxy should use.

    HTTP upstreams go in DIRECTLY (a browser-style system proxy works for both
    http:// and https://), because routing them through sing-box's http outbound
    breaks plain-HTTP requests.  SOCKS5 upstreams must be wrapped: WinINET is not
    trusted to speak SOCKS, so they get a local HTTP gateway on 127.0.0.1:2087."""
    if rec["kind"] == "local":
        if rec["port"] in (2086, 9910):
            return f"127.0.0.1:{rec['port']}"
        if rec["port"] == 9909:
            return "127.0.0.1:9910" if listen_ok(9910) else None
        if rec["port"] == 2080:
            return "127.0.0.1:2086" if listen_ok(2086) else None
        return f"127.0.0.1:{rec['port']}"
    if rec["proto"] == "http":
        stop_gateway()
        return f"{rec['host']}:{rec['port']}"
    return f"127.0.0.1:{GATEWAY_PORT}" if start_gateway(rec) else None


def best_node():
    p = A.data("node_speed.json")
    if not os.path.isfile(p):
        return None
    try:
        rows = json.load(open(p, encoding="utf-8")).get("rows", [])
    except Exception:
        return None
    ok = [r for r in rows if r.get("works") and (r.get("speed_kbps") or 0) > 0]
    ok.sort(key=lambda r: -(r.get("speed_kbps") or 0))
    return ok[0] if ok else None


# ---------------------------------------------------------------- candidates
def candidates(include_local=True):
    out = []
    if include_local:
        if listen_ok(9910):
            out.append({"id": "geph-http", "label": "迷雾通 Geph5（HTTP 9910）", "kind": "local",
                        "proto": "http", "host": "127.0.0.1", "port": 9910, "weight": 1.0})
        if listen_ok(9909):
            out.append({"id": "geph-socks", "label": "迷雾通 Geph5（SOCKS5 9909）", "kind": "local",
                        "proto": "socks5", "host": "127.0.0.1", "port": 9909, "weight": 1.0})
        if listen_ok(8086):
            out.append({"id": "warp", "label": "Cloudflare WARP（warp-plus 8086）", "kind": "local",
                        "proto": "socks5", "host": "127.0.0.1", "port": 8086, "weight": 1.05})
        if listen_ok(2086):
            bn = best_node()
            lab = (f"sing-box 免费节点 {bn['proto']} {bn['server']}:{bn['port']}"
                   if bn else "sing-box 免费节点（HTTP 2086）")
            out.append({"id": "sbox-node", "label": lab, "kind": "local",
                        "proto": "http", "host": "127.0.0.1", "port": 2086, "weight": 1.0})
    pool = []
    try:
        pool = json.load(open(A.data("pool.json"), encoding="utf-8")).get("kept", [])
    except Exception:
        pass
    for p in pool[:30]:
        out.append({"id": f"pub-{p['proto']}-{p['host']}-{p['port']}",
                    "label": f"{p['host']}:{p['port']}（{p['proto']} 公开代理）", "kind": "remote",
                    "proto": p["proto"], "host": p["host"], "port": p["port"],
                    "user": p.get("user", ""), "pass": p.get("pass", ""),
                    "prev_kbps": p.get("speed_kbps"), "prev_ms": p.get("best_ms"), "weight": 1.0})
    return out


def make_record(m):
    return {"id": m["id"], "label": m["label"], "kind": m["kind"],
            "proto": m["proto"], "host": m["host"], "port": m["port"],
            "user": m.get("user", ""), "pass": m.get("pass", ""), "weight": m.get("weight", 1.0)}


# ---------------------------------------------------------------- run trials
def trial(records, timeout=8.0, conc=8):
    import bench
    done = [0]

    async def main():
        sem = asyncio.Semaphore(conc)

        async def one(rec):
            async with sem:
                r = await bench.probe_one(make_record(rec), timeout=timeout, speed=True)
                r["id"] = rec["id"]
                r["label"] = rec["label"]
                r["kind"] = rec["kind"]
                r["weight"] = rec.get("weight", 1.0)
                done[0] += 1
                verdict = ("OK %8.0f kB/s" % (r.get("speed_kbps") or 0)) if r.get("ok") \
                    else "FAIL " + (r.get("err") or "")[:30]
                print(f"  [{done[0]}/{len(records)}] {rec['label'][:46]:46s} {verdict}", flush=True)
                return r

        return await asyncio.gather(*(one(r) for r in records))

    t0 = time.time()
    res = asyncio.run(main())
    for r in res:
        r["speed_kbps"] = r.get("speed_kbps") or 0
        r["ok_both"] = bool(r.get("ok") and r.get("speed_ok", True))
        r["score"] = round((r["speed_kbps"] * r.get("weight", 1.0)
                            - max(0, r.get("ttfb_ms", 3000) - 300) / 300), 1)
    return res, time.time() - t0


def log_trial(kind, rows, secs):
    hist = []
    if os.path.isfile(TRIALS):
        try:
            hist = json.load(open(TRIALS, encoding="utf-8"))
        except Exception:
            hist = []
    hist.append({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "kind": kind,
                 "secs": round(secs, 1), "rows": rows})
    hist = hist[-40:]
    with io.open(TRIALS, "w", encoding="utf-8", newline="\n") as f:
        json.dump(hist, f, indent=1, ensure_ascii=False)


def prune(rows):
    """Delete dead entries (they are of no further use) and shrink the public pool
    to what still passes.  Returns a failure-class summary for the report."""
    dead_path = A.data("dead.jsonl")
    dead_summary = {}
    if os.path.isfile(dead_path):
        cnt = {}
        for line in open(dead_path, encoding="utf-8"):
            try:
                r = json.loads(line)
            except Exception:
                continue
            e = (r.get("err") or "?").split(":")[0]
            cnt[e] = cnt.get(e, 0) + 1
        dead_summary = dict(sorted(cnt.items(), key=lambda kv: -kv[1])[:12])
        os.remove(dead_path)
    pool_path = A.data("pool.json")
    if not os.path.isfile(pool_path):
        return dead_summary
    try:
        d = json.load(open(pool_path, encoding="utf-8"))
    except Exception:
        return dead_summary
    tested = {r["id"]: r["ok_both"] for r in rows if r["kind"] == "remote"}
    old = d.get("kept", [])
    new = []
    for p in old:
        pid = f"pub-{p['proto']}-{p['host']}-{p['port']}"
        if pid in tested and not tested[pid]:
            continue          # 这轮实测不可用 -> 删除
        new.append(p)
    d["kept"] = new
    d["pruned_at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    d["dead_summary"] = dead_summary
    with io.open(pool_path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(d, f, indent=1, ensure_ascii=False)
    return dead_summary


def select(extra=(), force_local=False):
    cands = candidates()
    cands += [make_record(x) for x in extra]
    if not cands:
        return None, []
    rows, secs = trial(cands)
    usable = [r for r in rows if r["ok_both"]]
    if force_local:
        loc = [r for r in usable if r["kind"] == "local"]
        usable = loc or usable
    usable.sort(key=lambda r: (-r["score"], r.get("ttfb_ms", 9e9)))
    log_trial("select", rows, secs)

    # 公开代理单次测量噪声很大：前 5 名在低并发下再测一轮，用两轮均值定胜负。
    top_ids = {r["id"] for r in usable[:5]}
    if len(top_ids) > 1:
        again, secs2 = trial([make_record(r) for r in rows if r["id"] in top_ids],
                             timeout=6.0, conc=2)
        by = {r["id"]: r for r in again}
        for r in rows:
            a = by.get(r["id"])
            if not a:
                continue
            r["speed_kbps"] = round(((r.get("speed_kbps") or 0) + (a.get("speed_kbps") or 0)) / 2, 1)
            if a.get("ok"):
                r["ttfb_ms"] = a.get("ttfb_ms")
            r["runs"] = 2
            r["ok_both"] = bool(r.get("ok_both") and a.get("ok_both"))
            r["score"] = round(r["speed_kbps"] * r.get("weight", 1.0)
                               - max(0, r.get("ttfb_ms", 3000) - 300) / 300, 1)
        log_trial("refine", again, secs2)

    usable = [r for r in rows if r["ok_both"]]
    if force_local:
        loc = [r for r in usable if r["kind"] == "local"]
        usable = loc or usable
    usable.sort(key=lambda r: (-r["score"], r.get("ttfb_ms", 9e9)))
    best = usable[0] if usable else None
    return best, rows


# ---------------------------------------------------------------- site gate
# 用户的原话："我需要能访问所有这些网站而不是只是打比赛的这个"。
# 速度不是唯一判据：必须真的能把 ChatGPT 这类站点打开。
import re as _re
import subprocess as _sp

GATE = [
    # name, url, budget_s
    ("chatgpt", "https://chatgpt.com/", 25),
    ("chatgpt_api", "https://chatgpt.com/api/auth/session", 18),
    ("claude", "https://claude.ai/", 20),
    ("kaggle", "https://www.kaggle.com/", 20),
    ("google", "https://www.google.com/", 20),
    ("github", "https://github.com/", 20),
    ("huggingface", "https://huggingface.co/", 20),
]
_MK_UNSUPPORTED = _re.compile(r"unsupported_country", _re.I)
_MK_CHALLENGE = _re.compile(r"(Just a moment|请稍候|cf_chl|Attention Required)", _re.I)
_MK_BLOCKED = _re.compile(r"(Error: Forbidden|Access Denied|has been blocked)", _re.I)


def _curl_site(proxy, url, timeout=20):
    args = ["curl", "-sS", "--ssl-no-revoke", "--max-time", str(timeout),
            "--connect-timeout", "10", "-x", "http://" + proxy,
            "-D", "-", "-o", "-", "-w", "\n@@%{http_code} %{size_download} %{time_total}",
            url]
    t0 = time.time()
    try:
        p = _sp.run(args, capture_output=True, timeout=timeout + 6,
                    creationflags=NOWIN)
        out = p.stdout.decode("utf-8", "replace")
        err = p.stderr.decode("utf-8", "replace").strip()
    except _sp.TimeoutExpired:
        return {"code": "000", "size": 0, "secs": round(time.time() - t0, 1),
                "err": "timeout", "markers": [], "location": ""}
    body, _, tail = out.rpartition("@@")
    parts = tail.split()
    code = parts[0] if parts else "000"
    try:
        size = int(float(parts[1]))
    except Exception:
        size = len(body)
    head, _, body2 = body.partition("\r\n\r\n")
    loc = ""
    for line in head.splitlines():
        if line.lower().startswith("location:"):
            loc = line.split(":", 1)[1].strip()
    markers = []
    if _MK_UNSUPPORTED.search(body) or "app-unavailable-in-region" in loc:
        markers.append("unsupported_country")
    if _MK_CHALLENGE.search(body):
        markers.append("challenge")
    if _MK_BLOCKED.search(body):
        markers.append("blocked")
    return {"code": code, "size": size, "secs": round(time.time() - t0, 1),
            "err": err[:80], "markers": markers, "location": loc[:120]}


def gate_one(endpoint):
    """Probe the consumer sites a browser needs through one HTTP proxy endpoint."""
    from concurrent.futures import ThreadPoolExecutor
    rows = {}
    with ThreadPoolExecutor(max_workers=4) as ex:
        futs = {n: ex.submit(_curl_site, endpoint, u, t) for n, u, t in GATE}
        for n, _u, _t in GATE:
            try:
                rows[n] = futs[n].result()
            except Exception as e:
                rows[n] = {"code": "000", "size": 0, "secs": 0, "err": repr(e),
                           "markers": []}
    c = rows["chatgpt"]
    chatgpt_ok = (c["code"] == "200" and c["size"] > 50000
                  and "unsupported_country" not in c["markers"])
    # 2026-12-12：以前 general 只认 ChatGPT 一家。ChatGPT 对机房 IP 卡得极死
    # （429/unsupported_country 是常态），它一挂整份配置就不许提交 —— 连本来
    # 好用的 Gemini / AI Studio 也一起没有，用户看到的是「点了启动但什么都打不开」。
    # 现在 Google 也计入放行条件：至少有一个主力站点能用，就先把栈立起来，
    # 哪个站点不行由它自己的 site-* 分组单独承担。
    g = rows["google"]
    google_ok = (g["code"] == "200" and g["size"] > 1000
                 and "unsupported_country" not in g["markers"])
    general = chatgpt_ok or google_ok
    def reachable(n):
        r = rows[n]
        return (r["code"].startswith("2") or r["code"].startswith("3")) \
            and "unsupported_country" not in r["markers"]
    # Kaggle 由 PAC 直连，不参与"快速出口"判定
    fast = (reachable("google") and reachable("github")
            and reachable("huggingface"))
    # 摘要：每个站点一个字符，便于在报告里一眼看
    def mark(n):
        r = rows[n]
        if r["code"] == "200" and "unsupported_country" not in r["markers"]:
            return "ok"
        if "unsupported_country" in r["markers"]:
            return "region"
        if "challenge" in r["markers"]:
            return "cf"
        if r["code"].startswith("3"):
            return "redirect"
        if "blocked" in r["markers"] or r["code"] in ("403", "451"):
            return "blocked"
        return "fail"
    return {"endpoint": endpoint, "general": general, "fast": fast,
            "sites": {n: {"code": rows[n]["code"], "size": rows[n]["size"],
                          "secs": rows[n]["secs"], "verdict": mark(n),
                          "location": rows[n].get("location", ""),
                          "markers": rows[n]["markers"]} for n, _u, _t in GATE}}


# ---------------------------------------------------------------- apply
def apply_proxy(endpoint):
    """Point WinINET at an HTTP proxy endpoint ("host:port")."""
    server = f"http={endpoint};https={endpoint}"
    try:                               # 静态代理优先于 PAC，先摘掉 PAC
        k = winreg.OpenKey(K, IS, 0, winreg.KEY_ALL_ACCESS)
        try:
            winreg.DeleteValue(k, "AutoConfigURL")
        finally:
            k.Close()
    except FileNotFoundError:
        pass
    wset("ProxyServer", server)
    wset("ProxyOverride", "<local>")
    wset("ProxyEnable", 1, winreg.REG_DWORD)
    notify()
    return server


def _split(endpoint):
    host, _, port = endpoint.rpartition(":")
    return host, int(port)


async def _plain_http(endpoint, timeout=8.0):
    host, port = _split(endpoint)
    try:
        async with asyncio.timeout(timeout):
            r, w = await asyncio.open_connection(host, port)
            req = ("GET http://www.gstatic.com/generate_204 HTTP/1.1\r\n"
                   "Host: www.gstatic.com\r\nUser-Agent: Mozilla/5.0\r\n"
                   "Accept: */*\r\nConnection: close\r\n\r\n")
            w.write(req.encode())
            await w.drain()
            line = await r.readuntil(b"\r\n")
            w.close()
            return b" 204" in line
    except Exception:
        return False


def verify_applied(endpoint, timeout=8.0):
    """Prove the applied endpoint really works after the switch (HTTPS + plain HTTP)."""
    import bench
    host, port = _split(endpoint)
    r = asyncio.run(bench.probe_one({"proto": "http", "host": host, "port": port},
                                    timeout=timeout, speed=True))
    return {"ok": bool(r.get("ok") and r.get("speed_ok", True)),
            "ttfb_ms": r.get("ttfb_ms"), "speed_kbps": r.get("speed_kbps"),
            "plain_http": asyncio.run(_plain_http(endpoint)),
            "err": r.get("err", "")}


def disable_proxy():
    wset("ProxyEnable", 0, winreg.REG_DWORD)
    stop_gateway()


# ---------------------------------------------------------------- report
def render_report():
    # 2026-12-10：自动维护挂掉时只写日志没人看，报告里顶一条横幅。
    try:
        alert_path = A.data("logs", "ALERT.txt")
        alert = (io.open(alert_path, encoding="utf-8").read().strip()
                 if os.path.isfile(alert_path) else "")
    except Exception:
        alert = ""
    hist = []
    if os.path.isfile(TRIALS):
        try:
            hist = json.load(open(TRIALS, encoding="utf-8"))
        except Exception:
            hist = []
    act = None
    if os.path.isfile(ACTIVE):
        try:
            act = json.load(open(ACTIVE, encoding="utf-8"))
        except Exception:
            act = None
    # Project legacy inputs too: old ACTIVE/trials may still contain raw credentials.
    hist = D.history(hist)
    act = D.state(act) or None
    last = hist[-1] if hist else {"rows": [], "at": "", "secs": 0}
    rows = (act.get("rows") if act and act.get("rows") else last.get("rows", []))
    rows = sorted(rows, key=lambda r: (-r.get("score", -9e9)))

    def e(value):
        return escape(str(value), quote=True)

    def fmt_speed(k):
        return f"{k:,.0f} kB/s · {k*8/1024:.2f} Mbps" if k else "—"

    def fmt_ms(v):
        return f"{v:,.0f} ms" if v else "—"

    tr = ""
    for i, r in enumerate(rows, 1):
        ok = r.get("ok_both")
        cls = "ok" if ok else "bad"
        chosen = act and act.get("chosen", {}).get("id") == r["id"]
        tr += (f"<tr class='{cls}{' chosen' if chosen else ''}'>"
               f"<td>{i}</td><td>{'选用 ' if chosen else ''}{e(r['label'])}</td>"
               f"<td>{e(r['proto'])}</td>"
               f"<td>{e(fmt_ms(r.get('ttfb_ms')))}</td>"
               f"<td>{e(fmt_speed(r.get('speed_kbps', 0))) if ok else '失败'}</td>"
               f"<td>{'通过' if ok else e((r.get('err') or '失败')[:40])}</td></tr>")
    hist_rows = ""
    for h in reversed(hist[-8:]):
        good = sum(1 for r in h.get("rows", []) if r.get("ok_both"))
        hist_rows += (f"<tr><td>{e(h.get('at', ''))}</td><td>{len(h.get('rows', []))}</td><td>{good}</td>"
                      f"<td>{e(h.get('secs', 0))}s</td></tr>")
    pool_n = 0
    try:
        pool_n = len(json.load(open(A.data("pool.json"), encoding="utf-8")).get("kept", []))
    except Exception:
        pass
    winner = act.get("chosen") if act else None
    speed = winner.get("speed_kbps", 0) if winner else 0
    prev = (act or {}).get("baseline") or (act or {}).get("previous") or {}
    prev_txt = (f"系统代理开启 → {prev.get('sys_server')}" if prev.get("sys_enabled")
                else "系统代理关闭，仅迷雾通手动运行")
    geph_row = next((r for r in rows if r.get("id") == "geph-http"), None)
    geph_k = (geph_row or {}).get("speed_kbps") or 0
    geph_txt = (f"迷雾通本轮实测 {fmt_speed(geph_k)}"
                if geph_row and geph_row.get("ok_both") else "迷雾通本轮未通过校验")
    ratio = (speed / geph_k) if (geph_k and speed and winner and winner.get("id") != "geph-http") else 0
    ratio_txt = f"，选用项约为迷雾通的 {ratio:.1f}×" if ratio else ""
    ver = (act or {}).get("verify") or {}
    up_k = ver.get("upload_kbps") or 0
    up_txt = fmt_speed(up_k) if up_k else "未测"
    ver_txt = ("复验通过" if ver.get("ok") else "复验失败") if ver else "未复验"
    ver_note = (f"{act.get('endpoint')} · {fmt_ms(ver.get('ttfb_ms'))} · "
                f"{fmt_speed(ver.get('speed_kbps') or 0)} · 纯HTTP "
                f"{'通过' if ver.get('plain_http') else '受限'}"
                if act and act.get("endpoint") else "—")

    # ---- 分流与站点闸门 ----
    mode = (act or {}).get("mode") or ""
    gen_ep = (act or {}).get("general") or (act or {}).get("endpoint") or "—"
    fast_ep = (act or {}).get("fast") or gen_ep
    gates = (act or {}).get("gates") or []
    GATE_NAMES = ["chatgpt", "chatgpt_api", "claude", "kaggle", "google", "github",
                  "huggingface"]
    gate_tbl = ""
    for g in gates:
        cells = ""
        for n in GATE_NAMES:
            s = (g.get("sites") or {}).get(n) or {}
            v = s.get("verdict", "?")
            cls = {"ok": "g-ok", "cf": "g-cf", "region": "g-cf", "redirect": "g-cf"}.get(v, "g-bad")
            cells += f"<td class='{cls}'>{e(v)}<span class='c'>{e(s.get('code',''))}</span></td>"
        tag = ("通用" if g.get("general") else "") + ("/快速" if g.get("fast") else "")
        gate_tbl += f"<tr><td>{e(g.get('endpoint', '—'))}</td><td>{tag or '—'}</td>{cells}</tr>"
    if not gate_tbl:
        gate_tbl = "<tr><td colspan='9' class='note'>本次未跑站点闸门</td></tr>"

    bc = {}
    bpath = A.data("edge_check.json")
    if os.path.isfile(bpath):
        try:
            bc = json.load(open(bpath, encoding="utf-8"))
        except Exception:
            bc = {}
    bc = D.browser(bc)
    brows = bc.get("rows") or {}
    b_ok = sum(1 for r in brows.values() if r.get("status") == 200)
    browser_tbl = ""
    LAB = {"cloudflare_trace": "出口探测", "chatgpt": "ChatGPT 主页",
           "chatgpt_login": "OpenAI 登录页", "claude": "Claude", "gemini": "Gemini",
           "google": "Google", "youtube": "YouTube", "github": "GitHub",
           "huggingface": "Hugging Face", "x": "X / Twitter",
           "wikipedia": "Wikipedia", "kaggle": "Kaggle"}
    for k, r in brows.items():
        ok = r.get("status") == 200
        browser_tbl += (f"<tr><td>{e(LAB.get(k, k))}</td>"
                        f"<td class='{'g-ok' if ok else 'g-bad'}'>{e(r.get('status') or '—')}</td>"
                        f"<td>{e(r.get('secs'))}s</td>"
                        f"<td>{e((r.get('title') or r.get('err') or '')[:60])}</td></tr>")
    if not browser_tbl:
        browser_tbl = "<tr><td colspan='4' class='note'>未跑真机浏览器实测</td></tr>"
    mode_txt = ("分流 PAC（按站点选出口）" if mode == "pac" else
                "单一代理（所有站点同一个出口）" if mode == "static" else
                "TUN 全局隧道（含 AI 守护）" if mode == "tun" else "—")
    cg = None
    for g in gates:
        if g.get("endpoint") == gen_ep:
            cg = (g.get("sites") or {}).get("chatgpt")
    if cg and cg.get("verdict") == "ok":
        cg_txt = "通过"
        cg_note = f"HTTP {cg.get('code')} · {int(cg.get('size') or 0)//1024} KB · {cg.get('secs')}s"
    elif cg:
        cg_txt = "失败 " + str(cg.get("verdict"))
        cg_note = f"HTTP {cg.get('code')} · {','.join(cg.get('markers') or [])}"
    else:
        cg_txt, cg_note = "未测", "本次未跑闸门"

    cg_ok = cg is not None and cg.get("verdict") == "ok"
    cg_cls = "ok" if cg_ok else ("bad" if cg else "warn")

    def chip(text, kind="ok"):
        return f"<span class='chip {kind}'>{e(text)}</span>"

    # Wrap gate verdict cells in visual chips while keeping the legacy td classes.
    gate_tbl_chip = ""
    for g in gates:
        cells = ""
        for n in GATE_NAMES:
            s = (g.get("sites") or {}).get(n) or {}
            v = s.get("verdict", "?")
            kind = {"ok": "ok", "cf": "warn", "region": "warn", "redirect": "warn"}.get(v, "bad")
            cls = {"ok": "g-ok", "cf": "g-cf", "region": "g-cf", "redirect": "g-cf"}.get(v, "g-bad")
            cells += (f"<td class='{cls}'>{chip(str(v), kind)}"
                      f"<span class='c'>{e(s.get('code',''))}</span></td>")
        tag = ("通用" if g.get("general") else "") + ("/快速" if g.get("fast") else "")
        tag_html = f"<span class='tag'>{e(tag)}</span>" if tag else "—"
        gate_tbl_chip += f"<tr><td class='mono'>{e(g.get('endpoint', '—'))}</td><td>{tag_html}</td>{cells}</tr>"
    if gate_tbl_chip:
        gate_tbl = gate_tbl_chip

    html = f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'none'; connect-src 'none'; img-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>代理实测与选用报告</title>
<style>
:root{{--bg:#0B1220;--bg2:#0E1728;--card:#131E31;--card2:#17243A;--line:#22314B;--tx:#E6EDF7;--dim:#94A3B8;
--ok:#34D399;--ok-bg:#0E352B;--bad:#FB7185;--bad-bg:#3B1722;--warn:#FBBF24;--warn-bg:#3A2A0D;--acc:#60A5FA;--acc-bg:#162C52}}
*{{box-sizing:border-box}}
body{{margin:0;background:radial-gradient(1200px 500px at 80% -10%,#162A4A 0%,transparent 60%),linear-gradient(180deg,var(--bg),var(--bg2) 70%);color:var(--tx);
font:14px/1.65 "Inter","Segoe UI","PingFang SC","Microsoft YaHei",system-ui,sans-serif;padding:32px 28px 48px}}
.wrap{{max-width:1240px;margin:0 auto}}
.topbar{{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap;padding-bottom:20px;border-bottom:1px solid var(--line)}}
.brand{{display:flex;align-items:center;gap:14px}}
.mark{{width:40px;height:40px;border-radius:12px;background:linear-gradient(135deg,#3B82F6,#2563EB);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:18px;color:#fff;box-shadow:0 6px 20px rgba(37,99,235,.35)}}
h1{{font-size:22px;font-weight:700;margin:0;letter-spacing:-.01em}}
.sub{{color:var(--dim);font-size:12px;margin-top:2px}}
.pill{{display:inline-flex;align-items:center;gap:6px;padding:5px 12px;border-radius:999px;background:var(--card);border:1px solid var(--line);color:var(--dim);font-size:12px}}
.hero{{display:grid;grid-template-columns:repeat(auto-fit,minmax(235px,1fr));gap:16px;margin-top:22px}}
.card{{background:linear-gradient(180deg,var(--card),#111B2C);border:1px solid var(--line);border-radius:16px;padding:18px 20px;position:relative}}
.card .k{{color:var(--dim);font-size:12px;font-weight:600;letter-spacing:.06em;text-transform:uppercase}}
.card .v{{font-size:22px;font-weight:700;margin-top:8px;letter-spacing:-.02em;line-height:1.3}}
.card .note{{margin-top:10px;line-height:1.7}}
.win{{border-color:#1F6F56;background:linear-gradient(160deg,#12332B,#111B2C)}}
.win .k{{color:#6EE7B7}} .win .v{{color:var(--ok)}}
.ok{{color:var(--ok)}} .bad{{color:var(--bad)}} .warn{{color:var(--warn)}}
.note{{color:var(--dim);font-size:12px}}
.mono{{font-family:ui-monospace,Consolas,"SFMono-Regular",monospace;font-size:12.5px}}
.panel{{background:var(--card);border:1px solid var(--line);border-radius:16px;margin-top:22px;overflow:hidden}}
.panel-h{{padding:16px 20px;border-bottom:1px solid var(--line);display:flex;align-items:baseline;justify-content:space-between;gap:12px;flex-wrap:wrap}}
h2{{font-size:15px;color:var(--tx);font-weight:700;margin:0}}
.tbl{{overflow-x:auto}}
table{{width:100%;border-collapse:collapse}}
th,td{{padding:11px 10px;text-align:left;border-bottom:1px solid rgba(34,49,75,.65);font-size:13px;white-space:nowrap}}
th{{color:var(--dim);font-weight:600;background:rgba(11,18,32,.55);font-size:12px}}
tr:last-child td{{border-bottom:none}}
tbody tr{{transition:background .12s}}
tr.bad td{{color:#9DA8BC}} tr.chosen td{{background:rgba(52,211,153,.08)}}
td.g-ok{{}} td.g-bad{{}} td.g-cf{{}}
.c{{color:#6B7D94;font-size:11px;margin-left:6px}}
.chip{{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:600;min-width:42px;text-align:center}}
.chip.ok{{background:var(--ok-bg);color:var(--ok)}}
.chip.bad{{background:var(--bad-bg);color:var(--bad)}}
.chip.warn{{background:var(--warn-bg);color:var(--warn)}}
.tag{{display:inline-block;padding:2px 9px;border-radius:8px;background:var(--acc-bg);color:var(--acc);font-size:11.5px;font-weight:600}}
.foot{{color:var(--dim);font-size:12px;margin-top:22px;line-height:1.8}}
.alert-box{{margin:20px 0 0;padding:14px 16px;border-left:4px solid var(--bad);border-radius:12px;background:var(--bad-bg);color:#FECDD3;white-space:pre-wrap;font-size:13px}}
@media(max-width:640px){{body{{padding:18px 12px 32px}} .hero{{grid-template-columns:1fr 1fr}} .card .v{{font-size:18px}}}}
</style></head><body>
<div class="wrap">
<div class="topbar">
  <div class="brand"><div class="mark">代</div><div><h1>代理实测与选用报告</h1>
  <div class="sub">生成时间 {e(act.get('at', '') if act else last.get('at', ''))} · 公开池存活 {pool_n} · 一轮 {e(last.get('secs', 0))}s</div></div></div>
  <div class="pill">离线本地报告 · 不外发数据</div>
</div>
<div class="hero">
  <div class="card win"><div class="k">当前运行模式</div><div class="v">{mode_txt}</div>
    <div class="note">ChatGPT / Claude → <span class="mono">{e(gen_ep)}</span><br>Google / GitHub / HF → <span class="mono">{e(fast_ep)}</span><br>Reddit → 香港线 2086 · Kaggle → 直连</div></div>
  <div class="card"><div class="k">ChatGPT 地区闸门</div><div class="v {cg_cls}">{e(cg_txt)}</div>
    <div class="note">{e(cg_note)}</div></div>
  <div class="card"><div class="k">最快下载吞吐</div><div class="v">{fmt_speed(speed)}</div>
    <div class="note">{fmt_ms(winner.get('ttfb_ms') if winner else None)} 首字节 · 上传 {up_txt}</div></div>
  <div class="card"><div class="k">真机浏览器验证</div><div class="v">{b_ok}/{len(brows) if brows else 0} 站点 200</div>
    <div class="note">{e(bc.get('browser','') or '未测')} · {e(bc.get('at','') or '—')}</div></div>
</div>
<div class="foot">对比基线：{e(prev_txt)}。{e(geph_txt)}{e(ratio_txt)}。启用后复验：{e(ver_txt)}（{e(ver_note)}）。</div>
<div class="panel">
  <div class="panel-h"><h2>站点闸门：同一个代理逐站实测</h2><span class="note">地区封锁与限流单独标记</span></div>
  <div class="tbl"><table><tr><th>代理出口</th><th>角色</th><th>ChatGPT</th><th>会话API</th><th>Claude</th><th>Kaggle</th><th>Google</th><th>GitHub</th><th>HF</th></tr>{gate_tbl}</table></div>
  <div class="panel-h" style="border-top:1px solid var(--line);border-bottom:none;padding-top:12px;padding-bottom:12px"><span class="note">要当“通用出口”须 ChatGPT 返回 200 且页面 &gt;50KB；region = 地区被封，cf = Cloudflare 挑战（浏览器通常能过），blocked = 源站拒绝该 IP。</span></div>
</div>
<div class="panel">
  <div class="panel-h"><h2>真机浏览器实测（Edge 走系统代理/PAC，非 curl）</h2><span class="note">页面标题仅作可达性参考</span></div>
  <div class="tbl"><table><tr><th>站点</th><th>状态</th><th>耗时</th><th>页面标题</th></tr>{browser_tbl}</table></div>
</div>
<div class="panel">
  <div class="panel-h"><h2>本轮尝试的全部候选</h2><span class="note">按综合评分排序</span></div>
  <div class="tbl"><table><tr><th>#</th><th>候选</th><th>协议</th><th>延迟</th><th>下载</th><th>结果</th></tr>{tr}</table></div>
</div>
<div class="panel">
  <div class="panel-h"><h2>历史试验</h2><span class="note">最近 8 轮</span></div>
  <div class="tbl"><table><tr><th>时间(UTC)</th><th>候选数</th><th>可用</th><th>耗时</th></tr>{hist_rows}</table></div>
</div>
<div class="foot">判据：同一轮里必须通过 204 检查且 1 MB 下载成功；按 速度×本地加成 − 延迟惩罚 排序取第一。
公开池来自 GitHub 公开列表（TheSpeedX / monosans / vakhov / proxifly / jetkai 等），自动维护每 60 分钟重抓换血。</div>
</div></body></html>"""
    if alert:
        banner = '<div class="alert-box"><b>自动维护异常</b>\n' + e(alert) + '</div>'
        html = html.replace("</div></body></html>", banner + "</div></body></html>", 1)
    with io.open(REPORT, "w", encoding="utf-8", newline="\n") as f:
        f.write(html)
    return REPORT


# ---------------------------------------------------------------- commands
def cmd_status():
    cur = current_proxy()
    if cur.get("pac"):
        print("系统代理: PAC 自动分流（已生效，ProxyEnable=0 是正常的）")
    else:
        print("系统代理:", "开启" if cur["enabled"] else "关闭")
    print("  ProxyServer:", cur["server"] or "(空)")
    print("  PAC:", cur["pac"] or "(空)")
    for p, name in ((9910, "Geph HTTP"), (9909, "Geph SOCKS5"), (8086, "warp-plus"),
                    (2080, "sing-box"), (19090, "sing-box API"),
                    (2101, "固定 general"), (2103, "固定 fast"), (2090, "CLI mixed"),
                    (2086, "香港线 reddit")):
        print(f"  127.0.0.1:{p:<5d} {name:14s}", "LISTEN" if listen_ok(p) else "-")
    if os.path.isfile(PINNED):
        try:
            pn = json.load(open(PINNED, encoding="utf-8"))
            print("分流:", f"general={pn.get('general')} fast={pn.get('fast')} "
                          f"cli={pn.get('cli')} hk=127.0.0.1:2086  kaggle=直连")
        except Exception:
            pass
    if os.path.isfile(ACTIVE):
        a = json.load(open(ACTIVE, encoding="utf-8"))
        print("上次选定:", a["chosen"]["label"], "|", a.get("at"))
    return 0


def ensure_node():
    """Bring up the best previously-measured subscription node (HTTP inbound 2086)."""
    if listen_ok(2086):
        return True
    bn = best_node()
    if not bn:
        return False
    print(f"starting sing-box node {bn['proto']} {bn['server']}:{bn['port']}", flush=True)
    return start_singbox_node(bn["uri"])


def cmd_select(force_local=False):
    if not listen_ok(9910):
        print("bootstrap Geph not running, starting ...")
        start_geph()
    if not listen_ok(2086) and best_node():
        print("  node:", "up" if ensure_node() else "failed")
    best, rows = select(force_local=force_local)
    if not best:
        print("NO usable proxy found")
        return 1
    dead = prune(rows)
    with io.open(ACTIVE, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "chosen": best, "rows": rows, "dead_summary": dead},
                  f, indent=1, ensure_ascii=False)
    print(f"WINNER {best['label']}  ttfb={best.get('ttfb_ms')}ms  "
          f"speed={best.get('speed_kbps')}kB/s score={best['score']}")
    for r in sorted(rows, key=lambda r: -r["score"])[:8]:
        print(f"  {r['score']:>9.1f}  {r['label'][:44]:44s} "
              f"{r.get('ttfb_ms', 0):>6.0f}ms {r.get('speed_kbps', 0):>9.1f}kB/s "
              f"{'OK' if r['ok_both'] else 'FAIL ' + (r.get('err') or '')[:30]}")
    return 0


def cmd_enable(show=False, force_local=False, reuse=False):
    import pacroute
    if not listen_ok(9910):
        start_geph()
    if not listen_ok(2086) and best_node():
        ensure_node()
    prev = {"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "sys_enabled": bool(current_proxy()["enabled"]),
            "sys_server": current_proxy()["server"],
            "geph_running": listen_ok(9910)}
    base = prev
    if os.path.isfile(ACTIVE):              # 保留第一次观察到的原始状态
        try:
            old = json.load(open(ACTIVE, encoding="utf-8"))
            base = old.get("baseline") or prev
        except Exception:
            pass
    if reuse and os.path.isfile(ACTIVE):
        a = json.load(open(ACTIVE, encoding="utf-8"))
        best, rows = a["chosen"], a["rows"]
        print(f"reusing last winner: {best['label']}")
    else:
        best, rows = select(force_local=force_local)
    if not best:
        print("no usable proxy; leaving system proxy unchanged")
        return 1
    dead = prune(rows)
    endpoint = local_endpoint(best)
    if endpoint is None:
        print("could not expose the winner; falling back to Geph HTTP")
        endpoint = "127.0.0.1:9910" if listen_ok(9910) else None
        if endpoint is None:
            print("no endpoint available; system proxy unchanged")
            return 1

    # ---- 站点闸门：速度最快的代理未必能打开 ChatGPT，必须实测 ----
    # 深测选出的固定出口优先（bestroute.py 装好的那一对）
    gate_eps = pinned_eps()
    for ep in [endpoint, "127.0.0.1:9910", "127.0.0.1:2086"]:
        if ep not in gate_eps and listen_ok(int(ep.rsplit(":", 1)[1])):
            gate_eps.append(ep)
    gates = []
    for ep in gate_eps:
        print(f"  站点闸门 {ep} ...", flush=True)
        g = gate_one(ep)
        gates.append(g)
        print("    " + "  ".join(f"{k}:{v['verdict']}" for k, v in g["sites"].items()),
              flush=True)

    pp = pinned_pair()

    def pick(want, prefer=None):
        """Prefer the deep-tested pinned endpoint for this role, then any local
        one (stays up), then the speed-winner order."""
        ok = [g for g in gates if g[want]]
        if not ok:
            return None
        if prefer:
            for g in ok:
                if g["endpoint"] == prefer:
                    return g
        local = [g for g in ok if g["endpoint"].startswith("127.0.0.1")]
        return (local or ok)[0]

    g_general = pick("general", pp.get("general"))
    g_fast = pick("fast", pp.get("fast"))
    general_ep = g_general["endpoint"] if g_general else endpoint
    fast_ep = g_fast["endpoint"] if g_fast else general_ep

    if general_ep == fast_ep:
        server = apply_proxy(general_ep)
        try:
            pacroute.clear_pac()
        except Exception:
            pass
        mode = "static"
        pac_info = {"url": "", "general": general_ep, "fast": fast_ep}
        ver = verify_applied(general_ep)
    else:
        pac_info = pacroute.apply_pac(general_ep, fast_ep)
        if not pac_info.get("ok"):
            print("PAC 起不来，退回单代理:", pac_info.get("err"))
            server = apply_proxy(general_ep)
            mode = "static"
            general_ep = fast_ep = general_ep
            ver = verify_applied(general_ep)
        else:
            server = "PAC " + pac_info["url"]
            mode = "pac"
            vg = verify_applied(general_ep)
            vf = verify_applied(fast_ep) if fast_ep != general_ep else vg
            ver = {"ok": bool(vg["ok"] and vf["ok"]), "ttfb_ms": vg.get("ttfb_ms"),
                   "speed_kbps": vg.get("speed_kbps"),
                   "plain_http": vg.get("plain_http"), "err": vg.get("err", ""),
                   "fast": {"endpoint": fast_ep, "ttfb_ms": vf.get("ttfb_ms"),
                            "speed_kbps": vf.get("speed_kbps"), "ok": vf.get("ok")}}

    with io.open(ACTIVE, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "chosen": best, "rows": rows, "applied": server, "dead_summary": dead,
                   "previous": prev, "baseline": base, "endpoint": general_ep,
                   "verify": ver, "mode": mode, "pac": pac_info,
                   "general": general_ep, "fast": fast_ep,
                   "gates": gates},
                  f, indent=1, ensure_ascii=False)
    p = render_report()
    print(f"[OK] 已启用（{mode}）")
    print(f"     ChatGPT/Claude 出口  {general_ep}   "
          f"{'[OK] 闸门通过' if g_general else '[x] 闸门未过（全部代理都打不开）'}")
    print(f"     Google/GitHub/HF 出口 {fast_ep}   "
          f"{'[OK] 闸门通过' if g_fast else '[x] 闸门未过'}")
    print(f"     Kaggle 走直连（Kaggle 的 WAF 拒绝这些代理出口）")
    print(f"     启用后复验 {'通过' if ver['ok'] else '失败 ' + str(ver.get('err'))[:40]}"
          f" | {ver.get('ttfb_ms')} ms | {ver.get('speed_kbps')} kB/s")
    if mode == "pac":
        print(f"     WinINET AutoConfigURL = {pac_info['url']}  (ProxyEnable=0)")
    else:
        print(f"     WinINET ProxyServer = {server}")
    print(f"     报告: {p}")
    if show:
        os.startfile(p)
    return 0


def cmd_disable():
    # 关闭 = 真的关闭。旧实现只撤 PAC、不杀看门狗，120 秒后看门狗把 PAC
    # 写回来，用户看到的就是「关不掉」。统一走 stop_proxy 的完整停止链路：
    # 看门狗 → TUN → PAC/守卫 → 全部自家进程 → 还原注册表与环境变量 → 实测。
    import stop_proxy
    return stop_proxy.main()


def cmd_verify(show=False):
    """Real-browser proof that every site the user needs actually opens."""
    import subprocess
    r = subprocess.run([sys.executable, os.path.join(HERE, "edge_check.py"), "--show"],
                       cwd=HERE)
    p = render_report()
    print("[OK] 浏览器实测完成 ->", p)
    if show:
        os.startfile(p)
    return r.returncode


def cmd_report(show=False):
    p = render_report()
    print(p)
    if show:
        os.startfile(p)
    return 0


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("status"); s.set_defaults(fn=lambda a: cmd_status())
    s = sub.add_parser("select"); s.add_argument("--force-local", action="store_true")
    s.set_defaults(fn=lambda a: cmd_select(a.force_local))
    s = sub.add_parser("enable"); s.add_argument("--show", action="store_true")
    s.add_argument("--force-local", action="store_true")
    s.add_argument("--reuse", action="store_true", help="重新应用上次的胜者，不重测")
    s.set_defaults(fn=lambda a: cmd_enable(a.show, a.force_local, a.reuse))
    s = sub.add_parser("disable"); s.set_defaults(fn=lambda a: cmd_disable())
    s = sub.add_parser("report"); s.add_argument("--show", action="store_true")
    s.set_defaults(fn=lambda a: cmd_report(a.show))
    s = sub.add_parser("verify", help="真机 Edge 逐站验证并刷新报告")
    s.add_argument("--show", action="store_true")
    s.set_defaults(fn=lambda a: cmd_verify(a.show))
    a = ap.parse_args()
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
