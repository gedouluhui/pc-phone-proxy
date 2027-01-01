# -*- coding: utf-8 -*-
"""Keeper for the portable exit chain.  Started hidden by 启动代理.bat.

What it does (all state goes to watchdog_status.json + logs/watchdog.log):

  every  20s  look for the STOP sentinel (关闭代理.bat) and exit cleanly
  every  60s  are 2101 / 2103 / 2090 still listening?  two misses -> rebuild
  every 300s  light gate: ChatGPT through 2101, gstatic 204 through 2103/2090;
              two consecutive misses -> rebuild from the deep-test pool
  every 300s  HK node (Reddit) down -> restart it on the same ports
  every 120s  PAC still installed and served?  env vars still exported?
              (a browser or a cleanup tool can remove them) -> re-apply
  every  90s  read the clash API: which member urltest is using now, log every
              automatic switch with its live delay
  last resort three failed rebuilds in a row -> rescan.py (10-40 min), at most
              once per 12 h.  rescan.py ends by rebuilding the exits itself.

Everything is PID-targeted and image-checked; this never kills by name.
"""
import atexit
import datetime
import io
import tempfile
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import app_paths as A  # noqa: E402

# pythonw 没有控制台：解释器级硬崩溃（访问违例、栈溢出、COM/WMI 抛 SEH）
# 不会进 logs/watchdog.log，进程就这么无声消失，而「看门狗死了」比「出口挂了」
# 更难发现——没人守着守夜人。faulthandler 把这类栈写进单独的文件。
try:
    import faulthandler
    os.makedirs(A.data("logs"), exist_ok=True)
    _CRASH = open(A.data("logs", "watchdog_crash.log"), "a")
    faulthandler.enable(file=_CRASH)
    atexit.register(_CRASH.close)
except Exception:
    _CRASH = None

import control_api        # noqa: E402
import pacroute           # noqa: E402
import proxyctl as P      # noqa: E402
import sysstate           # noqa: E402

GEN, FAST, CLI, HK, STEAM = 2101, 2103, 2090, 2086, 2096
DEEP = A.data("node_deep.json")
PINNED_CFG = A.data("singbox_pinned.json")
# 2026-11-12: 定期重扫——每 N 小时重新抓源+深测+重建出口；0=关闭。
# 全量重扫会跑 re-harvest + deep test + rebuild（10~40 分钟，CPU 能吃满一个核），
# 默认改成 12 小时；需要临时调整设环境变量 PROXY_REFRESH_HOURS。
REFRESH_HOURS = float(os.environ.get("PROXY_REFRESH_HOURS") or 12)
STOP = A.data("STOP_WATCHDOG")
# 用户点了「关闭代理」= 这个文件被删。看门狗一旦看不到它就必须立刻收手，
# 绝不能再把 PAC / 环境变量写回去（旧版关闭后 2 分钟内被写回就是这个原因）。
ENABLED = A.data("ENABLED")
PID = A.data("watchdog.pid")
STATUS = A.data("watchdog_status.json")
LOG = A.data("logs", "watchdog.log")
PIDS = ("sing-box.exe",)
# This process runs without a console.  Any console child (curl/tasklist/
# netstat/python) would otherwise open a fresh Windows Terminal window on
# every health check, which the user sees as a black flash.
NOWIN = 0x08000000

PY = os.path.join(os.path.dirname(sys.executable), "python.exe")
if not os.path.isfile(PY):
    PY = sys.executable

def log(msg):
    line = time.strftime("[%m-%d %H:%M:%S] ") + msg
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with io.open(LOG, "a", encoding="utf-8") as f:
            f.write(line + "\n")
    except OSError:
        pass
    try:
        print(line, flush=True)
    except Exception:
        pass


def up(port):
    try:
        return P.listen_ok(port)
    except Exception:
        return False


def http_json(url, timeout=3.0):
    return control_api.json_request("GET", url, timeout=timeout)


def clash_now(group):
    try:
        j = http_json("http://127.0.0.1:19090/proxies/" + group)
        h = j.get("history") or []
        return j.get("now"), (h[-1].get("delay") if h else None)
    except Exception:
        return None, None


def nudge(group):
    """Force an immediate health re-check of every member in a urltest group.

    The groups only re-evaluate on their own 90s timer, so a member that dies
    right after a cycle can black-hole the gate for up to ~90s even though the
    other members are healthy.  The clash API group delay runs the same
    gstatic probe on all members right now; sing-box then re-picks.  Returns
    the number of members still alive (-1 when the API itself is unreachable,
    which means the failure is the whole process, not one node).
    """
    try:
        # 必须 HTTPS：bestroute.py 的路由表把 80 端口强制 direct，用 http:// 探测
        # 会绕过代理，节点全死也报绿灯。
        q = urllib.parse.urlencode(
            {"url": "https://www.gstatic.com/generate_204", "timeout": "5000"})
        j = http_json("http://127.0.0.1:19090/group/%s/delay?%s" % (group, q),
                      timeout=40)

        def alive_ms(v):
            if isinstance(v, dict):
                return v.get("delay") or 0
            try:
                return int(v)
            except (TypeError, ValueError):
                return 0

        alive = [k for k, v in (j or {}).items() if alive_ms(v) > 0]
        log("nudge %s -> %d/%d alive%s"
            % (group, len(alive), len(j or {}),
               (": " + ",".join(alive[:4])) if alive else ""))
        return len(alive)
    except Exception as e:
        log("nudge %s failed: %r" % (group, e))
        return -1


# 探针必须装成浏览器：chatgpt.com / claude.ai 对 curl 默认 UA 直接返 403，
# 门控会把它当成「出口坏了」并白重建一次出口组。真实用户走的是浏览器。
PROBE_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
PROBE_HDRS = ["-H", "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
              "-H", "Accept-Language: en-US,en;q=0.9",
              "-H", 'sec-ch-ua: "Chromium";v="131", "Not_A Brand";v="24"',
              "-H", 'sec-ch-ua-platform: "Windows"',
              "-H", "Upgrade-Insecure-Requests: 1"]


def ai_path_ok(timeout=20, attempts=2):
    """Gemini / AI Studio 这条线还通不通 —— 用户真正在意的东西。

    2026-12-12：gstatic 204 抖一下、nudge 又恰好返回 0，watchdog 就立刻 REBUILD，
    重建要 90 秒并把正在工作的出口组整个拆掉，用户侧表现是「本来能用突然全断」。
    重建前先用真页面问一句，通就不动。免费节点偶尔一次 200 之后立刻失败，
    所以给两次机会，避免「其实好的，被判成坏的」。
    """
    import region_rules
    tun_on = os.path.isfile(A.data("TUN_ACTIVE"))
    # TUN 下优先走守护专用的探针端口（若已配置），否则直连由 TUN 接管；非 TUN 走 FAST 混合端口。
    port = None if tun_on else FAST
    try:
        import probe_inbound
        if tun_on and os.path.isfile(os.path.join(HERE, "tun.json")):
            port = probe_inbound.PROBE_PORT
    except Exception:
        pass
    for _ in range(max(1, attempts)):
        code, _size, body = curl_probe_body("https://gemini.google.com/app", port, timeout=timeout)
        if region_rules.classify_site_page("google_gemini", code, "https://gemini.google.com/app", body) == "ok":
            return True
    return False


def curl_probe(url, port, timeout=18):
    proxy_args = ["-x", "http://127.0.0.1:%d" % int(port)] if port else []
    args = ["curl", "-sS", "--ssl-no-revoke", "--max-time", str(timeout),
            "-A", PROBE_UA] + PROBE_HDRS + [
            "-o", "NUL", "-w", "%{http_code} %{size_download}"] + proxy_args + [url]
    try:
        p = subprocess.run(args, capture_output=True, text=True,
                           errors="replace", timeout=timeout + 8,
                           creationflags=NOWIN)
        parts = (p.stdout or "").split()
        code = parts[0] if parts else "000"
        size = int(float(parts[1])) if len(parts) > 1 else 0
        return code, size
    except Exception:
        return "000", 0


def curl_probe_body(url, port, timeout=18, keep=262144):
    """Like curl_probe but also returns the first `keep` bytes of the body.

    Cloudflare interstitials answer 200 with a large page, so status+size alone
    cannot tell a working gate from a "Just a moment" challenge.
    """
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(prefix="probe_", suffix=".bin")
        os.close(fd)
        proxy_args = ["-x", "http://127.0.0.1:%d" % int(port)] if port else []
        args = ["curl", "-sS", "--ssl-no-revoke", "--max-time", str(timeout),
                "-A", PROBE_UA] + PROBE_HDRS + [
                "-o", tmp, "-w", "%{http_code} %{size_download}"] + proxy_args + [url]
        p = subprocess.run(args, capture_output=True, text=True,
                           errors="replace", timeout=timeout + 8,
                           creationflags=NOWIN)
        parts = (p.stdout or "").split()
        code = parts[0] if parts else "000"
        size = int(float(parts[1])) if len(parts) > 1 else 0
        body = b""
        try:
            with open(tmp, "rb") as f:
                body = f.read(keep)
        except OSError:
            pass
        return code, size, body
    except Exception:
        return "000", 0, b""
    finally:
        if tmp:
            try:
                os.unlink(tmp)
            except OSError:
                pass


def clean_env():
    """给子进程一份干净的环境。

    2026-12-12 实测：看门狗自己拉起的 sing-box / bestroute 一律 rc=5（访问被拒），
    而同样一条命令在普通进程里跑是 rc=0。父进程环境里混进了宿主注入的变量
    （代理变量、CODEBUDDY_*、PYTHONPATH 之类），子进程继承后行为就变了。
    看门狗不该把自己的环境漏给出口进程，这里只保留系统必需项。
    """
    keep = ("PATH", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "TEMP", "TMP",
            "USERPROFILE", "APPDATA", "LOCALAPPDATA", "PROGRAMDATA", "PROGRAMFILES",
            "PROGRAMFILES(X86)", "NUMBER_OF_PROCESSORS", "PROCESSOR_ARCHITECTURE",
            "OS", "PATHEXT", "USERNAME", "USERDOMAIN")
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    env["PYTHONIOENCODING"] = "utf-8"
    return env


def run_script(script, *args, **kw):
    timeout = kw.pop("timeout", 420)
    logfile = kw.pop("logfile", "watchdog_jobs.log")
    path = A.data("logs", logfile)
    try:
        with open(path, "ab") as lf:
            p = subprocess.run([PY, os.path.join(HERE, script)] + list(args),
                               cwd=HERE, stdout=lf, stderr=subprocess.STDOUT,
                               stdin=subprocess.DEVNULL, timeout=timeout,
                               env=clean_env(),
                               creationflags=NOWIN)
        return p.returncode
    except Exception as e:
        log("run %s failed: %r" % (script, e))
        return -1


def spawn_script(script, *args, logfile):
    path = A.data("logs", logfile)
    try:
        with open(path, "ab") as lf:
            subprocess.Popen([PY, os.path.join(HERE, script)] + list(args), cwd=HERE,
                             stdout=lf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL, env=clean_env(),
                             creationflags=0x00000008 | 0x08000000)
        return True
    except Exception as e:
        log("spawn %s failed: %r" % (script, e))
        return False


def enabled():
    return os.path.isfile(ENABLED)


def pac_apply():
    if not enabled():
        log("PAC re-apply skipped: ENABLED 已被删除（用户已关闭代理）")
        return False
    info = pacroute.apply_pac("127.0.0.1:%d" % GEN, "127.0.0.1:%d" % FAST)
    return bool(info.get("ok"))


def _conn_age(start, now=None):
    """Seconds since a Clash API `start` timestamp, or None if unparseable."""
    if not start:
        return None
    s = re.sub(r"(\.\d{6})\d+", r"\1", str(start).strip().replace("Z", "+00:00"))
    try:
        dt = datetime.datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=datetime.timezone.utc)
    now = now or datetime.datetime.now(datetime.timezone.utc)
    return max(0.0, (now - dt).total_seconds())


def connections_snapshot():
    """{id: {download, chains, age}} from the local clash API, or None."""
    try:
        j = http_json("http://127.0.0.1:19090/connections", timeout=3)
    except Exception:
        return None
    out = {}
    for c in (j or {}).get("connections") or []:
        try:
            dl = int(c.get("download") or 0)
        except (TypeError, ValueError):
            continue
        md = c.get("metadata") or {}
        chains = [str(x).lower() for x in (c.get("chains") or [])]
        cid = str(c.get("id") or "") or "%s:%s|%s" % (
            md.get("host") or md.get("destinationIP") or "",
            md.get("destinationPort") or "", ",".join(chains))
        out[cid] = {"download": dl, "chains": chains,
                    "age": _conn_age(c.get("start"))}
    return out


def classify_bulk(first, second, seconds, min_mb=20, min_age=60,
                  min_rate_kbps=30):
    """Split big proxied flows into active downloads and stalled zombies.

    A cumulative >20MB check alone protects a 500MB installer; it also
    protects a stream that fell to 10KB/s and would take ten hours.  Only a
    recent per-connection rate can tell those apart.  Young flows are kept
    active: their rate is not yet meaningful.
    """
    active, zombie = [], []
    if not seconds or seconds <= 0:
        return {"active": active, "zombie": zombie}
    floor = min_mb * 1048576
    for key, cur in second.items():
        dl = cur.get("download") or 0
        if dl < floor:
            continue
        chains = cur.get("chains") or []
        if not any(x and x != "direct" for x in chains):
            continue
        prev = first.get(key)
        if prev is None:
            age = cur.get("age")
            rate = (dl / age / 1024.0) if age and age > 0 else None
        else:
            rate = max(0.0, dl - (prev.get("download") or 0)) / seconds / 1024.0
        flow = {"id": key, "chains": chains, "mb": dl / 1048576.0,
                "rate": rate, "age": cur.get("age")}
        if rate is None or rate >= min_rate_kbps:
            active.append(flow)
        elif flow["age"] is not None and flow["age"] < min_age:
            active.append(flow)
        else:
            zombie.append(flow)
    return {"active": active, "zombie": zombie}


def deep_speeds():
    try:
        with io.open(DEEP, encoding="utf-8") as f:
            rows = (json.load(f) or {}).get("rows") or []
    except Exception:
        return {}
    out = {}
    for row in rows:
        try:
            kbps = float(row.get("dl_kbps") or 0)
        except (TypeError, ValueError):
            continue
        server = str(row.get("server") or "").lower()
        if server and kbps > 0:
            out[server] = max(out.get(server, 0.0), kbps)
    return out


def pinned_servers():
    try:
        with io.open(PINNED_CFG, encoding="utf-8") as f:
            cfg = json.load(f) or {}
    except Exception:
        return {}
    return {str(o.get("tag") or "").lower(): str(o.get("server") or "").lower()
            for o in cfg.get("outbounds") or [] if o.get("tag") and o.get("server")}


def better_candidate(chains, measured_kbps, deep, tag_servers):
    """A deep-tested exit at least 3x faster than a stalled stream, if any."""
    current = {tag_servers.get(str(t).lower()) for t in chains or []}
    best = [(s, v) for s, v in (deep or {}).items()
            if v > 0 and s.lower() not in current]
    if not best:
        return None
    server, kbps = max(best, key=lambda item: item[1])
    floor = max(100.0, float(measured_kbps or 0) * 3.0)
    return (server, kbps) if kbps >= floor else None


def _flow_desc(flow):
    chain = (flow.get("chains") or ["?"])[0]
    rate = flow.get("rate")
    return "%s %.0fMB %s" % (chain, flow.get("mb") or 0,
                             "待测" if rate is None else "%.0fKB/s" % rate)


def bulk_active(min_mb=20):
    """A genuine big transfer must not be killed by a rebuild.

    Two samples a few seconds apart give a live rate; a stalled "zombie"
    stream is released only when deep-test data shows a clearly better exit.
    Otherwise the 10-minute defer would lock a dead path forever.
    """
    first = connections_snapshot()
    if first is None:
        return None
    time.sleep(4.0)
    second = connections_snapshot()
    if second is None:
        return None
    report = classify_bulk(first, second, 4.0, min_mb=min_mb)
    if report["active"]:
        return " / ".join(_flow_desc(f) for f in report["active"][:3])
    if not report["zombie"]:
        return None
    deep = deep_speeds()
    tags = pinned_servers()
    for flow in report["zombie"]:
        better = better_candidate(flow["chains"], flow["rate"], deep, tags)
        if better:
            log("低速假死流放行: %s；深测备选 %s %.0fKB/s"
                % (_flow_desc(flow), better[0], better[1]))
            return None
    return " / ".join("低速 " + _flow_desc(f) for f in report["zombie"][:3])


def rebuild(reason, st, force=False):
    if os.path.isfile(A.data("TUN_ACTIVE")):
        log("TUN_ACTIVE 存在：分流看门狗不重建 pinned 栈（交由 tun_supervisor 处理）")
        return False
    if not enabled():
        log("REBUILD skipped: ENABLED 已被删除（用户已关闭代理）")
        return False
    now = time.time()
    if now < float(st.get("defer_rebuild_until") or 0):
        log("rebuild deferred until %.0fs later: %s"
            % (float(st["defer_rebuild_until"]) - now, reason))
        return False
    busy = bulk_active()
    if busy:
        st["defer_rebuild_until"] = now + 600
        log("rebuild deferred 10min: 传输中 (%s) —— 不能打断下载" % busy)
        return False
    # 2026-12-12：冷却时间本来是为了防止「反复重建把栈抖散」，但它也挡住了
    # 「整栈已经死透」的恢复 —— 实测把 sing-box 杀掉后，日志里连续 10 分钟都是
    # rebuild skipped (cooldown 762s)，端口全空也没人管，用户侧就是永远起不来。
    # 所以：整栈全灭（force）时必须无视冷却，只留 60 秒的最小间隔防抖。
    if now - st["last_rebuild"] < (30 if force else st["rebuild_cooldown"]):
        log("rebuild skipped (cooldown %ds): %s"
            % ((30 if force else st["rebuild_cooldown"]) - (now - st["last_rebuild"]),
               reason))
        return False
    st["last_rebuild"] = now
    log("REBUILD (%s)" % reason)
    # 2026-12-12：先走最轻的一步 —— 直接把上一份配置拉起来（不跑 sing-box check）。
    # 这台机器上由看门狗拉起 sing-box 会间歇性 rc=5（同样的命令在普通进程里是 0，
    # 大概率是安全软件对无窗口后台进程的子进程拦截），实测有时 15 秒就成功、
    # 有时连试 3 次全挂。所以每一步都要快，失败就交给下一轮巡检重试，
    # 而不是一次性跑 bestroute（那要 2 分钟且同样可能 rc=5）。
    direct = _launch_pinned_direct()
    if direct is not None:
        st["rebuild_fail"] = 0
        log("rebuild OK (direct relaunch pid=%s)" % direct.pid)
        pac_apply()
        sysstate.apply_env(CLI)
        return True
    log("direct relaunch failed; falling back to bestroute --apply")
    rc = run_script("bestroute.py", "--apply", timeout=420, logfile="watchdog_rebuild.log")
    if rc == 0:
        st["rebuild_fail"] = 0
        log("rebuild OK; PAC + env re-applied")
        pac_apply()
        sysstate.apply_env(CLI)
        return True
    st["rebuild_fail"] += 1
    log("rebuild FAILED rc=%s (%d in a row)" % (rc, st["rebuild_fail"]))
    # 2026-12-12：重建失败时端口往往已经全空（bestroute 先停旧栈再起候选）。
    # 以前这里只记一笔就走人，用户侧就是「代理突然全断，而且一直起不来」。
    restore_pinned()
    if st["rebuild_fail"] >= 3 and now - st["last_rescan"] > st["rescan_cooldown"]:
        st["last_rescan"] = now
        st["rebuild_fail"] = 0
        if spawn_script("rescan.py", logfile="rescan.log"):
            log("all rebuilds failed -> rescan public sources (10-40 min, logs/rescan.log)")
    return False


def _launch_pinned_direct():
    """不跑 sing-box check，直接用干净环境把 pinned 配置拉起来。

    check 在看门狗里会莫名其妙返回 5（同样的命令在普通进程里是 0），于是
    「配置明明没坏」也被判成起不来，兜底恢复跟着一起失败。恢复路径不该依赖
    check：真起不来，端口等不到，下面的返回值会说明问题。
    """
    exe = A.data("bin", "sing-box.exe")
    cfg = A.data("singbox_pinned.json")
    logp = A.data("logs", "singbox_pinned.log")
    # 2026-12-12：先确认端口真的空出来了。实测「rc=5、零输出、端口没起来」的
    # 情形，多发生在上一颗 sing-box 还没退干净的时候（19090 控制口尤其）。
    # 自检证明看门狗自己读配置、跑 check 都是 rc=0，所以问题在端口抢占不在权限。
    try:
        import proxyctl as _P
        _P.wait_port_free([GEN, FAST, CLI, 19090], timeout=15.0,
                          expect_cmd="singbox_pinned.json", log=log)
    except Exception as e:
        log("recovery: wait_port_free skipped: %r" % (e,))
    try:
        with open(logp, "ab") as lf:
            proc = subprocess.Popen([exe, "run", "-c", cfg], cwd=HERE,
                                    stdout=lf, stderr=subprocess.STDOUT,
                                    stdin=subprocess.DEVNULL, env=clean_env(),
                                    creationflags=0x00000008 | 0x00000200)
    except Exception as e:
        log("recovery: launch error %r" % (e,))
        return None
    for _ in range(40):
        if all(up(p) for p in (GEN, FAST, CLI)):
            return proc
        if proc.poll() is not None:
            log("recovery: sing-box exited rc=%s before ports came up" % proc.returncode)
            return None
        time.sleep(0.5)
    return None


def restore_pinned(attempts=3):
    """重建失败后把上一份已验证的配置拉回来 —— 绝不能留「旧栈已停、新栈没起」。

    2026-12-12 实测：看门狗 rebuild 拿到 rc=5，此时端口已经全空。以前这里只记一笔
    就走人，用户侧就是「代理突然全断，而且一直起不来」——实测杀掉 sing-box 后
    10 分钟没有恢复。现在分三层兜底，每一层都留日志：
      1) 直接拉起上一份 singbox_pinned.json（不跑门禁，最快，实测有效）；
      2) 起不来就退到完整重建 bestroute --apply；
      3) 还不行就走用户那条 start_proxy.py（会重建 + 装 PAC + 复用本看门狗）。
    """
    try:
        if all(up(p) for p in (GEN, FAST, CLI)):
            return True
    except Exception:
        pass
    try:
        import bestroute as B
    except Exception as e:
        log("recovery: cannot import bestroute: %r" % (e,))
        B = None
    for attempt in range(1, attempts + 1):
        proc = _launch_pinned_direct()
        if proc is not None:
            log("recovery: pinned stack relaunched pid=%s (attempt %d, no-check)"
                % (proc.pid, attempt))
            pac_apply()
            return True
        if B is None:
            break
        try:
            proc = B.start(A.data("singbox_pinned.json"))
        except Exception as e:
            log("recovery attempt %d error: %r" % (attempt, e))
            proc = None
        if proc is not None:
            log("recovery: pinned stack relaunched pid=%s (attempt %d)"
                % (proc.pid, attempt))
            pac_apply()
            return True
        time.sleep(4)
    log("recovery: pinned config failed %d times, trying full rebuild" % attempts)
    rc = run_script("bestroute.py", "--apply", timeout=420,
                    logfile="watchdog_recovery.log")
    if rc == 0 and all(up(p) for p in (GEN, FAST, CLI)):
        log("recovery: bestroute --apply OK")
        pac_apply()
        return True
    log("recovery: bestroute --apply rc=%s, falling back to start_proxy" % rc)
    rc2 = run_script("start_proxy.py", timeout=600,
                     logfile="watchdog_recovery.log")
    if all(up(p) for p in (GEN, FAST, CLI)):
        log("recovery: start_proxy OK rc=%s" % rc2)
        return True
    log("recovery FAILED (bestroute=%s start_proxy=%s)" % (rc, rc2))
    return False


def hk_up():
    return up(HK)


_HK_POOL = {"at": 0.0, "uri": None, "why": ""}


def hk_candidate(max_age=3600):
    """Return a usable HK URI from the deep-test pool, or None.

    Cached: reading node_deep.json every 5 minutes to answer the same "no HK
    node exists" question is pure noise. 2026-11-18: the pool had 30 nodes and
    zero HK, so every gate cycle spawn-tried a node that could not exist and
    logged "HK node (Reddit) down -> restart" forever (watchdog.log showed one
    every 5 min for hours). Never start a process we have no candidate for.
    """
    now = time.time()
    if now - _HK_POOL["at"] < max_age:
        return _HK_POOL["uri"]
    _HK_POOL["at"] = now
    try:
        import start_proxy as S
        _HK_POOL["uri"] = S.best_hk_uri()
        _HK_POOL["why"] = "" if _HK_POOL["uri"] else "深测池里没有香港节点"
    except Exception as e:
        _HK_POOL["uri"] = None
        _HK_POOL["why"] = repr(e)
    return _HK_POOL["uri"]


def ensure_hk_node():
    if hk_up():
        return True
    if not hk_candidate():
        # 没有候选就没什么可重启的：Reddit 已在 PAC 的 FAST 列表里，
        # 2086 不存在时 PAC 会直接省掉 HK 规则。只在状态变化时记一行。
        if _HK_POOL["why"] and _HK_POOL.get("logged") != _HK_POOL["at"]:
            _HK_POOL["logged"] = _HK_POOL["at"]
            log("HK exit skipped: %s (Reddit -> fast)" % _HK_POOL["why"])
        return False
    log("HK node (Reddit) down -> restart")
    try:
        import start_proxy as S
        return bool(S.ensure_hk())
    except Exception as e:
        log("HK restart failed: %r" % (e,))
        return False


def steam_up():
    """US exit for Steam / Wallpaper Engine: listening AND store says US."""
    if not up(STEAM):
        return False
    try:
        import start_proxy as S
        return bool(S._steam_ok())
    except Exception:
        return False


def ensure_steam_node():
    if steam_up():
        return True
    log("US Steam exit down/wrong region -> restart")
    try:
        import start_proxy as S
        ok = bool(S.ensure_steam())
    except Exception as e:
        log("Steam restart failed: %r" % (e,))
        return False
    if ok:
        # PAC drops the STEAM rule when 2096 was closed at apply time
        pac_apply()
    return ok


def write_status(st):
    data = {
        "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "pid": os.getpid(),
        "ports": {str(p): up(p) for p in (GEN, FAST, CLI, HK, STEAM)},
        "now": st["now"],
        "rebuilds": st["rebuilds"],
        "rebuild_fail": st["rebuild_fail"],
        "last_rebuild": (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(st["last_rebuild"]))
                         if st["last_rebuild"] else None),
        "gate": st["gate"],
        "last_error": st["last_error"],
        "refresh_hours": REFRESH_HOURS,
        "last_refresh": (time.strftime("%Y-%m-%dT%H:%M:%SZ",
                                       time.gmtime(st["last_refresh"]))
                         if st.get("last_refresh") else None),
    }
    try:
        tmp = STATUS + ".tmp"
        with io.open(tmp, "w", encoding="utf-8", newline="\n") as f:
            json.dump(data, f, ensure_ascii=False, indent=1)
        os.replace(tmp, STATUS)
    except OSError:
        pass


def _other_keeper():
    """Return the PID of another live watchdog, or 0.

    2026-11-10: a manually started second keeper overwrote watchdog.pid; when
    it died the file pointed at a dead PID and 启动代理 started a third one.
    Two live keepers keep separate cooldowns and can rebuild the exit chain
    concurrently, so refuse to start on top of one.
    """
    try:
        pid = int(io.open(PID, encoding="utf-8").read().strip())
    except (OSError, ValueError):
        return 0
    if pid and pid != os.getpid() and P.pid_image(pid).lower().startswith("python"):
        return pid
    return 0


def _self_check():
    """启动时自检：确认看门狗自己能读配置、能跑 sing-box。

    2026-12-12：由看门狗拉起的 sing-box 一律 rc=5（访问被拒）且没有任何输出，
    而同样命令从命令行跑是 rc=0。这段自检把「读文件」「跑 check」「起进程」
    三件事分开验一遍，把结论写进 watchdog.log，免得再靠猜。
    """
    try:
        cfg = A.data("singbox_pinned.json")
        srs = A.data("rulesets", "geoip-cn.srs")
        exe = A.data("bin", "sing-box.exe")
        for label, path in (("config", cfg), ("ruleset", srs), ("exe", exe)):
            try:
                with open(path, "rb") as f:
                    log("SELFCHECK %s readable bytes=%d" % (label, len(f.read(4096))))
            except Exception as e:
                log("SELFCHECK %s UNREADABLE: %r" % (label, e))
        r = subprocess.run([exe, "check", "-c", cfg], capture_output=True, text=True,
                           timeout=60, env=clean_env(), creationflags=NOWIN)
        log("SELFCHECK check rc=%s out=%r"
            % (r.returncode, ((r.stderr or "") + (r.stdout or ""))[:200]))
    except Exception as e:
        log("SELFCHECK error: %r" % (e,))


def main():
    os.makedirs(os.path.dirname(LOG), exist_ok=True)
    other = _other_keeper()
    if other:
        log("another watchdog is already running pid=%d -> exit" % other)
        return 0
    try:
        with open(PID, "w") as f:
            f.write(str(os.getpid()))
    except OSError:
        pass
    log("watchdog start pid=%d" % os.getpid())
    _self_check()
    st = {
        "now": {}, "gate": {}, "rebuilds": 0, "rebuild_fail": 0,
        "last_rebuild": 0.0, "last_rescan": 0.0, "last_error": "",
        "last_refresh": time.time(), "last_refresh_try": 0.0,
        "defer_rebuild_until": 0.0,
        "rebuild_cooldown": 900, "rescan_cooldown": 12 * 3600,
    }
    last = {}
    # 冷启动不要立刻跑 autoroute：它最长 7 分钟（5 组 × 4 出口 × 3 次），
    # 期间第一次心跳和 PAC 自愈都还没跑，面板上看起来像「看门狗挂了」。
    # route_map 新鲜就按正常间隔走；缺失或过旧才在 120s 后补一次。
    try:
        age = time.time() - os.path.getmtime(A.data("route_map.json"))
    except OSError:
        age = 1e9
    last["autoroute"] = start = time.time()
    if age > 6 * 3600:
        last["autoroute"] = start - (3600 - 120)
    fails = {"ports": 0, "general": 0, "fast": 0, "steam": 0}
    try:
        while True:
            if os.path.isfile(STOP):
                log("STOP sentinel -> exit")
                break
            if not enabled():
                log("ENABLED removed -> exit（不再写回任何代理设置）")
                break
            now = time.time()
            if os.path.isfile(A.data("TUN_ACTIVE")):
                # TUN 模式接管期间，分流看门狗绝不做端口检查/重建/PAC 回写/环境变量回写，
                # 否则两套守护互相抢出口、把 TUN 的 PAC 和路由覆盖掉。
                if now - last.get("status", 0) >= 60:
                    last["status"] = now
                    write_status(st)
                time.sleep(20)
                continue

            # ---- ports -------------------------------------------------
            if now - last.get("ports", 0) >= 60:
                last["ports"] = now
                ok = all(up(p) for p in (GEN, FAST, CLI))
                if not ok:
                    fails["ports"] += 1
                    missing = [p for p in (GEN, FAST, CLI) if not up(p)]
                    log("port check failed %d/2, missing %s"
                        % (fails["ports"], missing))
                    if fails["ports"] >= 2:
                        fails["ports"] = 0
                        st["rebuilds"] += 1
                        st["last_error"] = "ports " + str(missing)
                        # 三条端口全没了 = 整栈已死，等冷却等于永远不恢复
                        rebuild("ports missing " + str(missing), st,
                                force=len(missing) >= 3)
                else:
                    fails["ports"] = 0

            # ---- light gate --------------------------------------------
            if now - last.get("gate", 0) >= 300:
                last["gate"] = now

                def gate_fail(role, reason, dead):
                    """Count one strike; a totally dead group or dead core
                    rebuilds immediately instead of waiting another cycle."""
                    fails[role] += 1
                    log("%s gate FAIL %d/3 (%s)" % (role, fails[role], reason))
                    if fails[role] >= 3 or dead:
                        # 2026-12-12：重建要 90 秒，还会把正在工作的出口组整个拆掉。
                        # gstatic 204 一次抖动 + nudge 恰好返回 0 就 REBUILD，
                        # 用户看到的是「本来能用，突然全断」。重建之前先问一句
                        # 用户真正在意的那条线（Gemini / AI Studio）还通不通，
                        # 通就别动它，等下一轮再判。
                        if role in ("fast", "general") and ai_path_ok():
                            log("%s gate failed but Gemini/AI Studio still OK"
                                " -> skip rebuild" % role)
                            fails[role] = 0
                            return
                        fails[role] = 0
                        st["rebuilds"] += 1
                        st["last_error"] = "%s gate %s" % (role, reason)
                        rebuild("%s gate failed" % role, st, force=dead)

                code, size, body = curl_probe_body("https://chatgpt.com/", GEN)
                # Cloudflare 拦截页同样是 200 + 大页面，只看大小会假阳性
                blocked = (b"challenge-platform" in body
                           or b"Just a moment" in body
                           or b"unsupported_country" in body
                           or b"cf-chl-" in body)
                gok = code == "200" and size > 50000 and not blocked
                n = None
                # 只在连续第二次失败时才 nudge urltest（nudge 会立即按延迟换出口）；
                # 单次 000 不强制全组重测换节点，ChatGPT 钉选由 SitePinGuard 负责。
                if not gok and fails.get("general", 0) >= 1:
                    n = nudge("grp-general")
                    if n >= 0:
                        time.sleep(2)
                        c2, s2, b2 = curl_probe_body("https://chatgpt.com/", GEN)
                        b2_blocked = (b"challenge-platform" in b2
                                      or b"Just a moment" in b2
                                      or b"unsupported_country" in b2
                                      or b"cf-chl-" in b2)
                        if c2 == "200" and s2 > 50000 and not b2_blocked:
                            gok = True
                            code, size = c2, s2
                            log("ChatGPT gate recovered right after nudge")
                    if not gok and n == 0:
                        code, size = "%s (group dead)" % code, size
                st["gate"]["general"] = {"code": code, "size": size, "ok": gok}
                if gok:
                    if fails["general"]:
                        log("ChatGPT gate back to OK")
                    fails["general"] = 0
                else:
                    dead = ("group dead" in str(code)) or (n is not None and n < 0)
                    gate_fail("general", "%s/%s" % (code, size), dead)

                # HTTPS：80 在 bestroute 里被强制 direct，用它探测等于没走代理
                fcode, _ = curl_probe("https://www.gstatic.com/generate_204", FAST)
                fok = fcode in ("204", "200")
                nf = None
                if not fok and fails.get("fast", 0) >= 1:
                    nf = nudge("grp-any")
                    if nf >= 0:
                        time.sleep(2)
                        fcode, _ = curl_probe("https://www.gstatic.com/generate_204",
                                              FAST)
                        fok = fcode in ("204", "200")
                        if fok:
                            log("fast gate recovered right after nudge")
                st["gate"]["fast"] = {"code": fcode, "ok": fok}
                if fok:
                    fails["fast"] = 0
                else:
                    # 只有「已经 nudge 过且 Clash API 完全打不通」才算整栈已死：
                    # 单次 curl 失败 / n==0 都可能是免费节点抖动，绝不 force rebuild。
                    gate_fail("fast", fcode, nf is not None and nf < 0)

                ccode, _ = curl_probe("https://www.gstatic.com/generate_204", CLI)
                st["gate"]["cli"] = {"code": ccode, "ok": ccode in ("204", "200")}

            # ---- 动态路由：每 30 分钟重测各站点组的最快出口并重建 PAC ----
            # 用户不希望"网一慢就找人改代码"，所以这里定期跑 autoroute.py，
            # 由它输出 route_map.json，pacroute 渲染时会优先采用。
            if now - last.get("autoroute", 0) >= 3600:
                last["autoroute"] = now
                # 先把心跳写掉：autoroute 最长 7 分钟，期间状态文件不能停在旧值上
                write_status(st)
                run_script("autoroute.py", "--apply", timeout=420,
                           logfile="autoroute.log")

            # ---- HK node (Reddit) --------------------------------------
            if now - last.get("hk", 0) >= 300:
                last["hk"] = now
                ensure_hk_node()

            # ---- US Steam exit (Steam store / Wallpaper Engine) --------
            if now - last.get("steam", 0) >= 300:
                last["steam"] = now
                if steam_up():
                    fails["steam"] = 0
                else:
                    fails["steam"] += 1
                    log("Steam US gate FAIL %d/2" % fails["steam"])
                    if fails["steam"] >= 2:
                        fails["steam"] = 0
                        ensure_steam_node()

            # ---- PAC + env ---------------------------------------------
            if now - last.get("pac", 0) >= 120:
                last["pac"] = now
                url = pacroute._wget("AutoConfigURL")
                stale = url != sysstate.pac_url() or not pacroute.server_alive()
                if not stale:
                    # URL 对 + server 活着 != 内容对。autoroute.py --apply 曾用
                    # 死默认端口(9910/2086)覆盖 PAC，URL 没变，旧自愈永不触发，
                    # fail-closed 的 GENERAL 规则就把 Claude 永久断在浏览器里。
                    # 这里只校验「GENERAL 指向的端口都活着」，不校验等于 GEN/FAST：
                    # 2101 挂掉时 resolve_ep 会合法地换成 2090，比对相等会无限重刷。
                    served = pacroute._served_bytes()
                    eps = pacroute.pac_endpoints(
                        served.decode("utf-8", "replace") if served else "")
                    if not eps or any(not pacroute._port_open(int(p)) for p in eps):
                        log("PAC GENERAL -> dead/absent ports %s -> re-apply" % (eps,))
                        stale = True
                if stale:
                    log("PAC missing/stale (%s, want %s) -> re-apply"
                        % (url, sysstate.pac_url()))
                    pac_apply()
                try:
                    if not sysstate.env_ok(CLI):
                        log("env proxy vars missing/drifted -> re-apply")
                        sysstate.apply_env(CLI)
                    if not sysstate.static_ok(CLI):
                        log("static proxy entry missing/drifted -> re-apply")
                        sysstate.apply_static(CLI)
                except Exception as e:
                    log("env/static check error: %r" % (e,))

            # ---- which member is active now ----------------------------
            if now - last.get("switch", 0) >= 300:
                last["switch"] = now
                for role, grp in (("general", "grp-general"), ("fast", "grp-fast")):
                    name, delay = clash_now(grp)
                    if not name:
                        continue
                    prev = st["now"].get(role)
                    if prev != name:
                        if prev:
                            log("auto-switch %s: %s -> %s (delay %sms)"
                                % (role, prev, name, delay))
                        st["now"][role] = name

            # ---- periodic member health re-probe -----------------------
            # pinned_health.json feeds bestroute.health_bad(), which drops dead
            # members on the next rebuild.  Nothing refreshed it, so that half
            # of "坏的踢掉" never actually ran (the file sat 10 days old).
            if now - last.get("health", 0) >= 2700:
                last["health"] = now
                if spawn_script("pinned_health.py", logfile="pinned_health.log"):
                    log("member health re-probe started (every 45min)")

            # ---- site-aware maintenance (split mode) --------------------
            if now - last.get("maintenance", 0) >= 300:
                last["maintenance"] = now
                if spawn_script("maintenance.py", "--once", "auto",
                                logfile="maintenance.log"):
                    log("site-aware maintenance started")

            # ---- heartbeat ---------------------------------------------
            if now - last.get("status", 0) >= 60:
                last["status"] = now
                write_status(st)

            time.sleep(20)
    except BaseException as e:
        try:
            log("watchdog crashed: %r" % (e,))
        except Exception:
            pass
        raise
    finally:
        write_status(st)
        for p in (PID,):
            try:
                os.remove(p)
            except OSError:
                pass
        try:
            os.remove(STOP)
        except OSError:
            pass
        log("watchdog exit")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
