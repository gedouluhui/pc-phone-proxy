# -*- coding: utf-8 -*-
"""一键体检：把「网络到底哪一段坏了」用一张表说清楚。

为什么要这个脚本：代理栈有 5 个可动部件（pinned 出口组、单节点出口、PAC 渲染、
PAC 服务、注册表/环境变量），用户看到的永远只有一句「网页打不开」。修一次要
从头 tail 五个日志；这个脚本把「端口 -> PAC 内容 -> 逐站实测 -> 出口身份」
按依赖顺序跑一遍，第一个 FAIL 就是根因所在层，后面的失败都是它的后果。

用法：
    python doctor.py            # 人读表格
    python doctor.py --json     # 机器读（写 logs/doctor.json 并打印 JSON）

退出码：0 全绿 / 1 有 WARN / 2 有 FAIL。可直接给 bat 或看门狗调用。
"""
import argparse
import io
import json
import os
import re
import socket
import sys
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
import app_paths as A
sys.path.insert(0, HERE)

import pacroute            # noqa: E402
import site_health         # noqa: E402
import sysstate            # noqa: E402


def _safe_console_stream():
    """Never abort a maintenance round with UnicodeEncodeError on cp1252 pipes."""
    import sys as _sys
    for _s in (getattr(_sys, "stdout", None), getattr(_sys, "stderr", None)):
        _rc = getattr(_s, "reconfigure", None)
        if callable(_rc):
            try:
                _rc(errors="replace")
            except Exception:
                pass


_safe_console_stream()

try:
    # 地区墙名单只有一份（google_gate 用同一份判定出口是否被 Google 拒）。
    from google_gate import UNSUPPORTED as UNSUPPORTED_REGIONS
except Exception:                 # pragma: no cover - 体检不应该因为缺模块整体挂掉
    UNSUPPORTED_REGIONS = frozenset()

GEN, FAST, CLI = 2101, 2103, 2090
OUT = A.data("logs", "doctor.json")
STATUS = A.data("watchdog_status.json")

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
HDRS = {
    "User-Agent": UA,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "sec-ch-ua": '"Chromium";v="131", "Not_A Brand";v="24"',
    "sec-ch-ua-platform": '"Windows"',
    "Upgrade-Insecure-Requests": "1",
}


def _open(url, port=None, timeout=15):
    handler = (urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port,
                                            "https": "http://127.0.0.1:%d" % port})
               if port else urllib.request.ProxyHandler({}))
    op = urllib.request.build_opener(handler)
    req = urllib.request.Request(url, headers=HDRS)
    return op.open(req, timeout=timeout)


def probe(url, port=None, timeout=15, need=60000):
    """返回 dict(code, size, ms, body, challenge, region, final, err)。异常也返回 dict。

    为什么要带 body：Gemini / Claude 拒服务时返回的是 HTTP 200 + 一张正常页面，
    只看状态码会把「地区封锁」判成 OK。判定交给 site_health 的那套指纹。
    """
    def _pack(code, body, final, err, started):
        return {"code": code, "size": len(body), "ms": round(time.time() - started, 2),
                "body": body, "challenge": site_health.looks_challenge(body),
                "region": site_health.looks_region_blocked(body),
                "final": final, "err": err}

    t0 = time.time()
    try:
        with _open(url, port, timeout) as r:
            body = r.read(need)
            return _pack(r.status, body, r.geturl(), "", t0)
    except urllib.error.HTTPError as e:
        body = b""
        try:
            body = e.read(need)
        except Exception:
            pass
        return _pack(e.code, body, url, "HTTP %s" % e.code, t0)
    except Exception as e:
        # schannel/SSL 握手失败也算「链路不通」，交给 tls_ok 判定
        return _pack(0, b"", url, type(e).__name__ + ": " + str(e)[:90], t0)


def port_open(port):
    s = socket.socket()
    s.settimeout(0.4)
    try:
        return s.connect_ex(("127.0.0.1", int(port))) == 0
    finally:
        s.close()


TUN_ACTIVE = A.data("TUN_ACTIVE")
TUN_PID = A.data("tun.pid")


def tun_on():
    return os.path.isfile(TUN_ACTIVE)


def _port_owner(port=19092):
    """谁在监听 19092（返回 pid）：标记、pid 文件、端口三者必须指同一个进程。"""
    # 中文 Windows 的 netstat 输出是 GBK：直接 .read() 会 UnicodeDecodeError
    # （2026-12-12 实测，整个体检因此崩在第一项）。
    try:
        import subprocess
        raw = subprocess.run(["netstat", "-ano", "-p", "tcp"],
                             capture_output=True, timeout=20).stdout
        out = raw.decode("gbk", "replace") if raw else ""
    except Exception:
        return None
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1].endswith(":%d" % port) and parts[3] == "LISTENING":
            try:
                return int(parts[4])
            except ValueError:
                return None
    return None


def _ours(pid):
    try:
        import proxyctl as P
        return P.pid_image(pid).lower().startswith("sing-box")
    except Exception:
        return False


def check_tun():
    """2026-12-12：只看「标记在不在」是不够的。

    实测出现过四种不一致：标记在/进程不在、标记不在/进程还在（于是看门狗彻底
    不干活）、两个进程抢 19092、tun.pid 与实际占用者不是同一个。这里统一判定。
    """
    import lifecycle
    marker = tun_on()
    owner = _port_owner()
    try:
        recorded = int(io.open(TUN_PID, encoding="utf-8").read().strip())
    except Exception:
        recorded = None
    alive = bool(recorded and _ours(recorded))
    st = lifecycle.classify(marker, owner, recorded, alive, _ours)
    detail = "%s；标记=%s 端口持有=%s tun.pid=%s" % (st.reason, marker, owner, recorded)
    if st.action == lifecycle.OK:
        return "OK", "TUN 接管中 (pid=%s)；%s" % (owner, detail)
    if st.action == lifecycle.ADOPT:
        return "WARN", "隧道在跑但没有标记（看门狗会接管）；%s" % detail
    if st.action == lifecycle.CLEANUP:
        return "WARN", "标记还在但进程不在；%s" % detail
    if st.action == lifecycle.START:
        return "OK", "未启用（当前是分流模式）"
    return "FAIL", "%s -> 强制清理.bat 后重新启动 TUN" % detail


def check_ports():
    if tun_on():
        return "OK", "TUN 模式：全部流量由虚拟网卡接管，无本地代理端口"
    want = [("general", GEN), ("fast", FAST), ("cli", CLI)]
    rows = [(n, p, port_open(p)) for n, p in want]
    dead = [n for n, p, ok in rows if not ok]
    detail = " ".join("%s:%d%s" % (n, p, "" if ok else "(down)") for n, p, ok in rows)
    if dead:
        return "FAIL", detail + "  <- 核心出口缺失，浏览器必然断", rows
    return "OK", detail, rows


def check_pac():
    if tun_on():
        return "OK", "TUN 模式：不使用 PAC"
    if not pacroute.server_alive():
        return "FAIL", "PAC 服务 :%d 没在监听 -> 系统拿不到 PAC" % pacroute.PORT
    served = pacroute._served_bytes()
    text = served.decode("utf-8", "replace") if served else ""
    eps = pacroute.pac_endpoints(text)
    if not eps:
        return "FAIL", "PAC 服务返回的内容里找不到 GENERAL 规则"
    dead = [p for p in eps if not port_open(int(p))]
    head = text.split("\n")[0][:60]
    if dead:
        # 这就是 2026-11-18 那个故障：GENERAL fail-closed 指向死端口，Claude 硬断
        return "FAIL", "GENERAL -> %s，其中 %s 没在监听（%s）" % (
            "/".join(eps), ",".join(dead), head)
    url = pacroute._wget("AutoConfigURL")
    if url != sysstate.pac_url():
        return "FAIL", "注册表 AutoConfigURL=%r，应为 %r" % (url, sysstate.pac_url())
    return "OK", "GENERAL -> %s，URL 正确" % "/".join(eps)


def check_env():
    if tun_on():
        return "OK", "TUN 模式：不使用环境变量代理"
    try:
        ok = sysstate.env_ok(CLI)
    except Exception as e:
        return "WARN", "环境变量检查异常: %r" % (e,)
    return ("OK", "HTTP(S)_PROXY -> 127.0.0.1:%d" % CLI) if ok else \
           ("WARN", "HTTP(S)_PROXY 缺失或漂移（命令行工具会走直连）")


# 逐站实测用的出口端口：和 PAC 的分流表保持一致（GENERAL 走 2101，FAST 走 2103）。
# TUN 模式下不看这个表（虚拟网卡接管一切），但保留映射便于打印。
SITE_PORTS = {"chatgpt": GEN, "codex": GEN, "claude": GEN,
              "gemini": FAST, "aistudio": FAST, "grok": GEN, "x": FAST}
# 七站之外的「纯链路」检查：不进站点路由表，只确认 DNS/TLS 没断，方便定位
# 「不是 AI 站点被拒，而是整条链路坏了」。
LINK_SITES = (
    ("GitHub", "https://github.com/", FAST),
    ("HuggingFace", "https://huggingface.co/", FAST),
)
_VERDICT_STATE = {"usable": "OK", "reachable": "WARN",
                  "inconclusive": "WARN", "blocked": "FAIL", "failed": "FAIL"}


def _tls_ok(row):
    """从错误文案反推 TLS 是否握手成功（和 maintenance._curl_live 同一判据）。"""
    err = (row.get("err") or "").lower()
    return not any(word in err for word in ("schannel", "ssl", "tls", "certificate"))


def check_sites():
    """逐站实测：与站点路由 / 维护共用 site_health 的那一套判定。

    旧版只看 code in (200,204,301,302,304) and not challenge，于是
    「HTTP 200 + 页面写着地区不支持」被判 OK，而同一时刻 site-health.json
    已经把 claude/grok 记成 failed —— 用户看到的正是后者。
    """
    rows = []
    worst = "OK"

    def add(name, port, state, note, verdict):
        nonlocal worst
        if state == "FAIL" or (state == "WARN" and worst == "OK"):
            worst = state
        rows.append({"name": name, "port": port, "state": state,
                     "note": note, "verdict": verdict})

    def probe_site(spec, port):
        r = probe(spec.probe_url, None if tun_on() else port)
        result = site_health.ProbeResult(
            spec.key, "doctor", _tls_ok(r), r["code"], r["final"],
            r["body"], r["ms"] * 1000.0, error=r["err"])
        return r, result, site_health.classify(spec, result)

    for spec in site_health.SITE_SPECS:
        port = SITE_PORTS.get(spec.key, GEN)
        r, result, verdict = probe_site(spec, port)
        # 传输层偶发超时（code==0）重试一次：免费节点上这很常见（实测同一轮里
        # GitHub / Grok 轮流超时一次），一次超时不足以判死。但 claude 这类
        # 「握手被 Cloudflare 拒」的站点不会走到这里 —— 它是 inconclusive，不是 failed。
        if verdict == "failed" and r["code"] == 0:
            r, result, verdict = probe_site(spec, port)
        note = "%s %dB %.2fs" % (r["code"], r["size"], r["ms"])
        if verdict == "inconclusive":
            # claude.ai / chatgpt.com 的 Cloudflare 按 JA3 指纹拒掉 curl 的 TLS 握手，
            # 这是探针的局限而不是链路故障：标 WARN 并说明已跳过，不判 FAIL。
            note += " TLS 握手被拒(curl 指纹被 Cloudflare 拒绝，已跳过)"
        elif r["region"]:
            note += " 地区封锁"
        elif r["challenge"]:
            note += " (Cloudflare 挑战页)"
        if r["err"] and r["code"] == 0:
            note = r["err"] + ("  <- curl 指纹被 Cloudflare 拒绝，已跳过"
                               if verdict == "inconclusive" else "")
        add(spec.label, port, _VERDICT_STATE.get(verdict, "WARN"), note, verdict)

    for name, url, port in LINK_SITES:
        r = probe(url, None if tun_on() else port)
        # 纯链路检查允许重试一次：免费节点上偶发一次读超时（实测 GitHub 5 次里 1 次）
        # 不代表链路坏了，直接判 FAIL 会让体检长期飘红，反而掩盖真正的问题。
        if r["code"] == 0 or r["code"] >= 500:
            r = probe(url, None if tun_on() else port)
        good = r["code"] in (200, 204, 301, 302, 304) and not r["challenge"]
        if good:
            state, verdict = "OK", "usable"
        elif r["code"] in (401, 403):
            # 平台页对未登录/爬虫返 401/403 不算链路故障，但也不算绿
            state, verdict = "WARN", "reachable"
        else:
            state, verdict = "FAIL", "failed"
        note = "%s %dB %.2fs" % (r["code"], r["size"], r["ms"])
        if r["challenge"]:
            note += " (Cloudflare 挑战页)"
        if r["err"] and r["code"] == 0:
            note = r["err"]
        add(name, port, state, note, verdict)

    ok = sum(1 for r in rows if r["state"] == "OK")
    return worst, "%d/%d 站点直通" % (ok, len(rows)), rows


def cn_ip(timeout=8):
    """国内可达的 IP 查询，作为「直连基线」：这条线走的是本机真实出口。"""
    try:
        op = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        req = urllib.request.Request("https://myip.ipip.net",
                                     headers={"User-Agent": UA})
        with op.open(req, timeout=timeout) as r:
            txt = r.read(500).decode("utf-8", "replace")
        m = re.search(r"(\d{1,3}(?:\.\d{1,3}){3})", txt)
        return m.group(1) if m else "?"
    except Exception:
        return "?"


# 出口探测域名：必须确定走代理。
# 为什么不能用 ipinfo.io：它在 pacroute.DIRECT 里被强制直连（TUN 规则里也有
# `{"domain_suffix": pacroute.DIRECT, "outbound": "direct"}`），拿它测出口等于
# 测本机 —— 2026-12-01 用户机器上体检打印「TUN 出口 175.153.160.165 CN」（那是
# 他自己的大陆 IP），却判 OK，就是这么来的。
# 下面三个域名都不在 DIRECT / DOMESTIC / SENSITIVE / STEAM_DIRECT 里，会落到
# 默认代理链，测到的才是节点出口。cloudflare trace 排第一：它是唯一直接给出
# 国家码（loc）的源，另外两个只给 IP。
EXIT_PROBES = (
    # 首选同时回 IP 与国家码的源：体检要判「出口国家是否在 Google 不支持列表里」，
    # 只回 IP 的源等于只做了一半判据（实测只问 ipify 时显示 `出口 x.x.x.x ??`）。
    # 它也必须在 tun_mode.EXIT_PROBE_DOMAINS 里被显式钉到代理，否则会被 geoip-cn
    # 判成国内而直连，测到的又是本机 IP。
    "https://api.ip.sb/geoip",
    "https://api.ipify.org/?format=json",
    "https://ifconfig.me/all.json",
)


# 只有两个字母的才是 ISO 国家码；其余源（ip.sb 之类）回的是国家全名。
# 这里把「AI 站点会被判不支持」的那些全名映射到码，否则 `cc in UNSUPPORTED_REGIONS`
# 永远不成立 —— 体检会在出口真的落在中国/俄罗斯时照样报 OK（2026-12-02 实测：
# ip.sb 返回 "THE NETHERLANDS"，只取 country 字段时地区判据完全失效）。
_COUNTRY_NAMES = {
    "china": "CN", "hong kong": "HK", "macao": "MO", "macau": "MO",
    "iran": "IR", "north korea": "KP", "syria": "SY", "cuba": "CU",
    "russia": "RU", "belarus": "BY",
    # 常见且支持的地区，映射出来是为了让体检文案可读，不是为了判 bad
    "netherlands": "NL", "the netherlands": "NL", "united states": "US",
    "japan": "JP", "singapore": "SG", "germany": "DE", "united kingdom": "GB",
    "france": "FR", "canada": "CA", "australia": "AU", "south korea": "KR",
}


def _norm_country(value):
    """国家码/国家名 -> ISO-2；判不出返回 ""（宁可显示未知，也不要假装通过）。"""
    text = str(value or "").strip()
    if not text:
        return ""
    if len(text) == 2:
        return text.upper()
    return _COUNTRY_NAMES.get(text.lower(), "")


def _parse_exit(url, body):
    """从一个探测响应里取 (出口 IP, 国家码)；取不到返回 ("", "")。"""
    if "cdn-cgi/trace" in url:
        data = dict(line.split("=", 1) for line in body.splitlines() if "=" in line)
        return data.get("ip", ""), _norm_country(data.get("loc"))
    try:
        data = json.loads(body)
    except ValueError:
        return "", ""
    if not isinstance(data, dict):
        return "", ""
    ip = data.get("ip") or data.get("ip_addr") or ""
    # country_code 优先：它是 ISO-2，country 可能是全名（含 The/大写变体）
    cc = (data.get("country_code") or data.get("countryCode")
          or data.get("country") or "")
    return ip, _norm_country(cc)


def probe_exit(port=None, timeout=10):
    """经指定出口探测 (出口 IP, 国家码)。

    port=None 表示「不加 ProxyHandler」：TUN 模式靠虚拟网卡透明接管；分流模式下
    这也是真实的直连路径。多源依次回退 —— 单一数据源被限流会返回 429，旧版因此
    把整条检查误判成红。

    拿到 IP 但没拿到国家码时会继续问下一个源：ipify 只回 IP，而「出口国家是否在
    Google 不支持列表里」是这条检查的一半判据，没有国家码等于只做了一半。
    实测 2026-12-02：只问 ipify 时体检显示 `TUN 出口 x.x.x.x ??`，地区判据形同虚设。
    """
    ip, cc = "", ""
    for url in EXIT_PROBES:
        try:
            with _open(url, port, timeout) as r:
                body = r.read(4000).decode("utf-8", "replace")
        except Exception:
            continue
        found_ip, found_cc = _parse_exit(url, body)
        if found_ip and not ip:
            ip = found_ip
        if found_cc:
            return ip or found_ip, found_cc
    return ip, cc


def check_exit_identity():
    """出口身份：测到的必须真的是代理出口，且不在 AI 站点的封禁地区。

    旧版在 TUN 模式下用 ipinfo.io 探出口，而它在 pacroute.DIRECT 里被强制直连，
    所以永远测到本机 IP 还判 OK —— 这是「体检假绿」的第一块砖。两条判据：
      1. 出口 IP 不能等于直连 IP：相等说明请求根本没走代理（或 TUN 没接管）。
         用户可能用手机热点、手机自身在跑 VPN，「直连」也可能是境外，所以只判
         「相同 = FAIL，不同 = OK」，但把两个 IP 都打印出来方便判断。
      2. 出口国家码不能在 google_gate.UNSUPPORTED（CN/HK/MO/IR/KP/SY/CU/RU/BY），
         否则 Gemini / AI Studio / Antigravity 会被 Google 判地区不支持。
    """
    tun = tun_on()
    label = "TUN 出口" if tun else "代理出口(2101)"
    exit_ip, cc = probe_exit(None if tun else GEN)
    if not exit_ip:
        return "FAIL", "%s 探测失败：拿不到出口 IP（节点或链路有问题，无法确认是否走代理）" % label
    direct_ip = cn_ip()
    detail = "%s %s %s" % (label, exit_ip, cc or "??")
    if direct_ip and direct_ip != "?":
        detail += "，直连 %s" % direct_ip
        if direct_ip == exit_ip:
            return "FAIL", detail + " <- 出口 IP 等于本地直连 IP，代理没生效"
    else:
        detail += "，直连基线不可用（跳过 IP 对比）"
    if cc and cc in UNSUPPORTED_REGIONS:
        return "FAIL", detail + " <- 出口在 %s，AI 站点会被判地区不支持" % cc
    return "OK", detail


def check_static():
    """Apps that ignore PAC (NVIDIA/printer installers, some UWP) read this."""
    if tun_on():
        return "OK", "TUN 模式：全部程序透明接管，无需静态代理"
    try:
        ok = sysstate.static_ok(CLI)
        srv = sysstate.inet_get("ProxyServer") or ""
        en = sysstate.inet_get("ProxyEnable")
    except Exception as e:
        return "WARN", "静态代理检查异常: %r" % (e,)
    if ok:
        return "OK", "ProxyEnable=1 ProxyServer=%s（驱动下载器走这里）" % srv
    return "WARN", ("静态兜底缺失: ProxyEnable=%s ProxyServer=%r；"
                    "不认 PAC 的安装器会直连并可能 0 字节失败" % (en, srv))


def check_watchdog():
    if tun_on():
        return "OK", "TUN 模式无看门狗；节点由 urltest 自动切换"
    try:
        with io.open(STATUS, encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        return "WARN", "读不到 watchdog_status.json（看门狗没跑过？）"
    try:
        pid = int(io.open(A.data("watchdog.pid")).read().strip())
        import proxyctl as P
        # PID 会被复用：必须确认这个 pid 现在真的是 python，否则「存活」是假象
        live = P.pid_image(pid).lower().startswith("python")
    except Exception:
        pid, live = 0, False
    age = ""
    try:
        t = time.mktime(time.strptime(st["at"], "%Y-%m-%dT%H:%M:%SZ")) - time.timezone
        age = "%.0f 分钟前更新" % ((time.time() - t) / 60.0)
    except Exception:
        pass
    detail = "pid=%s %s rebuilds=%s err=%s" % (
        pid, "存活" if live else "未运行", st.get("rebuilds"), st.get("last_error") or "-")
    if not live:
        return "FAIL", detail + "（退出组坏了不会自愈）"
    return "OK", detail + (" " + age if age else "")


def check_ai_exit():
    """AI / Google 家族当前钉在哪颗出口上，最近一次实测是什么时候。

    为什么要单独一行：urltest 按延迟选，而「被 Google 判地区不支持」的节点延迟更低，
    于是系统会稳定地待在最差的那颗上（2026-12-02 实测：组里混着 bad 节点，
    urltest 偏偏选中它，AI Studio 直接跳「available regions」）。
    现在由 ai_exit_guard 把整族钉到一颗验证过的出口；这里只做可读性输出，
    真正的复核在维护进程里做，不在这里重复联网。
    """
    pin_path = A.data("google_pin.json")
    try:
        with io.open(pin_path, encoding="utf-8") as stream:
            pin = json.load(stream) or {}
    except Exception:
        pin = {}
    tag = pin.get("tag") or ""
    if not tag:
        return ("WARN",
                "还没有固定出口（google_pin.json 不存在）；AI 站点可能被 urltest 换到坏节点",
                None)
    try:
        age = time.time() - float(pin.get("at") or 0)
    except (TypeError, ValueError):
        age = -1
    surfaces = pin.get("surfaces") or {}
    verdict = ", ".join("%s=%s" % (k, v) for k, v in surfaces.items()) or "无记录"
    detail = "钉在 %s（%s），最近复核 %s 前：%s" % (
        tag, pin.get("key") or "?", _age_text(age), verdict)
    if age < 0 or age > 900:
        return ("WARN", detail + " <- 超过 15 分钟没复核，维护进程可能没在跑", None)
    if any(v != "ok" for v in surfaces.values()):
        return ("WARN", detail + " <- 最近一次复核不是全通过", None)
    return ("OK", detail, None)


def _age_text(seconds):
    if seconds < 0:
        return "未知"
    if seconds < 90:
        return "%.0f 秒" % seconds
    if seconds < 5400:
        return "%.0f 分钟" % (seconds / 60.0)
    return "%.1f 小时" % (seconds / 3600.0)


def check_policy_sources():
    """三份策略副本（policy.py / pacroute.py / RoutingPolicy.java）必须同源。

    2026-12-09 踩过：policy.py 加了 workbuddy.ai，pacroute.py 还留着手抄旧表，
    配置按旧表把请求丢给了国外节点；2026-12-10 又踩过 policy.py 生成出 `true`
    导致 import 直接崩。
    """
    import pacroute
    import policy
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    try:
        data = json.load(io.open(os.path.join(root, "shared", "routing-policy.json"),
                                 encoding="utf-8"))
    except (OSError, ValueError):
        return "FAIL", "shared/routing-policy.json 读不到"
    src = set(data.get("domestic") or [])
    diffs = []
    if set(policy.DOMESTIC) != src:
        diffs.append("policy.py 差 %d 条" % len(set(policy.DOMESTIC) ^ src))
    if set(pacroute.DOMESTIC) != src:
        diffs.append("pacroute.py 差 %d 条" % len(set(pacroute.DOMESTIC) ^ src))
    java = os.path.join(root, "phone", "src", "com", "luhui", "phoneproxy", "RoutingPolicy.java")
    if os.path.isfile(java):
        text = io.open(java, encoding="utf-8").read()
        missing = [d for d in src if '"%s"' % d not in text]
        if missing:
            diffs.append("RoutingPolicy.java 缺 %d 条" % len(missing))
    if diffs:
        return "FAIL", "；".join(diffs) + " -> python tools/sync_policy.py"
    return "OK", "三端一致（%d 条国内域名）" % len(src)


CHECKS = [
    ("TUN 模式", check_tun),
    ("策略来源", check_policy_sources),
    ("出口端口", check_ports),
    ("PAC 内容", check_pac),
    ("系统代理", check_env),
    ("系统静态代理", check_static),
    ("逐站实测", check_sites),
    ("出口身份", check_exit_identity),
    ("AI 出口", check_ai_exit),
    ("看门狗", check_watchdog),
]


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--json", action="store_true", help="输出 JSON")
    a = ap.parse_args(argv)
    results = []
    for name, fn in CHECKS:
        try:
            state, detail, *extra = fn()
        except Exception as e:
            state, detail, extra = "FAIL", "检查自身异常: %r" % (e,), []
        results.append({"check": name, "state": state, "detail": detail, "rows": extra[0] if extra else None})

    worst = "OK"
    for r in results:
        if r["state"] == "FAIL":
            worst = "FAIL"
        elif r["state"] == "WARN" and worst == "OK":
            worst = "WARN"

    if a.json:
        data = {"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "verdict": worst, "checks": results}
        print(json.dumps(data, ensure_ascii=False, indent=1))
    else:
        icon = {"OK": "[OK]  ", "WARN": "[WARN]", "FAIL": "[FAIL]"}
        print("=" * 72)
        print(" 代理体检  %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        print("=" * 72)
        for r in results:
            print("%s %-8s %s" % (icon[r["state"]], r["check"], r["detail"]))
            for row in (r["rows"] or []):
                if isinstance(row, dict):
                    print("         %s %-12s %s" % (icon[row["state"]], row["name"], row["note"]))
        print("-" * 72)
        if worst == "OK":
            # 旧的「清浏览器缓存」是误导：这里的 OK 只代表「链路 + 出口地区通过」，
            # 不等于浏览器一定能打开（Cloudflare 挑战、登录态、扩展都可能拦）。
            print("结论：链路与出口地区都通过（出口不在 AI 站点不支持地区）。")
            print("      浏览器仍异常时，跑 python deep_browser.py 做真实浏览器抽检。")
        elif worst == "WARN":
            print("结论：链路通，但有降级项（见上面 WARN）：页面内容没确认成可用，")
            print("      或命中 Cloudflare 挑战页。先用浏览器本体复核，不要当成已修好。")
        else:
            print("结论：按行序从上往下，第一个 FAIL 就是根因；下面的是它的后果。")
            print("      修法：python autoroute.py --apply 重建 PAC；")
            print("            出口缺失则重跑 启动代理.bat 让看门狗重建出口组；")
            print("            出口地区被判不支持则换节点（python bestroute.py --apply）。")
        print("-" * 72)

    try:
        os.makedirs(os.path.dirname(OUT), exist_ok=True)
        with io.open(OUT, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"at": time.strftime("%Y-%m-%dT%H:%M:%S"), "verdict": worst,
                       "checks": results}, f, ensure_ascii=False, indent=1)
    except OSError:
        pass
    return 2 if worst == "FAIL" else (1 if worst == "WARN" else 0)


if __name__ == "__main__":
    sys.exit(main())
