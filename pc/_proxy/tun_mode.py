# -*- coding: utf-8 -*-
"""Optional TUN global mode: every app, including ones that ignore PAC/WinINET.

Split mode (default) covers browsers and CLI tools.  UWP apps, some launchers
and Windows services only use WinHTTP/raw sockets and can never see 127.0.0.1
proxies (AppContainer loopback restriction), so they need a real virtual
adapter.  This module:

  start   build sing-box_tun.json from the pinned exits, ask for UAC once,
          launch sing-box with a Wintun adapter, prove the adapter exists
  stop    kill that sing-box (after image+cmdline checks), remove markers
  status  one line for the doctor

The split-mode stack is stopped first, so the two modes never fight over the
same ports.  Everything TUN changes (adapter + routes) is owned by the
sing-box process and disappears with it.
"""
import ctypes
import io
import json
import os
import re
import socket
import subprocess
import sys
import time

import app_paths as A
import config_transaction
import control_secret
import site_routing
import probe_inbound
import singbox_compat
import process_identity as I

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import pacroute            # noqa: E402
import proxyctl as P       # noqa: E402

PINNED = A.data("singbox_pinned.json")
CFG = A.data("singbox_tun.json")
# 「AI / Google 家族固定走哪一颗」。ai_exit_guard 写、build_config 读。
# 为什么需要它：grp-google-auto 是 urltest，按**延迟**选；而被 Google 判地区不支持的
# 免费节点恰恰延迟更低（离得近），于是 urltest 会稳定地选中最差的那颗 —— 2026-12-02
# 实测组成员 ['g4','g5','g6','g7']，g6/g7 被闸门判 bad，urltest 偏偏选 g6，
# 用户浏览器里就是「Gemini/AI Studio 地区不支持」。AI 站点要的是**稳定**而不是最快：
# 固定一颗验证过的出口，掉线才换，账号会话也不会出现地区跳变。
GOOGLE_PIN = A.data("google_pin.json")

# 需要用 DoH 解析的域名：Google 全线（污染最严重）+ AI 站。
# 实测吞吐从高到低（2026-11-21 12:05，2MB 上行：547 / 435 / 397 / 322 / 128 KB/s，
# 其余两颗 161 / 128 且延迟 4s）。urltest 只看延迟，会挑到 4s 那颗，
# 所以所有分组都按这张表排序，慢节点排到最后兜底。
NODE_PREFER = ["172.233.129.65", "172.235.37.168", "172.233.129.172",
               "172.233.142.149", "88.216.214.159",
               "172.104.48.194", "172.105.203.15"]

# Amazon / AWS 的下载链路（Quick 安装包、S3、CloudFront）。2026-11-22 实测：
# 同一条 aws.amazon.com 页面，grp-any 挑中的节点只有 10.8 KB/s（30s 还没下完），
# 经专用出口组是 99~129 KB/s。所以这块单独指到 grp-amazon（AWS 同源探针）。
AMAZON_DL = ["amazon.com", "amazonaws.com", "awsstatic.com", "awsstatic.net",
             "aws.dev", "a2z.com", "media-amazon.com", "ssl-images-amazon.com"]

GOOGLE_DNS = ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
              "gvt1.com", "ggpht.com", "youtube.com", "ytimg.com", "googlevideo.com",
              "withgoogle.com", "google.dev",
              # 这些域名和 Google 一样被污染（会解析成 Facebook 或 103.252.x 的地址），
              # 必须走 DoH；不在名单里的域名则退回系统解析 —— 见下面 final 的取舍。
              "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
              # claude.com 是 2025 年后的新主域（原来只有 claude.ai）；漏掉它会退回系统
              # 解析，拿到被污染的地址，表现是「浏览器能开 claude.ai、claude.com 打不开」。
              "anthropic.com", "claude.ai", "claude.com", "huggingface.co", "hf.co",
              "x.ai", "grok.com", "x.com", "twitter.com", "t.co", "twimg.com",
              "perplexity.ai", "antigravity.google"]
PID = A.data("tun.pid")
IDENTITY = A.data("tun.identity.json")
ACTIVE = A.data("TUN_ACTIVE")
RESULT = A.data("tun_result.json")
STARTED = A.data("tun_started.txt")
LOG = A.data("logs", "tun.log")
SB_LOG = A.data("logs", "tun_singbox.log")
IFACE = "pcproxy"
TUN_ADDR = "172.19.0.1/30"
# Project-owned controller port.  9090 is the Clash default and 19091 was used
# by legacy portable copies; a protected legacy listener on either port must
# not prevent a new installation from starting its own control API.
CLASH_PORT = 19092
# 本次 build_config 的 Google 闸门摘要（供日志/维护线程读）
GATE_SUMMARY = {"ok": 0, "members": 0}
# Google 全家（不含 AI 子站，它们在 pacroute.GOOGLE_APP）。2026-11-23：Gemini 页面会同时请求
# accounts.google.com / www.google.com / gstatic 等，以前这些走 grp-any、和 gemini.google.com
# 走的 grp-google 不是同一个出口；只要其中一个出口在 Google 眼里是「不支持地区」，账号会话
# 和 Gemini 一起被判不支持。现在 Google 全家统一走 grp-google（已过地区闸门的出口）。
GOOGLE_FAMILY = ["google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
                 "gvt1.com", "gvt2.com", "gvt3.com", "ggpht.com", "googlevideo.com",
                 "youtube.com", "ytimg.com", "youtu.be", "youtube-nocookie.com",
                 "withgoogle.com", "google.dev", "goo.gl", "g.co", "google",
                 "google-analytics.com", "googletagmanager.com", "googlesyndication.com",
                 "doubleclick.net", "recaptcha.net", "googleadservices.com",
                 "gemini.google", "notebook.google", "labs.google", "antigravity.google"]
GEOIP_SRS = os.path.join(HERE, "rulesets", "geoip-cn.srs")
# 「我的出口 IP 是多少」这类回显服务。必须显式走代理，否则它们可能因为 anycast
# 被 geoip-cn 判成国内而直连，体检拿到的就是本机 IP —— 这正是 2026-12-01 之前
# 「体检全绿但代理其实没生效」的成因。doctor.EXIT_PROBES 用的是同一批域名。
EXIT_PROBE_DOMAINS = ["ipify.org", "ifconfig.me", "ip.sb", "ippure.com"]
CREATE_NO_WINDOW = 0x08000000


def log(*a):
    line = time.strftime("%Y-%m-%d %H:%M:%S ") + " ".join(str(x) for x in a)
    # Write the file FIRST: an elevated child may inherit a console handle it
    # cannot print to, and a failing print() used to abort log() before the
    # line ever reached the file, leaving the parent with nothing to show.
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


def write_result(rc, msg):
    try:
        with io.open(RESULT, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"rc": int(rc), "msg": msg, "at": time.time()}, f,
                      ensure_ascii=False)
    except OSError:
        pass


def is_admin():
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def elevate(args, wait=90):
    """Re-run ourselves elevated; the child writes tun_result.json.

    The child runs in its own (elevated) console, so without streaming its log
    the user stares at an empty window for a minute and cannot tell whether it
    is working or stuck.  Tail logs/tun.log and print it live, the same way
    split mode shows its progress.
    """
    try:
        os.remove(RESULT)
    except OSError:
        pass
    try:
        os.remove(STARTED)
    except OSError:
        pass
    exe = sys.executable
    params = subprocess.list2cmdline([os.path.join(HERE, "tun_mode.py")]
                                     + list(args) + ["--admin",
                                                     "--result", RESULT])
    # Start from the current end of file: only show what this run produces.
    try:
        pos = os.path.getsize(LOG)
    except OSError:
        pos = 0
    rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params,
                                             HERE, 0)
    if rc <= 32:
        return 1, "UAC 被取消或无法提权 (ShellExecute=%d)" % rc

    # ShellExecuteW also returns >32 when the user cancels UAC (1223), so the
    # return code alone cannot tell "running" from "never started".  The child
    # drops a marker as its first action; no marker in 12s means UAC was not
    # confirmed, and waiting the full timeout would just hide the real problem.
    t_start = time.time()
    while time.time() - t_start < 12 and not os.path.isfile(STARTED):
        time.sleep(0.3)
    if not os.path.isfile(STARTED):
        return 1, ("UAC 未确认：12 秒内没有提权进程启动。若没看到弹窗，"
                   "请看任务栏闪烁的盾牌图标并点「是」，然后重试。")

    def pump():
        nonlocal pos
        try:
            with io.open(LOG, "r", encoding="utf-8", errors="replace") as f:
                f.seek(pos)
                chunk = f.read()
                pos = f.tell()
        except OSError:
            return
        if not chunk:
            return
        try:
            sys.stdout.write(chunk)
            sys.stdout.flush()
        except UnicodeEncodeError:
            enc = sys.stdout.encoding or "gbk"
            sys.stdout.write(chunk.encode(enc, "replace").decode(enc, "replace"))
            sys.stdout.flush()

    t0 = time.time()
    while time.time() - t0 < wait:
        pump()
        if os.path.isfile(RESULT):
            time.sleep(0.2)
            pump()
            try:
                with io.open(RESULT, encoding="utf-8") as f:
                    j = json.load(f)
                return int(j.get("rc") or 0), j.get("msg") or ""
            except Exception:
                break
        time.sleep(0.4)
    pump()
    return 1, "提权后的进程没有回报结果（%.0fs），请看 logs/tun.log" % wait


# ------------------------------------------------------------------ config
# 站点专用 selector 的兜底出口组。默认值交给「组」而不是某一颗节点，是因为
# 2026-12-01 的实测状态：chatgpt/claude/gemini/aistudio 四个站点全被钉在
# maint-000000 上，那颗节点对 claude.ai 与 grok.com 是 TLS 握手就断
# （site-health.json: failures=100/101，verdict=failed），而替换逻辑因为找不到
# 别的「合格」候选，failover 返回 None，站点就永远卡在坏节点上 —— 用户看到的
# 就是「CLAUDE 没网」。组是自愈的（urltest 会在成员里挑活的），钉死单节点不是。
SITE_FALLBACK = {
    "site-gemini-aistudio": "grp-google",
    # 2026-12-09：Claude 不能用 grp-any。urltest 的探针是 gstatic，它只看延迟，
    # 会挑中「延迟低但根本连不上 claude.ai」的节点（实测 g0 131.123.13.211 对
    # claude.ai 是 000 直接超时），用户看到的就是「CLAUDE 打不开」。
    # 改成按 claude.ai 自己的地址探测的专用组，连不上的节点会被 urltest 跳过。
    "site-claude": "grp-claude",
    "site-chatgpt-codex": "grp-chatgpt",
    "site-grok": "grp-grok",
    "site-x": "grp-x",
}

# 每个 AI 站一条专用 urltest 的探针地址，定义在 site_routing 里（分流模式共用）。
AI_SITE_PROBES = site_routing.AI_SITE_PROBES
# 浏览器真实验证过的出口有效期。与 route_controller 的
# limits.browser_verified_ttl_seconds 保持一致（6 小时），免费节点换手快，
# 两天前的「能用」比没有结论更误导。
BROWSER_VERIFIED_TTL = 6 * 3600


def browser_verified_tags(now=None):
    """route-state.json 里浏览器实测通过、且没过期的节点 tag 集合。"""
    now = time.time() if now is None else now
    try:
        with io.open(A.data("route-state.json"), encoding="utf-8") as f:
            data = json.load(f) or {}
    except Exception:
        return set()
    raw = data.get("browser_verified") or {}
    if not isinstance(raw, dict):
        return set()
    out = set()
    for tag, at in raw.items():
        try:
            if 0 < now - float(at) <= BROWSER_VERIFIED_TTL:
                out.add(str(tag))
        except (TypeError, ValueError):
            continue
    return out


def load_google_pin():
    """读 google_pin.json，返回 (tag, key)。

    **必须用 key 反查 tag**：tag 是位置编号（g0..g9），池子一重建就整套重新分配。
    只认 tag 的话，pin 写着 g4、实际验证过的却是 172.236.227.60（重建后变成 g6），
    就会把 Google 钉到一颗**完全没验证过**的节点上 —— 2026-12-02 实测正是这样：
    文件里 tag=g4/key=172.236.227.60，而 g4 已经换成另一颗服务器。
    返回 ("", "") 表示没有可用 pin。
    """
    try:
        with io.open(GOOGLE_PIN, encoding="utf-8") as f:
            data = json.load(f) or {}
    except Exception:
        return "", ""
    tag = data.get("tag") if isinstance(data.get("tag"), str) else ""
    key = data.get("key") if isinstance(data.get("key"), str) else ""
    return tag, key


def load_site_pin_pin(site_key):
    """读 SitePinGuard 的落盘记录 -> (tag, server:port key)。找不到返回 ("", "")。"""
    try:
        with io.open(A.data("site_pin_%s.json" % site_key), encoding="utf-8") as f:
            data = json.load(f) or {}
        tag = data.get("tag") if isinstance(data.get("tag"), str) else ""
        key = data.get("key") if isinstance(data.get("key"), str) else ""
        return tag, key
    except Exception:
        return "", ""


def site_selectors(node_tags, defaults, verified=None, have_google_group=True, pins=None):
    """站点 selector：默认走「组」，只有浏览器验证过的节点才配当默认值。

    为什么不让 `preferred` 直接当默认：`preferred` 是 failover 写下来的历史选择，
    没有证据表明它现在还能用；而 selector 的 default 一旦指向死节点，Clash API
    又切不走（候选全不合格时 failover 返回 None），站点就永久断网。
    """
    verified = browser_verified_tags() if verified is None else set(verified)
    pins = pins or {}
    groups = site_routing.selector_outbounds(node_tags, defaults)
    for sel in groups:
        tag = sel.get("tag")
        fallback = SITE_FALLBACK.get(tag, "grp-any")
        if not have_google_group and fallback == "grp-google":
            fallback = "grp-any"
        members = [t for t in (sel.get("outbounds") or []) if isinstance(t, str)]
        if fallback and fallback not in members:
            members = [fallback] + members
        preferred = sel.get("default")
        # pins 是运行期实测选出来的「就它了」，优先级高于兜底组：
        # 有 pin 时整站（含 Gemini 与 AI Studio）都跟着同一颗出口走，
        # 没 pin 才退回组自愈。
        pinned = pins.get(tag)
        if pinned and pinned in members:
            preferred = pinned
        elif not (preferred in verified and preferred in members):
            preferred = fallback if fallback in members else (
                members[0] if members else preferred)
        sel["outbounds"] = members
        sel["default"] = preferred
    return groups


def build_config():
    try:
        with io.open(PINNED, encoding="utf-8") as f:
            base = json.load(f)
    except Exception as e:
        raise SystemExit("读不到 singbox_pinned.json: %r（先跑一次启动代理）" % (e,))
    # 2026-12-01 事故：订阅里一颗 vless 节点带 flow=xtls-rprx-vision-udp443（Xray 专有，
    # sing-box 不认），整份配置在 check 阶段直接 FATAL，用户看到的是「TUN 再也开不起来」。
    # 一颗坏节点没有资格否掉整条隧道：先逐颗规范化，不合格的直接丢，而不是让 check 失败。
    outbounds, compat_notes = singbox_compat.normalize_outbounds(base.get("outbounds") or [])
    if compat_notes:
        print("[compat] " + "; ".join(compat_notes[:10]))
        log("[compat] 规范化出站 %d 项: %s" % (len(compat_notes), "; ".join(compat_notes[:10])))
    tags = {o.get("tag") for o in outbounds}
    for need in ("grp-general", "grp-any", "direct"):
        if need not in tags:
            raise SystemExit("singbox_pinned.json 缺少出口 %s，先跑一次启动代理" % need)

    # Google AI 的地区闸门跟 IP 走。这里不再串分流模式的 2098 单进程：
    # AI 组直接由 TUN 自己的 pinned 节点组成，urltest 负责探测和切换，
    # 少一个进程、少一个端口，也不会因为 2098 没起来就把 AI 域名全丢给兜底组。
    #
    # Never make the AI path a single outbound: a free node dies within minutes
    # and a direct rule would leave the browser spinning forever (no fallback
    # inside TUN, unlike the PAC chain).  urltest measures every member and
    # skips the ones that stop answering.
    google_bad = set()
    try:
        with io.open(A.data("google_bad.json"), encoding="utf-8") as f:
            google_bad = {str(x).lower() for x in (json.load(f) or [])}
    except Exception:
        pass
    # “延迟”和“吞吐”在这批免费节点上完全不是一回事：urltest 按延迟挑中的
    # 那颗，实测 1MB 只有 33 KB/s；页面能开，大文件传不动。
    # 吞吐数据来自 rescan.py 的深测（node_deep.json 的 dl_kbps）。用文件而不是
    # 写死 IP：用户每跑一次「重新扫描节点」，这里就自动跟着换，不会失配。
    deep = {}
    deep_loc = {}
    deep_github = set()
    try:
        with io.open(A.data("node_deep.json"), encoding="utf-8") as f:
            for row in (json.load(f) or {}).get("rows") or []:
                server = str(row.get("server") or "").lower()
                if row.get("dl_status") == 200 and (row.get("dl_kbps") or 0) > 0:
                    deep[server] = float(row["dl_kbps"])
                loc = str(row.get("loc") or "").upper()
                if loc:
                    deep_loc[server] = loc
                if row.get("github_ok"):
                    deep_github.add(server)
    except Exception:
        deep = {}

    # 出口落在中国大陆/香港/澳门的节点，对「翻墙」这件事没有任何价值：
    # 它连不上被墙的站点，只是延迟低、测速好看。2026-12-02 实测：分流模式的
    # 「网页」组出口是 39.108.113.127（CN），用户看到的就是「代理开着但网站打不开」。
    # 有别的选择时一律剔除；一个都没有才退回全部（总比完全没有出口强）。
    BLOCKED_EXIT = {"CN", "HK", "MO"}

    def _blocked_exit(o):
        return deep_loc.get((o.get("server") or "").lower(), "") in BLOCKED_EXIT

    def _speed(o):
        return deep.get((o.get("server") or "").lower(), 0.0)

    def _rank(o):
        """升序：先按深测吞吐降序；没有深测的按静态表，最后按 tag。"""
        speed = _speed(o)
        if speed > 0:
            return (0, -speed, o.get("tag") or "")
        server = (o.get("server") or "").lower()
        try:
            return (1, NODE_PREFER.index(server), o.get("tag") or "")
        except ValueError:
            return (2, 0, o.get("tag") or "")

    # google_bad.json 只对 AI 组生效：它是“Gemini 拒绝”的历史名单，拿来
    # 过滤通用组会误杀后来变快的节点。没有深测数据时，其他组以前也吃这份
    # 名单，现在统一改为只影响 grp-google，行为由下面的探针兜底。
    candidates = [o for o in outbounds
                  if (o.get("tag") or "").startswith("g")
                  and o.get("type") not in ("urltest", "direct")]
    outbound_ok = [o for o in candidates if not _blocked_exit(o)]
    if outbound_ok:
        candidates = outbound_ok
    else:
        log("[!] 所有候选出口都在 CN/HK/MO（或国家未知），没有可用的境外出口")
    ranked = sorted(candidates, key=_rank)
    google_ranked = [o for o in ranked
                     if (o.get("server") or "").lower() not in google_bad]
    if not google_ranked:
        google_ranked = ranked
    # 2026-11-23：Google 地区闸门（google_gate.py）。Google 用自己的地理库判地区，
    # cloudflare 说 US 的免费节点在 Google 眼里可能是伊朗（Gemini「不支持你所在的地区」）。
    # 有「ok」结论时 grp-google 只用 ok 的节点；没有就至少排除「bad」的。
    try:
        import google_gate
        _gate = google_gate.load()
    except Exception:
        _gate = {}
    _gate_ok = [o for o in google_ranked if _gate.get(google_gate.node_key(o)) == "ok"] if _gate else []
    # 2026-12-01：闸门现在把「Gemini 页面根本拿不到」判成 err（以前会误判成 ok）。
    # err 和 bad 都不该进 AI 组 —— 一个连页面都送不回来的出口，放进去只会让
    # urltest 探到 robots.txt 的 200 就选中它，用户端表现就是「Gemini 一直转圈」。
    _gate_clean = ([o for o in google_ranked
                    if _gate.get(google_gate.node_key(o)) not in ("bad", "err")]
                   if _gate else list(google_ranked))
    if len(_gate_ok) >= 3:
        google_ranked = _gate_ok
    elif _gate_ok:
        # 只有一两个 ok 时别把组缩成单点：ok 的排前面，后面补上没测出结论的（排除 bad/err）
        google_ranked = _gate_ok + [o for o in _gate_clean if o not in _gate_ok]
    elif _gate_clean:
        google_ranked = _gate_clean
    GATE_SUMMARY["ok"] = len(_gate_ok)
    GATE_SUMMARY["members"] = len(google_ranked)
    # 「就用这一颗」：优先那颗粒已经被运行期实测过的出口 —— 用 key（server:port）
    # 反查当前 tag，因为 tag 会随池子重建重新分配。找不到就把 pin 当没用过。
    _pin_tag, _pin_key = load_google_pin()
    _ok_tags = [o.get("tag") for o in google_ranked
                if _gate.get(google_gate.node_key(o)) == "ok" and o.get("tag")]
    google_pick = ""
    if _pin_key:
        for o in google_ranked:
            if google_gate.node_key(o) == _pin_key and o.get("tag") in _ok_tags:
                google_pick = o.get("tag")
                break
    if not google_pick and _pin_tag in _ok_tags:
        google_pick = _pin_tag
    if not google_pick and _pin_key and not _gate:
        # 2026-12-09：闸门结论只有 6 小时有效期。过期后原来会得到 google_pick=""，
        # grp-google 于是退回「没验证过」的 urltest —— 等于把 Gemini / AI Studio
        # 悄悄丢到一颗可能被判「不支持你所在的地区」的节点上，用户只看到转圈。
        # 过期时沿用上次真正验证过的那一颗，等下一轮闸门刷新再纠正。
        for o in google_ranked:
            if google_gate.node_key(o) == _pin_key and o.get("tag"):
                google_pick = o.get("tag")
                print("[ai] Google 闸门结论已过期，沿用上次验证过的 %s（%s）"
                      % (google_pick, _pin_key))
                break
    # 「稳定优先」不等于「钉死在一颗慢节点上」：pin 可能已经明显变慢，而池里
    # 有同样过闸门、快得多的节点。deep 里的 dl_kbps 是实测吞吐，直接用，
    # 不额外消耗流量。倍率定 2 倍：避免在两个差不多的节点之间来回跳。
    if google_pick and _ok_tags:
        _fastest = _ok_tags[0]          # google_ranked 已按深测吞吐降序
        if _fastest != google_pick:
            cur_kbps = _speed(next((o for o in google_ranked
                                    if o.get("tag") == google_pick), {}))
            fast_kbps = _speed(next((o for o in google_ranked
                                     if o.get("tag") == _fastest), {}))
            if fast_kbps > 0 and (cur_kbps <= 0 or fast_kbps >= 2 * cur_kbps):
                print("[ai] %s 实测 %.0f KB/s，改用更快的 %s（%.0f KB/s）"
                      % (google_pick, cur_kbps, _fastest, fast_kbps))
                google_pick = _fastest
    if not google_pick and _ok_tags:
        google_pick = _ok_tags[0]
    GATE_SUMMARY["pick"] = google_pick

    def _usable(pool):
        """深测吞吐前 4 颗，且不低于最快那颗的 1/4（低于这个没有实用价值）。"""
        have = [o for o in pool if _speed(o) > 0]
        if not have:
            return pool[:4]
        best = _speed(have[0])
        keep = [o for o in have if _speed(o) >= best * 0.25][:4]
        return keep if len(keep) >= 2 else have[:2]

    fast_all = _usable(ranked)
    google_fast = _usable(google_ranked)
    gmembers = [o.get("tag") for o in google_fast if o.get("tag")]
    for o in google_ranked:
        tag = o.get("tag")
        if tag and tag not in gmembers:
            gmembers.append(tag)
    if gmembers:
        # 探针必须用 Gemini 自己的地址：gstatic 谁都能过，但 Google 对
        # gemini.google.com 有独立的地区/IP 判定，用 gstatic 探出来的“最快”
        # 节点恰恰可能是被 Gemini 拒绝的那颗（实测 9 颗里有 2 颗是这种）。
        # 2026-11-23：grp-google 改成 selector（默认 = 自动组 grp-google-auto）。这样 Clash API
        # 可以临时把 Google 流量钉到某一个出口上（PUT /proxies/grp-google），用真实浏览器逐个
        # 验证 Gemini 是否「不支持你所在的地区」——这是唯一与用户看到的一致的判据。
        # 2026-12-14：这里原来给 grp-google 塞的是**全部**候选，于是哪怕 pin 记录
        # 是 g6（两面 ok），选择器里仍躺着 g2/g3（闸门 bad）和其它 err —— 运行时
        # 一被 PUT 或缓存恢复就落到 bad 那颗，用户看到「页面能开、模型地区不支持」。
        # AI 组只允许闸门明确 ok 的节点；一颗 ok 都没有时才退回「非 bad/err」。
        _gate_ok_tags = [o.get("tag") for o in google_ranked
                         if _gate.get(google_gate.node_key(o)) == "ok"] if _gate else []
        _gate_clean_tags = [o.get("tag") for o in google_ranked
                            if _gate.get(google_gate.node_key(o)) not in ("bad", "err")] \
            if _gate else []
        _ai_tags = _gate_ok_tags or _gate_clean_tags
        all_tags = [t for t in (o.get("tag") for o in ranked) if t and
                    (not _ai_tags or t in _ai_tags or t == google_pick)]
        # grp-main 的成员：先放 urltest 组当退路，再放钉的那颗，再补全部节点。
        # 必须去重 —— sing-box 对重复成员直接报 "duplicate tag"（测试已钉住）。
        main_members = ["grp-any"]
        for _tag in ([google_pick] if google_pick else []) + all_tags:
            if _tag and _tag not in main_members:
                main_members.append(_tag)
        outbounds = outbounds + [
            {"type": "urltest", "tag": "grp-google-auto",
             "outbounds": gmembers[:10],
             "url": "https://gemini.google.com/robots.txt",
             "interval": "60s", "tolerance": 300},
            {"type": "selector", "tag": "grp-google",
             "outbounds": ["grp-google-auto"] + all_tags,
             # 默认钉到闸门判 ok 的那一颗，而不是 urltest：见 GOOGLE_PIN 的注释。
             "default": google_pick or "grp-google-auto",
             "interrupt_exist_connections": True},
            # 默认出口 = 普通流量，**不跟着 AI 那颗钉**。
            #
            # AI 组必须钉死一颗（地区闸门跟 IP 走，换来换去会让 Gemini 会话翻车），
            # 但普通流量恰恰相反：免费节点几分钟就死一颗，钉死一颗等于「它一死，
            # 全网上不去」，2026-12-03 实测就卡在 41 KB/s 的那颗上。
            # 所以这里默认指向 grp-any（urltest，60 秒重测、按延迟自动切），
            # 但成员已经按「能上 github」筛过 —— 2026-12-02 那次 grp-any=g2 的坑
            # 是「gstatic 通、真实站点不通」，靠成员过滤而不是靠钉死来解决。
            {"type": "selector", "tag": "grp-main",
             "outbounds": main_members,
             "default": "grp-any",
             "interrupt_exist_connections": True},
            # 每个 AI 站一条专用 urltest：探针必须打在站点自己身上。用 gstatic
            # 探出来的「最快」节点很可能连站点的 TLS 都建不起来，用户看到的就是
            # 「某个站打不开」。连不上的成员由 urltest 自动跳过（见 AI_SITE_PROBES）。
            #
            # 成员顺序有讲究：把已验证过 Google 闸门的那一颗放在第一位。urltest
            # 刚启动、还没跑完第一轮探测时是没有「当前成员」的，此时指向它的
            # selector 会锁死在成员表的第一个上（2026-12-09 实测：锁在 g0 上，
            # 而 g0 对 chatgpt/claude/grok/x 全是 000，页面直接打不开）。
            *[{"type": "urltest", "tag": _tag,
               "outbounds": ([google_pick] if google_pick else []) + [
                   t for t in (o.get("tag") for o in ranked)
                   if t and t != google_pick][:7],
               "url": _url, "interval": "120s", "tolerance": 300}
              for _tag, _url in AI_SITE_PROBES.items()]]

    # Amazon 单独一组，探针用 aws.amazon.com/robots.txt（13KB）。gstatic 探出来的
    # “最快”节点对 AWS 可能只有 10~17 KB/s，而同一时刻另一颗有 118 KB/s
    # （2026-11-22 实测）—— 探针地址必须跟目标站同源，否则量的是两回事。
    amembers = [o.get("tag") for o in ranked if o.get("tag")]
    am_out = "grp-any"
    if amembers:
        outbounds = outbounds + [{"type": "urltest", "tag": "grp-amazon",
                                  "outbounds": amembers[:10],
                                  "url": "https://aws.amazon.com/robots.txt",
                                  "interval": "120s", "tolerance": 300}]
        am_out = "grp-amazon"

    # DoH 专用组：探测地址是 IP 字面量（https://1.1.1.1/cdn-cgi/trace），
    # urltest 探针因此永远不需要解析域名 —— 这就是「DoH 指 urltest 会死锁」的
    # 根治办法。同时它给 DNS 带来多节点故障转移，不再依赖 2098 单进程。
    dns_members = [o.get("tag") for o in ranked if o.get("tag")][:6]
    if dns_members:
        outbounds = outbounds + [{"type": "urltest", "tag": "grp-dns",
                                  "outbounds": dns_members,
                                  "url": "https://1.1.1.1/cdn-cgi/trace",
                                  "interval": "120s", "tolerance": 200}]

    # 通用分组（grp-any / grp-general / grp-fast）来自 pinned 基线，同样按
    # 吞吐表重排：不然浏览器随手一个请求就落到 4s 延迟那颗节点上。
    by_tag = {o.get("tag"): o for o in outbounds}

    # 通用分组同样只留吞吐靠前的几颗：候选里混着慢节点，它延迟一低就会把
    # 整条浏览拖死（实测 g1 延迟 4004ms 仍被 urltest 选中过）。
    # 快的排前面，其余按顺序垫后：深测数据是"某个时刻"的快照，免费节点
    # 半小时就能死一半（2026-11-22 实测：08:08 深测第一名的 g0，08:59 已经
    # 连不上）。只留 4 颗会在这种时候直接断网，所以慢节点留着当备份 ——
    # urltest 只在快节点全挂时才会轮到它们。
    fast_tags = [o.get("tag") for o in fast_all if o.get("tag")]
    prefer = fast_tags + [o.get("tag") for o in ranked
                          if o.get("tag") and o.get("tag") not in fast_tags]
    for o in outbounds:
        if o.get("type") == "urltest" and o.get("tag") not in ("grp-google", "grp-google-auto"):
            members = [t for t in prefer if t in (o.get("outbounds") or [])]
            o["outbounds"] = members or sorted(o.get("outbounds") or [])
    log_deep = {t: round(_speed(by_tag.get(t) or {}), 0) for t in fast_tags}
    print("[rank] 深测样本 %d 条，入选 %s" % (len(deep), log_deep))
    site_node_tags = [o.get("tag") for o in ranked if o.get("tag")]
    pool_outbounds = site_routing.load_candidate_outbounds(A.data("pool-candidate.json"))
    existing_tags = {o.get("tag") for o in outbounds}
    for outbound in pool_outbounds:
        tag = outbound.get("tag")
        if tag not in existing_tags:
            outbounds.append(outbound)
            existing_tags.add(tag)
            site_node_tags.append(tag)
    route_defaults = site_routing.load_route_defaults(
        A.data("route-state.json"), site_node_tags)

    # DoH 的出口：优先能自动故障转移的 grp-dns；没有成员时才退回 direct。
    # 默认用 grp-dns（多节点故障转移）。但免费节点常见"还在组里、其实连不上
    # 1.1.1.1"的情况，urltest 会卡在坏节点上，表现是 DNS 全超时、整机断网。
    # tun_supervisor 探活失败时会写 dns_detour.txt 指定一颗实测可用的节点。
    _pinned = ""
    try:
        with io.open(A.data("dns_detour.txt"), encoding="utf-8") as f:
            _pinned = f.read().strip()
    except Exception:
        _pinned = ""
    if _pinned and any(o.get("tag") == _pinned for o in outbounds):
        DNS_DETOUR = _pinned
    else:
        DNS_DETOUR = "grp-dns" if dns_members else "direct"

    # 站点 selector 由这里统一重建，不能直接往 outbounds 后面追加：
    # `singbox_pinned.json` 现在是分流模式 bestroute.py --apply 的产物，里面
    # 已经带了 5 个 site-* selector。再追加一份就是 sing-box 的硬错误
    # "duplicate outbound/endpoint tag"，整条隧道起不来（2026-12-02 实测）。
    # 先按 tag 摘掉上游那一份，再追加我们重新算过的，保证任何来源都只有一份。
    _sel_pins = {"site-gemini-aistudio": google_pick}
    for _sk, _grp_tag in (("chatgpt", "site-chatgpt-codex"), ("claude", "site-claude")):
        _ptag, _pkey = load_site_pin_pin(_sk)
        _resolved = ""
        if _pkey:
            for _o in outbounds:
                if not isinstance(_o, dict) or not _o.get("server"):
                    continue
                _ok = "%s:%s" % (_o.get("server"), _o.get("server_port"))
                if _ok == _pkey and _o.get("tag") in site_node_tags:
                    _resolved = _o.get("tag")
                    break
        if not _resolved and _ptag in site_node_tags:
            _resolved = _ptag
        if _resolved:
            _sel_pins[_grp_tag] = _resolved
    site_groups = site_selectors(site_node_tags, route_defaults,
                                 have_google_group=bool(gmembers),
                                 pins=_sel_pins)
    # selector 的成员表顺序是「兜底组，然后按 ranked 排的节点」，也就是
    # [grp-chatgpt, g0, g1, g4, ...]。urltest 刚启动、还没选出成员的那几秒里，
    # selector 会退到表里的下一个成员 —— 也就是 g0，而 g0 对 chatgpt/claude/
    # grok/x 全是 000（2026-12-09 实测），页面直接打不开，且之后不再跟随组切换。
    # 把已验证过闸门的那一颗紧跟在组后面，退路就变成一颗真能用的节点。
    if google_pick:
        for _g in site_groups:
            _grp = SITE_FALLBACK.get(_g.get("tag"))
            if not _grp:
                continue
            _mem = _g.get("outbounds") or []
            _rest = [t for t in _mem if t not in (_grp, google_pick)]
            _g["outbounds"] = ([_grp] if _grp in _mem else []) + [google_pick] + _rest
            # 默认值直接钉到这一颗，而不是指向组：sing-box 在组还没选出成员的那几秒
            # 会把 selector 落到成员表里的某个具体节点上（实测落到 g0，一个对
            # chatgpt/claude/grok/x 全 000 的节点），而且之后不再跟随组的变化。
            # 钉死一颗已验证的节点，启动即可用；组仍排在成员表第一位，需要时可由
            # 维护线程 / Clash API 切过去，自愈能力不丢。
            _g["default"] = google_pick
    _site_tags = {g.get("tag") for g in site_groups}
    stale = [o for o in outbounds if o.get("tag") in _site_tags]
    if stale:
        outbounds = [o for o in outbounds if o.get("tag") not in _site_tags]
        log("重建 %d 个站点选择器（pinned 里已有同名分组，按新状态覆盖）" % len(stale))

    # grp-any 的探针是 gstatic 的 204，只能证明「能连 Google」，证明不了「真实站点
    # 过不过」。deep 里逐个测过 github，有数据时按它收窄成员（至少留 2 颗），
    # 这样普通流量既能享受 urltest 的秒级故障转移，又不会被一颗「假活」节点拖死。
    if deep_github:
        for _ob in outbounds:
            if _ob.get("tag") != "grp-any" or not _ob.get("outbounds"):
                continue
            _by_tag = {o.get("tag"): str(o.get("server") or "").lower() for o in outbounds}
            _keep = [t for t in _ob["outbounds"] if _by_tag.get(t) in deep_github]
            if 2 <= len(_keep) < len(_ob["outbounds"]):
                log("grp-any 成员按 github 可达性收窄: %d -> %d"
                    % (len(_ob["outbounds"]), len(_keep)))
                _ob["outbounds"] = _keep
            break

    cfg = {
        "log": {"level": "warn", "timestamp": True},
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:%d" % CLASH_PORT,
            "secret": control_secret.get_or_create()}},
        # 本机 DNS 对 Google 域名是被污染的：gemini.google.com 会解析成
        # Facebook 的 31.13.x / 2a03:2880::，浏览器拿着假 IP 连过去，TLS 必然
        # 被重置，表现就是“打不开”。TUN 自己用 DoH 取真实地址（DoH 走代理，
        # 避免 53/udp 明文被劫持），其余域名仍交给系统解析。
        "dns": {
            # detour 指 grp-dns（探针是 IP 字面量，不需要 DNS），既不会和
            # urltest 互相等待，也不会像 2098 那样是单点。
            "servers": [
                {"type": "https", "tag": "doh", "server": "1.1.1.1",
                 "detour": DNS_DETOUR},
                {"type": "https", "tag": "doh2", "server": "8.8.8.8",
                 "detour": DNS_DETOUR},
                {"type": "local", "tag": "local"},
            ],
            "rules": [
                # 国内域名交给系统解析（快、且 CDN 就近）；其余一律 DoH。
                # 只放 Google 白名单不够：chatgpt.com / huggingface.co 同样被污染
                # （解析成 Facebook 或 103.252.x 的地址），表现是证书主机名不匹配。
                {"domain_suffix": pacroute.DOMESTIC, "server": "local"},
                {"domain_suffix": GOOGLE_DNS, "server": "doh"},
            ],
            # final 用 local 而不是 doh：DoH 依赖某个节点可达 1.1.1.1，免费池里
            # 经常整组不可达。那时若 final=doh，整机 DNS 全灭；改成 local 后
            # 只有上面那批被污染的域名解析不了，其余照常上网（2026-11-23 实测：
            # DoH 出口挂掉时 GitHub/B站全部打不开，根因就在这一个默认值）。
            "final": "local",
            # ipv4_only 而不是 prefer_ipv4：这台机器的公网 IPv6 是「有地址但出不去」
            # （实测本机 v6 就是 TUN 自己的 fdfe:，经隧道访问 v6 站点直接 SSL EOF）。
            # prefer_ipv4 会把 AAAA 一起返回，浏览器做 Happy Eyeballs 时会先撞一次
            # 必失败的 v6 连接，页面就卡住几秒甚至直接报错。只发 A 记录最稳。
            "strategy": "ipv4_only",
        },
        "inbounds": [{
            "type": "tun",
            "tag": "tun-in",
            "interface_name": IFACE,
            # 只给 IPv4 的话，双栈网络下 Windows 的 v6 流量与 v6 DNS 会绕过
            # pcproxy 直接出网（真实 IP 泄漏，且部分双栈站点走被污染的 v6 DNS）。
            "address": [TUN_ADDR, "fdfe:dcba:9876::1/126"],
            "mtu": 1400,
            "auto_route": True,
            "strict_route": True,
            # gvisor 是用户态 TCP，上传/大响应会被它的窗口和拷贝拖住
            # （实测同一颗节点：直连 547 KB/s，经 gvisor 只有 236 KB/s）。
            # system 走内核 TCP，吞吐接近直连；回滚只需改回 gvisor。
            "stack": "system",
        }],
        "outbounds": outbounds + site_groups,
        "route": {
            "auto_detect_interface": True,
            # sing-box 1.14 起必须显式给出域名解析器；节点服务器多数是 IP，
            # 少数（CDN 域名）用系统解析即可。
            "default_domain_resolver": "local",
            # 直连优先：用中国 IP 段做兜底判断。域名列表只能覆盖已知站点，
            # 大量国内 CDN/下载器用的是陌生域名或纯 IP，只有按目标 IP 判定才
            # 能做到「能直连的一律直连，只有真出国的才走节点」。
            "rule_set": ([{"type": "local", "tag": "geoip-cn", "format": "binary",
                           "path": GEOIP_SRS}] if os.path.isfile(GEOIP_SRS) else []),
            # 默认出口走可钉的 selector（见 grp-main 的注释），不再直接交给 urltest。
            "final": "grp-main",
            "rules": [
                # 2026-11-23：这里曾有 process_name: sing-box.exe/xray.exe -> direct。stack=system 时 Windows 上
                # 所有 TUN 连接都归属 sing-box.exe 自己，这条规则等于全局直连（17:34-18:02、18:13-18:18 两次外网全断）。
                # 测速/闸门/预筛进程改为自己绕开 TUN（nodes.bypass_route，守护自检通过才用），这里绝不能再加进程规则。
                # 先嗅探域名：后面的 domain_suffix 才能命中 TLS/HTTP 目标
                {"action": "sniff", "inbound": ["tun-in"],
                 "sniffer": ["http", "tls", "quic"], "timeout": "500ms"},
                # 隐私与国内直连：与分流模式完全一致的优先级
                # Steam / 壁纸引擎要外区商店与创意工坊，必须在直连判定之前
                # 显式拦下来走代理（steamcontent 等下载 CDN 已在 DIRECT 里，
                # 命中上一条，不受影响）。
                {"domain_suffix": pacroute.STEAM_TUN, "outbound": "grp-any"},
                # 出口回显服务必须有确定的出口，否则体检测到的是本机 IP。
                {"domain_suffix": EXIT_PROBE_DOMAINS, "outbound": "grp-any"},
                {"domain_suffix": pacroute.DOMESTIC, "outbound": "direct"},
                {"domain_suffix": pacroute.SENSITIVE, "outbound": "direct"},
                {"ip_is_private": True, "outbound": "direct"},
                # DNS 交给上面的 doh 解析器（见 dns 段），UDP/QUIC 仍直连
                {"protocol": "dns", "action": "hijack-dns"},
                # QUIC(UDP/443) 直连在国内是黑洞：浏览器先发 QUIC、等超时才回落
                # TCP，页面就"一直转圈"。直接拒绝，让它立刻走 TCP。
                {"network": "udp", "port": 443, "action": "reject"},
                {"network": "udp", "outbound": "direct"},
                # 被墙站点的明文 HTTP（Google 的 http:// 跳转、连通性检查等）直连必然超时
                # （2026-11-23 日志：142.251.x:80 走 direct 全部 i/o timeout），交给代理；
                # 其余明文 HTTP 仍按下一条直连，不经过免费节点。
                {"domain_suffix": GOOGLE_FAMILY, "port": 80,
                 "outbound": "grp-google" if gmembers else "grp-any"},
                {"domain_suffix": GOOGLE_DNS, "port": 80, "outbound": "grp-any"},
                # 明文 HTTP 不经免费节点（与分流模式一致）
                {"port": 80, "outbound": "direct"},
                {"domain_suffix": pacroute.DIRECT, "outbound": "direct"},
                {"domain_suffix": pacroute.STEAM_DIRECT, "outbound": "direct"},
                # AI 站必须走合格出口；其余默认走合并组
                # 站点专用 selector 必须排在 Google 家族 / Amazon / GENERAL 之前：
                # 以前这三条写在前面，`gemini.google.com` 先命中 GOOGLE_APP 去了 grp-google，
                # site-gemini-aistudio 这条规则从来没有生效过 —— 维护线程把出口「切换」
                # 到某颗节点、日志也写着已切，但真实流量根本不看那个 selector。
                # 顺序：先让「按站点钉出口」赢，再让「按家族兜底」。
                *site_routing.domain_rules(),
                {"domain_suffix": pacroute.GOOGLE_APP,
                 "outbound": "grp-google" if gmembers else "grp-general"},
                # Google 全家与 AI 子站同一个出口（见 GOOGLE_FAMILY 注释）
                {"domain_suffix": GOOGLE_FAMILY,
                 "outbound": "grp-google" if gmembers else "grp-any"},
                # Amazon 系下载走同源探针的 Amazon 组；没有成员时退回合并组。
                {"domain_suffix": AMAZON_DL, "outbound": am_out},
                {"domain_suffix": pacroute.GENERAL, "outbound": "grp-general"},
                # 目标 IP 在中国境内 -> 直连。放在最后，前面显式规则优先。
                *([{"rule_set": "geoip-cn", "outbound": "direct"}]
                  if os.path.isfile(GEOIP_SRS) else []),
            ],
        },
    }
    # 最后再整体过一遍：分组里被丢掉的节点会留下悬空 tag（sing-box 报
    # "outbound not found"，一样起不来），这一步负责把引用一起清掉。
    cfg, final_notes = singbox_compat.normalize_config(cfg)
    if final_notes:
        print("[compat] " + "; ".join(final_notes[:10]))
        log("[compat] 配置收尾规范化: %s" % "; ".join(final_notes[:10]))
    # 专用探针入站 + grp-probe：守护在 TUN 下测候选不用碰用户流量，也不用影子进程，
    # 就能拿到真实状态码和正文（包括地区封锁页）。放在 normalize 之后，避免成员被当悬空清掉。
    cfg = probe_inbound.attach(cfg)
    return cfg


def check_config(path):
    r = subprocess.run([P.SING_EXE, "check", "-c", path],
                       capture_output=True, text=True, errors="replace",
                       timeout=60, creationflags=CREATE_NO_WINDOW)
    return r.returncode, ((r.stdout or "") + (r.stderr or "")).strip()


# ------------------------------------------------------------------ process
def read_pid():
    try:
        return int(io.open(PID, encoding="utf-8").read().strip())
    except Exception:
        return 0


def ours(pid):
    if pid <= 0:
        return False
    if not P.pid_image(pid).lower().startswith("sing-box"):
        return False
    cmd = P.pid_cmdline(pid) or ""
    if not cmd.strip():
        # An elevated process hides its command line from a non-admin query.
        # Without this fallback the waiting parent concluded "TUN 没在跑" while
        # the elevated child (which can read the line) concluded "已在跑" and
        # returned without writing a result -- the parent then waited forever.
        try:
            return pid in P.port_pids(CLASH_PORT)
        except Exception:
            return False
    return CFG.lower() in cmd.lower() or "singbox_tun" in cmd.lower()


def alive(pid):
    return pid > 0 and ours(pid)


def tun_pids():
    """PID list of sing-box processes running *this* TUN config."""
    here = HERE.lower().replace("'", "''")
    script = ("$OutputEncoding=[Text.Encoding]::UTF8;"
              "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "$here='%s';"
              "@(Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" |"
              " Where-Object { $_.CommandLine -and"
              " $_.CommandLine.ToLower().Contains($here) -and"
              " $_.CommandLine.ToLower().Contains('singbox_tun') }) |"
              " Select-Object -ExpandProperty ProcessId" % here)
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-ExecutionPolicy", "Bypass", "-Command", script],
                           capture_output=True, timeout=25,
                           creationflags=CREATE_NO_WINDOW)
        out = (r.stdout or b"").decode("utf-8", "replace")
        return [int(x) for x in out.split() if x.strip().isdigit()]
    except Exception:
        return []


def foreign_tun_pids():
    """sing-box processes that hold the TUN adapter but belong to another copy.

    An elevated process hides its command line from a non-admin query, so
    `tun_pids()` cannot see a TUN started from an older folder -- yet that
    instance keeps the pcproxy adapter up, hijacks every packet and squats on
    the clash_api port, which makes the current folder look like "all nodes are
    dead".  Match on what it holds instead of on its command line.
    """
    pids = set()
    for port in (CLASH_PORT, 9090):
        try:
            for pid in P.port_pids(port):
                if P.pid_image(pid).lower().startswith("sing-box"):
                    pids.add(pid)
        except Exception:
            pass
    if adapter_present():
        # No readable command line + a live pcproxy adapter = our own TUN.
        for pid, img, cmd in _singbox_procs():
            if img.startswith("sing-box") and not (cmd or "").strip():
                pids.add(pid)
    return pids


def _singbox_procs():
    script = ("$OutputEncoding=[Text.Encoding]::UTF8;"
              "[Console]::OutputEncoding=[Text.Encoding]::UTF8;"
              "@(Get-CimInstance Win32_Process -Filter \"Name='sing-box.exe'\" |"
              " Select-Object ProcessId,Name,CommandLine) | ConvertTo-Json -Compress")
    try:
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive",
                            "-ExecutionPolicy", "Bypass", "-Command", script],
                           capture_output=True, timeout=25,
                           creationflags=CREATE_NO_WINDOW)
        data = json.loads((r.stdout or b"").decode("utf-8", "replace").strip() or "[]")
        if isinstance(data, dict):
            data = [data]
        return [(int(d.get("ProcessId")), (d.get("Name") or "").lower(),
                 d.get("CommandLine") or "") for d in data]
    except Exception:
        return []


def write_active():
    """标记由「谁启动谁写」：start、重建、回滚三条路径共用。"""
    with io.open(ACTIVE, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))


def stop_stack():
    pid = read_pid()
    # 2026-12-12：只按 tun.pid 杀会杀错对象。实测 04:10 那台机器上 tun.pid 写的是
    # 24344（早就不在了），真正占着 19092 的是 25808 —— 于是「强制清理」跑完端口
    # 仍被占，新隧道起来 3 秒就 bind FATAL 退出，事务回滚，用户全程没网。
    # 端口持有者 + 本目录下所有 sing-box，都要一起收掉。
    extra = []
    for other in list(tun_pids() or []):
        if other != pid and other not in extra:
            extra.append(other)
    for other in list(P.port_pids(19092) or []):
        if other != pid and other not in extra and \
                P.pid_image(other).lower().startswith("sing-box"):
            extra.append(other)
    for other in extra:
        try:
            if P.kill_pid(other, log=log):
                log("结束未登记的隧道进程 pid=%d（端口持有者或本目录残留）" % other)
        except Exception as error:
            log("结束 pid=%d 失败: %r" % (other, error))
    killed = []
    if pid:
        if I.terminate_if_owned(pid, record_path=IDENTITY, expected_config=CFG):
            killed.append(pid)
        else:
            live = I.inspect(pid)
            if live is None:
                pass
            else:
                # 2026-12-08：身份记录可能已经过期或丢失 —— 配置在提交时被原子重命名
                # （暂存名 .new-<uuid> -> 正式名）、记录文件被别的清理流程顺手删掉、
                # 或记录本来就不是这一颗进程的。旧逻辑只会打一句「身份无法确认」然后
                # 放手不管，于是提权的 TUN 进程一直占着 19092 + 2090/2100-2103：
                # 选 1 报「端口仍被占用」，选 2 报「19092 bind FATAL」，双击关闭也关不掉。
                # 只要当前是管理员、且活进程的可执行文件就在本安装目录里，归属已经证明
                # （sing-box.exe 是本包自带的二进制），不该因为记录对不上就把端口占死。
                exe = os.path.abspath(live.get("exe_path") or "")
                owned_by_path = bool(exe) and exe.lower().startswith(HERE.lower() + os.sep)
                if is_admin() and owned_by_path:
                    log("身份记录不可用，按可执行文件路径确认归属并结束 pid=%d（%s）"
                        % (pid, exe))
                    if P.kill_pid(pid, log=log):
                        killed.append(pid)
                else:
                    log("TUN 进程身份无法确认，拒绝终止 pid=%d" % pid)
    # Stop the split-mode Google-AI exit only through its identity record.
    gai_pid_path = A.data("one_2098.pid")
    try:
        with io.open(gai_pid_path, encoding="utf-8") as stream:
            gai_pid = int(stream.read().strip())
        if I.terminate_if_owned(gai_pid,
                                record_path=A.data("one_2098.identity.json"),
                                expected_config=A.data("singbox_gai.json")):
            killed.append(gai_pid)
    except (OSError, ValueError):
        pass
    t0 = time.time()
    while time.time() - t0 < 8 and any(P.pid_alive(x) for x in killed):
        time.sleep(0.3)
    left = bool(pid and I.inspect(pid) is not None)
    # 端口还在监听 = 没停干净，哪怕 pid 已经不在了（可能是别人的进程，也可能是
    # 我们没登记上的那颗）。这里必须如实返回 False，否则上层会带着占用启动，
    # 候选 bind 失败 -> 回滚 -> 用户没网。
    if not left and (P.port_pids(19092) or []):
        left = True
    if not left:
        for path in (PID, IDENTITY, ACTIVE):
            try:
                os.remove(path)
            except OSError:
                pass
    return not left


def adapter_present():
    try:
        r = subprocess.run(["netsh", "interface", "ipv4", "show", "addresses",
                            IFACE], capture_output=True, text=True,
                           errors="replace", timeout=10,
                           creationflags=CREATE_NO_WINDOW)
        if r.returncode != 0:
            return False
        # 2026-12-12：接口不存在时 netsh 也可能返回 0，只是输出为空。
        # 只看返回码会把「没有 TUN」判成「TUN 还在接管流量」，于是每次
        # 启动代理都白弹一次 UAC（这台机器上根本没有 pcproxy 网卡）。
        # 真在的 TUN 一定有 IPv4 地址，用这个当判据。
        out = (r.stdout or "").strip()
        return bool(out) and "." in out
    except Exception:
        return False


def _drop_outbound(cfg, index):
    """按 check 报错的下标删掉一颗出站，并清掉所有对它的引用（纯函数式修改副本）。

    这是最后一道保险：兼容层负责「已知的不兼容」，但订阅源随时可能塞进新的
    非法字段组合。只要 sing-box 能告诉我们是哪一颗，就没有任何理由让整条隧道
    因为它起不来 —— 丢掉那一颗，其余的照常上网。
    """
    outbounds = cfg.get("outbounds") or []
    if not (0 <= index < len(outbounds)):
        return None
    dropped = dict(outbounds[index])
    tag = dropped.get("tag")
    outbounds = outbounds[:index] + outbounds[index + 1:]
    for ob in outbounds:
        members = ob.get("outbounds")
        if isinstance(members, list) and tag in members:
            kept = [m for m in members if m != tag]
            ob["outbounds"] = kept or ["direct"]
            if ob.get("default") == tag:
                ob["default"] = ob["outbounds"][0]
    route = cfg.get("route") or {}
    if route.get("final") == tag:
        route["final"] = "direct"
    for rule in route.get("rules") or []:
        if isinstance(rule, dict) and rule.get("outbound") == tag:
            rule["outbound"] = "direct"
    for server in (cfg.get("dns") or {}).get("servers") or []:
        if isinstance(server, dict) and server.get("detour") == tag:
            server.pop("detour", None)
    cfg["outbounds"] = outbounds
    return tag


def repair_config(cfg, err, rounds=4):
    """反复删掉 check 报错指向的出站，直到配置能过 check 或没有可删的。

    返回 (cfg, dropped_tags, last_output)。
    """
    dropped = []
    out = err
    for _ in range(max(1, rounds)):
        match = re.search(r"initialize outbound\[(\d+)\]", out or "")
        if not match:
            break
        tag = _drop_outbound(cfg, int(match.group(1)))
        if tag is None:
            break
        dropped.append(str(tag))
        path = CFG + ".repair"
        try:
            with io.open(path, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(cfg, stream, ensure_ascii=False, indent=1)
            rc, text = check_config(path)
        finally:
            try:
                os.remove(path)
            except OSError:
                pass
        out = text
        if rc == 0:
            return cfg, dropped, ""
    return cfg, dropped, out


def _all_exits_dead(limit=64, timeout=2.0):
    """配置里的出口节点是否**全部**连不上（TCP 层）。

    返回空串表示「至少有一个能连」，返回文字表示全死（附带探了哪几颗）。
    只探 TCP：TCP 都不通，隧道一定过不了外网自检；TCP 通但被墙属于另一类问题。
    """
    try:
        data = json.load(io.open(CFG, encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    servers = []
    for out in data.get("outbounds") or []:
        tag = str(out.get("tag") or "")
        server = out.get("server")
        port = out.get("server_port") or out.get("port") or 443
        if server and tag.startswith("g") and tag[1:].isdigit():
            servers.append((tag, str(server), int(port)))
    if not servers:
        return ""
    # 2026-12-15 21:56：原来只测前 3 颗（g0/g1/g2），三颗都死了就打印
    # 「出口全部不可用」并中止启动 —— 而配置里 g4~g9 有 5 颗是通的。
    # 采样 3 颗得出的「全部」是假的，用户直接没网。
    # 现在并发测**全部**（最多 limit 颗），任意一颗通就放行。
    servers = servers[:limit]
    from concurrent.futures import ThreadPoolExecutor

    def probe_one(item):
        tag, server, port = item
        sock = socket.socket()
        sock.settimeout(timeout)
        try:
            return tag if sock.connect_ex((server, port)) == 0 else None
        except Exception:
            return None
        finally:
            sock.close()

    with ThreadPoolExecutor(max_workers=min(16, max(1, len(servers)))) as ex:
        for hit in ex.map(probe_one, servers):
            if hit:
                return ""      # 有一颗活着就继续走正常流程
    return "、".join("%s=%s:%s" % s for s in servers)


def preflight():
    """启动前的前置检查：端口能不能腾出来、出口还有没有活的。

    放在 CLI 层而不是 start_admin 里：事务的单测用 mock 驱动 start_admin，
    真实探测会污染它们（2026-12-12 一次改动让 4 条事务用例变红）。
    返回 (rc, msg)；rc=0 表示可以继续启动。
    """
    # 2026-12-12：19092 被「不是自己的 pid」占着且杀不掉时，后面必然是
    # FATAL bind -> 回滚 -> 用户看到一串看不懂的 [FAIL]。提前判定并说清楚，
    # 而且**不动现有网络**。真实案例：提权孤儿 25808 在 强制清理 之后仍然存活。
    try:
        owner = (P.port_pids(19092) or [None])[0]
        if owner and owner != read_pid():
            P.kill_pid(owner, log=log)
            for _ in range(20):
                if not P.port_pids(19092):
                    owner = None
                    break
                time.sleep(0.5)
        if owner:
            # 2026-12-12 实测：残留的高完整性 sing-box（pid=34936）占着 19092，
            # preflight 跑在**非提权**的父进程里，怎么都杀不掉，于是直接中止并让
            # 用户重启电脑 —— 而真正该做的是「让提权的子进程去杀」。
            # 这里改成只提示，把清理交给 start_admin()（它已经是提权的）。
            msg = ("端口 19092 被残留 pid=%d 占着，非提权进程杀不掉；"
                   "交给提权阶段清理" % owner)
            log("[提示] " + msg)
    except Exception as error:
        log("[!] 端口预检异常（继续）: %r" % (error,))
    # 2026-12-12：先问一句「还有活着的出口吗」。池子全死的时候，新隧道起来连不上
    # 任何节点 -> 外网自检必失败 -> 回滚，用户看到的是一串看不懂的 [FAIL]，
    # 而真正该做的是重扫。这里提前拦住，并且**不动现有网络**。
    try:
        dead = _all_exits_dead()
    except Exception:
        dead = ""
    if dead:
        msg = ("出口全部不可用（%s）：现在启动 TUN 只会起来再回滚。"
               "请先关闭代理，双击「重新扫描节点.bat」换一批节点，再启动。" % dead)
        log("[中止] " + msg)
        return 3, msg

    return 0, ""


def _reap_orphan_port(port):
    """提权阶段清理占着控制端口的残留进程。

    2026-12-12 实测：测试起的高完整性 sing-box 占着 19092，非提权的 preflight
    杀不掉，旧逻辑直接让用户「重启电脑」。这里已经是提权的，再试一次就能收掉。
    """
    try:
        owner = (P.port_pids(port) or [None])[0]
        if not owner or owner == read_pid():
            return True
        log("[0/6] 端口 %d 被残留 pid=%s 占着，先清掉 …" % (port, owner))
        P.kill_pid(owner, log=log)
        for _ in range(20):
            if not P.port_pids(port):
                log("      已清掉")
                return True
            time.sleep(0.5)
        log("      [失败] 结束不掉，端口仍然占着")
    except Exception as error:  # noqa: BLE001 - 清理失败不该挡住启动
        log("[!] 清理残留端口异常: %r" % (error,))
    return False


def _split_stack_listening():
    """分流栈是否真的在跑（任一端口在听）。"""
    for port in (2090, 2103, 2101, 2102):
        probe = socket.socket()
        probe.settimeout(0.3)
        try:
            if probe.connect_ex(("127.0.0.1", port)) == 0:
                return True
        finally:
            probe.close()
    return False


def start_admin():
    """Start TUN through a staged, verified transaction.

    Static validation happens before any network change.  The old TUN and the
    split-mode stack are stopped only after that check.  A candidate that exits
    early or never creates the adapter is rolled back; supervisor and guard are
    started only after the adapter is proven present.
    """
    if not _reap_orphan_port(19092):
        # 2026-12-12 19:52 实测：一个只剩 1 个线程、0 个句柄的 sing-box 仍然占着
        # 19092（wintun 驱动把进程挂在了内核态，TerminateProcess 返回「拒绝访问」，
        # 连提权都杀不掉）。这种情况下每次重建都必然 bind 失败，与其每 10 秒撞一次，
        # 不如直接说清楚：只能重启电脑。
        msg = ("控制端口 19092 被一个结束不掉的进程占着（wintun 驱动挂死时会这样），"
               "重建必然失败。请重启电脑后再启动 TUN。")
        log("[中止] " + msg)
        return 1, msg
    old_tun = alive(read_pid())
    split_active = False
    try:
        status = pacroute.status()
        split_active = bool(status.get("pac_url") or
                            (status.get("proxy_enable") and status.get("proxy_server")))
    except Exception:
        pass
    try:
        cfg = build_config()
        pre_path = CFG + ".precheck"
        try:
            with io.open(pre_path, "w", encoding="utf-8", newline="\n") as stream:
                json.dump(cfg, stream, ensure_ascii=False, indent=1)
            rc0, out0 = check_config(pre_path)
        finally:
            try:
                os.remove(pre_path)
            except OSError:
                pass
        if rc0 != 0:
            # 已知不兼容字段已经被兼容层修掉；走到这里说明出现了新的、兼容层还不认识的
            # 非法组合。按 sing-box 给的下标丢掉那一颗再试，宁可少一颗节点，也不能让
            # 用户看到「TUN 开了但上不了网」或者干脆开不起来。
            repaired, dropped, left = repair_config(cfg, out0)
            if dropped and not left:
                log("配置预检失败，已剔除不合格出口后通过: " + ", ".join(dropped))
                cfg = repaired
                rc0 = 0
            else:
                log("新配置没通过 sing-box check，保留当前隧道不动: " + out0[:300])
                return 1, "新配置没通过 sing-box check（当前网络未改动）: " + out0[:300]
    except SystemExit as exc:
        return 1, "生成配置失败（当前网络未改动）: %s" % exc
    except Exception as exc:
        return 1, "预检新配置失败（当前网络未改动）: %r" % exc

    wintun = os.path.join(HERE, "bin", "wintun.dll")
    if not os.path.isfile(wintun):
        return 1, "缺少 bin\\wintun.dll（TUN 必需）。断开重扫后重新下载，或改用分流模式。"

    state = {"process": None}

    def stop_current():
        candidate = state.get("process")
        if candidate is not None:
            # The transaction owns this exact Popen object.  Its identity record
            # still names the staged path, so do not route cleanup through the
            # final-config matcher or stop the already-cleared split stack again.
            if candidate.poll() is None:
                candidate.terminate()
                candidate.wait(timeout=6)
            for path in (PID, IDENTITY):
                try:
                    os.remove(path)
                except OSError:
                    pass
            state["process"] = None
            return
        log("[0/6] 停止旧 TUN / 分流栈，准备提交候选配置 …")
        stop_stack()
        log("[2/5] 停止分流模式的栈（端口 / PAC / 静态代理）…")
        # 2026-12-14：02:26 和 04:21 两次重建都**卡死在这一步**，旧 TUN 已停、新的没起，
        # 用户直接没网。当前是纯 TUN 状态时根本不该走这里 —— 分流栈没在跑，
        # 调 stop_proxy 只会去等一个不存在的目标。先看端口，没有就别碰。
        if not _split_stack_listening():
            log("      分流栈未在运行，跳过")
            result = 0
        else:
            result = None
        try:
            import stop_proxy
            # start_admin already owns the old TUN transaction.  Calling the
            # split-mode stopper without skip_tun recursively invokes tun_mode
            # stop and, worse, treats an unkillable legacy TUN on another port
            # as a failed cleanup of this installation.  Only the split stack
            # belongs to this phase.
            if result is None:
                result = stop_proxy.main(skip_tun=True, keep_maintenance=True)
            if isinstance(result, int) and result != 0:
                # 「没停干净」不等于「不能开新隧道」。真正会挡住新隧道的只有
                # 「端口还被占着」，所以这里强制再释放一次，只有端口仍被占用才失败。
                #
                # 2026-12-02 实测：分流栈的 sing-box / PAC 没有写身份记录，stop_proxy
                # 逐个 skip 后返回 2，事务把它当成致命错误回滚 —— 用户看到的是
                # 「关掉重开还是同一张 [FAIL]」，而配置本身完全合法。
                log("[!] 分流栈没有完全停干净（rc=%d），强制释放端口后继续" % result)
                try:
                    stop_proxy.free_ports()
                except Exception as exc:
                    log("[!] 强制释放端口异常: %r" % (exc,))
                busy = [p for p in stop_proxy.PORTS_SING if stop_proxy.P.listen_ok(p)]
                if busy:
                    raise RuntimeError("端口仍被占用: %s"
                                       % ",".join(str(p) for p in busy))
        except SystemExit as exc:
            if exc.code not in (None, 0):
                raise RuntimeError("stop_proxy exited %s" % exc.code)

    def launch(path):
        log("[4/5] 启动候选 sing-box，创建 %s 虚拟网卡 …" % IFACE)
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        logf = io.open(SB_LOG, "ab")
        try:
            # DETACHED_PROCESS is required; CREATE_NO_WINDOW still ties the child
            # to this console.  Do not add CREATE_BREAKAWAY_FROM_JOB.
            process = subprocess.Popen([P.SING_EXE, "run", "-c", path], cwd=HERE,
                                       stdout=logf, stderr=subprocess.STDOUT,
                                       stdin=subprocess.DEVNULL,
                                       creationflags=(0x00000008 | 0x00000200))
        finally:
            logf.close()
        # Record ownership immediately, including a process that exits during
        # the startup grace period, so rollback never repeats global cleanup.
        state["process"] = process
        time.sleep(2.0)
        if process.poll() is not None:
            return None, process.returncode
        with io.open(PID, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(str(process.pid))
        I.record(process.pid, path, IDENTITY)
        # 2026-12-12：标记必须由「谁启动谁写」。原来只在事务提交成功后写，
        # 而回滚也会重新拉起上一份配置（launch 走的是同一个函数）—— 那条路径
        # 不写标记，于是 04:10 留下一个「进程在跑、标记没了」的孤儿：
        # 看门狗直接 return，从此零监管，用户看到的是一整晚没人管。
        try:
            write_active()
        except OSError as exc:
            log("[!] 写 TUN_ACTIVE 失败: %r（看门狗会按端口接管）" % (exc,))
        return process, None

    def verify(path):
        process = state.get("process")
        if process is None:
            return False
        log("[5/5] 等待 %s 网卡接管流量（最长 15 秒）…" % IFACE)
        deadline = time.time() + 15
        while time.time() < deadline:
            if process.poll() is not None:
                return False
            if adapter_present():
                return True
            time.sleep(0.5)
        return False

    tx = config_transaction.ConfigTransaction(
        CFG, check_config, launch, verify, stop_current, log)
    try:
        committed = tx.apply(cfg)
    except config_transaction.TransactionError as exc:
        return 1, "另一个 TUN 配置写入者正在运行，当前网络未改动: %s" % exc

    if committed:
        # The transaction renamed .new to the final config. Re-record the
        # launched process against the final path while retaining its original
        # staged command line for later identity checks.
        I.record(state["process"].pid, CFG, IDENTITY)
        with io.open(ACTIVE, "w", encoding="utf-8", newline="\n") as stream:
            stream.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        start_supervisor()
        register_guard_task()
        return 0, "TUN 已接管全部流量 (pid=%d, %s)" % (state["process"].pid, IFACE)

    reason = (getattr(tx, "last_reason", "") or "未知原因").strip()
    if old_tun:
        if alive(read_pid()):
            with io.open(ACTIVE, "w", encoding="utf-8", newline="\n") as stream:
                stream.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
            start_supervisor()
            register_guard_task()
            return 1, "候选 TUN 未提交（%s），已恢复上一份隧道配置" % reason
        return 1, "候选 TUN 未提交（%s），旧隧道回滚也未成功" % reason

    if split_active:
        # A stale config may have been rolled back even though split mode was
        # the active service.  Stop that unmanaged TUN and rebuild split mode.
        try:
            stop_stack()
        except Exception as exc:
            log("清理回滚 TUN 失败: %r" % (exc,))
        try:
            result = subprocess.run([sys.executable, os.path.join(HERE, "start_proxy.py")],
                                    cwd=HERE, timeout=600, creationflags=CREATE_NO_WINDOW)
            if result.returncode == 0:
                return 1, "候选 TUN 未提交（%s），已恢复分流模式" % reason
            log("分流模式恢复失败 rc=%d" % result.returncode)
        except Exception as exc:
            log("分流模式恢复失败: %r" % (exc,))
    else:
        try:
            if alive(read_pid()):
                stop_stack()
        except Exception as exc:
            log("清理未提交 TUN 失败: %r" % (exc,))
    return 1, "候选 TUN 未提交（%s），当前网络未改动" % reason


SUP_PID = A.data("tun_supervisor.pid")
SUP_LOG = A.data("logs", "tun_supervisor.log")


def start_supervisor():
    """拉起自愈守护：它监控 tun.pid，隧道进程消失时用同一份配置重建。

    必须在成功建立网卡之后启动，且它自己也是 DETACHED —— 否则用户关掉启动
    窗口，守护跟着一起死，等于没有。
    """
    try:
        if os.path.isfile(SUP_PID):
            old = 0
            try:
                with io.open(SUP_PID, encoding="utf-8") as f:
                    old = int(f.read().strip() or 0)
            except Exception:
                old = 0
            if old and P.pid_alive(old):
                return
        os.makedirs(os.path.dirname(SUP_LOG), exist_ok=True)
        logf = io.open(SUP_LOG, "ab")
        try:
            p = subprocess.Popen([sys.executable, os.path.join(HERE, "tun_supervisor.py")],
                                 cwd=HERE, stdout=logf, stderr=subprocess.STDOUT,
                                 stdin=subprocess.DEVNULL,
                                 creationflags=(0x00000008 | 0x00000200))
            I.record(p.pid, None, SUP_PID + ".identity.json")
        finally:
            logf.close()
    except Exception as exc:
        log("启动看门狗失败（不影响本次隧道）: %s" % exc)


GUARD_TASK = "PhoneProxyTunGuard"


def register_guard_task():
    """Never execute user-writable code from an elevated scheduled task.

    Both portable and installed modes use the identity-checked resident
    supervisor. Installed elevation is limited to the verified broker.
    """
    log("安全策略：不注册提权计划任务；由本安装的常驻 supervisor 自愈")
    return True


def unregister_guard_task():
    """Delete only a task whose action is exactly this installation's broker."""
    try:
        result = subprocess.run(["schtasks", "/Query", "/TN", GUARD_TASK, "/XML"],
                                capture_output=True, creationflags=0x08000000, timeout=15)
        if result.returncode != 0:
            return
        import xml.etree.ElementTree as ET
        root = ET.fromstring(result.stdout)
        values = {}
        for node in root.iter():
            key = node.tag.rsplit("}", 1)[-1]
            if key in ("Command", "Arguments") and node.text:
                values[key] = node.text.strip()
        broker_path = os.path.realpath(os.path.join(HERE, "..", "app", "broker.py"))
        command_ok = os.path.realpath(values.get("Command", "")) == broker_path
        arguments = values.get("Arguments", "")
        args_ok = "tun-guard" in arguments and "--data-dir" in arguments \
            and A.DATA_DIR.lower() in arguments.lower()
        if command_ok and args_ok:
            subprocess.run(["schtasks", "/Delete", "/TN", GUARD_TASK, "/F"],
                           capture_output=True, creationflags=0x08000000, timeout=15)
    except Exception:
        pass


def stop_supervisor():
    """停掉守护进程：先杀进程再删 pid，避免它把刚停的隧道又拉起来。"""
    try:
        sp = 0
        if os.path.isfile(SUP_PID):
            with io.open(SUP_PID, encoding="utf-8") as f:
                sp = int(f.read().strip() or 0)
        identity_path = SUP_PID + ".identity.json"
        if sp:
            I.terminate_if_owned(sp, record_path=identity_path)
        if I.inspect(sp) is None if sp else True:
            for path in (SUP_PID, identity_path):
                try:
                    os.remove(path)
                except OSError:
                    pass
    except Exception:
        pass


def stop_admin():
    stop_supervisor()
    unregister_guard_task()
    ok = stop_stack()
    return (0 if ok else 2), ("TUN 已停止，适配器随进程释放" if ok
                              else "仍有 sing-box 进程没退出，请看 logs/tun.log")


# ------------------------------------------------------------------ cli
def main(argv):
    try:
        sys.stdout.reconfigure(errors="replace")
    except Exception:
        pass
    admin = "--admin" in argv
    if admin:
        # First action of the elevated child: let the waiting parent know that
        # elevation actually succeeded (see elevate()).
        try:
            with io.open(STARTED, "w", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()))
        except OSError:
            pass
    ev = "--result" in argv
    cmd = next((a for a in argv if a in ("start", "stop", "status", "guard")), "status")
    if ev:
        i = argv.index("--result")
        globals()["RESULT"] = argv[i + 1]

    if cmd == "status":
        pid = read_pid()
        print(("TUN 运行中 pid=%d 适配器=%s" % (pid, "有" if adapter_present() else "无"))
              if alive(pid) else "TUN 未运行")
        return 0

    if cmd == "stop" and not alive(read_pid()) and not tun_pids() \
            and not foreign_tun_pids() and not adapter_present():
        for p in (PID, ACTIVE):
            try:
                os.remove(p)
            except OSError:
                pass
        print("TUN 本来就没在运行")
        if admin:
            # The waiting parent only learns the outcome through this file.
            write_result(0, "TUN 本来就没在运行")
        return 0

    if not admin:
        # Starting TUN stops the split-mode stack, builds the config and waits
        # for the adapter; a short wait made the parent declare failure while
        # the child was still working (the old tunnel kept running, which
        # looked like "TUN 用不了").
        if cmd == "start":
            log("提权后正在生成配置并创建网卡，最长约 2 分钟，请不要关闭窗口 …")
        rc, msg = elevate([cmd], wait=240 if cmd == "start" else 150)
        print(("[OK] " if rc == 0 else "[失败] ") + msg)
        return rc

    if cmd == "guard":
        # 只重写自愈计划任务（改解释器/周期时用），不动正在跑的隧道。
        register_guard_task()
        msg = "自愈计划任务已更新"
        log(msg)
        write_result(0, msg)
        print(msg)
        return 0

    if cmd == "start":
        pre_rc, pre_msg = preflight()
        if pre_rc:
            log(pre_msg)
            write_result(pre_rc, pre_msg)
            print("[中止] " + pre_msg)
            return pre_rc
    rc, msg = (start_admin() if cmd == "start" else stop_admin())
    log(msg)
    write_result(rc, msg)
    return rc


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))