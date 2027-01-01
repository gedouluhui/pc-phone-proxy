# -*- coding: utf-8 -*-
"""TUN 模式的自愈看门狗。

为什么需要它：TUN 的 sing-box 是 DETACHED 进程，启动脚本退出后没人再看它一眼。
一旦它被系统收走（驱动更新重置网卡、内存压力、Wintun 异常），`pcproxy` 网卡会
跟着消失，用户看到的是「网突然断了」，而不会有人去双击「启动代理」——
分流模式有 watchdog.py 管，TUN 模式此前没有。

策略（保守，宁可不动也别乱动）：
- 只在 TUN_ACTIVE 存在（用户本意是开着）且 tun.pid 里的进程已经不在了时才重建；
- 重建用 tun_mode.build_config 现算配置，先 `sing-box check` 再启动；
- 10 分钟内最多重启 5 次，超过就退避 60 秒，避免和系统性问题互相放大；
- stop 流程（tun_mode stop）会删 TUN_ACTIVE 并杀掉 supervisor。

以管理员身份随隧道一起拉起；普通权限下起不来（建不了网卡），日志会写清楚。
"""
import io
import json
import os
import socket
import urllib.error
import urllib.request
import subprocess
import sys
import time

import app_paths as A
import config_transaction
import control_api
import process_identity as I

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import tun_mode  # noqa: E402
import proxyctl as P  # noqa: E402

SUP_PID = A.data("tun_supervisor.pid")
LOG = A.data("logs", "tun_supervisor.log")


def log(msg):
    try:
        os.makedirs(os.path.dirname(LOG), exist_ok=True)
        with io.open(LOG, "a", encoding="utf-8", newline="\n") as f:
            f.write("%s %s\n" % (time.strftime("%Y-%m-%d %H:%M:%S"), msg))
    except Exception:
        pass


def read_pid(path):
    try:
        with io.open(path, encoding="utf-8") as f:
            return int(f.read().strip())
    except Exception:
        return 0


def alive(pid):
    if not pid:
        return False
    try:
        return P.pid_alive(pid) and "sing-box" in P.pid_cmdline(pid).lower()
    except Exception:
        return False


DETOUR = A.data("dns_detour.txt")


def dns_ok():
    """系统解析走 TUN 的 DoH；解析不出来就说明 DNS 通道挂了。"""
    old = socket.getdefaulttimeout()
    try:
        socket.setdefaulttimeout(6)
        socket.getaddrinfo("www.google.com", 443)
        return True
    except Exception:
        return False
    finally:
        socket.setdefaulttimeout(old)


def candidate_tags():
    try:
        with io.open(tun_mode.CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return []
    return [o.get("tag") for o in cfg.get("outbounds") or []
            if (o.get("tag") or "").startswith("g")
            and o.get("type") not in ("urltest", "direct")]


def rotate_dns_detour():
    """当前 DoH 出口解析不出东西时，换一颗节点重试。

    免费节点"在组里但连不上 1.1.1.1"是常态，urltest 会卡住；这里直接把
    dns_detour.txt 写成下一颗候选，restart() 会重新读它。
    2026-11-23：先经 clash API 实测哪些节点现在能到 1.1.1.1，只在活节点里挑最快的；
    以前按顺序轮换，会连续换到死节点、每次都重建一次隧道（14:10~14:15 连重建 5 次）。
    """
    tags = candidate_tags()
    if not tags:
        return False
    cur = ""
    try:
        with io.open(DETOUR, encoding="utf-8") as f:
            cur = f.read().strip()
    except Exception:
        cur = ""
    live = [t for _, t in live_tags(DNS_PROBE, tags) if t != cur]
    if live:
        nxt = live[0]
    else:
        nxt = tags[(tags.index(cur) + 1) % len(tags)] if cur in tags else tags[0]
    try:
        with io.open(DETOUR, "w", encoding="utf-8", newline="\n") as f:
            f.write(nxt)
    except Exception:
        return False
    log("DNS 解析失败，换 DoH 出口 -> %s" % nxt)
    return restart()


# ------------------------------------------------------------ 出口健康 / 自动重扫（2026-11-23）
API = "http://127.0.0.1:%d" % tun_mode.CLASH_PORT
DNS_PROBE = "https://1.1.1.1/cdn-cgi/trace"
GOOGLE_PROBE = "https://gemini.google.com/robots.txt"
REBUILD_REQ = A.data("REBUILD_REQUEST")
RESCAN_REQ = A.data("RESCAN_REQUEST")
SELFTEST_REQ = A.data("SELFTEST_REQUEST")
BYPASS_EVERY = 6 * 3600       # 「测速进程能否绕开 TUN」自检结论的有效期
# 国内对照地址：直连必须能连上，证明临时 sing-box 本身是好的（否则「被墙地址连不上」没有意义）
BYPASS_CONTROL = [("110.242.68.66", 443), ("223.5.5.5", 443), ("120.232.145.144", 443)]
# 2026-11-23：闸门判据还没和浏览器实测对上之前，不因闸门结果主动重建隧道（每次重建断流数秒）；
# 闸门结论照样写 google_gate.json，下一次正常重建时用来筛 grp-google 成员。
GATE_REBUILD = False
RESCAN_LOCK = A.data("rescan.lock")
HEALTH = A.data("logs", "pool_health.json")
HEALTH_EVERY = 15 * 60        # 每 15 分钟量一次「能上 Google 的出口还剩几个」
RESCAN_GAP = 3 * 3600         # 两次自动重扫至少间隔 3 小时
# 出口快死光时的重扫间隔。2026-12-03 实测：19:05 新池只剩 1 个能连上，
# 被拒后要再等 3 小时才重试，期间整个人就卡在最后那颗半死的节点上
# （实测 41 KB/s，TLS 握手还会超时）。这时候多试几次的成本远低于干等。
RESCAN_GAP_URGENT = 20 * 60
RESCAN_STALE = 24 * 3600      # 节点池超过 24 小时没刷新就重扫
GOOGLE_MIN = 3                # 能上 Gemini 的出口少于这个数就重扫


def api_delay(tag, url, timeout_ms=5000):
    """经 TUN 自己的 clash API 让某个出口实测一次 url；>0 = 毫秒，0 = 不通。"""
    import urllib.parse
    q = urllib.parse.urlencode({"url": url, "timeout": timeout_ms})
    req = "%s/proxies/%s/delay?%s" % (API, urllib.parse.quote(tag), q)
    try:
        result = control_api.json_request("GET", req, timeout=timeout_ms / 1000.0 + 3)
        d = result.get("delay")
        return int(d) if isinstance(d, int) and d > 0 else 0
    except Exception:
        return 0


def live_tags(url, tags):
    """并发测一遍，返回 [(delay, tag), ...] 升序；clash API 不通时返回 []。"""
    from concurrent.futures import ThreadPoolExecutor
    tags = list(tags or [])
    if not tags:
        return []
    with ThreadPoolExecutor(max_workers=min(12, len(tags))) as ex:
        res = list(ex.map(lambda t: (api_delay(t, url), t), tags))
    return sorted((d, t) for d, t in res if d > 0)


def _load_health():
    try:
        with io.open(HEALTH, encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def _gate_has_fresh_ok():
    try:
        import google_gate as _GG
        return any(v == "ok" for v in (_GG.load() or {}).values())
    except Exception:
        return False


def _save_health(h):
    try:
        os.makedirs(os.path.dirname(HEALTH), exist_ok=True)
        temporary = HEALTH + ".tmp"
        with io.open(temporary, "w", encoding="utf-8", newline="\n") as f:
            json.dump(h, f, ensure_ascii=False, indent=1)
            f.flush()
            os.fsync(f.fileno())
        os.replace(temporary, HEALTH)
    except Exception:
        pass


def rescan_running(now=None):
    now = now or time.time()
    try:
        with io.open(RESCAN_LOCK, encoding="utf-8") as f:
            j = json.load(f)
        pid, at = int(j.get("pid") or 0), float(j.get("at") or 0)
    except Exception:
        return False
    return now - at < 2 * 3600 and bool(pid) and P.pid_alive(pid)


def decide_rescan(now, deep_mtime, google_live, last_rescan, running, requested=False):
    """返回重扫原因（字符串）或 None。纯函数，tests_ci 覆盖。"""
    if running:
        return None
    if requested:
        return "用户/维护请求重扫"
    # 只剩 <=1 个出口能上 Gemini 时，3 小时的间隔没有意义：那颗节点随时会死，
    # 而用户此刻就在用它。改成 20 分钟一轮，pool 一有新血就能早点换过去。
    critical = google_live is not None and google_live <= 1
    gap = RESCAN_GAP_URGENT if critical else RESCAN_GAP
    if now - (last_rescan or 0) < gap:
        return None
    if google_live is not None and google_live < GOOGLE_MIN:
        return "能上 Gemini 的出口只剩 %d 个" % google_live
    if deep_mtime and now - deep_mtime > RESCAN_STALE:
        return "节点池超过 24 小时没刷新"
    return None


def running_has_direct_rule():
    """正在用的 TUN 配置里有没有「测速进程直连」规则；没有的话先重建再扫，否则测出假结果。"""
    try:
        with io.open(tun_mode.CFG, encoding="utf-8") as f:
            rules = (json.load(f).get("route") or {}).get("rules") or []
        return any("process_name" in r and r.get("outbound") == "direct" for r in rules)
    except Exception:
        return False


def start_rescan(reason):
    py = sys.executable
    logf = io.open(A.data("logs", "rescan_auto.log"), "ab")
    try:
        env = dict(os.environ, RESCAN_REBUILD="1", PYTHONIOENCODING="utf-8")
        p = subprocess.Popen([py, os.path.join(HERE, "rescan.py")], cwd=HERE, env=env,
                             stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                             creationflags=(0x00000008 | 0x00000200 | 0x08000000))
    finally:
        logf.close()
    with io.open(RESCAN_LOCK, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"pid": p.pid, "at": time.time(), "reason": reason}, f, ensure_ascii=False)
    log("自动重扫节点：%s（pid=%d，日志 logs/rescan_auto.log）" % (reason, p.pid))


def running_google_keys():
    """当前隧道 grp-google 成员的 server:port 列表。"""
    try:
        with io.open(tun_mode.CFG, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return []
    obs = {o.get("tag"): o for o in cfg.get("outbounds") or []}
    grp = obs.get("grp-google-auto") or obs.get("grp-google") or {}
    import google_gate
    return [google_gate.node_key(obs[t]) for t in grp.get("outbounds") or [] if t in obs]


def gate_needs_rebuild(member_keys, verdicts):
    """grp-google 里有被 Google 判「不支持地区」的成员，且换了能变好 -> True（纯函数）。"""
    bad = [k for k in member_keys if verdicts.get(k) == "bad"]
    if not bad:
        return False
    ok_all = [k for k, v in verdicts.items() if v == "ok"]
    ok_members = [k for k in member_keys if verdicts.get(k) == "ok"]
    # 有 ok 的节点却没全部用上，或组里混着 bad 的：按闸门结果重建
    return bool(ok_all) and (len(bad) > 0 and set(ok_members) != set(member_keys))


PINNED_CFG = A.data("singbox_pinned.json")
PINNED_GOOD = A.data("singbox_pinned.good.json")
SWITCH_MIN_LIVE = 2   # 新节点池实测至少这么多出口能连上（ok/bad 都算连上）才允许切换


def pool_switch_ok(verdicts, min_live=SWITCH_MIN_LIVE, allow_unknown=False):
    """新节点池能不能切过去。

    当前隧道健康时必须 fail-closed：没有闸门结论就拒绝切换。
    只有显式紧急恢复模式才允许无证据尝试，并且只能使用上一份已知可用配置。
    """
    if not verdicts:
        return bool(allow_unknown)
    # 只把「Google 地区真页面 ok」算作合格出口：bad 是地区不支持，不能算进可用数。
    live = sum(1 for v in verdicts.values() if v == "ok")
    return live >= min_live


# 2026-12-10：判定「该不该换池」不能只看闸门通过数。
# 实测：旧池 2~30 KB/s 仍在跑（闸门 8/10 ok，看起来「健康」），新池 2194 KB/s
# 却因为当时 g0/g1 两颗 err 被判「更差」而回滚 —— 用户就卡在旧池里。
RUNTIME_SLOW_KBPS = 300.0    # 当前出口低于这个就算被榨干了
SPEED_SWITCH_RATIO = 2.0     # 新池至少快这么多倍，才允许突破「不许更差」


def speed_switch_ok(cur_kbps, new_kbps, floor=RUNTIME_SLOW_KBPS, ratio=SPEED_SWITCH_RATIO):
    """当前已经明显慢、而新池快得多 -> 允许换，哪怕闸门通过数更少。

    纯函数，tests_ci 覆盖。两个数都是「该池子里最快那颗」的实测下行 KB/s；
    任何一边没数据就不动（没有证据就不要换）。
    """
    try:
        cur = float(cur_kbps or 0)
        new = float(new_kbps or 0)
    except (TypeError, ValueError):
        return False
    if cur <= 0 or new <= 0:
        return False
    return cur < floor and new >= ratio * cur


def _fastest_kbps(path, tag_prefix="g"):
    """某个配置文件里那批节点的最大实测下行（读 node_deep.json，不额外测速）。"""
    servers = set()
    try:
        with io.open(path, encoding="utf-8") as f:
            cfg = json.load(f)
        for ob in cfg.get("outbounds") or []:
            if not str(ob.get("tag") or "").startswith(tag_prefix):
                continue
            server = str(ob.get("server") or "").lower()
            if server:
                servers.add(server)
    except Exception:
        return 0.0
    if not servers:
        return 0.0
    best = 0.0
    try:
        with io.open(A.data("node_deep.json"), encoding="utf-8") as f:
            rows = (json.load(f) or {}).get("rows") or []
    except Exception:
        return 0.0
    for row in rows:
        if str(row.get("server") or "").lower() in servers:
            best = max(best, float(row.get("dl_kbps") or 0))
    return best


def switch_min_live(prev_live):
    """新池至少要有几个能连上的出口才允许切换。"""
    try:
        prev = int(prev_live or 0)
    except (TypeError, ValueError):
        prev = 0
    return max(SWITCH_MIN_LIVE, prev)


def save_good_pinned():
    """当前隧道实测健康时，把生成它的节点池存一份，切换失败时可以回退。"""
    try:
        if not os.path.isfile(PINNED_CFG):
            return
        # 只在「隧道是用当前这份节点池建的」时才存：节点池比隧道进程新，说明还没切过去
        if os.path.getmtime(PINNED_CFG) > os.path.getmtime(tun_mode.PID) + 1:
            return
        import shutil
        shutil.copy2(PINNED_CFG, PINNED_GOOD)
    except Exception:
        pass


def restore_good_pinned():
    """把 singbox_pinned.json 换回上一份实测能用的；没有备份就保持原样。"""
    try:
        if os.path.isfile(PINNED_GOOD):
            import shutil
            if os.path.isfile(PINNED_CFG):
                shutil.copy2(PINNED_CFG, PINNED_CFG + ".rejected")
            shutil.copy2(PINNED_GOOD, PINNED_CFG)
            log("已恢复上一份可用节点池（被拒的新池存为 singbox_pinned.json.rejected）")
            return True
    except Exception as e:
        log("恢复节点池失败: %r" % (e,))
    return False


def run_gate(h, now, source="tun"):
    import google_gate
    obs = google_gate.pinned_outbounds() if source == "pinned" else google_gate.tun_outbounds()
    v = google_gate.check_many(obs, log=log)
    h.update(gate_at=now, gate_ok=sum(1 for x in v.values() if x == "ok"),
             gate_bad=sum(1 for x in v.values() if x == "bad"))
    _save_health(h)
    return v


def bypass_verdict(blocked, control):
    """临时 sing-box 绕开 TUN 了吗（纯函数）。blocked/control: [bool 连上了吗]。

    国内对照至少一个连上（进程本身正常），且被墙地址连上不足 2 个（没被隧道转发）。"""
    return any(control) and sum(1 for b in blocked if b) < 2


def bypass_selftest():
    """TUN 开着时实测：临时 sing-box 用哪种方式能绕开隧道。结论写 logs/bypass_mode.json。"""
    import asyncio
    import nodes as N
    import rescan
    modes = [("auto", None, {"auto_detect_interface": True})]
    for name in N.physical_iface_names():
        modes.append(("iface", name, {"default_interface": name}))
    tried = []
    chosen = {"mode": "none"}
    for mode, iface, route in modes:
        proc = N._start_direct_socks(route=route)
        if proc is None:
            tried.append([mode, iface, "起不来"])
            continue
        try:
            async def run():
                async def one(ip, port):
                    try:
                        return bool(await N.socks_connect(ip, port, 4.0))
                    except Exception:
                        return False
                return await asyncio.gather(*[one(ip, pt) for ip, pt in rescan.CANARIES + BYPASS_CONTROL])
            res = list(asyncio.run(run()))
        finally:
            try:
                proc.kill()
                proc.wait(3)
            except Exception:
                pass
        nb = len(rescan.CANARIES)
        ok = bypass_verdict(res[:nb], res[nb:])
        tried.append([mode, iface, "被墙%s 国内%s" % (res[:nb], res[nb:])])
        if ok:
            chosen = {"mode": mode, "iface": iface}
            break
    chosen.update(at=time.time(), tried=tried)
    try:
        os.makedirs(os.path.dirname(N.BYPASS_FILE), exist_ok=True)
        with io.open(N.BYPASS_FILE, "w", encoding="utf-8") as f:
            json.dump(chosen, f, ensure_ascii=False, indent=1)
    except OSError:
        pass
    log("测速进程绕开 TUN 自检：%s（%s）" % (
        "可用：" + chosen["mode"] + (" " + chosen["iface"] if chosen.get("iface") else "")
        if chosen["mode"] != "none" else "全部失败，TUN 开着时不重扫", tried))
    return chosen["mode"] != "none"


def bypass_ready(now):
    """TUN 开着时，重扫前必须有新鲜且通过的绕开自检。"""
    if not os.path.isfile(tun_mode.ACTIVE):
        return True
    import nodes as N
    m = N.load_bypass_mode()
    if m.get("mode") not in (None, "none") and now - float(m.get("at") or 0) <= BYPASS_EVERY:
        return True
    return bypass_selftest()


MAINT_WINDOW_FLAG = A.data("MAINT_WINDOW")
MAINT_WINDOW_GAP = 3600          # 两次维护窗口至少隔 1 小时
MAINT_WINDOW_BUDGET = 60 * 60    # 2026-12-12 16:05 实测：45 分钟跑不完 harvest+40 颗深测，直接超时（2700 秒）
MAINT_WINDOW_ENOUGH_LIVE = 1     # 过闸门出口 <= 这个数才值得停隧道去重扫


# 2026-12-11（用户要求）：Gemini 与 AI Studio 必须**各自**有至少一颗能用的出口。
# 只要其中一个用不了，就开维护窗口重扫，直到两个都能用为止。
# 2026-12-13：只看状态码会把「跳地区文档」当成健康。用户截图里 AI Studio 直接
# 落到 /docs/available-regions（"your region may not be supported"），而匿名
# 请求只看到 302 -> 登录，于是我一直判定「两站都通」，窗口永远不触发。
# 现在跟随跳转，落点命中地区页就算不可用。
SURFACE_PROBES = {
    # 站名 -> (URL, 可接受状态码, 跟随跳转后的路径里出现这些片段就算地区不可用)
    "gemini": ("https://gemini.google.com/app", (200,),
               ("available-regions", "unsupported", "/sorry/")),
    "aistudio": ("https://aistudio.google.com/app", (200,),
                 ("available-regions", "unsupported", "/sorry/")),
}
REGION_PAGE_MARKERS = ("available-regions", "unsupported", "not available in your region")
USABLE_PROBES = ["www.gstatic.com", "github.com"]
_UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
       "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")


def surfaces_ok():
    """Gemini 与 AI Studio 是否**都**能用：各自至少一次真请求成功。

    只做匿名探测：Gemini 的 1060 是登录后才弹的，探不到；但「连页面都拿不到」
    （000/超时/5xx）是确定的失败，这就够当「这个站当前不可用」的判据了。
    """
    detail = {}
    for name, (url, accept, bad_markers) in SURFACE_PROBES.items():
        ok = False
        final = ""
        try:
            req = urllib.request.Request(url, headers={"User-Agent": _UA})
            with urllib.request.urlopen(req, timeout=15) as resp:
                final = resp.geturl() or url
                body = resp.read(20000).decode("utf-8", "replace")
                ok = resp.status in accept
                # 落点是地区文档页 -> 明确不可用（哪怕状态码是 200）
                if any(m in final.lower() for m in bad_markers) or \
                        any(m in body.lower() for m in bad_markers):
                    ok = False
                elif "accounts.google.com" in final:
                    # 跳登录既不能证明可用也不能证明不可用：只有这一步不算失败，
                    # 但也不能当成功——交给 IP 级判据（下面的 country 检查）兜底。
                    ok = True
        except urllib.error.HTTPError as error:
            final = getattr(error, "url", "") or url
            # 429/403 是限流/人机校验，不是地区封锁证据：按「不确定但别触发停网重建」处理。
            if error.code in (429, 403):
                ok = True
            else:
                ok = error.code in accept and not any(
                    m in final.lower() for m in bad_markers)
        except Exception:
            ok = False
        detail[name] = ok
    return all(detail.values()), detail


def exit_usable():
    """当前出口到底还能不能用：能打开**任意一个**基本目标就算能用。

    2026-12-11 用户要求：只要还能用就别动它，只有一颗能用的都没有时才自动重扫。
    所以这里不能用「闸门 ok 数」这类代理指标，必须是用户能感知的真页面。
    """
    for host in USABLE_PROBES:
        try:
            if tls_probe(host):
                return True
        except Exception:
            continue
    return False


def maintenance_window(reason):
    """自己给自己开一个维护窗口：停隧道 -> 直连完整重扫 -> 恢复隧道。

    2026-12-11：以前池子干涸时只会「跳过重扫」，用户必须手动关代理才能扫，
    于是永远靠人。看门狗本来就是提权的、TUN 也是它拉的，它完全可以自己停、
    自己扫、自己起来 —— 用户在窗口期只是走直连，能正常上网。
    """
    log("维护窗口：%s。暂停隧道做完整重扫（预计 6~15 分钟，期间为直连）" % reason)
    try:
        with io.open(MAINT_WINDOW_FLAG, "w", encoding="utf-8", newline="\n") as f:
            f.write("started %s\nreason %s\n" % (time.strftime("%Y-%m-%dT%H:%M:%S"), reason))
    except OSError:
        pass
    py = sys.executable
    logf = io.open(A.data("logs", "rescan_auto.log"), "ab")
    try:
        try:
            # 用 stop_stack 而不是 stop_admin：后者会顺手停掉 supervisor 自己，
            # 而窗口就运行在 supervisor 进程里 —— 自杀式重启会让隧道再也起不来。
            stopped = tun_mode.stop_stack()
        except Exception as e:
            log("维护窗口：停隧道失败（%r），放弃本轮" % (e,))
            return
        if not stopped:
            log("维护窗口：隧道没停干净（可能需要管理员权限），放弃本轮")
            return
        # 2026-12-13：stop 返回成功不等于端口真的空了。20:05 那次就是标记停了、
        # 进程还占着 19092，随后的重扫判定「TUN 还开着」→ 降级 → 一颗新出口都没扫到。
        for _ in range(20):
            if not _tun_port_listening():
                break
            time.sleep(0.5)
        if _tun_port_listening():
            log("维护窗口：19092 仍被占着，隧道没真正停下，本轮不扫（先手动关闭代理）")
            restart()
            return
        env = dict(os.environ, PYTHONIOENCODING="utf-8")
        env.pop("HARVEST_FAST", None)
        # 窗口里深测缩小到 40 颗：全量 96 颗在 45 分钟预算里太紧，宁可少而完整。
        env["RESCAN_WINDOW"] = "1"
        try:
            proc = subprocess.run([py, os.path.join(HERE, "rescan.py")], cwd=HERE, env=env,
                                  stdout=logf, stderr=subprocess.STDOUT,
                                  stdin=subprocess.DEVNULL,
                                  timeout=MAINT_WINDOW_BUDGET,
                                  creationflags=0x08000000 if os.name == "nt" else 0)
            log("维护窗口：重扫结束 rc=%d" % proc.returncode)
        except subprocess.TimeoutExpired:
            log("维护窗口：重扫超时（%d 秒），按已有结果恢复" % MAINT_WINDOW_BUDGET)
        except Exception as e:
            log("维护窗口：重扫出错 %r" % (e,))
    finally:
        logf.close()
    if not restart():
        log("维护窗口：重扫后恢复隧道失败，下一轮计划任务会重试重建")
    else:
        log("维护窗口：隧道已恢复")
    try:
        os.remove(MAINT_WINDOW_FLAG)
    except OSError:
        pass
    # 这一轮到底有没有扫出「两站都可用」：决定下一轮隔多久再试（永不放弃，只拉长间隔）。
    try:
        both, detail = surfaces_ok()
    except Exception:
        both, detail = False, {}
    try:
        hh = _load_health()
        hh["window_fruitless"] = 0 if both else int(hh.get("window_fruitless") or 0) + 1
        if both:
            hh["unusable_streak"] = 0
        _save_health(hh)
        log("维护窗口结果：%s（fruitless=%d）"
            % (", ".join("%s=%s" % (k, "ok" if v else "不可用") for k, v in detail.items()) or "未知",
               hh["window_fruitless"]))
    except Exception:
        pass


def maintain(now=None):
    """计划任务每分钟调用一次：处理重建/重扫请求、Google 地区闸门、出口太少就自动重扫。"""
    now = now or time.time()
    h = _load_health()
    if os.path.isfile(SELFTEST_REQ):
        try:
            os.remove(SELFTEST_REQ)
        except OSError:
            pass
        try:
            bypass_selftest()
        except Exception as e:
            log("绕开 TUN 自检出错: %r" % (e,))
        return
    if os.path.isfile(REBUILD_REQ):
        try:
            os.remove(REBUILD_REQ)
        except OSError:
            pass
        # 新节点池（bestroute 刚写的 singbox_pinned.json）先过 Google 地区闸门，再按它重建
        verdicts = {}
        # 当前隧道上一次闸门的「能连上」数：新池不能比它差（run_gate 会覆盖这两个字段，先取出来）
        # 新池至少要有 >=1~2 颗 Google 地区闸门真页面 ok 的出口，绝不按速度放行到无 Google
        # 资格的池子（旧版 speed_switch_ok 会在新池快 2 倍时直接换池，Gemini 立刻变地区不支持）。
        prev_ok = int(h.get("gate_ok") or 0)
        need = max(1, min(prev_ok if prev_ok > 0 else 1, 2))
        verdicts = {}
        try:
            verdicts = run_gate(h, now, source="pinned")
        except Exception as e:
            log("新节点池地区闸门出错（拒绝切换，当前隧道保持不动）: %r" % (e,))
        if not pool_switch_ok(verdicts, need):
            ok_cnt = sum(1 for v in verdicts.values() if v == "ok")
            log("新节点池 Google 地区合格出口只有 %d 个（要求 >= %d），拒绝重建，当前隧道保持不动"
                % (ok_cnt, need))
            restore_good_pinned()
            return
        log("收到重建请求（新节点池就绪），按新配置重建隧道")
        if not restart():
            log("重建失败，旧隧道已保留")
        return
    requested = os.path.isfile(RESCAN_REQ)
    if requested or now - float(h.get("checked_at") or 0) >= HEALTH_EVERY:
        h["checked_at"] = now
        # 完整起 sing-box 的 google_gate.check_many 只在用户请求重扫、或探针入站长期没刷新
        # 地区库（超过 1 小时）时才跑；日常刷新由 maintenance.guard_google_gate_refresh
        # 通过运行实例内置探针入站完成（零额外进程、不打爆节点）。
        verdicts = {}
        if requested or (now - float(h.get("gate_at") or 0) >= 3600 and not _gate_has_fresh_ok()):
            try:
                verdicts = run_gate(h, now)
            except Exception as e:
                log("地区闸门出错: %r" % (e,))
                verdicts = {}
        else:
            try:
                import google_gate as _GG
                cur = _GG.load() or {}
                gate_ok_cnt = sum(1 for v in cur.values() if v == "ok")
                h["gate_ok"] = gate_ok_cnt
            except Exception:
                pass
        members = running_google_keys()
        if GATE_REBUILD and gate_needs_rebuild(members, verdicts):
            if now - float(h.get("last_gate_rebuild") or 0) >= 1800:
                h["last_gate_rebuild"] = now
                _save_health(h)
                log("Google 出口里有被判「不支持地区」的节点，按闸门结果重建隧道")
                restart()
        h["google_live"] = h.get("gate_ok", 0)
        _save_health(h)
        if sum(1 for v in (verdicts or {}).values() if v in ("ok", "bad")) >= SWITCH_MIN_LIVE:
            save_good_pinned()
    google_live = h.get("google_live")
    try:
        deep_mtime = os.path.getmtime(A.data("node_deep.json"))
    except OSError:
        deep_mtime = 0
    reason = decide_rescan(now, deep_mtime, google_live, h.get("last_rescan"),
                           rescan_running(now), requested)
    if not reason and os.path.isfile(tun_mode.ACTIVE):
        # 闸门与实况不符时（2026-12-11：闸门 7/10 ok，curl 全 000），
        # decide_rescan 不会给理由，维护窗口就永远不触发。这里补一次真实握手。
        try:
            if not tls_probe("www.google.com"):
                reason = "实测连不上 Google（闸门与实况不符）"
        except Exception:
            pass
    if not reason:
        return
    if requested:
        try:
            os.remove(RESCAN_REQ)
        except OSError:
            pass
    # 2026-12-11（用户要求）：只要还有一颗能用的就不动；一颗能用的都没有才开窗口。
    # 「能用」= 当前出口能打开 gstatic 或 github 里的任意一个真页面，不是闸门通过数。
    try:
        if os.path.isfile(tun_mode.ACTIVE):
            both, surface_detail = surfaces_ok()
            usable = both and exit_usable()
        else:
            usable = True
            surface_detail = {}
    except Exception:
        usable = True
        surface_detail = {}
    if surface_detail and not all(surface_detail.values()):
        log("两站可用性：%s（缺哪一个就重扫哪一轮）"
            % ", ".join("%s=%s" % (k, "ok" if v else "不可用") for k, v in surface_detail.items()))
    if usable:
        if h.get("unusable_streak"):
            h["unusable_streak"] = 0
            _save_health(h)
    else:
        h["unusable_streak"] = int(h.get("unusable_streak") or 0) + 1
        _save_health(h)
    # 连续两轮才算数：一次抖动不值得把隧道停掉。
    streak_ok = int(h.get("unusable_streak") or 0) >= 2
    last_window = float(h.get("last_maint_window") or 0)
    # 重扫过但两站仍不行，就逐步拉开间隔，别整夜每半小时断一次隧道；
    # 但永远不停手 —— 用户的要求是「直到能用」。
    fruitless = int(h.get("window_fruitless") or 0)
    gap = min(MAINT_WINDOW_GAP * (2 ** min(fruitless, 2)), 4 * 3600)
    window_due = streak_ok and now - last_window >= gap
    # 2026-12-31 用户要求：绝不因后台匿名探测（常吃到 429/登录跳转）自动停掉隧道、
    # 把用户切成 6~15 分钟直连。maintenance_window 只保留给显式人工调用，后台统一走
    # 不中断隧道的旁路重扫（start_rescan -> pool_refresh 落盘候选，不拆当前出口）。
    if window_due and rescan_running(now):
        return
        h["last_maint_window"] = now
        h["last_rescan"] = now
        _save_health(h)
        if requested:
            try:
                os.remove(RESCAN_REQ)
            except OSError:
                pass
        maintenance_window(reason)
        return

    # 2026-11-23：以前这里检查 TUN 配置里有没有 process_name 直连规则；那条规则本身会让整机外网全断，
    # 已删除。现在改为：测速进程能自己绕开 TUN（自检通过）才重扫，否则测出的是「节点套节点」假数据。
    try:
        ready = bypass_ready(now)
    except Exception as e:
        log("绕开 TUN 自检出错: %r" % (e,))
        ready = False
    if not ready:
        h["last_rescan"] = now          # 3 小时后再试，别每分钟都自检
        _save_health(h)
        log("测速进程无法绕开 TUN，且出口还没少到需要停隧道，本轮不重扫")
        return
    h["last_rescan"] = now
    _save_health(h)
    start_rescan(reason.replace("能上 Gemini 的出口", "过 Google 地区闸门的出口"))


def stop_current():
    pid = read_pid(tun_mode.PID)
    if pid and I.terminate_if_owned(pid, record_path=tun_mode.IDENTITY,
                                    expected_config=tun_mode.CFG):
        time.sleep(1.0)


# 重建后的外网自检（2026-11-23 19:0x）：17:34、18:13 两次都是「新配置能过 sing-box check、进程也活着，
# 但外网全断」（process_name 规则 = 全局直连）。check 和进程存活都拦不住这类问题，只有实测能拦。
EXTERNAL_PROBES = ["www.google.com", "github.com", "www.cloudflare.com"]
DOMESTIC_PROBES = ["www.baidu.com", "www.qq.com"]
POST_SWITCH_ROUNDS = 3        # 最多测 3 轮
POST_SWITCH_WAIT = 4.0        # 每轮前等几秒（网卡/路由刚建好）
VERIFY_SWITCH = True


def tls_probe(host, port=443, timeout=5.0):
    """经系统网络（TUN 开着就是经隧道）做一次 DNS + TCP + TLS 握手。

    只做 TCP 不够：TUN 的 system stack 对任何地址都会先「连上」，TLS 握手成功才说明真的出去了。"""
    import ssl
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            with ctx.wrap_socket(s, server_hostname=host):
                return True
    except Exception:
        return False


def _probe_all(hosts, timeout=5.0):
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=max(1, len(hosts))) as ex:
        return list(ex.map(lambda h: tls_probe(h, timeout=timeout), hosts))


def switch_verdict(external, domestic):
    """重建后连通性结论（纯函数，tests_ci 覆盖）。

    ok      = 至少一个境外站点握手成功；
    broken  = 境外全不通、国内能通 —— 正是 17:34 / 18:13 的现象，应回滚到上一份配置；
    unknown = 国内也不通，多半是本机网络本身断了，回滚也没用，不动。"""
    if any(external):
        return "ok"
    if any(domestic):
        return "broken"
    return "unknown"


def post_switch_check(rounds=None, wait=None):
    rounds = POST_SWITCH_ROUNDS if rounds is None else rounds
    wait = POST_SWITCH_WAIT if wait is None else wait
    ext = []
    for _ in range(max(1, rounds)):
        time.sleep(wait)
        ext = _probe_all(EXTERNAL_PROBES)
        if any(ext):
            return "ok", ext, []
    dom = _probe_all(DOMESTIC_PROBES)
    return switch_verdict(ext, dom), ext, dom


def _launch(path):
    """用 path 启动 TUN 的 sing-box；2 秒内退出返回 (None, returncode)。"""
    logf = io.open(tun_mode.SB_LOG, "ab")
    try:
        p = subprocess.Popen([P.SING_EXE, "run", "-c", path], cwd=HERE,
                             stdout=logf, stderr=subprocess.STDOUT,
                             stdin=subprocess.DEVNULL,
                             creationflags=(0x00000008 | 0x00000200))
    finally:
        logf.close()
    time.sleep(2.0)
    if p.poll() is not None:
        return None, p.returncode
    I.record(p.pid, path, tun_mode.IDENTITY)
    return p, None


def _write_pid(pid):
    with io.open(tun_mode.PID, "w", encoding="utf-8") as f:
        f.write(str(pid))


def restart(verify=None):
    """Rebuild through the same staged transaction used by manual TUN start."""
    del verify  # post-switch verification is owned by tun_mode.start_admin()
    rc, message = tun_mode.start_admin()
    if rc != 0:
        log("事务式隧道重建失败: %s" % message)
    return rc == 0


def once():
    try:
        with config_transaction.write_lock(str(A.data("maintenance-run.lock"))):
            _once_locked()
    except config_transaction.TransactionError:
        return


def _port_owner_pid(port=19092):
    """谁在监听这个端口（GBK 解码；中文 Windows 的 netstat 是 GBK）。"""
    try:
        raw = subprocess.run(["netstat", "-ano", "-p", "tcp"],
                             capture_output=True, timeout=15).stdout
    except Exception:
        return None
    text = raw.decode("gbk", "replace") if raw else ""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[1].endswith(":%d" % port) and parts[3] == "LISTENING":
            try:
                return int(parts[4])
            except ValueError:
                return None
    return None


def ours(pid):
    """这个进程是不是本安装的 sing-box。"""
    try:
        import proxyctl as P
        return P.pid_image(pid).lower().startswith("sing-box")
    except Exception:
        return False


def _tun_port_listening():
    probe = socket.socket()
    try:
        return probe.connect_ex(("127.0.0.1", 19092)) == 0
    finally:
        probe.close()


def _once_locked():
    """计划任务模式：检查一次就退出。

    长驻进程会随父进程/作业对象被一起清掉（实测：由提权子进程拉起的守护在
    某些情况下会消失），改成计划任务每 2 分钟跑一次更可靠——任务本身由系统
    托管，不受启动脚本生死影响。
    """
    orphan = None
    if not os.path.isfile(tun_mode.ACTIVE):
        # 2026-12-12：重建事务失败时会删掉 TUN_ACTIVE，但旧隧道可能还活着
        # （实测：tun.pid 写 24344，真正占着 19092 的是 25808）。这时标记没了、
        # 进程还在 —— 看门狗直接 return，于是「没人管」：节点死了不换、两站挂了不扫。
        # 只要本安装的隧道还在监听 19092，就把它接管回来，不做任何重启。
        orphan = read_pid(tun_mode.PID)
        if not (orphan and alive(orphan)):
            owner = _port_owner_pid()
            orphan = owner if (owner and ours(owner)) else None
        if orphan and _tun_port_listening():
            log("发现没有标记的隧道（pid=%d 仍在监听 19092），接管维护" % orphan)
            try:
                tun_mode.write_active()
            except OSError:
                return
        else:
            return
    pid = read_pid(tun_mode.PID)
    if orphan and (not pid or not alive(pid)):
        pid = orphan
    if alive(pid):
        # 隧道健在：顺带做出口健康维护（重建/重扫请求、能上 Google 的出口太少就自动重扫）。
        # 任何异常都只记日志，绝不影响正在跑的隧道。
        try:
            maintain()
        except Exception as e:
            log("维护检查出错（隧道未受影响）: %r" % (e,))
        return
    log("计划任务检查：隧道进程 %s 不在，重建" % (pid or "?"))
    if not restart():
        log("计划任务重建失败，等下一轮")
        return
    if not dns_ok():
        log("重建后 DNS 仍不通，尝试换 DoH 出口")
        rotate_dns_detour()


MAINT_PID = A.data("maintenance.pid")
MAINT_LOG = A.data("logs", "maintenance_auto.log")


def spawn_maintenance():
    """Run heavy site/pool maintenance outside the supervisor's watchdog loop."""
    record = I.load_record(MAINT_PID + ".identity.json")
    if record and I.matches(record):
        return False
    os.makedirs(os.path.dirname(MAINT_LOG), exist_ok=True)
    logf = io.open(MAINT_LOG, "ab")
    try:
        process = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "maintenance.py"), "--once", "auto"],
            cwd=HERE, stdout=logf, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
            creationflags=(0x00000008 | 0x00000200 | 0x08000000))
    finally:
        logf.close()
    I.record(process.pid, None, MAINT_PID + ".identity.json")
    with io.open(MAINT_PID, "w", encoding="utf-8", newline="\n") as stream:
        stream.write(str(process.pid))
    log("站点维护进程已启动 pid=%d" % process.pid)
    return True


def main():
    if "--once" in sys.argv:
        once()
        return
    with io.open(SUP_PID, "w", encoding="utf-8") as f:
        f.write(str(os.getpid()))
    log("supervisor 启动 pid=%d" % os.getpid())
    restarts = []
    tick = 0
    dns_fails = 0
    rebuild_fails = 0
    while True:
        # 重建连续失败就退避：2026-12-12 19:52 实测，19092 被一个内核态挂死的
        # 进程占着时，每 10 秒重试一次、每次都必然失败，白刷两小时日志也没救回来。
        time.sleep(10 if rebuild_fails < 3 else 120)
        if not os.path.isfile(tun_mode.ACTIVE):
            log("TUN_ACTIVE 已删除，退出")
            break
        pid = read_pid(tun_mode.PID)
        if not alive(pid):
            log("隧道进程 %s 已消失，开始重建" % (pid or "?"))
            if restart():
                restarts.append(time.time())
                rebuild_fails = 0
            else:
                rebuild_fails += 1
                if rebuild_fails == 3:
                    log("隧道重建连续失败 3 次，改为每 2 分钟重试一次"
                        "（多半是 19092 被挂死的进程占着，需要重启电脑）")
            continue

        # 进程活着，但 DNS 通道可能已经废了：每 60 秒验一次解析。
        tick += 1
        if tick % 6 == 0:
            if dns_ok():
                dns_fails = 0
            else:
                dns_fails += 1
                log("DNS 解析失败（第 %d 次）" % dns_fails)
                if dns_fails >= 2:
                    now = time.time()
                    recent = [t for t in restarts if now - t < 600]
                    if len(recent) < 5 and rotate_dns_detour():
                        restarts.append(now)
                        dns_fails = 0
            # 站点维护每 5 分钟最多派生一次（旧版每 60 秒一轮、上一轮刚结束下一轮就接上，
            # 等于 7x24 不间断探测，自己把免费节点打到限流再误判节点坏）。
            now_m = time.time()
            if now_m - float(_load_health().get("last_maint_spawn") or 0) >= 300:
                try:
                    if spawn_maintenance():
                        hh = _load_health()
                        hh["last_maint_spawn"] = now_m
                        _save_health(hh)
                except Exception as error:
                    log("站点维护进程启动失败（隧道未受影响）: %r" % error)
        continue
    try:
        os.remove(SUP_PID)
    except Exception:
        pass


if __name__ == "__main__":
    main()
