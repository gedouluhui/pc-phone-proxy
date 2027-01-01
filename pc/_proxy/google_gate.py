# -*- coding: utf-8 -*-
"""Google 地区闸门：判断每个出口在 Google 眼里是不是「支持地区」。

为什么需要它（2026-11-23 17:18 实测）：Gemini 显示「目前不支持你所在的地区」，而
`gemini.google.com/robots.txt` 探针照样 200、cloudflare trace 说出口在 US。Google 用的是
自己的 IP 地理库（参考了真实用户位置）——公开源里大量节点主要被伊朗用户在用，Google
直接把这些出口判成 IR：同一时刻 support.google.com 跳到 `hl=zh-Hans-IR`，NotebookLM
跳到 `notebook.google/?location=unsupported`。所以只能问 Google 本人：

  * https://notebooklm.google.com/           最终 URL 含 `unsupported`            -> bad
  * https://aistudio.google.com/app/prompts/new_chat  最终 URL 含 `available-regions`/`unsupported` -> bad

两项都能访问且都没被拒 -> ok；访问不了 -> err（节点本身不通，交给其它探针）。

每个节点单独起一个只有该出站的 sing-box（mixed 入站，随机端口），urllib 经它访问。
sing-box.exe 在 TUN 规则里直连，所以测到的就是该节点自己的出口。

结果写 google_gate.json：{"server:port": {"verdict": ok|bad|err, "at": epoch}}，
tun_mode.build_config 用它筛 grp-google 成员。

CLI：python google_gate.py --tun    测 singbox_tun.json 里全部 g* 出口
"""
import io
import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

import app_paths as A
from singbox_compat import normalize_outbound

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "bin", "sing-box.exe")
STORE = A.data("google_gate.json")
TUN_CFG = A.data("singbox_tun.json")
FRESH = 6 * 3600          # ok/bad 结论 6 小时内有效（Google 地理库变化慢）
ERR_TTL = 10 * 60         # err（超时/429/SSL 抖动）只是短时状态：10 分钟后允许重试，且绝不覆盖 ok
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")
PROBES = (
    ("https://notebooklm.google.com/", ("unsupported",)),
    ("https://aistudio.google.com/app/prompts/new_chat", ("available-regions", "unsupported")),
)
# 2026-11-23 17:5x 实测：上面两个跳转有一部分是页面 JS 做的，urllib 看不到——g4 被判 ok，
# 浏览器里却是「不支持」。YouTube 首页 ytcfg 的 "GL" 是 Google 服务端按出口 IP 判定的国家，
# 和 Gemini 用的是同一套地理库，作为主判据；判不出国家时才看上面两个跳转。
YT_URL = "https://www.youtube.com/?hl=en"
GL_RE = re.compile(rb'"GL"\s*:\s*"([A-Z]{2})"')
# Gemini / AI Studio 不开放的地区（Google 官方可用地区列表之外、且免费节点常见的）
UNSUPPORTED = {"CN", "HK", "MO", "IR", "KP", "SY", "CU", "RU", "BY"}

# 2026-12-01 实测（10 颗 g* 节点逐颗起 sing-box 直连）：Gate 把 g1 / g5 判成 ok，
# 但 https://gemini.google.com/app 在这两颗上是 TLS 握手直接断开（SSL EOF）或超时。
# 原因是 GL 只回答「Google 认为这个出口在哪个国家」，不回答「这个出口能不能真的把
# Gemini 页面送回来」——两台机器可以同属 US，一台被 Google 边缘拒绝、一台正常。
# 用户看到的「Gemini 进不去」正是群里挑中了这种「地区合格但链路不通」的节点。
# 所以：页面可达性是硬门槛，GL 只是地区判据，两者都要过才算 ok。
REACH_URL = "https://gemini.google.com/app"
# 拿到 200 但内容不是 Gemini（运营商拦截页、CF 阻断页、错误页）也算不通。
REACH_MARKERS = (b"gemini",)
REGION_MARKERS = (b"isn't currently supported in your country",
                  b"is not currently supported in your country",
                  b"not available in your country", b"unavailable in your country",
                  b"not available in your region", b"unavailable in your region",
                  b"isn't available in your country", b"is not available in your country",
                  b"available-regions", b"location=unsupported", b"unsupported_country",
                  # 2026-12-13：中文按「国家/地区」收全。原来只收「不支持你所在的…」，
                  # 漏了 Google 实际的「在你所在的国家/地区不可用」语序。
                  "在你所在的国家/地区".encode("utf-8"),
                  "你所在的国家/地区".encode("utf-8"),
                  "所在国家/地区".encode("utf-8"),
                  "国家/地区不可用".encode("utf-8"),
                  "目前不支持你所在的国家/地区".encode("utf-8"),
                  "无法在你所在的国家/地区使用".encode("utf-8"),
                  "在你所在的地区不可用".encode("utf-8"))
# 结论口径版本：判据变过就必须让旧结论失效，否则 6 小时内还在用旧错判。
# v3（2026-12-31）：取消「429/403 + GL ok 算 ok」，也不再允许一次 err 抹掉 ok。
VERDICT_METHOD = 3


def node_key(ob):
    return "%s:%s" % (str((ob or {}).get("server") or "").lower(), (ob or {}).get("server_port"))


def country_verdict(gl):
    """YouTube GL -> ok / bad / None（判不出）。纯函数。"""
    if not gl:
        return None
    return "bad" if gl.upper() in UNSUPPORTED else "ok"


def classify(results):
    """results: [(final_url or None, bad_markers_hit: bool), ...] -> ok / bad / err（纯函数）。"""
    if any(hit for _, hit in results):
        return "bad"
    if results and all(u for u, _ in results):
        return "ok"
    return "err"


def _route():
    try:
        import nodes
        return nodes.bypass_route({"final": "node"})
    except Exception:
        return {"final": "node", "auto_detect_interface": True}


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def _wait_port(port, proc, secs=8.0):
    t0 = time.time()
    while time.time() - t0 < secs:
        if proc.poll() is not None:
            return False
        s = socket.socket()
        s.settimeout(0.3)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return True
        finally:
            s.close()
        time.sleep(0.2)
    return False


def _fetch_gl(port, timeout):
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": "http://127.0.0.1:%d" % port, "https": "http://127.0.0.1:%d" % port}))
    # SOCS/CONSENT 跳过欧盟出口的 consent.youtube.com 同意页（那一页不带 GL）
    req = urllib.request.Request(YT_URL, headers={"User-Agent": UA, "Accept-Language": "en-US,en;q=0.9",
                                                  "Cookie": "SOCS=CAI; CONSENT=YES+1"})
    try:
        with op.open(req, timeout=timeout) as r:
            m = GL_RE.search(r.read(1500000))
            return m.group(1).decode() if m else None
    except Exception:
        return None


def _fetch_page(url, port, timeout, limit=400000):
    """经代理取一个页面，返回 (status, body)。任何异常返回 (0, b"")。"""
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": "http://127.0.0.1:%d" % port, "https": "http://127.0.0.1:%d" % port}))
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept-Language": "en-US,en;q=0.9"})
    try:
        with op.open(req, timeout=timeout) as r:
            return r.status, r.read(limit)
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read(limit)
        except Exception:
            return e.code, b""
    except Exception:
        return 0, b""


def _fetch_final(url, port, timeout):
    op = urllib.request.build_opener(urllib.request.ProxyHandler(
        {"http": "http://127.0.0.1:%d" % port, "https": "http://127.0.0.1:%d" % port}))
    req = urllib.request.Request(url, headers={"User-Agent": UA,
                                               "Accept-Language": "en-US,en;q=0.9"})
    try:
        with op.open(req, timeout=timeout) as r:
            r.read(2048)
            return r.geturl()
    except urllib.error.HTTPError as e:
        # 4xx/5xx 也说明链路是通的；最终 URL 照样能看出是不是被跳到「不支持」页
        return e.geturl() or url
    except Exception:
        return None


def decide(status, body, gl, probes=()):
    """纯函数：把一次探测的原始结果翻成 ok / bad / err。

    这是整个地区闸门唯一的判据来源，抽成纯函数是因为这里的每一条取舍都被实测
    打过脸（见 REACH_URL 上方记录），必须能被单测钉住：

    | status | 页面 | GL  | 结论 | 理由 |
    |---|---|---|---|---|
    | 0 | - | - | err | 传输层断了（SSL EOF/超时），出口送不回 Gemini |
    | 任意 | 地区封锁文案 | - | bad | 页面自己说不支持 |
    | 任意 | - | bad | bad | Google 认为出口在不支持国家 |
    | 200 | 有 gemini 非挑战 | 非 bad | ok | 真页面回来了且地区合格 |
    | 200 | 无 gemini/挑战 | 非 bad | err | 200 但不是可用 Gemini 页面（拦截页/门户） |
    | 429/403 | - | ok/判不出 | err | 被限流/人机校验：暂时不能用，但也不是地区封锁 |

    关键原则：``ok`` 必须证明「现在真能打开 Gemini 页面」，429/403 永远不是 ``ok``；
    ``err`` 由 ``save`` 保证不覆盖已有 ``ok``。
    """
    body = body or b""
    low = body.lower()
    cv = country_verdict(gl)
    if status == 0:
        return "err"
    if any(marker in low for marker in REGION_MARKERS) or cv == "bad":
        return "bad"
    if status != 200:
        # 明确跳转到不支持地区页（跳转探针拿到 URL 证据）仍是地区封锁；其余 429/403/5xx 判 err。
        if any(hit for _, hit in (probes or ())):
            return "bad"
        return "err"
    page_ok = (any(marker in low for marker in REACH_MARKERS)
               and not any(m in low for m in (b"just a moment", b"challenge-platform", b"cf-chl-")))
    return "ok" if page_ok else "err"


def check_outbound(ob, timeout=12.0):
    """单个出站 -> ok / bad / err。不抛异常。"""
    if not os.path.isfile(BIN):
        return "err"
    # 单节点配置里同样不能出现 sing-box 不认的字段：一个 xtls-rprx-vision-udp443
    # 就让这个进程起不来，闸门把「起不来」误判成节点不通，好节点会被整批判 bad。
    ob, _ = normalize_outbound(ob)
    if ob is None:
        return "err"
    ob["tag"] = "node"
    port = _free_port()
    path = A.data("logs", "gate_%d.json" % port)
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": port}],
           "outbounds": [ob, {"type": "direct", "tag": "direct"}],
           "route": _route()}
    proc = None
    try:
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with io.open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f)
        proc = subprocess.Popen([BIN, "run", "-c", path], cwd=HERE, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                creationflags=0x08000000)
        if not _wait_port(port, proc):
            return "err"
        # 第一步：这个出口能不能把请求送到 Gemini。
        # 判据要区分「传输层断了」和「HTTP 层被限流」：
        #   * SSL EOF / 握手超时 / 连接重置 -> status=0，出口真的送不回来，判 err；
        #   * 429 / 403 / 503 -> 请求到了 Google，只是被风控/限流（实测 datacenter IP
        #     访问 /app 十次有七八次是 429）。这不能当「不通」，否则又是一轮假阴性。
        status, body = _fetch_page(REACH_URL, port, timeout)
        # 第二步：Google 的地理库怎么看这个出口（GL）。页面通了但国家不对，
        # 换一台机器还是会看到「不支持你所在的地区」。判据顺序见 decide() 的表格。
        gl = _fetch_gl(port, timeout) if status else None
        probes = []
        if status and status != 200 or (status == 200 and not gl):
            # 只有「页面证据不足」时才去问那两个跳转探针，别白烧请求。
            for url, marks in PROBES:
                final = _fetch_final(url, port, timeout)
                probes.append((final, bool(final) and any(m in final.lower() for m in marks)))
        return decide(status, body, gl, probes)
    except Exception:
        return "err"
    finally:
        if proc is not None:
            try:
                proc.kill()
                proc.wait(3)
            except Exception:
                pass
        try:
            os.remove(path)
        except OSError:
            pass


def load(now=None):
    """{key: verdict}，返回有效期内且判据版本一致的结论。

    ``ok``/``bad`` 有效期 FRESH（6h）；``err`` 只有 ERR_TTL（10 分钟），
    避免一次超时把节点在候选池里封禁 6 小时。
    """
    now = now or time.time()
    try:
        with io.open(STORE, encoding="utf-8") as f:
            raw = json.load(f) or {}
    except Exception:
        return {}
    out = {}
    for k, v in raw.items():
        if not isinstance(v, dict) or v.get("m") != VERDICT_METHOD:
            continue
        verdict = v.get("verdict")
        ttl = ERR_TTL if verdict == "err" else FRESH
        if verdict in ("ok", "bad", "err") and now - float(v.get("at") or 0) <= ttl:
            out[k] = verdict
    return out


def save(verdicts, now=None):
    now = now or time.time()
    try:
        with io.open(STORE, encoding="utf-8") as f:
            raw = json.load(f) or {}
    except Exception:
        raw = {}
    for k, v in verdicts.items():
        # 2026-12-31 用户反馈「原本能用，后台一测就被切走/换坏」的根因修复：
        # err 只代表「这一次没测通」（超时、拥塞、429、挑战页），绝不代表地区资格变了，
        # 更不能推翻之前实测通过的 ok。ok 只能被 ok（续期）或明确的 bad（地区拒绝）改写。
        if v in ("ok", "bad"):
            raw[k] = {"verdict": v, "at": now, "m": VERDICT_METHOD}
        elif v == "err":
            prev = raw.get(k) or {}
            if prev.get("verdict") != "ok":
                raw[k] = {"verdict": "err", "at": now, "m": VERDICT_METHOD}
            else:
                # 保留旧 ok 的证据，仅记录最近一次 err 供冷却参考
                prev["last_err_at"] = now
                raw[k] = prev
    # 只留最近 3 天，避免无限增长
    raw = {k: v for k, v in raw.items() if now - float(v.get("at") or 0) <= 3 * 86400}
    tmp = STORE + ".tmp"
    with io.open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(raw, f, ensure_ascii=False, indent=1)
    os.replace(tmp, STORE)


def check_many(outbounds, conc=4, log=print):
    """[(tag, ob)] -> {key: verdict}；结果同时写入 STORE。"""
    items = [(t, o) for t, o in outbounds if o.get("server")]
    if not items:
        return {}
    with ThreadPoolExecutor(max_workers=max(1, min(conc, len(items)))) as ex:
        res = list(ex.map(lambda it: (it[0], node_key(it[1]), check_outbound(it[1])), items))
    out = {k: v for _, k, v in res}
    save(out)
    if log:
        log("Google 地区闸门：" + ", ".join("%s=%s" % (t, v) for t, _, v in res))
    return out


def tun_outbounds(path=TUN_CFG):
    try:
        with io.open(path, encoding="utf-8") as f:
            cfg = json.load(f)
    except Exception:
        return []
    return [(o.get("tag"), o) for o in cfg.get("outbounds") or []
            if (o.get("tag") or "").startswith("g") and o.get("server")]


def pinned_outbounds(path=A.data("singbox_pinned.json")):
    return tun_outbounds(path)


if __name__ == "__main__":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
    src = pinned_outbounds() if "--pinned" in sys.argv else tun_outbounds()
    print(json.dumps(check_many(src), ensure_ascii=False, indent=1))
