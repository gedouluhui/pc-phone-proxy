"""Turn the deep-test winners into one self-healing sing-box exit pair.

  general -> 127.0.0.1:2101 (http) / 2100 (socks)   must pass the ChatGPT gate
  fast    -> 127.0.0.1:2103 (http) / 2102 (socks)   bulk download
  cli     -> 127.0.0.1:2090 (mixed)                 Codex/pip/git: routes by hostname

Each port is backed by a `urltest` group over the top throughput-tested nodes,
with Geph as the last member, so a node dying does not break the port: sing-box
re-probes every member and switches within one interval.

Usage:
  python bestroute.py            # dry: show who would be picked
  python bestroute.py --apply    # start the pinned process and install PAC
"""
import argparse
import hashlib
import json
import os
import socket
import subprocess
import time

import app_paths as A
import config_transaction
import control_secret
import diagnostics as D
import process_identity as I
import nodes as N
import pacroute
import proxyctl as P
import site_routing
import probe_inbound

HERE = os.path.dirname(os.path.abspath(__file__))
DEEP = A.data("node_deep.json")
PINNED = A.data("pinned.json")
PIN_PIDS = A.data("pinned_pids.json")
CFG = A.data("singbox_pinned.json")
GENERAL_HTTP, GENERAL_SOCKS = 2101, 2100
FAST_HTTP, FAST_SOCKS = 2103, 2102
CLI_MIXED = 2090
# 必须 HTTPS：route 里 {"port": 80, "outbound": "direct"} 会把 http 探测强制直连，
# urltest 等于在测本地网络，于是所有节点都被判"通"，选出来的可能是完全不能用的节点。
HEALTH_URL = "https://www.gstatic.com/generate_204"
HEALTH = A.data("pinned_health.json")
GEOIP_SRS = os.path.join(HERE, "rulesets", "geoip-cn.srs")

_health_bad = None


def health_bad():
    """server:port pairs whose newest probe measured no throughput.

    node_deep.json is a snapshot from one measurement pass; pinned_health.json
    re-probes the *current* group members.  When the health file is newer, a
    member that just failed (dl<=50) must not be re-picked from the stale deep
    rows -- otherwise every re-apply resurrects the same dead exits.
    """
    global _health_bad
    if _health_bad is not None:
        return _health_bad
    _health_bad = set()
    try:
        # Freshness by age, not by "newer than node_deep.json".  A deep test
        # writes node_deep *after* the health probe, so comparing the two files
        # silently disabled the exclusion exactly when it mattered.
        if time.time() - os.path.getmtime(HEALTH) <= 6 * 3600:
            d = json.load(open(HEALTH, encoding="utf-8"))
            for r in d.get("rows", []):
                if (r.get("dl_kbps") or 0) <= 50:
                    _health_bad.add((str(r.get("server", "")).lower(),
                                     str(r.get("port"))))
    except Exception:
        pass
    return _health_bad


def log(*a):
    print(*a, flush=True)


def lok(port):
    s = socket.socket()
    s.settimeout(0.4)
    try:
        s.connect(("127.0.0.1", port))
        return True
    except Exception:
        return False
    finally:
        s.close()


def stop_pinned():
    # Ownership-checked (image + command line points at singbox_pinned.json)
    # in proxyctl; a same-named sing-box started by the user is left alone.
    P.stop_pinned()


def score(r):
    dl = r.get("dl_kbps") or 0
    ul = r.get("ul_kbps") or 0
    ttfb = r.get("cg_ttfb_ms") or 3000
    return dl + 1.5 * ul - max(0, ttfb - 400) / 20.0


def _prefix(server):
    """Coarse provider fingerprint: /24 for IPs, last two labels for domains.

    Seven nodes on 202.50.253.x are one SS panel, not seven independent exits;
    a group full of them goes down together.  Cap each prefix so the group
    keeps real diversity.
    """
    s = str(server).lower()
    if s.count(".") == 3 and all(p.isdigit() for p in s.split(".")):
        return ".".join(s.split(".")[:3])
    parts = s.split(".")
    return ".".join(parts[-2:]) if len(parts) >= 2 else s


def ul_ok(r, min_ul):
    """上传门槛（纯函数，tests_ci 覆盖）。

    2026-11-23 20:0x：深测里下载 400~900 KB/s、ChatGPT/GitHub 都通的 3 个节点，只因 1 MB 上传在 12 秒内
    没传完（ul_kbps=0、ul_err 为空 = 超时）就被整体排除，名额被没实测过的旧节点占掉，结果 10 个出口里
    只有 3 个活的、Gemini 一直转圈。上传慢只影响传图，不该连浏览也不让用：超时的按 0 计分、排在后面，
    但不淘汰；上传明确报错（ul_err 非空）的照旧要求达标。"""
    ul = r.get("ul_kbps") or 0
    if ul >= min_ul:
        return True
    return ul == 0 and not r.get("ul_err") and "ul_status" not in r


def pick(rows, need_cg, min_dl, min_ul, k, max_per_prefix=2):
    bad = health_bad()
    # 出口在中国大陆/香港/澳门的节点不能当出口用：它们连不上被墙的站点，
    # 只是延迟低、测速分数高，于是稳定地赢下「最快」的位子 —— 用户侧就是
    # 「代理开着但网页打不开」（2026-12-02 实测：分流模式「网页」组出口
    # 39.108.113.127，腾讯云深圳）。loc 未知的节点保留：宁可留着也不要凭空砍池。
    clean = [r for r in rows
             if str(r.get("loc") or "").upper() not in ("CN", "HK", "MO")]
    if clean:
        rows = clean
    cand = [r for r in rows
            if (r.get("dl_kbps") or 0) >= min_dl and ul_ok(r, min_ul)
            and r.get("github_ok")
            and (str(r.get("server", "")).lower(), str(r.get("port"))) not in bad]
    if need_cg:
        cand = [r for r in cand if r.get("chatgpt_ok")]
    # 本轮实测过的节点一律排在「沿用上次的旧节点」前面：旧节点的 dl/ul 是填的假定值，
    # 以前它们的假分数（~525）比实测 400~500 KB/s 的新节点还高，把活节点挤出了池子。
    cand.sort(key=lambda r: (int(r.get("fallback") or 0), -score(r)))
    out, seen, pref = [], set(), {}
    for r in cand:
        key = _rkey(r)
        if key in seen:
            continue
        p = _prefix(r["server"])
        if pref.get(p, 0) >= max_per_prefix:
            continue
        seen.add(key)
        pref[p] = pref.get(p, 0) + 1
        out.append(r)
        if len(out) >= k:
            break
    return out


def pinned_fallback_rows():
    """Reuse the last applied URIs when the deep pool has too few survivors.

    node_deep.json is a one-shot measurement; when nearly every free node died
    it can end up with 1-2 rows and rebuild refuses to apply, leaving a dead
    machine.  The previously pinned nodes are a legitimate second candidate
    set -- urltest health-checks them anyway, and a dead one is just skipped.
    """
    try:
        p = json.load(open(PINNED, encoding="utf-8"))
    except Exception:
        return []
    out = []
    for uri in (p.get("members") or {}):
        ob, _ = N.parse_uri(uri)
        if not ob:
            continue
        out.append({"server": ob.get("server"), "port": ob.get("server_port"),
                    "proto": ob.get("type") or "?", "uri": uri,
                    "dl_kbps": 400, "ul_kbps": 120, "github_ok": True,
                    "chatgpt_ok": True, "loc": "旧", "cg_ttfb_ms": 1500,
                    "fallback": 2})
    return out


HIST = A.data("node_good_history.json")
HIST_TTL = 24 * 3600
HIST_CAP = 40


def _rkey(r):
    ob, _ = N.parse_uri(r.get("uri", ""))
    identity = (N.outbound_identity(ob) if ob else
                hashlib.sha256(r.get("uri", "").encode("utf-8")).hexdigest())
    return (str(r.get("server", "")).lower(), str(r.get("port")), r.get("proto"), identity)


def merge_history(hist, rows, now, min_dl, ttl=HIST_TTL, cap=HIST_CAP):
    """把本轮实测合格的节点并进「近期好节点」记录（纯函数，tests_ci 覆盖）。

    2026-11-23 20:3x：19:47 那轮测出 4 个好节点（SE/FI/SG/IT），20:30 这轮只测出 1 个，而 bestroute
    只看本轮 node_deep.json，上轮的好节点就此丢失；新池比当前隧道还差，被守护拒绝切换。
    免费节点每轮能测通的就那几个、而且轮轮不同，所以记住 24 小时内实测合格过的，下一轮当候选
    （排在本轮实测之后、沿用旧节点之前），死了的由闸门和 urltest 自然跳过。"""
    out = {}
    for k, v in (hist or {}).items():
        try:
            if now - float(v.get("seen_at") or 0) <= ttl and v.get("uri"):
                out[k] = v
        except (TypeError, ValueError):
            continue
    for r in rows or []:
        if ((r.get("dl_kbps") or 0) >= min_dl and r.get("chatgpt_ok") and r.get("github_ok")
                and r.get("uri")):
            k = json.dumps(_rkey(r), ensure_ascii=False, separators=(",", ":"))
            out[k] = {kk: vv for kk, vv in r.items() if kk != "fallback"}
            out[k]["seen_at"] = now
    keep = sorted(out.items(), key=lambda kv: -float(kv[1].get("seen_at") or 0))[:cap]
    return dict(keep)


def history_rows(hist, seen):
    """记录里、本轮没测到的节点，标成第 1 档候选。"""
    out = []
    for v in (hist or {}).values():
        if _rkey(v) in seen:
            continue
        r = dict(v)
        r.pop("seen_at", None)
        r["fallback"] = 1
        out.append(r)
    return out


def build_config(gen, fast):
    outbounds, used = [], {}
    parse_fail = []

    def node_tag(r, prefix):
        uri = r["uri"]
        if uri in used:
            return used[uri]
        ob, meta = N.parse_uri(uri)
        if not ob:
            # A truncated/unknown URI used to disappear silently (review C7).
            parse_fail.append((prefix, uri[:100]))
            return None
        tag = f"{prefix}{len([t for t in used.values() if t.startswith(prefix)])}"
        ob["tag"] = tag
        outbounds.append(ob)
        used[uri] = tag
        return tag

    gtags = [t for t in (node_tag(r, "g") for r in gen) if t]
    ftags = [t for t in (node_tag(r, "f") for r in fast) if t]
    # 迷雾通做最后的兜底成员（ChatGPT 能过，但慢）；便携版机器可能没装迷雾通
    if lok(9910):
        geph = {"type": "http", "tag": "geph", "server": "127.0.0.1", "server_port": 9910}
        outbounds.append(geph)
        gtags = gtags + ["geph"]
        ftags = ftags + ["geph"]
    # 合并组成员去重（同一节点可能同时进 general/fast 两组，重复 tag 会让 sing-box 校验失败）
    anytags = list(dict.fromkeys(gtags + ftags))
    pool_outbounds = site_routing.load_candidate_outbounds(A.data("pool-candidate.json"))
    existing_tags = {item.get("tag") for item in outbounds}
    for outbound in pool_outbounds:
        tag = outbound.get("tag")
        if tag not in existing_tags:
            outbounds.append(outbound)
            anytags.append(tag)
            existing_tags.add(tag)
    # AI 站专用组：分流模式的站点选择器默认取 tags[0]，而那颗节点对某些站可能是
    # 000 直接超时（实测 131.123.13.211 对 chatgpt/claude/grok/x 全都不通），
    # 用户看到「某个站打不开」。urltest 用站点自己的地址探测，连不上的自动跳过。
    # 详见 site_routing.AI_SITE_PROBES 的注释。
    site_groups = site_routing.selector_outbounds(anytags, {})
    ai_groups = []

    def _read_json_file(path):
        try:
            with open(path, encoding="utf-8") as _f:
                return json.load(_f) or {}
        except Exception:
            return {}

    by_full = {o.get("tag"): o for o in outbounds if o.get("tag")}

    def _resolve_pin(fname):
        data = _read_json_file(A.data(fname))
        ptag, pkey = data.get("tag") or "", str(data.get("key") or "").lower()
        if pkey:
            for tag, ob in by_full.items():
                k = "%s:%s" % (str(ob.get("server") or "").lower(), ob.get("server_port"))
                if k == pkey and tag in anytags:
                    return tag
        return ptag if ptag in anytags else ""

    google_pick = _resolve_pin("google_pin.json")
    try:
        import google_gate as _GG
        _gok = {k for k, v in (_GG.load() or {}).items() if v == "ok"}
        google_ok_tags = [t for t in anytags
                          if _GG.node_key(by_full.get(t) or {}) in _gok]
    except Exception:
        google_ok_tags = []
    if google_pick and google_pick not in google_ok_tags:
        google_ok_tags.insert(0, google_pick)

    if anytags:
        for _g in site_groups:
            _site = _g.get("tag")
            # 站点 selector 切换只断开本站旧连接（避免 H2 长连接粘在坏 IP 上），
            # 不影响其它站点与普通默认流量。
            _g["interrupt_exist_connections"] = True
            if _site == "site-gemini-aistudio":
                # Google 家族统一走一个具体钉选节点（守卫实测通过后会热切换更新）：
                # 没 pin 时优先用已过 Google 闸门的具体节点，绝不退回未验证的 grp-any。
                ordered = list(dict.fromkeys(
                    ([google_pick] if google_pick else []) + google_ok_tags + list(anytags)))
                _g["outbounds"] = ordered
                _g["default"] = google_pick or (google_ok_tags[0] if google_ok_tags else ordered[0])
                continue
            _grp = {"site-chatgpt-codex": "grp-chatgpt",
                    "site-claude": "grp-claude",
                    "site-grok": "grp-grok",
                    "site-x": "grp-x"}.get(_site)
            if _grp:
                _own_pin = {"site-chatgpt-codex": "site_pin_chatgpt.json",
                            "site-claude": "site_pin_claude.json"}.get(_site)
                pinned_tag = _resolve_pin(_own_pin) if _own_pin else ""
                _g["outbounds"] = list(dict.fromkeys(
                    ([_grp] + ([pinned_tag] if pinned_tag else [])
                     + [t for t in (_g.get("outbounds") or []) if t != _grp])))
                _g["default"] = pinned_tag or _grp
        ai_groups = [{"type": "urltest", "tag": _tag,
                      "outbounds": anytags[:8],
                      "url": _url, "interval": "180s", "tolerance": 500,
                      "interrupt_exist_connections": False}
                     for _tag, _url in site_routing.AI_SITE_PROBES.items()]
    cfg = {
        "log": {"level": "error"},
        # 注意：不要在这里加 dns 段。本机 sing-box 是 1.12+，
        # {"address": "..."} 的旧格式会在 config check 阶段直接 FATAL
        # （legacy DNS server formats removed），整个出口组起不来、回退到 2086，
        # ChatGPT/Claude 就会全挂。要加必须用 1.12 的新格式：
        # {"type": "udp", "server": "223.5.5.5"} / {"type": "https", "server": "1.1.1.1"}。
        "experimental": {
            # read-only local API: lets 启动/看门狗 read which member urltest is
            # using right now, plus its live delay history.
            "clash_api": {"external_controller": "127.0.0.1:19090",
                         "secret": control_secret.get_or_create()}
        },
        "inbounds": [
            {"type": "http", "tag": "in-h-g", "listen": "127.0.0.1", "listen_port": GENERAL_HTTP},
            {"type": "socks", "tag": "in-s-g", "listen": "127.0.0.1", "listen_port": GENERAL_SOCKS},
            {"type": "http", "tag": "in-h-f", "listen": "127.0.0.1", "listen_port": FAST_HTTP},
            {"type": "socks", "tag": "in-s-f", "listen": "127.0.0.1", "listen_port": FAST_SOCKS},
            {"type": "mixed", "tag": "in-cli", "listen": "127.0.0.1", "listen_port": CLI_MIXED},
        ],
        # tolerance 必须大于节点间正常的延迟抖动：免费节点延迟常在 300~1500ms
    # 之间抖动，150ms 的容差会让 urltest 每分钟都换节点，换的瞬间正在进行的
    # 下载/TLS 连接全部断掉（用户看到的就是「用着用着网断了」）。400ms 仍然
    # 能在一颗节点明显变慢时切走，但不会因为抖动来回横跳。
    "outbounds": ([{"type": "urltest", "tag": "grp-general", "outbounds": gtags,
                        "url": HEALTH_URL, "interval": "60s", "tolerance": 400,
                        "interrupt_exist_connections": False},
                       {"type": "urltest", "tag": "grp-fast", "outbounds": ftags,
                        "url": HEALTH_URL, "interval": "60s", "tolerance": 400,
                        "interrupt_exist_connections": False},
                       # 2026-11-11 WorkBuddy privacy: 合并组兜底——当某一组挑到坏节点时，
                       # 命令行/快速门仍能挑到两组里当前可用的最快成员（避免整路超时）。
                       {"type": "urltest", "tag": "grp-any", "outbounds": anytags,
                        "url": HEALTH_URL, "interval": "60s", "tolerance": 400,
                        "interrupt_exist_connections": False}]
                      + site_groups + ai_groups
                      + outbounds + [{"type": "direct", "tag": "direct"}]),
        "route": {
            # 直连优先（同 TUN）：国内 IP 段一律 direct，域名列表只负责那些
            # 需要提前分流的站点。2090 是给不认 PAC 的程序用的，它们访问的
            # 国内 CDN 往往没有域名特征，只能靠 IP 判定。
            "rule_set": ([{"type": "local", "tag": "geoip-cn", "format": "binary",
                           "path": GEOIP_SRS}] if os.path.isfile(GEOIP_SRS) else []),
            "rules": [
            # 2026-11-11 WorkBuddy hotfix: 国内域名在所有门强制直连（含米哈游全家桶）。
            # PAC 只管浏览器；游戏/CLI 走 env 或缓存 PAC 时会把登录请求送进 2103/2090，
            # 海外节点到不了国服登录接口（实测 000）。此规则在任何 inbound 判定前生效。
            {"domain_suffix": pacroute.DOMESTIC, "outbound": "direct"},
            # 2026-11-11 WorkBuddy privacy: 敏感域（银行/支付/政务/教育）永不经免费节点。
            {"domain_suffix": pacroute.SENSITIVE, "outbound": "direct"},
            # 明文 HTTP(80) 与 DNS(53) 不经节点：HTTP 内容对节点明文可见，DNS 可被节点篡改。
            {"port": 80, "outbound": "direct"},
            {"port": 53, "outbound": "direct"},
            # UDP(QUIC/WebRTC) 经代理会被节点看到且绕过 TLS 保护 => 拒绝；浏览器自动回落 TCP。
            {"network": "udp", "action": "reject"},
            # Required sites use dedicated selectors before generic inbound roles.
            *site_routing.domain_rules(),
            {"inbound": ["in-h-g", "in-s-g"], "outbound": "grp-general"},
            {"inbound": ["in-h-f", "in-s-f"], "outbound": "grp-any"},
            {"inbound": ["in-cli"], "domain_suffix": [
                "openai.com", "chatgpt.com", "oaistatic.com", "oaiusercontent.com",
                "anthropic.com", "claude.ai", "claude.com", "claudeusercontent.com"],
             "outbound": "grp-general"},
            {"inbound": ["in-cli"], "domain_suffix": ["kaggle.com", "kaggleusercontent.com"],
             "outbound": "direct"},
            # 国内站点直连，别为了 git/pip/Codex 把国内流量也绕出去
            {"inbound": ["in-cli"], "domain_suffix": pacroute.DOMESTIC,
             "outbound": "direct"},
            # 驱动 / Windows 更新直连：命令行工具（pip、winget、安装器自带的
            # 下载器）走 2090 时同样不能绕到国外节点，否则大文件必断。
            {"inbound": ["in-cli"], "domain_suffix": pacroute.DIRECT,
             "outbound": "direct"},
            {"inbound": ["in-cli"], "ip_is_private": True, "outbound": "direct"},
            *([{"inbound": ["in-cli"], "rule_set": "geoip-cn", "outbound": "direct"}]
              if os.path.isfile(GEOIP_SRS) else []),
            {"inbound": ["in-cli"], "outbound": "grp-any"},
        ]},
    }
    if parse_fail:
        print("[bestroute] WARNING: %d node URI(s) could not be parsed and were dropped:"
              % len(parse_fail))
        for pfx, u in parse_fail[:10]:
            # 只打码后的 URI：原文前 60 字符就含 uuid/password，日志会被看门狗收走
            print("  %s %s" % (pfx, N.redact_uri(u)))
    # 与 TUN 一致的探针入站：分流模式下也能用真实页面实测候选出口再热切换。
    cfg = probe_inbound.attach(cfg)
    return cfg, gtags, ftags, used


def check_config(path):
    result = subprocess.run([P.SING_EXE, "check", "-c", path], capture_output=True,
                            text=True, creationflags=0x08000000)
    return result.returncode, (result.stderr or result.stdout or "").strip()


def _stop_process(process):
    if process is None:
        return
    try:
        process.terminate()
        process.wait(timeout=6)
    except Exception:
        pass


def start(path):
    rc, output = check_config(path)
    if rc != 0:
        log("config check failed: " + output[-400:])
        return None
    os.makedirs(A.data("logs"), exist_ok=True)
    logp = A.data("logs", "singbox_pinned.log")
    with open(logp, "ab") as logf:
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP：不能只用 CREATE_NO_WINDOW。
        # 用 NO_WINDOW 时这个 sing-box 挂在启动它的控制台上，用户把「启动代理」的
        # 黑窗口一关，出口进程就跟着消失 —— 而 PAC/系统代理还指着它，表现就是
        # 「代理开着但全网上不去」。看门狗和 PAC 服务早就改成了这个组合
        # （见 start_proxy.ensure_watchdog 的注释），出口进程一直漏掉了。
        process = subprocess.Popen([P.SING_EXE, "run", "-c", path], stdout=logf,
                                   stderr=subprocess.STDOUT,
                                   creationflags=0x00000008 | 0x00000200)
    for _ in range(40):
        if lok(GENERAL_HTTP) and lok(FAST_HTTP) and lok(CLI_MIXED):
            owners = set()
            for port in (GENERAL_HTTP, FAST_HTTP, CLI_MIXED):
                owners.update(P.port_pids(port))
            if owners and process.pid not in owners:
                log("ports are held by pid(s) %s, not the process we just started (%d)"
                    % (sorted(owners), process.pid))
                _stop_process(process)
                return None
            return process
        if process.poll() is not None:
            log(f"sing-box exited rc={process.returncode}; see logs/singbox_pinned.log")
            return None
        time.sleep(0.25)
    log("sing-box did not expose all pinned ports before timeout")
    _stop_process(process)
    return None


def apply_config(cfg):
    """Return (process, gates) only after the candidate passes real site gates."""
    state = {"process": None, "gates": []}

    def stop_current():
        candidate = state.get("process")
        if candidate is not None:
            _stop_process(candidate)
            try:
                os.remove(PIN_PIDS)
            except OSError:
                pass
            state["process"] = None
        else:
            stop_pinned()
        if not P.wait_port_free([GENERAL_HTTP, GENERAL_SOCKS, FAST_HTTP, FAST_SOCKS, CLI_MIXED],
                                timeout=6.0, expect_cmd="singbox_pinned.json", log=log):
            raise RuntimeError("pinned ports did not become free")

    def launch(path):
        process = start(path)
        if process is not None:
            I.record_many([(process.pid, path)], PIN_PIDS)
            state["process"] = process
        return process

    def verify(path):
        process = state.get("process")
        if process is None or process.poll() is not None:
            return False
        gates = []
        for name, endpoint in (("general", f"127.0.0.1:{GENERAL_HTTP}"),
                               ("fast", f"127.0.0.1:{FAST_HTTP}"),
                               ("cli", f"127.0.0.1:{CLI_MIXED}")):
            gate = P.gate_one(endpoint)
            gate["role"] = name
            gates.append(gate)
            log(f"  gate {name:7s} {endpoint} " +
                "  ".join(f"{key}:{value['verdict']}" for key, value in gate["sites"].items()))
        general = gates[0]
        if not general["general"]:
            time.sleep(4)
            general = P.gate_one(f"127.0.0.1:{GENERAL_HTTP}")
            general["role"] = "general"
            gates[0] = general
            log("  gate general retry " +
                "  ".join(f"{key}:{value['verdict']}" for key, value in general["sites"].items()))
        state["gates"] = gates
        return bool(general["general"])

    tx = config_transaction.ConfigTransaction(
        CFG, check_config, launch, verify, stop_current, log)
    try:
        if not tx.apply(cfg):
            return None
    except config_transaction.TransactionError as exc:
        log("another pinned configuration writer is active: %s" % exc)
        return None
    return state["process"], state["gates"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--min-dl", type=float, default=300)
    ap.add_argument("--min-ul", type=float, default=80)
    ap.add_argument("--top", type=int, default=10)
    args = ap.parse_args()

    rows = json.load(open(DEEP, encoding="utf-8"))["rows"]
    import time as _t
    try:
        hist = json.load(open(HIST, encoding="utf-8"))
    except Exception:
        hist = {}
    hist = merge_history(hist, rows, _t.time(), args.min_dl)
    try:
        with open(HIST, "w", encoding="utf-8", newline="\n") as fh:
            json.dump(hist, fh, ensure_ascii=False, indent=1)
    except OSError:
        pass
    seen = {_rkey(r) for r in rows}
    hrows = history_rows(hist, seen)
    seen |= {_rkey(r) for r in hrows}
    if hrows:
        log("recent good nodes (24h) join the candidates: %d" % len(hrows))
    fallback = [r for r in pinned_fallback_rows() if _rkey(r) not in seen]
    if fallback:
        log(f"deep pool thin; %d previously pinned URI(s) join the candidates"
            % len(fallback))
    pool = rows + hrows + fallback
    gen = pick(pool, True, args.min_dl, args.min_ul, args.top)
    if not gen:
        log("no ChatGPT-capable node above thresholds; lowering to 80/20")
        gen = pick(pool, True, 80, 20, args.top)
    if not gen:
        # 2026-12-12：ChatGPT 全军覆没时（机房 IP 被 OpenAI 封得很死），以前直接
        # 「not enough winners; nothing applied」，于是能用的 Gemini / AI Studio
        # 也一起起不来。退一步用「能连 GitHub 的节点」立栈：门禁只要 Google 通就放行，
        # ChatGPT 由它自己的 site 分组单独失败，不拖累整份配置。
        log("no ChatGPT-capable node at all; falling back to GitHub-capable nodes")
        gen = pick(pool, False, max(args.min_dl, 600), args.min_ul, args.top)
    fast = pick(pool, False, max(args.min_dl, 600), args.min_ul, args.top)
    if len(fast) < 3:
        # A one-member group is the most fragile part of the stack: when that
        # single node blips, 2103 dies outright and the browser/CLI lose the
        # internet until the keeper notices.  urltest health-checks every
        # member and simply skips the dead ones, so widening the list is free.
        for r in pick(pool, False, args.min_dl, args.min_ul, args.top):
            if all(r["uri"] != f["uri"] for f in fast):
                fast.append(r)
            if len(fast) >= 3:
                break
    log(f"deep rows {len(rows)} (+{len(fallback)} pinned), "
        f"chatgpt-ok {sum(1 for r in rows if r.get('chatgpt_ok'))}")
    log("\n== general group (ChatGPT) ==")
    for r in gen:
        log(f"  {r.get('loc','??'):2s} {r['proto']:6s} {r['server']}:{r['port']} "
            f"dl={r.get('dl_kbps')} ul={r.get('ul_kbps')} ttfb={r.get('cg_ttfb_ms')}ms")
    log("\n== fast group (bulk) ==")
    for r in fast:
        log(f"  {r.get('loc','??'):2s} {r['proto']:6s} {r['server']}:{r['port']} "
            f"dl={r.get('dl_kbps')} ul={r.get('ul_kbps')} ttfb={r.get('cg_ttfb_ms')}ms")
    if not gen or not fast:
        log("not enough winners; nothing applied")
        return 1
    if not args.apply:
        return 0

    cfg, gtags, ftags, used = build_config(gen, fast)
    log(f"\ngroups: general={gtags} fast={ftags}")
    applied = apply_config(cfg)
    if not applied:
        log("candidate pinned stack failed verification; previous configuration was restored")
        # 2026-12-12：门禁全 fail 时最容易被误判成「配置写坏了」。实际上池子里的节点
        # 全死（本机到这些 IP 根本连不上）也是这个现象，给一句人话提示。
        log("  → 若上面每个站点都是 fail，多半是候选出口全部不可达（网络到节点不通），"
            "不是配置语法问题：先确认国内网站能正常打开，再重扫节点。")
        return 1
    proc, gates = applied
    log(f"pinned sing-box pid={proc.pid}")

    gg = [gate for gate in gates if gate["role"] == "general"][0]
    gf = [gate for gate in gates if gate["role"] == "fast"][0]
    fast_degraded = not bool(gf["fast"])
    if fast_degraded:
        log("fast port failed the site gate; DEGRADING fast role to verified general gate")
    general_ep = f"127.0.0.1:{GENERAL_HTTP}"
    fast_ep = f"127.0.0.1:{GENERAL_HTTP}" if fast_degraded else f"127.0.0.1:{FAST_HTTP}"
    pac_info = pacroute.apply_pac(general_ep, fast_ep)
    if not pac_info.get("ok"):
        log("PAC failed: " + str(pac_info.get("err")))
        return 1
    vg = P.verify_applied(general_ep)
    vf = P.verify_applied(fast_ep)
    ver = {"ok": bool(vg["ok"] and vf["ok"]), "ttfb_ms": vg.get("ttfb_ms"),
           "speed_kbps": vg.get("speed_kbps"), "plain_http": vg.get("plain_http"),
           "err": vg.get("err", ""),
           "fast": {"endpoint": fast_ep, "ttfb_ms": vf.get("ttfb_ms"),
                    "speed_kbps": vf.get("speed_kbps"), "ok": vf.get("ok")}}
    rows_out = []
    for r in rows:
        safe = D.row(r)
        rows_out.append(dict(safe, id=r["tag"],
                             label=f"{r.get('loc','??')} {r['proto']} {r['server']}:{r['port']}",
                             kind="node", ttfb_ms=r.get("cg_ttfb_ms"),
                             speed_kbps=r.get("dl_kbps"),
                             ok_both=bool(r.get("chatgpt_ok") and (r.get("dl_kbps") or 0) > 0),
                             score=round(score(r), 1),
                             err=(r.get("chatgpt_verdict") or "") if not r.get("chatgpt_ok") else ""))
    best_row = dict(D.row(gen[0]), id="pinned-general", kind="local",
                    label=f"固定出口组 general（首选 {gen[0]['server']}:{gen[0]['port']} {gen[0].get('loc','')}）",
                    ttfb_ms=gen[0].get("cg_ttfb_ms"), speed_kbps=gen[0].get("dl_kbps"),
                    ok_both=True, score=round(score(gen[0]), 1))
    act_old = {}
    try:
        act_old = json.load(open(P.ACTIVE, encoding="utf-8"))
    except Exception:
        pass
    with open(P.ACTIVE, "w", encoding="utf-8", newline="\n") as fp:
        json.dump(D.state({"at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "chosen": best_row, "rows": rows_out[:150], "applied": "PAC " + pac_info["url"],
                   "dead_summary": {}, "previous": act_old.get("previous", {}),
                   "baseline": act_old.get("baseline", {}),
                   "endpoint": general_ep, "verify": ver, "mode": "pac",
                   "pac": pac_info, "general": general_ep, "fast": fast_ep,
                   "gates": gates, "pinned": True,
                   "groups": {"general": gtags, "fast": ftags},
                   "cli": f"127.0.0.1:{CLI_MIXED}"}),
                  fp, indent=1, ensure_ascii=False)
    with open(PINNED, "w", encoding="utf-8", newline="\n") as fp:
        json.dump({"general": general_ep, "fast": fast_ep, "cli": f"127.0.0.1:{CLI_MIXED}",
                   "groups": {"general": gtags, "fast": ftags},
                   "members": used},
                  fp, indent=1)
    p = P.render_report()
    log(f"\n[OK] general={general_ep} fast={fast_ep} cli={CLI_MIXED}")
    log(f"     verify ok={ver['ok']} ttfb={ver.get('ttfb_ms')}ms speed={ver.get('speed_kbps')}kB/s")
    log(f"     report {p}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
