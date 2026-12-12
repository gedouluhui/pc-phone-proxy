# -*- coding: utf-8 -*-
"""sing-box 配置兼容层：把订阅里 Xray / v2rayN / Clash 的写法翻译成 sing-box 1.14 认识的字段。

为什么单独成模块：出站来源有三条（订阅 URI 解析、落盘的 pool-candidate.json、线上的
singbox_pinned.json），以前每处各硬编码几条判断，漏一个就整份配置失败。2026-11 的实测
事故是 `FATAL initialize outbound[61]: unsupported flow: xtls-rprx-vision-udp443` ——
109 条出站里只有 2 条带这个 Xray 专有取值，结果 TUN 全局模式根本起不来。sing-box 的
check 以整份配置为单位，所以一条坏节点等于全部节点不可用；这里的职责就是把「坏得能修」
的节点就地修好，只把「怎么修都过不了」的节点交回调用方丢弃。

职责边界：只做字段级翻译，不判断节点质量、不联网、不读项目内其它模块（CI 可单独 import）。
"""
import copy

_VISION = "xtls-rprx-vision"

# sing-box 1.14 支持的出站类型：direct / block / socks / http / shadowsocks / vmess /
# trojan / wireguard / hysteria / vless / shadowtls / tuic / hysteria2 / tor / ssh /
# dns / selector / urltest / anytls / naive ...
# 判定用黑名单而不是白名单：新协议每版都在加，白名单会把刚支持的类型误杀。
_UNSUPPORTED_TYPES = frozenset({
    "ssr",            # ShadowsocksR，sing-box 从未实现
    "vmess-aead",     # 客户端自定义命名，不是 sing-box 的类型
    "http2", "quic", "kcp", "mkcp",   # 传输层名字被误写进了 type
    "xtls", "fallback",               # Xray 概念，无对应出站
    "socks4", "socks4a",              # 只支持 socks5
    "relay", "reject",                # Clash 写法（reject 对应 sing-box 的 block）
})

# endpoints 段（sing-box 1.11+）承载的是 wireguard / tailscale，字段形状与出站完全不同，
# 不能套用出站校验（它们没有 server / server_port）。
_ENDPOINT_TYPES = frozenset({"wireguard", "tailscale"})

# 这几个出站没有远端服务器，套用 server/server_port 校验会把 config 里的 direct
# 自己删掉（然后所有兜底引用都没了）。
_SERVERLESS_TYPES = frozenset({"direct", "block", "dns", "tor"})

# 其它内核的遗留字段：被判为 unknown field，解码阶段就失败。
#   mux         Xray 的出站复用配置（sing-box 的复用叫 multiplex，且不在出站里）
#   multiplex   客户端猜测性写法，1.14 的 check 能解出来但不是 sing-box 的出站字段
#   packet_encoding / encryption  Xray vless 专有（slows 手上这类订阅很多）
_LEGACY_FIELDS = ("mux", "multiplex", "packet_encoding", "encryption")

_ALLOWED_FLOWS = (None, "", _VISION)

# 1.14 已移除 h2/http 传输（http 目前还能解出来，但属废弃别名）；kcp/mkcp 从未支持；
# tcp/raw 是「裸 TCP」的冗余写法，写进 transport 反而是 unknown type。
_REMOVED_TRANSPORTS = frozenset({"h2", "http", "kcp", "mkcp", "tcp", "raw"})
_SUPPORTED_TRANSPORTS = frozenset({"ws", "grpc", "httpupgrade", "quic"})


def supported_outbound_type(kind):
    """这个 type 是不是 sing-box 1.14 能实例化的出站类型。"""
    if not isinstance(kind, str):
        return False
    value = kind.strip().lower()
    if not value:
        return False
    return value not in _UNSUPPORTED_TYPES


def normalize_outbound(ob, *, strip_insecure=True):
    """把一条出站修成 sing-box 1.14 能接受的样子。

    返回 ``(新出站, notes)``。新出站是深拷贝，调用方手上的数据不会被改动。
    实在救不了（类型不支持、缺服务器/端口、缺凭据）时返回 ``(None, notes)``，
    此时调用方应把这条节点整条丢掉 —— 丢一条比整份配置起不来代价小得多。

    notes 里每条形如 ``"flow:xtls-rprx-vision-udp443->xtls-rprx-vision"``，用于日志与
    测试断言；第二次调用同一份数据必须返回空 notes（幂等）。

    strip_insecure=False 供解析层使用：解析阶段保留订阅原样（证书校验策略由
    nodes.sanitize_public_outbound 统一处理），免得把「加载策略」混进「语法翻译」。
    """
    notes = []
    if not isinstance(ob, dict):
        return None, ["not-a-dict"]
    out = copy.deepcopy(ob)
    kind = out.get("type")
    if not supported_outbound_type(kind):
        return None, ["unsupported-type:%s" % (kind,)]
    kind = kind.strip().lower()
    if kind not in _SERVERLESS_TYPES:
        if not str(out.get("server") or "").strip():
            return None, ["empty-server"]
        port = out.get("server_port")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            # check 阶段能过（它不做取值范围校验），运行时才炸，所以必须在这里拦
            return None, ["bad-port:%r" % (port,)]
    if kind == "vless":
        uuid = out.get("uuid")
        if not isinstance(uuid, str) or not uuid.strip():
            return None, ["empty-uuid"]
    elif kind == "trojan":
        password = out.get("password")
        if not isinstance(password, str) or not password.strip():
            return None, ["empty-password"]
    if kind != "vless" and "flow" in out:
        # Xray 的 trojan 也有 flow，sing-box 的 trojan 结构体里没有这个字段，解码即失败
        notes.append("flow:%s->dropped" % (out.pop("flow"),))
    _normalize_transport(out, notes)
    _normalize_tls(out, notes, strip_insecure)
    if kind == "vless":
        _normalize_flow(out, notes)
    _strip_legacy_fields(out, notes)
    return out, notes


def _normalize_flow(ob, notes):
    """vless 的 flow 只认 xtls-rprx-vision，而且必须配 TLS + 裸 TCP。

    Xray 系订阅把它写成 ``xtls-rprx-vision-udp443``（意思是 vision 流里放行 UDP over
    443），sing-box 没有这个取值，语义等价的写法就是 ``xtls-rprx-vision``：
    差别只在 UDP 走不走 vision，TCP 行为完全一致。

    像 ``xtls-rprx-direct`` 这类老流 sing-box 从来没实现过，只能删掉 flow —— 删了还能
    当普通 TCP 用，比因为一个字段丢掉整条节点划算。这些都只记 note，不丢节点。
    """
    if "flow" not in ob:
        return
    original = ob["flow"]
    if original not in _ALLOWED_FLOWS:
        value = original.strip() if isinstance(original, str) else ""
        value = value[:-len("-udp443")] if value.endswith("-udp443") else value
        if value == _VISION:
            ob["flow"] = value
            notes.append("flow:%s->%s" % (original, value))
        else:
            ob.pop("flow", None)
            notes.append("flow:%s->dropped" % (original,))
            return
    flow = ob.get("flow")
    if not flow:
        return
    tls = ob.get("tls")
    if not (isinstance(tls, dict) and tls.get("enabled") is True):
        # vision 是 TLS 内层的流，没有 TLS 就是无意义的字段，运行期会报错
        ob.pop("flow", None)
        notes.append("flow:%s->dropped-no-tls" % (flow,))
        return
    transport = ob.get("transport")
    if isinstance(transport, dict):
        name = str(transport.get("type") or "").strip().lower()
        if name not in ("", "tcp", "raw"):
            # vision 只能跑在裸 TCP 上；ws/grpc 之类承载不了它
            ob.pop("flow", None)
            notes.append("flow:%s->dropped-transport:%s" % (flow, transport.get("type")))


def _normalize_tls(ob, notes, strip_insecure):
    tls = ob.get("tls")
    if not isinstance(tls, dict):
        return
    reality = tls.get("reality")
    if isinstance(reality, dict):
        if not str(reality.get("public_key") or "").strip():
            # 没 public_key 的 reality 过不了 init（invalid public_key）。删掉 TLS 后
            # 还能当明文 TCP 试着连；留着则是整份配置起不来。
            ob.pop("tls", None)
            notes.append("tls:reality-no-public-key->dropped")
            return
        short_id = reality.get("short_id")
        if short_id is not None and not isinstance(short_id, str):
            # check 阶段对非字符串 short_id 直接报 json 解码错误
            reality["short_id"] = str(short_id)
            notes.append("tls.reality.short_id:%s->%s" % (short_id, reality["short_id"]))
    utls = tls.get("utls")
    if isinstance(utls, dict) and utls.get("enabled") is True:
        if not str(utls.get("fingerprint") or "").strip():
            # 开了 uTLS 却不给指纹，服务端会按默认 ClientHello 判成非常规客户端
            utls["fingerprint"] = "chrome"
            notes.append("tls.utls.fingerprint:empty->chrome")
    if strip_insecure:
        for key in ("insecure", "allow_insecure"):
            # 公开节点不能关证书校验：关掉等于任何人拿自签证书都能中间人（同项目既有策略）。
            # allow_insecure 是别的内核的拼法，sing-box 直接判 unknown field。
            if tls.get(key):
                tls.pop(key, None)
                notes.append("tls.%s:true->dropped" % key)


def _normalize_transport(ob, notes):
    transport = ob.get("transport")
    if transport is None:
        return
    if not isinstance(transport, dict):
        ob.pop("transport", None)
        notes.append("transport:%r->dropped" % (transport,))
        return
    kind = transport.get("type")
    name = kind.strip().lower() if isinstance(kind, str) else ""
    if name not in _SUPPORTED_TRANSPORTS:
        # 覆盖三种情况：没写 type、h2/http/kcp/tcp 这类已移除或伪类型、以及没见过的写法
        ob.pop("transport", None)
        notes.append("transport:%s->dropped" % (name or "missing"))
        return
    if name == "grpc" and transport.get("service_name") is None:
        transport["service_name"] = ""
        notes.append("transport.service_name:missing->''")
    elif name == "ws" and not transport.get("path"):
        transport["path"] = "/"
        notes.append("transport.path:missing->/")
    if name in ("ws", "httpupgrade"):
        # 2026-12-12：订阅里的 ws path 经常带着坏转义（实测 `%2.`、`%..`），
        # `sing-box check` 不报，但 run 到 initialize outbound 时直接 FATAL，
        # 一条坏节点就能让整个聚合实例起不来 —— 表现是「延迟测试 0/800 存活」。
        # 这里把不合法的 % 转义就地修掉（补成 %25），救不回来就交回上层丢掉。
        path = transport.get("path")
        if isinstance(path, str) and "%" in path:
            fixed = _repair_percent(path)
            if fixed is None:
                ob.pop("transport", None)
                notes.append("transport.path:%r->dropped" % (path[:40],))
                return
            if fixed != path:
                transport["path"] = fixed
                notes.append("transport.path:%r->%r" % (path[:40], fixed[:40]))


def _repair_percent(text):
    """把坏的 % 转义补成 %25。返回 None 表示这条节点别要了。"""
    out, i, n = [], 0, len(text)
    while i < n:
        ch = text[i]
        if ch != "%":
            out.append(ch)
            i += 1
            continue
        nxt = text[i + 1:i + 3]
        if len(nxt) == 2 and all(c in "0123456789abcdefABCDEF" for c in nxt):
            out.append("%" + nxt)
            i += 3
        else:
            out.append("%25")
            i += 1
    fixed = "".join(out)
    # 修完还是一堆 %25 的说明原串本身就废了，不如丢掉
    return fixed if len(fixed) <= max(8, len(text) * 2) else None


def _strip_legacy_fields(ob, notes):
    for key in _LEGACY_FIELDS:
        if key in ob:
            ob.pop(key, None)
            notes.append("%s:dropped" % key)


def _group_kind(ob):
    """selector / urltest 这类分组：没有 server，不能按出站规则校验。"""
    kind = ob.get("type") if isinstance(ob, dict) else None
    name = kind.strip().lower() if isinstance(kind, str) else ""
    return name if name in ("selector", "urltest") else ""


def _prune_groups(groups, alive, notes):
    """摘掉分组里已被删掉的成员；成员一个不剩的分组整组删掉。

    分组可以互相引用（grp-google -> grp-google-auto），删掉一个可能让另一个变空，
    所以要扫到不再变化为止。空分组必须删：sing-box 对它报 ``missing tags``，
    等于整份配置起不来（这正是本模块要消灭的失败模式）。

    返回被删掉的分组 tag 集合，供调用方修 route/dns 里的引用。
    """
    dead = set()
    while True:
        changed = False
        for tag, group in list(groups.items()):
            members = group.get("outbounds")
            if not isinstance(members, list):
                continue
            pruned = [m for m in members if isinstance(m, str) and m in alive]
            if pruned != members:
                group["outbounds"] = pruned
                notes.append("%s:members-%d->%d" % (tag, len(members), len(pruned)))
                changed = True
            default = group.get("default")
            if isinstance(default, str) and default not in alive and pruned:
                group["default"] = pruned[0]
                notes.append("%s:default-%s->%s" % (tag, default, pruned[0]))
                changed = True
            if not pruned:
                groups.pop(tag, None)
                alive.discard(tag)
                dead.add(tag)
                notes.append("%s:group-dropped-empty" % tag)
                changed = True
        if not changed:
            break
    return dead


def normalize_outbounds(items):
    """批量版：返回 ``(可用出站列表, notes)``，丢弃救不了的，保留输入顺序。

    selector / urltest 分组原样通过（它们没有 server，按出站规则校验会被误删），
    但成员会被收敛到「还活着的 tag」，成员全没的分组整组删掉 —— 调用方拿到的
    列表可以直接塞进 outbounds。

    notes 每条带 ``"<tag>:"`` 前缀，日志里能直接对上是哪条节点被修了。
    """
    kept, notes = [], []
    groups = {}
    alive = set()
    for item in items or []:
        if not isinstance(item, dict):
            notes.append("?:not-a-dict")
            continue
        tag = item.get("tag")
        name = tag if isinstance(tag, str) and tag else "?"
        kind = _group_kind(item)
        if kind:
            group = copy.deepcopy(item)
            kept.append(group)
            if isinstance(tag, str):
                groups[tag] = group
                alive.add(tag)
            continue
        fixed, item_notes = normalize_outbound(item)
        notes.extend(name + ":" + note for note in item_notes)
        if fixed is None:
            continue
        kept.append(fixed)
        if isinstance(fixed.get("tag"), str):
            alive.add(fixed["tag"])
    dead = _prune_groups(groups, alive, notes)
    if dead:
        kept = [ob for ob in kept if not (ob.get("tag") in dead and _group_kind(ob))]
    return kept, notes


def _normalize_endpoint(ep):
    """endpoints 段的条目：只认 1.11+ 的 wireguard / tailscale，其余一律丢弃。

    出站那套 server/server_port 校验在这里不适用，套用会把正常的 wireguard endpoint
    当成坏节点删掉。这里只做「形状对不对」和遗留字段清理。
    """
    notes = []
    if not isinstance(ep, dict):
        return None, ["not-a-dict"]
    kind = ep.get("type")
    name = kind.strip().lower() if isinstance(kind, str) else ""
    if name not in _ENDPOINT_TYPES:
        return None, ["unsupported-endpoint-type:%s" % (kind,)]
    out = copy.deepcopy(ep)
    _normalize_tls(out, notes, True)
    _strip_legacy_fields(out, notes)
    return out, notes


def normalize_config(cfg):
    """修一份完整配置：出站、分组引用、endpoints，以及指向被删对象的引用。

    返回 ``(cfg, notes)``，cfg 是深拷贝，入参不被改动。

    为什么要连引用一起修：selector/urltest 没有成员时 sing-box 报
    ``missing tags`` 直接起不来，所以空分组必须整组删掉；而 route.final /
    route.rules[].outbound / dns.servers[].detour 指向已删的 tag 时，1.14 不会报错，
    但流量会静静地不分流（等于断网），所以统一改指 direct 兜底。
    """
    if not isinstance(cfg, dict):
        return cfg, ["not-a-dict"]
    notes = []
    out_cfg = copy.deepcopy(cfg)
    groups = {}       # tag -> 分组本身
    kept = []         # 保留下来的出站（保持原顺序）
    alive = set()     # 现在还存在、可以被引用的 tag
    dead = set()      # 被删掉的 tag
    _seen_tags = set()

    for ob in out_cfg.get("outbounds") or []:
        if not isinstance(ob, dict):
            continue
        tag = ob.get("tag")
        # 重复 tag 是 sing-box 的硬错误（decode 阶段就 FATAL：
        # "duplicate outbound/endpoint tag"），而它的来源往往是「上游已经写了一份
        # 分组，下游又追加了一份」——2026-12-02 实测：singbox_pinned.json 里已经有
        # 5 个 site-* selector，tun_mode 又追加了一遍，TUN 直接起不来。
        # 这里保留第一份、丢掉后来的，并把这件事记进 notes（会打到 tun.log）。
        if isinstance(tag, str) and tag:
            if tag in _seen_tags:
                notes.append("%s:duplicate-tag-dropped" % tag)
                continue
            _seen_tags.add(tag)
        if _group_kind(ob):
            kept.append(ob)
            if isinstance(tag, str):
                groups[tag] = ob
                alive.add(tag)
            continue
        fixed, ob_notes = normalize_outbound(ob)
        prefix = (tag if isinstance(tag, str) and tag else "?") + ":"
        notes.extend(prefix + note for note in ob_notes)
        if fixed is None:
            if isinstance(tag, str):
                dead.add(tag)
            continue
        kept.append(fixed)
        if isinstance(fixed.get("tag"), str):
            alive.add(fixed["tag"])
    out_cfg["outbounds"] = kept

    if isinstance(out_cfg.get("endpoints"), list):
        endpoints = []
        for ep in out_cfg["endpoints"]:
            fixed, ep_notes = _normalize_endpoint(ep)
            tag = ep.get("tag") if isinstance(ep, dict) else None
            prefix = (tag if isinstance(tag, str) and tag else "?") + ":"
            notes.extend(prefix + note for note in ep_notes)
            if fixed is not None:
                endpoints.append(fixed)
                if isinstance(fixed.get("tag"), str):
                    alive.add(fixed["tag"])
            elif isinstance(tag, str):
                dead.add(tag)
        out_cfg["endpoints"] = endpoints

    dropped_groups = _prune_groups(groups, alive, notes)
    if dropped_groups:
        dead |= dropped_groups
        kept = [ob for ob in kept if not (ob.get("tag") in dropped_groups and _group_kind(ob))]
        out_cfg["outbounds"] = kept

    direct = "direct" in alive

    def repair(value, where):
        if direct and isinstance(value, str) and value in dead:
            notes.append("%s:%s->direct" % (where, value))
            return "direct"
        return value

    route = out_cfg.get("route")
    if isinstance(route, dict):
        if "final" in route:
            route["final"] = repair(route["final"], "route.final")
        for rule in route.get("rules") or []:
            if isinstance(rule, dict) and "outbound" in rule:
                rule["outbound"] = repair(rule["outbound"], "route.rules.outbound")
    dns = out_cfg.get("dns")
    if isinstance(dns, dict):
        for server in dns.get("servers") or []:
            if isinstance(server, dict) and "detour" in server:
                server["detour"] = repair(server["detour"], "dns.detour")
    return out_cfg, notes
