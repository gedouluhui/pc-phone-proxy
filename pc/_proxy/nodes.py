"""Parse v2ray-style subscription URIs into sing-box outbounds, run sing-box,
latency-test every node through its clash_api, then throughput-test the best.

Produces: nodes.json (all parsed), nodes_alive.json (delay-passing), and
node_speed.json (top-N with measured kB/s through a local SOCKS5 inbound).
"""
import argparse
import asyncio
import base64
import copy
import hashlib
import ipaddress
import json
import os
import re
import subprocess
import sys
import time
import urllib.parse as up

import app_paths as A
import control_api
import control_secret
import singbox_compat

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "bin", "sing-box.exe")
CFG = A.data("singbox.json")
API = "http://127.0.0.1:19090"

# 公开源里混着大量「服务端填的是公共 anycast 地址」的假节点：vmess 8.8.8.8:53、
# vless 1.1.1.1:443、trojan 9.9.9.9:443 …… 它们 TCP 握手最快（anycast 就近接入，
# 常常 0~10ms），按延迟排序会全部排到最前面，把真正能用的节点挤出候选名单。
# 2026-12-12 实测：28710 个 TCP 可达节点取前 600，全是这类垃圾，延迟测试 0/600 存活，
# 看起来像「节点池全死」，实际是真节点压根没进测试。
BOGUS_SERVERS = {
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "149.112.112.112",
    "208.67.222.222", "208.67.220.220", "114.114.114.114", "223.5.5.5",
    "223.6.6.6", "119.29.29.29", "180.76.76.76", "77.88.8.8", "76.76.2.0",
    "94.140.14.14", "94.140.15.15", "185.228.168.9", "8.26.56.26",
    "64.6.64.6", "156.154.70.1", "198.101.242.72", "84.200.69.80",
}

SS_CIPHERS = {
    "aes-128-gcm", "aes-192-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
    "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
    "2022-blake3-chacha20-poly1305", "none", "plain",
}


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s).decode("utf-8", "replace")
    except Exception:
        return ""


def redact_uri(uri):
    """Return only scheme and endpoint; never preserve credential-bearing parts."""
    if not uri or "://" not in str(uri):
        return "***"
    scheme, rest = str(uri).split("://", 1)
    authority = rest.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    authority = authority.rsplit("@", 1)[-1]
    return scheme + "://" + authority


def outbound_identity(ob):
    """Stable identity for the complete outbound, excluding its runtime tag."""
    clean = {key: value for key, value in ob.items() if key != "tag"}
    raw = json.dumps(clean, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def sanitize_public_outbound(ob):
    """Public nodes may not disable certificate verification."""
    clean = copy.deepcopy(ob)
    tls = clean.get("tls")
    if isinstance(tls, dict):
        tls.pop("insecure", None)
        tls.pop("allow_insecure", None)
    return clean


def is_forbidden_server(host):
    """拒绝指向回环/链路本地/私网/云元数据地址的外部订阅节点（防 SSRF）。

    订阅是第三方内容：不加这层过滤，别人塞一个 127.0.0.1 或 169.254.169.254
    的节点，本地代理就成了打内网和云元数据的跳板。
    """
    h = (host or "").strip().strip("[]").lower()
    if not h or h in ("localhost", "localhost.localdomain"):
        return True
    try:
        ip = ipaddress.ip_address(h)
        # CGNAT 100.64.0.0/10 在 ipaddress 里不算 is_private，要单独拦
        if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
            return True
        return (ip.is_loopback or ip.is_private or ip.is_link_local
                or ip.is_multicast or ip.is_unspecified or ip.is_reserved)
    except ValueError:
        return h.endswith((".local", ".lan", ".internal", ".corp", ".home.arpa"))


def parse_uri(uri):
    try:
        scheme = uri.split("://", 1)[0].lower()
        if scheme == "vmess":
            j = json.loads(b64d(uri.split("://", 1)[1]))
            net = (j.get("net") or "tcp").lower()
            tls = str(j.get("tls") or "").lower() in ("tls", "reality", "true", "1")
            server = str(j["add"]).strip("[]")
            port = int(j["port"])
            uuid = str(j["id"] or "").strip()
            if not server or not uuid or not 1 <= port <= 65535:
                return None, None
            ob = {
                "type": "vmess", "server": server,
                "server_port": port, "uuid": uuid,
                "alter_id": int(j.get("aid") or 0),
                "security": (j.get("scy") or "auto") or "auto",
            }
            sni = j.get("sni") or j.get("host") or ""
            if tls:
                ob["tls"] = {"enabled": True, "server_name": sni or j["add"],
                             "insecure": bool(j.get("verify_cert", True) is False)}
            if net == "ws":
                ob["transport"] = {"type": "ws", "path": j.get("path") or "/",
                                   "headers": {"Host": j.get("host") or ""} if j.get("host") else {}}
            elif net in ("grpc",):
                ob["transport"] = {"type": "grpc", "service_name": j.get("path") or ""}
            elif net in ("h2", "http"):
                ob["transport"] = {"type": "http", "host": [j["host"]] if j.get("host") else [],
                                   "path": j.get("path") or "/"}
            return ob, {"proto": "vmess", "net": net, "tls": tls}
        if scheme in ("vless", "trojan"):
            u = up.urlsplit(uri)
            q = dict(up.parse_qsl(u.query, keep_blank_values=True))
            port = int(u.port or 0)
            if not u.hostname or not 1 <= port <= 65535:
                return None, None
            ob = {"type": scheme, "server": u.hostname, "server_port": port}
            if scheme == "vless":
                ob["uuid"] = up.unquote(u.username or "")
                if not ob["uuid"]:
                    return None, None
                if q.get("flow"):
                    ob["flow"] = q["flow"]
            else:
                ob["password"] = up.unquote(u.username or "")
                if not ob["password"]:
                    return None, None
            sec = (q.get("security") or "").lower()
            sni = q.get("sni") or q.get("peer") or q.get("host") or u.hostname
            tls = {}
            if sec in ("tls", "reality", "xtls"):
                tls["enabled"] = True
                tls["server_name"] = sni
                if q.get("allowInsecure") == "1" or q.get("insecure") == "1":
                    tls["insecure"] = True
                if sec == "reality":
                    tls["reality"] = {"enabled": True,
                                      "public_key": q.get("pbk", ""),
                                      "short_id": q.get("sid", "")}
                    tls["utls"] = {"enabled": True, "fingerprint": q.get("fp") or "chrome"}
            if tls:
                ob["tls"] = tls
            net = (q.get("type") or "tcp").lower()
            if net == "ws":
                h = {"Host": q["host"]} if q.get("host") else {}
                ob["transport"] = {"type": "ws", "path": q.get("path") or "/", "headers": h}
                if q.get("host"):
                    ob["transport"]["headers"] = {"Host": q["host"]}
            elif net == "grpc":
                ob["transport"] = {"type": "grpc", "service_name": q.get("serviceName") or q.get("path") or ""}
            elif net in ("h2", "http"):
                ob["transport"] = {"type": "http", "host": [q["host"]] if q.get("host") else [],
                                   "path": q.get("path") or "/"}
            elif net == "tcp" and q.get("headerType") == "http":
                pass
            return ob, {"proto": scheme, "net": net, "tls": bool(tls)}
        if scheme == "ss":
            body = uri.split("://", 1)[1]
            body = body.split("#", 1)[0]
            if "@" in body:
                userinfo, hostport = body.rsplit("@", 1)
                if ":" not in userinfo:
                    userinfo = b64d(userinfo)
                method, _, pwd = userinfo.partition(":")
                q = ""
                if "?" in hostport:
                    hostport, q = hostport.split("?", 1)
                host, _, port = hostport.rpartition(":")
                host = host.strip("[]")
                if not host or not method or not port.isdigit() or not 1 <= int(port) <= 65535:
                    return None, None
                ob = {"type": "shadowsocks", "server": host,
                      "server_port": int(port), "method": method, "password": pwd}
                return ob, {"proto": "ss", "net": "tcp", "tls": False}
            dec = b64d(body)
            if "@" in dec:
                userinfo, hostport = dec.rsplit("@", 1)
                method, _, pwd = userinfo.partition(":")
                host, _, port = hostport.rpartition(":")
                host = host.strip("[]")
                if not host or not method or not port.isdigit() or not 1 <= int(port) <= 65535:
                    return None, None
                ob = {"type": "shadowsocks", "server": host,
                      "server_port": int(port), "method": method, "password": pwd}
                return ob, {"proto": "ss", "net": "tcp", "tls": False}
            return None, None
        if scheme in ("hysteria2", "hy2"):
            return parse_hysteria2(uri)
        if scheme == "http":
            u = up.urlsplit(uri)
            if not u.hostname or not u.port or not 1 <= int(u.port) <= 65535:
                return None, None
            ob = {"type": "http", "server": u.hostname, "server_port": int(u.port),
                  "username": up.unquote(u.username or ""), "password": up.unquote(u.password or "")}
            q = dict(up.parse_qsl(u.query))
            if q.get("tls") in ("true", "1"):
                # 默认校验证书；只有订阅显式写 allowInsecure=1 才跳过，
                # 否则任何人都能用自签证书中间人整条链路。
                ob["tls"] = {"enabled": True, "server_name": q.get("sni") or u.hostname,
                             "insecure": q.get("allowInsecure") == "1"}
            return ob, {"proto": "http", "net": "tcp", "tls": bool(ob.get("tls"))}
    except Exception:
        return None, None
    return None, None


_PORT_SPEC = re.compile(r"^[0-9]{1,5}(-[0-9]{1,5})?(,[0-9]{1,5}(-[0-9]{1,5})?)*$")


def _port_ranges(spec):
    """'443' / '20000-30000' / '443,20000-30000' -> sing-box server_ports ['a:b', ...].
    返回 None 表示写法非法。单个端口也写成 'p:p'（sing-box 只认区间格式）。"""
    if not spec or len(spec) > 64 or not _PORT_SPEC.match(spec):
        return None
    out = []
    for part in spec.split(","):
        a, _, b = part.partition("-")
        lo, hi = int(a), int(b or a)
        if not (1 <= lo <= hi <= 65535):
            return None
        out.append("%d:%d" % (lo, hi))
    return out


def parse_hysteria2(uri):
    """hysteria2:// 与 hy2:// -> sing-box hysteria2 出站（2026-11-23 起）。

    QUIC/UDP 节点在大陆常比 TCP 节点快、稳；公开源里每天有一两百条（ermaozi /
    NoMoreWalls / Barabama 实测），以前全部被当成「无法解析」丢掉。
    写法：hysteria2://auth@host:port/?sni=&obfs=salamander&obfs-password=&insecure=1&mport=
    端口可写成 443,20000-30000（端口跳跃）。insecure 沿用本文件 vless/trojan 的规则：
    只有订阅显式写 insecure=1 才跳过证书校验。
    """
    body = uri.split("://", 1)[1].split("#", 1)[0]
    query = ""
    if "?" in body:
        body, query = body.split("?", 1)
    if "@" not in body:
        return None, None
    auth, hostport = body.rsplit("@", 1)
    auth = up.unquote(auth).strip()
    hostport = hostport.split("/", 1)[0].strip()
    if not auth or len(auth) > 512:
        return None, None
    if hostport.startswith("["):
        host, _, rest = hostport[1:].partition("]")
        port_spec = rest[1:] if rest.startswith(":") else ("443" if not rest else None)
    else:
        host, sep, port_spec = hostport.rpartition(":")
        if not sep:
            host, port_spec = hostport, "443"
        if ":" in host:
            return None, None
    if not host or port_spec is None:
        return None, None
    q = dict(up.parse_qsl(query, keep_blank_values=True))
    ob = {"type": "hysteria2", "server": host, "password": auth}
    if port_spec.isdigit():
        port = int(port_spec)
        if not 1 <= port <= 65535:
            return None, None
        ob["server_port"] = port
        hop = q.get("mport", "").strip()
        if hop:
            ranges = _port_ranges(hop)
            if not ranges:
                return None, None
            ob["server_ports"] = ranges
            ob["hop_interval"] = "30s"
    else:
        ranges = _port_ranges(port_spec)
        if not ranges:
            return None, None
        ob["server_ports"] = ranges
        ob["hop_interval"] = "30s"
        # 预筛/去重仍需要一个代表端口
        ob["server_port"] = int(ranges[0].split(":")[0])
    obfs = (q.get("obfs") or "").strip().lower()
    if obfs and obfs != "none":
        pw = q.get("obfs-password") or q.get("obfs_password") or ""
        if obfs != "salamander" or not pw:
            return None, None
        ob["obfs"] = {"type": "salamander", "password": pw}
    sni = q.get("sni") or q.get("peer") or ""
    tls = {"enabled": True, "alpn": ["h3"]}
    if sni:
        tls["server_name"] = sni
    elif not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", host):
        tls["server_name"] = host
    if q.get("insecure") == "1" or q.get("allowInsecure") == "1":
        tls["insecure"] = True
    ob["tls"] = tls
    return ob, {"proto": "hysteria2", "net": "udp", "tls": True}


def is_udp_outbound(ob):
    """走 UDP 的出站（Hysteria2 / TUIC）：TCP 预筛对它们没有意义。"""
    return (ob or {}).get("type") in ("hysteria2", "hysteria", "tuic")


_parse_uri_raw = parse_uri


def parse_uri(uri):
    """对外的解析入口：先按订阅写法解析，再交给兼容层翻成 sing-box 认识的字段。

    订阅里混着 Xray / v2rayN / Clash 的写法（`flow=xtls-rprx-vision-udp443`、
    `encryption=none`、`mux` …），而 sing-box 的 check 以整份配置为单位失败：一条
    节点写错，TUN 全局模式就整份起不来（2026-11 实测）。所以在唯一的入口处收敛成
    「解析即可用」，后面所有生成路径拿到的都是能过 check 的出站。

    tls.insecure 故意留在这里：解析层保留订阅原样，「公开节点一律校验证书」是
    load_nodes 里的加载策略（sanitize_public_outbound），两者分开才能各自测试。
    救不回来的节点返回 (None, None)，与解析失败同等对待。
    """
    ob, meta = _parse_uri_raw(uri)
    if ob is None:
        return None, None
    try:
        fixed, _ = singbox_compat.normalize_outbound(ob, strip_insecure=False)
    except Exception:
        # 订阅是不可信输入：兼容层出任何意外都只丢这一条，不许冒泡打断整批解析
        return None, None
    if fixed is None:
        return None, None
    return fixed, meta


def build_inbounds():
    return [
        {"type": "socks", "tag": "in-socks", "listen": "127.0.0.1", "listen_port": 2080},
        {"type": "http", "tag": "in-http", "listen": "127.0.0.1", "listen_port": 2081},
    ]


def load_nodes():
    out, seen = [], set()
    with open(A.data("candidates.jsonl"), encoding="utf-8") as f:
        for line in f:
            x = json.loads(line)
            if x.get("kind") != "node":
                continue
            ob, meta = parse_uri(x["uri"])
            if not ob:
                continue
            if is_forbidden_server(ob.get("server", "")):
                # 订阅里的环回/私网/元数据地址一律丢弃，避免成为内网扫描跳板
                continue
            if ob["type"] == "shadowsocks" and ob["method"] not in SS_CIPHERS:
                continue
            ob = sanitize_public_outbound(ob)
            k = outbound_identity(ob)
            if k in seen:
                continue
            seen.add(k)
            tag = "n%05d" % len(out)
            ob["tag"] = tag
            # Keep the full URI: truncating at 300 chars silently broke long
            # vless/trojan ws paths and dropped long vmess links (review C7).
            out.append({"outbound": ob, "meta": meta, "uri": x["uri"],
                        "uri_short": x["uri"][:300]})
    return out


def write_config(nodes):
    tags = [n["outbound"]["tag"] for n in nodes]
    cfg = {
        "log": {"level": "error", "timestamp": True},
        "inbounds": build_inbounds(),
        "outbounds": ([{"type": "selector", "tag": "auto", "outbounds": tags + ["direct"],
                        "default": tags[0] if tags else "direct"}]
                      + [n["outbound"] for n in nodes] + [{"type": "direct", "tag": "direct"}]),
        "experimental": {"clash_api": {
            "external_controller": "127.0.0.1:19090",
            "secret": control_secret.get_or_create()}},
    }
    with open(CFG, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f)
    return cfg


TUN_ACTIVE_FILE = A.data("TUN_ACTIVE")
PREFILTER_SOCKS = 29099


BYPASS_FILE = A.data("logs", "bypass_mode.json")


def physical_iface_names():
    """Windows：带默认网关的网卡连接名（WLAN / 以太网 …），排除本项目 TUN 网卡。读注册表，不起子进程。

    注册表可能留有断开网卡的旧 DHCP 租约，所以返回全部候选，由守护自检逐个实测。"""
    try:
        import winreg
    except ImportError:
        return []
    base = r"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces"
    net = r"SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}"
    out = []
    try:
        k = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, base)
    except OSError:
        return []
    i = 0
    while True:
        try:
            g = winreg.EnumKey(k, i)
        except OSError:
            break
        i += 1
        try:
            sk = winreg.OpenKey(k, g)
        except OSError:
            continue

        def q(n):
            try:
                v = winreg.QueryValueEx(sk, n)[0]
            except OSError:
                return None
            if isinstance(v, (list, tuple)):
                v = [x for x in v if x and x != "0.0.0.0"]
                return v[0] if v else None
            return v if v and v != "0.0.0.0" else None

        if not (q("DhcpDefaultGateway") or q("DefaultGateway")):
            continue
        if not (q("DhcpIPAddress") or q("IPAddress")):
            continue
        for gg in (g, g.upper(), g.lower()):
            try:
                ck = winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, net + "\\" + gg + "\\Connection")
                name = winreg.QueryValueEx(ck, "Name")[0]
            except OSError:
                continue
            if name and name != "pcproxy" and name not in out:
                out.append(name)
            break
    return out


def load_bypass_mode():
    try:
        with open(BYPASS_FILE, encoding="utf-8") as f:
            return json.load(f) or {}
    except Exception:
        return {}


def bypass_route(extra=None):
    """测速 / 闸门 / 预筛用的临时 sing-box 的 route：让它自己的出站绕开 TUN。

    TUN 开着时，临时 sing-box 连节点的流量会被隧道接管、经当前出口二次转发（「节点套节点」），
    测出的可达性全是假的。以前靠 TUN 里的 process_name 直连规则，但那条规则在 stack=system 下
    等于全局直连（2026-11-23 两次断网）。现在让临时进程自己绑物理网卡：以守护自检
    （tun_supervisor.bypass_selftest，写 logs/bypass_mode.json）实测能绕开的方式为准，
    没有自检结果时用 auto_detect_interface。"""
    r = dict(extra or {})
    m = load_bypass_mode()
    if m.get("mode") == "iface" and m.get("iface"):
        r["default_interface"] = m["iface"]
    else:
        r["auto_detect_interface"] = True
    return r


def _start_direct_socks(port=PREFILTER_SOCKS, route=None):
    """TUN 开着时给 TCP 预筛用的「直连 SOCKS」：一个只有 direct 出站的 sing-box。

    TUN 下 python 的 connect 会被隧道接管、经当前节点转发，对任何 IP 都「连得上」，
    预筛形同虚设（2026-11-23 手机端整池不可用的根因之一）。sing-box.exe 在 TUN 规则里
    直连，它的 SOCKS 握手结果就是真实的大陆直连结果（失败时回 SOCKS 错误码）。
    """
    path = A.data("singbox_prefilter.json")
    cfg = {"log": {"level": "error"},
           "inbounds": [{"type": "socks", "tag": "in", "listen": "127.0.0.1",
                         "listen_port": port}],
           "outbounds": [{"type": "direct", "tag": "direct"}],
           "route": route if route is not None else bypass_route()}
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        json.dump(cfg, f)
    p = subprocess.Popen([BIN, "run", "-c", path], stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=0x08000000)
    import socket as _s
    for _ in range(40):
        if p.poll() is not None:
            return None
        s = _s.socket()
        s.settimeout(0.25)
        try:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return p
        finally:
            s.close()
        time.sleep(0.25)
    p.kill()
    return None


async def socks_connect(ip, port, timeout, sport=PREFILTER_SOCKS):
    """经本地直连 SOCKS5 做一次 CONNECT；回复码 0 = 目标端口真的连上了。"""
    r, w = await asyncio.wait_for(asyncio.open_connection("127.0.0.1", sport), timeout)
    try:
        w.write(b"\x05\x01\x00")
        await w.drain()
        if await asyncio.wait_for(r.readexactly(2), timeout) != b"\x05\x00":
            return False
        a = ipaddress.ip_address(ip)
        atyp = b"\x01" if a.version == 4 else b"\x04"
        w.write(b"\x05\x01\x00" + atyp + a.packed + int(port).to_bytes(2, "big"))
        await w.drain()
        rep = await asyncio.wait_for(r.readexactly(4), timeout + 1.0)
        return rep[1] == 0
    finally:
        w.close()
        try:
            await w.wait_closed()
        except Exception:
            pass


async def tcp_prefilter(nodes, timeout=2.5, conc=400):
    """Keep only nodes whose server:port actually accepts a TCP connection.
    Bulk delay-testing 6k nodes deadlocks sing-box's clash API; a cheap connect
    screen cuts the set by an order of magnitude first."""
    via = None
    if os.path.isfile(TUN_ACTIVE_FILE) and os.path.isfile(BIN):
        via = _start_direct_socks()
        if via is None:
            raise RuntimeError("TUN active but direct SOCKS unavailable; refusing optimistic prefilter")
        print("tcp prefilter: TUN active -> via direct sing-box socks", flush=True)
    try:
        return await _tcp_prefilter(nodes, timeout, conc, bool(via))
    finally:
        if via:
            try:
                via.kill()
                via.wait(timeout=6)
            except Exception:
                pass


async def _tcp_prefilter(nodes, timeout, conc, via_socks):
    sem = asyncio.Semaphore(conc)
    dns = {}
    lock = asyncio.Lock()
    ok = {}

    async def resolve(host):
        async with lock:
            if host in dns:
                return dns[host]
        try:
            infos = await asyncio.wait_for(
                asyncio.get_running_loop().getaddrinfo(host, None, family=0, type=1), 4.0)
            ip = infos[0][4][0] if infos else None
        except Exception:
            ip = None
        async with lock:
            dns[host] = ip
        return ip

    async def one(n):
        ob = n["outbound"]
        tag = ob["tag"]
        if is_udp_outbound(ob):
            # QUIC 节点没法用 TCP connect 预筛，原样交给后面的 sing-box 实测
            ok[tag] = (True, 999.0)
            return
        async with sem:
            host, port = ob["server"], int(ob["server_port"])
            ip = host
            if not re.fullmatch(r"[0-9.]+|[0-9a-fA-F:]+", host):
                ip = await resolve(host)
            if not ip:
                ok[tag] = (False, 0.0)
                return
            t0 = time.perf_counter()
            try:
                if via_socks:
                    if not await socks_connect(ip, port, timeout):
                        raise OSError("socks connect failed")
                else:
                    r, w = await asyncio.wait_for(asyncio.open_connection(ip, port), timeout)
                    w.close()
                    try:
                        await w.wait_closed()
                    except Exception:
                        pass
                ok[tag] = (True, round((time.perf_counter() - t0) * 1000, 1))
            except Exception:
                ok[tag] = (False, 0.0)

    t0 = time.time()
    await asyncio.gather(*(one(n) for n in nodes))
    alive = [n for n in nodes if ok.get(n["outbound"]["tag"], (False,))[0]]
    for n in alive:
        n["tcp_ms"] = ok[n["outbound"]["tag"]][1]
    print(f"tcp prefilter: {len(alive)} / {len(nodes)} reachable in {time.time()-t0:.0f}s", flush=True)
    return alive


async def delay_all(tags, timeout_ms=4000, conc=120):
    import aiohttp
    sem = asyncio.Semaphore(conc)
    out = {}

    async def one(sess, tag):
        async with sem:
            try:
                async with sess.get(f"{API}/proxies/{tag}/delay",
                                    params={"timeout": timeout_ms,
                                            "url": "https://www.gstatic.com/generate_204"},
                                    timeout=aiohttp.ClientTimeout(total=timeout_ms / 1000 + 3)) as r:
                    j = await r.json(content_type=None)
                    d = j.get("delay")
                    out[tag] = d if isinstance(d, int) and d >= 0 else None
            except Exception:
                out[tag] = None

    async with aiohttp.ClientSession(headers=control_api.headers(), trust_env=False) as sess:
        await asyncio.gather(*(one(sess, t) for t in tags))
    return out


def delay_batched(tags, timeout_ms=3000, conc=100, batch=250, deadline=None):
    """Run delay_all over batches with a hard wall-clock cap per batch, so a
    stuck batch costs `cap` seconds instead of the whole run.

    2026-12-13：`deadline` 是「整轮跑多久」的绝对时间戳（time.time()）。到点就停，
    已经测出来的结果照样返回 —— 这样调用方可以用时间预算代替节点数上限，
    既能尽量测全，又不会因为测太久被外层 timeout 杀掉、什么都不落盘。
    """
    out = {}
    n_batch = (len(tags) + batch - 1) // batch
    for i in range(n_batch):
        if deadline is not None and time.time() >= deadline:
            print(f"  delay budget exhausted after {i}/{n_batch} batches", flush=True)
            break
        part = tags[i * batch:(i + 1) * batch]
        t0 = time.time()
        try:
            got = asyncio.run(asyncio.wait_for(
                delay_all(part, timeout_ms, conc),
                timeout=max(30.0, len(part) / conc * (timeout_ms / 1000 + 4) + 25)))
        except Exception:
            got = {t: None for t in part}
        out.update(got)
        n_ok = sum(1 for t in part if got.get(t))
        print(f"  delay batch {i+1}/{n_batch}: {n_ok}/{len(part)} alive in {time.time()-t0:.0f}s",
              flush=True)
    return out


async def set_selector(tag):
    import aiohttp
    async with aiohttp.ClientSession(headers=control_api.headers(), trust_env=False) as sess:
        async with sess.put(f"{API}/proxies/auto", json={"name": tag}) as r:
            return r.status


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--delay-top", type=int, default=40)
    ap.add_argument("--delay-ms", type=int, default=4000)
    ap.add_argument("--conc", type=int, default=120)
    ap.add_argument("--skip-speed", action="store_true")
    args = ap.parse_args()

    if not os.path.isfile(BIN):
        print("missing bin/sing-box.exe")
        return 2
    t0 = time.time()
    nodes = load_nodes()
    print(f"parsed {len(nodes)} unique nodes", flush=True)
    from collections import Counter
    print("  ", dict(Counter(n["meta"]["proto"] for n in nodes)))
    nodes = asyncio.run(tcp_prefilter(nodes))
    if not nodes:
        print("no node survived TCP prefilter")
        return 0
    write_config(nodes)
    print(f"config written ({len(nodes)} outbounds)", flush=True)

    log = open(A.data("logs", "singbox.log"), "wb")
    proc = subprocess.Popen([BIN, "run", "-c", CFG], stdout=log, stderr=subprocess.STDOUT,
                            creationflags=0x08000000)
    try:
        # wait for API
        import aiohttp
        ok = False
        for _ in range(60):
            try:
                async def ping():
                    async with aiohttp.ClientSession(headers=control_api.headers(), trust_env=False) as s:
                        async with s.get(f"{API}/version", timeout=aiohttp.ClientTimeout(total=2)) as r:
                            return await r.text()
                print("sing-box:", asyncio.run(ping()), flush=True)
                ok = True
                break
            except Exception:
                if proc.poll() is not None:
                    print("sing-box exited rc=", proc.returncode, "see logs/singbox.log")
                    return 3
                time.sleep(1)
        if not ok:
            print("API never came up")
            return 4
        tags = [n["outbound"]["tag"] for n in nodes]
        print(f"delay-testing {len(tags)} nodes (conc={args.conc}, {args.delay_ms}ms)", flush=True)
        delays = delay_batched(tags, args.delay_ms, args.conc)
        alive = [(t, d) for t, d in delays.items() if d]
        alive.sort(key=lambda kv: kv[1])
        print(f"alive {len(alive)} / {len(tags)}", flush=True)
        by_tag = {n["outbound"]["tag"]: n for n in nodes}
        rows = []
        for tag, d in alive:
            n = by_tag[tag]
            rows.append({"tag": tag, "delay_ms": d, "proto": n["meta"]["proto"],
                         "server": n["outbound"]["server"], "port": n["outbound"]["server_port"],
                         "net": n["meta"]["net"], "tls": n["meta"]["tls"],
                         # 落盘一律打码；运行用的原文只在内存与 singbox json 里
                         "uri": redact_uri(n["uri"])})
        with open(A.data("nodes_alive.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "total": len(nodes), "alive": rows}, f, indent=1)
        print(f"saved nodes_alive.json ({len(rows)}) elapsed {time.time()-t0:.0f}s")

        if args.skip_speed or not rows:
            return 0
        # speed test top-N through a selector
        import bench
        top = rows[: args.delay_top]
        # add selector group by rewriting config? sing-box needs it at startup.
        print(f"speed-testing top {len(top)} sequentially via socks5 127.0.0.1:2080", flush=True)
        res = []
        for i, r in enumerate(top, 1):
            async def run_one():
                st = await set_selector(r["tag"])
                if st != 204:
                    return None
                rec = {"proto": "socks5", "host": "127.0.0.1", "port": 2080, "user": "", "pass": ""}
                return await bench.probe_one(rec, timeout=8.0, speed=True)
            m = asyncio.run(run_one())
            r2 = dict(r)
            if m and m.get("ok"):
                r2["speed_kbps"] = m.get("speed_kbps", 0)
                r2["speed_bytes"] = m.get("speed_bytes", 0)
                r2["ttfb_ms"] = m.get("ttfb_ms")
                r2["total_ms"] = m.get("total_ms")
                r2["works"] = True
            else:
                r2["works"] = False
                r2["err"] = (m or {}).get("err", "selector")
            res.append(r2)
            print(f"  [{i}/{len(top)}] {r['proto']:7s} {r['server']}:{r['port']:<6d} "
                  f"delay={r['delay_ms']:>5d}ms speed={r2.get('speed_kbps',0):8.1f} kB/s "
                  f"{'OK' if r2['works'] else 'FAIL ' + r2.get('err','')[:40]}", flush=True)
        with open(A.data("node_speed.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                       "rows": res}, f, indent=1)
        print(f"elapsed {time.time()-t0:.0f}s")
        return 0
    finally:
        try:
            proc.terminate()
            proc.wait(5)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass
        log.close()


if __name__ == "__main__":
    sys.exit(main())
