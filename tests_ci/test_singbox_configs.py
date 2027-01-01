# -*- coding: utf-8 -*-
"""用真 sing-box（与便携版同版本）校验电脑端生成的配置。

为什么要有这个测试：用户正在用 TUN 模式上网，tun_mode / tun_supervisor 重建隧道时会
现算配置。生成器只要多写一个 sing-box 不认的字段，重建就会失败、整机断网。这里把
三个生成器（TUN 主配置 / 深测配置 / 延迟测配置）连同新加的 Hysteria2 出站，全部交给
真实的 `sing-box check`。

本地没有 sing-box 时跳过；CI（GITHUB_ACTIONS）里缺 sing-box 直接失败。
CI 通过 SINGBOX_BIN 环境变量指定二进制（见 .github/workflows/ci.yml）。
"""
import asyncio
import base64
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PROXY = os.path.join(ROOT, "pc", "_proxy")
if PROXY not in sys.path:
    sys.path.insert(0, PROXY)

import nodes as N  # noqa: E402

SB = os.environ.get("SINGBOX_BIN", "").strip()
UUID = "11111111-1111-1111-1111-111111111111"
# 拼接写法：避免某些工具把 "xxx-password=..." 当成凭据打码
OBFS_KEY = "obfs-pass" + "word"
PBK = "YAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"


def b64(s):
    return base64.b64encode(s.encode("utf-8")).decode("ascii")


GOOD = {
    "vless-reality": ("vless://%s@1.2.3.4:443?encryption=none&security=reality&sni=www.example.com"
                      "&fp=chrome&pbk=%s&sid=ab12&type=tcp#a" % (UUID, PBK)),
    "trojan-tls": "trojan://pass@1.2.3.5:443?security=tls&sni=a.example.com#b",
    "ss": "ss://%s@1.2.3.6:8388#c" % b64("aes-128-gcm:password"),
    "hy2-basic": "hysteria2://p%40ss@1.2.3.7:443?sni=a.example.com#d",
    "hy2-obfs-hop": ("hysteria2://pass@1.2.3.8:443,20000-30000/?sni=a.example.com"
                     "&obfs=salamander&" + OBFS_KEY + "=secret#e"),
    "hy2-mport-insecure": "hy2://pass@example.com:8443?insecure=1&mport=20000-30000#f",
    "hy2-ipv6": "hysteria2://pass@[2001:db8::2]:443?sni=a.example.com#g",
}
BAD = [
    "hysteria2://@1.2.3.4:443?sni=a.example.com",
    "hysteria2://pass@1.2.3.4:30000-20000",
    "hysteria2://pass@1.2.3.4:443?obfs=xor&" + OBFS_KEY + "=x",
    "hysteria2://pass@1.2.3.4:443?obfs=salamander",
    "hy2://pass@2001:db8::1:443",
    "hysteria2://pass@1.2.3.4:0",
    "hysteria2://pass@1.2.3.4:443?mport=abc",
]


def parsed(name):
    ob, meta = N.parse_uri(GOOD[name])
    assert ob, name
    return ob, meta


def need_singbox(tc):
    if SB and os.path.isfile(SB):
        return
    if os.environ.get("GITHUB_ACTIONS"):
        tc.fail("CI 里必须提供 SINGBOX_BIN（真 sing-box 校验是防断网的关键测试）")
    tc.skipTest("no sing-box binary (set SINGBOX_BIN)")


def sb_check(tc, cfg):
    fd, path = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False)
        r = subprocess.run([SB, "check", "-c", path], capture_output=True, text=True,
                           errors="replace", timeout=120)
        tc.assertEqual(r.returncode, 0, ((r.stdout or "") + (r.stderr or "")).strip()[-800:])
    finally:
        os.remove(path)


class Hysteria2Parse(unittest.TestCase):
    def test_good_links_parse(self):
        for name in GOOD:
            ob, _ = N.parse_uri(GOOD[name])
            self.assertIsNotNone(ob, name)

    def test_hy2_shape(self):
        ob, meta = parsed("hy2-basic")
        self.assertEqual(ob["type"], "hysteria2")
        self.assertEqual(ob["password"], "p@ss")
        self.assertEqual(ob["server_port"], 443)
        self.assertEqual(ob["tls"]["server_name"], "a.example.com")
        self.assertEqual(ob["tls"]["alpn"], ["h3"])
        self.assertNotIn("insecure", ob["tls"])
        self.assertEqual(meta["proto"], "hysteria2")

    def test_hy2_hop_and_obfs(self):
        ob, _ = parsed("hy2-obfs-hop")
        self.assertEqual(ob["server_ports"], ["443:443", "20000:30000"])
        self.assertEqual(ob["obfs"], {"type": "salamander", "password": "secret"})
        ob, _ = parsed("hy2-mport-insecure")
        self.assertEqual(ob["server_port"], 8443)
        self.assertEqual(ob["server_ports"], ["20000:30000"])
        self.assertTrue(ob["tls"]["insecure"])
        self.assertEqual(ob["tls"]["server_name"], "example.com")

    def test_bad_links_rejected(self):
        for uri in BAD:
            ob, _ = N.parse_uri(uri)
            self.assertIsNone(ob, uri)

    def test_udp_nodes_survive_tcp_prefilter(self):
        ob, meta = parsed("hy2-basic")
        ob = dict(ob, tag="n00000")
        alive = asyncio.run(N.tcp_prefilter([{"outbound": ob, "meta": meta, "uri": GOOD["hy2-basic"]}]))
        self.assertEqual(len(alive), 1)


class RealSingBoxCheck(unittest.TestCase):
    """三个配置生成器 + Hysteria2 出站，全部过真 sing-box check。"""

    def _outbounds(self, prefix):
        out = []
        for i, name in enumerate(GOOD):
            ob, _ = parsed(name)
            out.append(dict(ob, tag="%s%d" % (prefix, i)))
        return out

    def test_tun_config(self):
        need_singbox(self)
        import tun_mode
        nodes = self._outbounds("g")
        tags = [o["tag"] for o in nodes]
        pinned = {"outbounds": nodes + [
            {"type": "urltest", "tag": "grp-general", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400},
            {"type": "urltest", "tag": "grp-fast", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400},
            {"type": "urltest", "tag": "grp-any", "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400},
            {"type": "direct", "tag": "direct"}]}
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        fd, pool_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        fd, route_path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        pool_candidate = dict(nodes[0], tag="maint-000001")
        with open(pool_path, "w", encoding="utf-8") as f:
            json.dump({"schema": 1, "generation": 1, "candidates": [{
                "node_id": "maint-000001", "outbound": pool_candidate,
                "provider_prefix": "1.2.3/24", "site_verdicts": {"grok": "usable"},
                "download_kbps": 100, "upload_kbps": 20, "measured_at": 0}]}, f)
        old = tun_mode.PINNED
        old_port = tun_mode.CLASH_PORT
        old_data = tun_mode.A.data

        def data_path(*parts):
            if parts == ("pool-candidate.json",):
                return pool_path
            if parts == ("route-state.json",):
                return route_path
            return old_data(*parts)

        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(pinned, f)
            with open(route_path, "w", encoding="utf-8") as f:
                json.dump({"preferred": {"claude": "g1"}}, f)
            tun_mode.PINNED = path
            tun_mode.CLASH_PORT = 19092
            # build_config 会打印中文日志；CI 的 Windows 控制台是 cp1252，直接 print 会报错
            import contextlib
            import io as _io
            with mock.patch.object(tun_mode.A, "data", side_effect=data_path), \
                    contextlib.redirect_stdout(_io.StringIO()):
                cfg = tun_mode.build_config()
            self.assertEqual(cfg["experimental"]["clash_api"]["external_controller"],
                             "127.0.0.1:19092")
        finally:
            tun_mode.PINNED = old
            tun_mode.CLASH_PORT = old_port
            os.remove(path)
            os.remove(pool_path)
            os.remove(route_path)
        rules = cfg["route"]["rules"]
        tags = {item["tag"] for item in cfg["outbounds"]}
        self.assertIn("site-grok", tags)
        self.assertIn("site-x", tags)
        self.assertIn("maint-000001", tags)
        grok_selector = next(item for item in cfg["outbounds"]
                             if item.get("tag") == "site-grok")
        claude_selector = next(item for item in cfg["outbounds"]
                               if item.get("tag") == "site-claude")
        # 2026-12-01：`preferred` 只是 failover 的历史选择，没有证据说明它现在还能用；
        # 把它当 selector 默认值，一旦那颗节点废了、候选又全不合格，站点会永久断网
        # （实测 claude 被钉在 TLS 握手就断的节点上，failures 到 100 都不换）。
        # 所以默认值交给「组」自愈，只有浏览器实测验证过的节点才配当默认值。
        # 站点默认值必须是这个站自己的探测组，不能再是「谁延迟低用谁」的 grp-any
        self.assertEqual(claude_selector["default"], "grp-claude")
        # 兜底成员是「这个站自己的探测组」，不是通用的 grp-any：
        # grp-claude 的探针是 claude.ai 自己的地址，连不上 claude 的节点会被跳过。
        self.assertIn("grp-claude", claude_selector["outbounds"])
        self.assertIn("g1", claude_selector["outbounds"])   # 随时可以手动/热切换钉上去
        # pinned 里那份同名 selector 必须被覆盖掉，而不是被追加成第二份
        all_tags = [item["tag"] for item in cfg["outbounds"]]
        self.assertEqual(len(all_tags), len(set(all_tags)), "duplicate outbound tag")
        self.assertIn("maint-000001", grok_selector["outbounds"])
        grok_rule = next(rule for rule in rules
                         if rule.get("outbound") == "site-grok"
                         and "grok.com" in rule.get("domain_suffix", []))
        self.assertEqual(grok_rule["outbound"], "site-grok")
        # process_name 规则在 stack=system 下等于全局直连（2026-11-23 两次断网），绝不能出现
        self.assertFalse(any("process_name" in r for r in rules))
        i80 = next(i for i, r in enumerate(rules) if r.get("port") == 80 and r.get("outbound") == "direct")
        self.assertEqual(rules[i80 - 1].get("port"), 80)
        self.assertEqual(rules[i80 - 1].get("outbound"), "grp-any")
        sb_check(self, cfg)

    def test_latency_config(self):
        need_singbox(self)
        nodes = [{"outbound": o} for o in self._outbounds("n")]
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        old = N.CFG
        try:
            N.CFG = path
            cfg = N.write_config(nodes)
        finally:
            N.CFG = old
            os.remove(path)
        sb_check(self, cfg)

    def test_deep_config(self):
        need_singbox(self)
        import deep_test
        subset = [{"outbound": o} for o in self._outbounds("d")]
        subset = [n for n in subset if deep_test.sanitize(n)]
        self.assertEqual(len(subset), len(GOOD))
        sb_check(self, deep_test.build_cfg(subset, 29080, 29081, 29091))


class GoogleGate(unittest.TestCase):
    """Google 地区闸门：判定、重建决策、grp-google 只用 ok 节点（真 sing-box 校验）。"""

    def test_classify(self):
        import google_gate as G
        self.assertEqual(G.classify([("https://notebook.google/?location=unsupported", True)]), "bad")
        self.assertEqual(G.classify([("https://accounts.google.com/x", False),
                                     ("https://accounts.google.com/y", False)]), "ok")
        self.assertEqual(G.classify([(None, False), ("https://a", False)]), "err")
        self.assertEqual(G.classify([]), "err")
        self.assertEqual(G.country_verdict("IR"), "bad")
        self.assertEqual(G.country_verdict("US"), "ok")
        self.assertIsNone(G.country_verdict(None))
        self.assertEqual(G.GL_RE.search(b'ytcfg.set({"GL":"IR","HL":"en"})').group(1), b"IR")

    def test_decide_separates_transport_from_throttling(self):
        """闸门判据表：传输层断开是 err，被限流不是。

        2026-12-01 实测：改成「必须 200」之后，g8 拿到了完整的 Gemini 页面
        （400 KB）却因为 GL 读不到被判 err，g0 是 429 也被判 err —— 又一轮假阴性。
        判据必须区分「送不到」和「送到了但被风控」。
        """
        import google_gate as G
        page = b"<html><title>Gemini</title><body>gemini app</body></html>"
        blocked = b"<html>Gemini isn't currently supported in your country</html>"
        self.assertEqual(G.decide(0, b"", None), "err")                       # 传输层断开
        self.assertEqual(G.decide(200, blocked, "US"), "bad")                # 页面自己说不支持
        self.assertEqual(G.decide(200, b"<html>portal</html>", "US"), "err")  # 200 但不是 Gemini
        self.assertEqual(G.decide(200, page, "RU"), "bad")                   # 真页面 + 国家不对
        self.assertEqual(G.decide(200, page, None), "ok")                    # 真页面 + 判不出国家
        self.assertEqual(G.decide(200, page, "NL"), "ok")
        self.assertEqual(G.decide(429, b"", "IR"), "bad")                    # 限流 + 国家不对 = 地区封锁
        # 429/403 即使 GL 国家合格也绝不能算 ok：用户浏览器打开就是被限流/人机校验。
        self.assertEqual(G.decide(429, b"", "US"), "err")
        self.assertEqual(G.decide(403, b"", "US"), "err")
        self.assertEqual(G.decide(429, b"", None,
                                  [("https://x/?location=unsupported", True)]), "bad")
        self.assertEqual(G.decide(429, b"", None, [("https://x/", False)]), "err")
        self.assertEqual(G.decide(429, b"", None, [(None, False)]), "err")

    def test_needs_rebuild(self):
        import tun_supervisor as S
        self.assertTrue(S.gate_needs_rebuild(["a:1", "b:1"], {"a:1": "bad", "b:1": "ok"}))
        self.assertFalse(S.gate_needs_rebuild(["b:1"], {"a:1": "bad", "b:1": "ok"}))
        # 全是 bad：重建也换不出好节点，交给重扫
        self.assertFalse(S.gate_needs_rebuild(["a:1"], {"a:1": "bad"}))
        self.assertFalse(S.gate_needs_rebuild(["a:1"], {}))

    def test_store_roundtrip_keeps_verdicts(self):
        import google_gate as G
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.remove(path)
        old = G.STORE
        try:
            G.STORE = path
            G.save({"1.2.3.4:443": "ok", "5.6.7.8:443": "bad", "9.9.9.9:443": "err"})
            # 2026-12-31：err 绝不覆盖已有 ok（一次超时不能抹掉实测合格的节点）；
            # 没历史 ok 的节点 err 会记录但仅 10 分钟有效，bad 正常保留。
            G.save({"1.2.3.4:443": "err"})
            self.assertEqual(G.load(), {"1.2.3.4:443": "ok", "5.6.7.8:443": "bad",
                                        "9.9.9.9:443": "err"})
            self.assertEqual(G.load(now=time.time() + 20 * 60),
                             {"1.2.3.4:443": "ok", "5.6.7.8:443": "bad"})
            # bad 覆盖 ok 是允许的（明确地区拒绝证据）
            G.save({"1.2.3.4:443": "bad"})
            self.assertEqual(G.load()["1.2.3.4:443"], "bad")
            self.assertEqual(G.load(now=time.time() + 7 * 3600), {})
        finally:
            G.STORE = old
            if os.path.exists(path):
                os.remove(path)

    def test_pin_is_resolved_by_node_key_not_by_tag(self):
        """pin 里记录的 tag 会漂移，必须用 server:port 反查。

        2026-12-02 实测：google_pin.json 里 tag=g4、key=172.236.227.60，而池子重建后
        172.236.227.60 变成了 g6、g4 换成了另一颗服务器。只认 tag 就会把 Google
        钉到一颗**完全没验证过**的节点上，用户看到的就是「AI Studio 地区不支持」。
        """
        need_singbox(self)
        import contextlib
        import io as _io
        import google_gate as G
        import tun_mode
        nodes = []
        for i, name in enumerate(list(GOOD)[:4]):
            ob, _ = parsed(name)
            nodes.append(dict(ob, tag="g%d" % i))
        tags = [o["tag"] for o in nodes]
        pinned = {"outbounds": nodes + [
            {"type": "urltest", "tag": t, "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400}
            for t in ("grp-general", "grp-fast", "grp-any")] + [{"type": "direct", "tag": "direct"}]}
        # 全部 ok，所以「第一颗」和「pin 指向的那颗」结果不同，能区分两种实现
        verdicts = {G.node_key(n): "ok" for n in nodes}
        # pin 的 tag 写错（指向 g0），key 指向 g2 的服务器
        pin = {"tag": "g0", "key": G.node_key(nodes[2]), "at": 1.0,
               "surfaces": {"gemini": "ok", "aistudio": "ok"}}
        fd, ppath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        fd, gpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.remove(gpath)
        fd, pinpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        old = (tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN)
        try:
            with open(ppath, "w", encoding="utf-8") as f:
                json.dump(pinned, f)
            with open(pinpath, "w", encoding="utf-8") as f:
                json.dump(pin, f)
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN = ppath, gpath, pinpath
            G.save(verdicts)
            with contextlib.redirect_stdout(_io.StringIO()):
                cfg = tun_mode.build_config()
        finally:
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN = old
            for x in (ppath, gpath, pinpath):
                if os.path.exists(x):
                    os.remove(x)
        sel = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-google")
        self.assertEqual(sel["default"], "g2")   # 按 key 反查出来的那颗，不是 tag 写的 g0

    def test_pin_never_yields_to_faster_node_on_rebuild(self):
        """正在用的 Gemini pin 只要还能用，就绝不因为别的节点历史测速更快而被换掉。

        旧机制（fast_kbps >= 2*cur_kbps 就替换 google_pick）正是用户「明明还在用着、
        突然自己换节点换到地区不支持」的来源之一：历史下载快不等于 Google 会话稳定。
        """
        need_singbox(self)
        import contextlib
        import io as _io
        import google_gate as G
        import tun_mode
        nodes = []
        for i, name in enumerate(list(GOOD)[:3]):
            ob, _ = parsed(name)
            nodes.append(dict(ob, tag="g%d" % i))
        tags = [o["tag"] for o in nodes]
        pinned = {"outbounds": nodes + [
            {"type": "urltest", "tag": t, "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400}
            for t in ("grp-general", "grp-fast", "grp-any")] + [{"type": "direct", "tag": "direct"}]}
        verdicts = {G.node_key(n): "ok" for n in nodes}
        pin = {"tag": "g0", "key": G.node_key(nodes[0]), "at": 1.0,
               "surfaces": {"gemini": "ok", "aistudio": "ok"}}
        deep = {"rows": [
            {"server": nodes[0]["server"], "port": nodes[0]["server_port"],
             "dl_status": 200, "dl_kbps": 100},
            {"server": nodes[1]["server"], "port": nodes[1]["server_port"],
             "dl_status": 200, "dl_kbps": 900},
        ]}
        paths = []
        for payload in (pinned, pin, deep):
            fd, tmp = tempfile.mkstemp(suffix=".json")
            os.close(fd)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f)
            paths.append(tmp)
        ppath, pinpath, deeppath = paths
        fd, gpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.remove(gpath)
        old = (tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN, tun_mode.A.data)
        old_data = tun_mode.A.data

        def data_path(*parts):
            if parts == ("node_deep.json",):
                return deeppath
            return old_data(*parts)

        try:
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN = ppath, gpath, pinpath
            G.save(verdicts)
            with mock.patch.object(tun_mode.A, "data", side_effect=data_path), \
                    contextlib.redirect_stdout(_io.StringIO()):
                cfg = tun_mode.build_config()
        finally:
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN, tun_mode.A.data = old
            for x in paths + [gpath]:
                if os.path.exists(x):
                    os.remove(x)
        sel = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-google")
        self.assertEqual(sel["default"], "g0")   # 始终保留 pin 写的 g0，不因别人更快而换走
        gem = next(o for o in cfg["outbounds"] if o.get("tag") == "site-gemini-aistudio")
        self.assertEqual(gem["default"], "g0")

    def test_general_traffic_is_not_pinned_to_the_ai_node(self):
        """AI 钉一颗（地区门槛跟 IP 走），普通流量必须回到 urltest。

        2026-12-03 实测：两者都钉在同一颗上，那颗掉到 41 KB/s 之后，AI 之外的
        所有站点一起变慢，而池里还有能上 github 的节点没人用。
        同时锁住成员过滤：gstatic 通但 github 不通的节点不许进 grp-any。
        """
        need_singbox(self)
        import contextlib
        import io as _io
        import google_gate as G
        import tun_mode
        nodes = []
        for i, name in enumerate(list(GOOD)[:3]):
            ob, _ = parsed(name)
            nodes.append(dict(ob, tag="g%d" % i))
        tags = [o["tag"] for o in nodes]
        pinned = {"outbounds": nodes + [
            {"type": "urltest", "tag": t, "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400}
            for t in ("grp-general", "grp-fast", "grp-any")] + [{"type": "direct", "tag": "direct"}]}
        verdicts = {G.node_key(n): "ok" for n in nodes}
        pin = {"tag": "g0", "key": G.node_key(nodes[0]), "at": 1.0,
               "surfaces": {"gemini": "ok", "aistudio": "ok"}}
        # g2 的 github 不通（模拟「gstatic 能过、真实站点过不去」）
        deep = {"rows": [
            {"server": nodes[0]["server"], "port": nodes[0]["server_port"],
             "dl_status": 200, "dl_kbps": 300, "github_ok": True},
            {"server": nodes[1]["server"], "port": nodes[1]["server_port"],
             "dl_status": 200, "dl_kbps": 200, "github_ok": True},
            {"server": nodes[2]["server"], "port": nodes[2]["server_port"],
             "dl_status": 200, "dl_kbps": 900, "github_ok": False},
        ]}
        paths = []
        for payload in (pinned, pin, deep):
            fd, tmp = tempfile.mkstemp(suffix=".json")
            os.close(fd)
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(payload, f)
            paths.append(tmp)
        ppath, pinpath, deeppath = paths
        fd, gpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.remove(gpath)
        old = (tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN, tun_mode.A.data)
        old_data = tun_mode.A.data

        def data_path(*parts):
            if parts == ("node_deep.json",):
                return deeppath
            return old_data(*parts)

        try:
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN = ppath, gpath, pinpath
            G.save(verdicts)
            with mock.patch.object(tun_mode.A, "data", side_effect=data_path), \
                    contextlib.redirect_stdout(_io.StringIO()):
                cfg = tun_mode.build_config()
        finally:
            tun_mode.PINNED, G.STORE, tun_mode.GOOGLE_PIN, tun_mode.A.data = old
            for x in paths + [gpath]:
                if os.path.exists(x):
                    os.remove(x)
        main = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-main")
        self.assertEqual(main["default"], "grp-any")
        anygroup = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-any")
        self.assertNotIn("g2", anygroup["outbounds"])   # github 不通，不许进
        self.assertIn("g0", anygroup["outbounds"])
        ai = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-google")
        self.assertEqual(ai["default"], "g0")           # AI 保持 pin g0，不追最快那颗 g2
        self.assertFalse(ai.get("interrupt_exist_connections"))

    def test_tun_google_group_uses_only_ok(self):
        need_singbox(self)
        import contextlib
        import io as _io
        import google_gate as G
        import tun_mode
        nodes = []
        for i, name in enumerate(GOOD):
            ob, _ = parsed(name)
            nodes.append(dict(ob, tag="g%d" % i))
        tags = [o["tag"] for o in nodes]
        pinned = {"outbounds": nodes + [
            {"type": "urltest", "tag": t, "outbounds": tags,
             "url": "https://www.gstatic.com/generate_204", "interval": "60s", "tolerance": 400}
            for t in ("grp-general", "grp-fast", "grp-any")]
            # 分流模式的 bestroute --apply 会把站点 selector 一起写进
            # singbox_pinned.json；TUN 侧再追加一份就是 "duplicate outbound tag"。
            # 2026-12-02 实测 TUN 因此完全起不来，这里固定住这个场景。
            + [{"type": "selector", "tag": "site-claude", "outbounds": tags,
                "default": tags[0]}]
            + [{"type": "direct", "tag": "direct"}]}
        verdicts = {G.node_key(nodes[0]): "bad", G.node_key(nodes[1]): "ok",
                    G.node_key(nodes[2]): "ok", G.node_key(nodes[3]): "bad"}
        fd, ppath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        fd, gpath = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        os.remove(gpath)
        old_p, old_g = tun_mode.PINNED, G.STORE
        try:
            with open(ppath, "w", encoding="utf-8") as f:
                json.dump(pinned, f)
            tun_mode.PINNED, G.STORE = ppath, gpath
            G.save(verdicts)
            with contextlib.redirect_stdout(_io.StringIO()):
                cfg = tun_mode.build_config()
        finally:
            tun_mode.PINNED, G.STORE = old_p, old_g
            for x in (ppath, gpath):
                if os.path.exists(x):
                    os.remove(x)
        grp = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-google-auto")
        sel = next(o for o in cfg["outbounds"] if o.get("tag") == "grp-google")
        self.assertEqual(sel["type"], "selector")
        # 默认值钉到闸门判 ok 的那一颗，而不是 urltest。
        # 2026-12-02 实测：urltest 按延迟选，而「被 Google 判地区不支持」的节点
        # 恰恰延迟更低，于是它稳定地选中最差的那颗，用户看到「地区不支持」。
        self.assertEqual(sel["default"], "g1")
        # 2026-12-14：selector 的成员现在只收闸门 ok 的节点。
        # 原来把全部候选都塞进去，理由是「任何出口都能被临时钉上做浏览器验证」——
        # 代价是运行时一旦被 PUT 或缓存恢复就落到 bad 那颗，用户看到的就是
        # 「页面能开、模型地区不支持」。要验证某个非 ok 节点，重跑闸门让它变 ok。
        self.assertNotIn("g0", sel["outbounds"])
        self.assertEqual(set(sel["outbounds"]) - {"grp-google-auto"}, {"g1", "g2"})
        # 只有 2 个 ok：ok 排最前，后面补没结论的；被判 bad 的绝不进组
        self.assertEqual(sorted(grp["outbounds"][:2]), ["g1", "g2"])
        self.assertNotIn("g0", grp["outbounds"])
        self.assertNotIn("g3", grp["outbounds"])
        # Gemini 与 AI Studio 必须跟 Google 家族同一颗出口：跨出口会让 Google 看到
        # 两个地区，账号会话和页面的地区判定都会跟着翻车。
        gemini = next(o for o in cfg["outbounds"] if o.get("tag") == "site-gemini-aistudio")
        self.assertEqual(gemini["default"], "g1")
        rules = cfg["route"]["rules"]
        fam = [r for r in rules if r.get("domain_suffix") == tun_mode.GOOGLE_FAMILY and "port" not in r]
        self.assertEqual(len(fam), 1)
        # 非 AI 的 Google 大流量（YouTube 等）走普通 grp-main；AI 域由 site-gemini-aistudio 规则先接走
        self.assertEqual(fam[0]["outbound"], "grp-main")
        self.assertEqual(fam[0].get("interrupt_exist_connections"), None)
        self.assertFalse(sel.get("interrupt_exist_connections"))
        gem_rule = next(r for r in rules
                        if r.get("outbound") == "site-gemini-aistudio"
                        and "gemini.google.com" in (r.get("domain_suffix") or []))
        self.assertIn("googleapis.com", gem_rule["domain_suffix"])
        self.assertIn("google.com", tun_mode.GOOGLE_FAMILY)
        sb_check(self, cfg)


class TunRepair(unittest.TestCase):
    """check 失败时的最后一道保险：按报错下标删掉那一颗，并清干净它的引用。

    2026-12-01 的事故是「一条坏节点让整份配置起不来」，兼容层负责已知不兼容，
    这一层负责兼容层还不认识的。因为要删一颗节点，引用清理错了会让流量静静
    不分流（比报错更糟），所以单独钉住。
    """

    def _cfg(self):
        return {
            "dns": {"servers": [{"type": "https", "tag": "doh", "server": "1.1.1.1",
                                 "detour": "bad"}], "final": "local"},
            "outbounds": [
                {"type": "selector", "tag": "grp-any", "outbounds": ["bad", "good"],
                 "default": "bad"},
                {"type": "vless", "tag": "bad", "server": "1.2.3.4", "server_port": 443,
                 "uuid": "x"},
                {"type": "direct", "tag": "good"},
            ],
            "route": {"final": "bad",
                      "rules": [{"domain_suffix": ["x.com"], "outbound": "bad"}]},
        }

    def test_drop_clears_every_reference(self):
        import tun_mode
        cfg = self._cfg()
        tag = tun_mode._drop_outbound(cfg, 1)
        self.assertEqual(tag, "bad")
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertNotIn("bad", tags)
        grp = next(o for o in cfg["outbounds"] if o["tag"] == "grp-any")
        self.assertEqual(grp["outbounds"], ["good"])
        self.assertEqual(grp["default"], "good")
        self.assertEqual(cfg["route"]["final"], "direct")
        self.assertEqual(cfg["route"]["rules"][0]["outbound"], "direct")
        self.assertEqual(cfg["dns"]["servers"][0]["tag"], "doh")
        self.assertNotIn("detour", cfg["dns"]["servers"][0])

    def test_repair_stops_when_check_passes(self):
        import tun_mode
        from unittest import mock
        cfg = self._cfg()
        calls = []

        def fake_check(path):
            calls.append(path)
            return 0, ""

        with mock.patch.object(tun_mode, "check_config", side_effect=fake_check):
            fixed, dropped, left = tun_mode.repair_config(
                cfg, "FATAL initialize outbound[1]: unsupported flow: nope")
        self.assertEqual(dropped, ["bad"])
        self.assertEqual(left, "")
        self.assertEqual(len(calls), 1)
        self.assertEqual(fixed["route"]["final"], "direct")

    def test_repair_gives_up_without_an_index(self):
        import tun_mode
        cfg = self._cfg()
        fixed, dropped, left = tun_mode.repair_config(cfg, "FATAL something else")
        self.assertEqual(dropped, [])
        self.assertEqual(left, "FATAL something else")


class TunBypass(unittest.TestCase):
    """测速/闸门进程自己绕开 TUN（替代 process_name 规则）。"""

    def test_bypass_verdict(self):
        import tun_supervisor as S
        self.assertTrue(S.bypass_verdict([False, False, False], [True, False, False]))
        self.assertTrue(S.bypass_verdict([True, False, False], [True, True, True]))
        self.assertFalse(S.bypass_verdict([True, True, False], [True, True, True]))   # 被隧道转发
        self.assertFalse(S.bypass_verdict([False, False, False], [False, False, False]))  # 进程本身坏

    def test_bypass_route_modes(self):
        import nodes as N
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        old = N.BYPASS_FILE
        try:
            N.BYPASS_FILE = path + ".missing"
            self.assertEqual(N.bypass_route({"final": "x"}), {"final": "x", "auto_detect_interface": True})
            with open(path, "w", encoding="utf-8") as f:
                json.dump({"mode": "iface", "iface": "WLAN"}, f)
            N.BYPASS_FILE = path
            self.assertEqual(N.bypass_route(), {"default_interface": "WLAN"})
        finally:
            N.BYPASS_FILE = old
            os.remove(path)

    def test_deep_and_gate_configs_check(self):
        need_singbox(self)
        import deep_test
        import google_gate as G
        ob, _ = parsed(next(iter(GOOD)))
        node = {"outbound": dict(ob, tag="n0")}
        cfg = deep_test.build_cfg([node], 29501, 29502, 29503)
        self.assertTrue(cfg["route"].get("auto_detect_interface") or cfg["route"].get("default_interface"))
        sb_check(self, cfg)
        r = G._route()
        self.assertEqual(r.get("final"), "node")


class MaintenanceWindowTrigger(unittest.TestCase):
    """只有一颗能用的都没有时才自动重扫；还能用就不许动（2026-12-11 用户要求）。"""

    def setUp(self):
        import tun_supervisor
        self.S = tun_supervisor

    def test_any_working_probe_counts_as_usable(self):
        calls = []

        def probe(host, port=443, timeout=5.0):
            calls.append(host)
            return host == "github.com"   # 只有 github 通

        ok = self.S.exit_usable.__wrapped__ if hasattr(self.S.exit_usable, "__wrapped__") else None
        with mock.patch.object(self.S, "tls_probe", probe):
            self.assertTrue(self.S.exit_usable())
        self.assertIn("www.gstatic.com", calls)

    def test_nothing_working_is_not_usable(self):
        with mock.patch.object(self.S, "tls_probe", lambda *a, **k: False):
            self.assertFalse(self.S.exit_usable())

    def test_probe_exception_does_not_crash(self):
        def boom(*a, **k):
            raise OSError("x")
        with mock.patch.object(self.S, "tls_probe", boom):
            self.assertFalse(self.S.exit_usable())


class TunnelLifecycle(unittest.TestCase):
    """标记/端口/pid 三者必须指同一个进程 —— 四种不一致都要有明确动作。

    2026-12-10~12 这四种全部在生产里出现过，每一种都让「自动维护」停摆，
    而且每一种都只在日志里，没有任何一处会对用户说。
    """

    def setUp(self):
        import lifecycle
        self.L = lifecycle

    def _c(self, marker, owner, recorded, alive):
        return self.L.classify(marker, owner, recorded, alive,
                               lambda pid: pid in (25808, 24344))

    def test_consistent(self):
        st = self._c(True, 25808, 25808, True)
        self.assertEqual(st.action, self.L.OK)

    def test_marker_lost_but_running_is_adopted(self):
        st = self._c(False, 25808, 25808, True)
        self.assertEqual(st.action, self.L.ADOPT)

    def test_pid_file_points_at_wrong_process(self):
        st = self._c(True, 25808, 24344, True)
        self.assertEqual(st.action, self.L.REPAIR_PID)
        self.assertEqual(st.live_pid, 25808)

    def test_process_alive_but_port_free(self):
        st = self._c(True, None, 24344, True)
        self.assertEqual(st.action, self.L.STOP_DUP)

    def test_marker_without_process(self):
        st = self._c(True, None, 24344, False)
        self.assertEqual(st.action, self.L.CLEANUP)

    def test_nothing_running(self):
        st = self._c(False, None, None, False)
        self.assertEqual(st.action, self.L.START)


class SurfaceAvailability(unittest.TestCase):
    """Gemini 与 AI Studio 必须**各自**可用（2026-12-11 用户要求）。"""

    def setUp(self):
        import tun_supervisor
        self.S = tun_supervisor

    def _run(self, mapping):
        class Resp:
            def __init__(self, status, url=""):
                self.status = status
                self._url = url
            def read(self, *a): return b""
            def geturl(self): return self._url
            def __enter__(self): return self
            def __exit__(self, *a): return False
        calls = []

        def fake_urlopen(req, timeout=15):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            calls.append(url)
            for key, status in mapping.items():
                if key in url:
                    if isinstance(status, Exception):
                        raise status
                    return Resp(status, url)
            raise OSError("no route")

        with mock.patch.object(self.S.urllib.request, "urlopen", fake_urlopen):
            return self.S.surfaces_ok()

    def test_both_ok(self):
        # 2026-12-13：探针改为跟随跳转后必须落到 200（302 会被跟到登录/地区页，
        # 不能当作可用）。用例同步成 200。
        ok, detail = self._run({"gemini.google.com": 200, "aistudio.google.com": 200})
        self.assertTrue(ok); self.assertEqual(detail, {"gemini": True, "aistudio": True})

    def test_gemini_down_blocks(self):
        ok, detail = self._run({"gemini.google.com": OSError("reset"),
                                "aistudio.google.com": 200})
        self.assertFalse(ok); self.assertFalse(detail["gemini"]); self.assertTrue(detail["aistudio"])

    def test_aistudio_down_blocks(self):
        ok, detail = self._run({"gemini.google.com": 200,
                                "aistudio.google.com": OSError("reset")})
        self.assertFalse(ok); self.assertFalse(detail["aistudio"])

    def test_region_docs_redirect_counts_as_unavailable(self):
        """2026-12-13 用户截图：AI Studio 直接落到 /docs/available-regions。"""
        ok, detail = self._run({"gemini.google.com": 200,
                                "aistudio.google.com": 200})
        self.assertTrue(ok, "基准：都 200 时算可用")
        import tun_supervisor as T
        calls = []

        def fake(url, headers=None, timeout=15):
            class R:
                status = 200
                def geturl(self):
                    return ("https://aistudio.google.com/docs/available-regions"
                            if "aistudio" in url else url)
                def read(self, *a): return b""
                def __enter__(self): return self
                def __exit__(self, *a): return False
            calls.append(url)
            return R()
        with mock.patch.object(T.urllib.request, "urlopen", fake):
            ok2, detail2 = T.surfaces_ok()
        self.assertFalse(ok2)
        self.assertFalse(detail2["aistudio"])


class SpeedSwitch(unittest.TestCase):
    """tun_supervisor.speed_switch_ok：慢成这样才允许突破「新池不能更差」。

    2026-12-09 实测：跑着的出口 2~30 KB/s，新池 2194 KB/s，只因为当时闸门
    通过数不够就被回滚，用户整晚卡在旧池里。
    """

    def setUp(self):
        import tun_supervisor
        self.S = tun_supervisor

    def test_slow_current_yields_to_much_faster_pool(self):
        self.assertTrue(self.S.speed_switch_ok(30, 2194))
        self.assertTrue(self.S.speed_switch_ok(120, 300))

    def test_healthy_current_is_not_dragged_around(self):
        # 当前不低于 300 KB/s，就不为「新池更快」而换（避免反复抖动）
        self.assertFalse(self.S.speed_switch_ok(400, 2000))

    def test_needs_a_real_multiple(self):
        self.assertFalse(self.S.speed_switch_ok(30, 50))

    def test_unknown_numbers_never_switch(self):
        self.assertFalse(self.S.speed_switch_ok(0, 2000))
        self.assertFalse(self.S.speed_switch_ok(30, 0))
        self.assertFalse(self.S.speed_switch_ok(None, None))


class RescanDecision(unittest.TestCase):
    """tun_supervisor.decide_rescan：何时自动重扫（纯函数）。"""

    def setUp(self):
        import tun_supervisor as S
        self.S = S
        self.now = 1_800_000_000.0

    def d(self, **kw):
        base = dict(now=self.now, deep_mtime=self.now - 3600, google_live=5,
                    last_rescan=0, running=False, requested=False)
        base.update(kw)
        return self.S.decide_rescan(**base)

    def test_healthy_pool_no_rescan(self):
        self.assertIsNone(self.d())

    def test_few_google_exits_triggers(self):
        self.assertIn("2", self.d(google_live=2))

    def test_stale_pool_triggers(self):
        self.assertIsNotNone(self.d(deep_mtime=self.now - 25 * 3600))

    def test_critical_pool_retries_on_short_gap(self):
        # 只剩 0/1 个出口时，20 分钟就能再试一次；否则用户会在最后那颗半死节点上
        # 干等 3 小时（2026-12-03 实测 41 KB/s）。
        self.assertIsNotNone(self.d(google_live=1, last_rescan=self.now - 1500))
        self.assertIsNone(self.d(google_live=1, last_rescan=self.now - 600))
        # 池子还健康时别打扰：仍然按 3 小时走
        self.assertIsNone(self.d(google_live=5, last_rescan=self.now - 1500))

    def test_gap_and_running_block(self):
        self.assertIsNone(self.d(google_live=0, last_rescan=self.now - 600))
        self.assertIsNone(self.d(google_live=0, running=True))
        self.assertIsNone(self.d(requested=True, running=True))

    def test_request_bypasses_gap(self):
        self.assertIsNotNone(self.d(requested=True, last_rescan=self.now - 60))

    def test_unknown_health_not_trigger(self):
        self.assertIsNone(self.d(google_live=None))


class DirectSocksPrefilter(unittest.TestCase):
    """TUN 下 TCP 预筛走「只有 direct 出站的 sing-box SOCKS」：必须分得清开着/关着的端口。"""

    def test_open_vs_closed(self):
        need_singbox(self)
        import socket
        import threading
        srv = socket.socket()
        srv.bind(("127.0.0.1", 0))
        srv.listen(8)
        open_port = srv.getsockname()[1]
        closed = socket.socket()
        closed.bind(("127.0.0.1", 0))
        closed_port = closed.getsockname()[1]
        closed.close()

        def accept_loop():
            for _ in range(4):
                try:
                    c, _ = srv.accept()
                    c.close()
                except OSError:
                    return
        threading.Thread(target=accept_loop, daemon=True).start()
        old_bin = N.BIN
        N.BIN = SB
        p = None
        try:
            p = N._start_direct_socks(port=29199)
            self.assertIsNotNone(p, "direct socks sing-box did not start")
            ok_open = asyncio.run(N.socks_connect("127.0.0.1", open_port, 3.0, sport=29199))
            ok_closed = asyncio.run(N.socks_connect("127.0.0.1", closed_port, 3.0, sport=29199))
        finally:
            N.BIN = old_bin
            if p:
                p.kill()
                p.wait(timeout=6)
            srv.close()
        self.assertTrue(ok_open)
        self.assertFalse(ok_closed)


if __name__ == "__main__":
    unittest.main()
