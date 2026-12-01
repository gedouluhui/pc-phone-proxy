# -*- coding: utf-8 -*-
"""sing-box 兼容层：一条坏节点不许让整份配置起不来。

事故背景：109 条出站里 2 条带 Xray 专有的 flow=xtls-rprx-vision-udp443，sing-box
1.14 以整份配置为单位报 `unsupported flow`，TUN 全局模式直接起不来、用户断网。
所以这里的每一条规则都是「要么修好、要么只丢这一条」。
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROXY = ROOT / "pc" / "_proxy"
sys.path.insert(0, str(PROXY))

import singbox_compat  # noqa: E402
from singbox_compat import (normalize_config, normalize_outbound,  # noqa: E402
                            normalize_outbounds, supported_outbound_type)

UUID = "11111111-1111-1111-1111-111111111111"
BIN = PROXY / "bin" / "sing-box.exe"


def vless(**extra):
    ob = {"type": "vless", "tag": "n1", "server": "1.2.3.4", "server_port": 443,
          "uuid": UUID, "tls": {"enabled": True, "server_name": "a.example.com"}}
    ob.update(extra)
    return ob


class FlowTests(unittest.TestCase):
    def test_udp443_flow_is_downgraded_to_vision(self):
        ob, notes = normalize_outbound(vless(flow="xtls-rprx-vision-udp443"))
        self.assertIsNotNone(ob)
        self.assertEqual(ob["flow"], "xtls-rprx-vision")
        self.assertTrue(any(n.startswith("flow:") for n in notes), notes)

    def test_unknown_flow_is_dropped_but_node_survives(self):
        ob, notes = normalize_outbound(vless(flow="xtls-rprx-direct"))
        self.assertIsNotNone(ob)
        self.assertNotIn("flow", ob)
        self.assertIn("flow:xtls-rprx-direct->dropped", notes)

    def test_flow_without_tls_is_dropped(self):
        raw = vless(flow="xtls-rprx-vision")
        raw.pop("tls")
        ob, notes = normalize_outbound(raw)
        self.assertIsNotNone(ob)
        self.assertNotIn("flow", ob)
        self.assertTrue(any("dropped-no-tls" in n for n in notes), notes)

    def test_flow_with_ws_transport_is_dropped(self):
        ob, notes = normalize_outbound(vless(flow="xtls-rprx-vision",
                                             transport={"type": "ws", "path": "/x"}))
        self.assertNotIn("flow", ob)
        self.assertTrue(any("dropped-transport" in n for n in notes), notes)
        self.assertEqual(ob["transport"]["type"], "ws")

    def test_vision_flow_on_plain_tcp_is_kept(self):
        ob, notes = normalize_outbound(vless(flow="xtls-rprx-vision"))
        self.assertEqual(ob["flow"], "xtls-rprx-vision")
        self.assertEqual(notes, [])


class RealityTests(unittest.TestCase):
    def test_reality_without_public_key_loses_tls(self):
        ob, notes = normalize_outbound(vless(
            flow="xtls-rprx-vision",
            tls={"enabled": True, "server_name": "a.example.com",
                 "reality": {"enabled": True, "public_key": "", "short_id": "ab"},
                 "utls": {"enabled": True, "fingerprint": "chrome"}}))
        self.assertIsNotNone(ob)
        self.assertNotIn("tls", ob)
        self.assertNotIn("flow", ob)          # 没有 TLS 的 vision 也必须一起删
        self.assertEqual(notes[0], "tls:reality-no-public-key->dropped")

    def test_short_id_is_coerced_to_string(self):
        ob, notes = normalize_outbound(vless(tls={
            "enabled": True, "server_name": "a.example.com",
            "reality": {"enabled": True, "public_key": "P" * 43, "short_id": 1234}}))
        self.assertEqual(ob["tls"]["reality"]["short_id"], "1234")
        self.assertIn("tls.reality.short_id:1234->1234", notes)

    def test_utls_without_fingerprint_gets_chrome(self):
        ob, _ = normalize_outbound(vless(tls={
            "enabled": True, "server_name": "a.example.com",
            "utls": {"enabled": True}}))
        self.assertEqual(ob["tls"]["utls"]["fingerprint"], "chrome")

    def test_insecure_flags_are_removed(self):
        ob, notes = normalize_outbound(vless(tls={"enabled": True, "insecure": True,
                                                  "allow_insecure": True}))
        self.assertEqual(ob["tls"], {"enabled": True})
        self.assertEqual(len(notes), 2)


class RejectTests(unittest.TestCase):
    def test_ssr_type_is_rejected(self):
        self.assertFalse(supported_outbound_type("ssr"))
        ob, notes = normalize_outbound({"type": "ssr", "server": "1.2.3.4", "server_port": 1})
        self.assertIsNone(ob)
        self.assertEqual(notes, ["unsupported-type:ssr"])

    def test_port_zero_is_rejected(self):
        raw = vless()
        raw["server_port"] = 0
        ob, notes = normalize_outbound(raw)
        self.assertIsNone(ob)
        self.assertTrue(notes[0].startswith("bad-port:"), notes)

    def test_missing_type_server_uuid_and_password(self):
        self.assertIsNone(normalize_outbound({"server": "1.2.3.4", "server_port": 443})[0])
        self.assertIsNone(normalize_outbound(vless(server=""))[0])
        self.assertIsNone(normalize_outbound(vless(uuid=""))[0])
        self.assertIsNone(normalize_outbound({"type": "trojan", "server": "1.2.3.4",
                                              "server_port": 443, "password": ""})[0])

    def test_known_types_stay_supported(self):
        for kind in ("direct", "vless", "vmess", "trojan", "shadowsocks", "hysteria2",
                     "anytls", "naive", "tuic", "wireguard", "selector", "urltest"):
            self.assertTrue(supported_outbound_type(kind), kind)


class TransportTests(unittest.TestCase):
    def test_h2_transport_is_removed(self):
        ob, notes = normalize_outbound(vless(transport={"type": "h2", "path": "/"}))
        self.assertNotIn("transport", ob)
        self.assertIn("transport:h2->dropped", notes)

    def test_kcp_and_unknown_transports_are_removed(self):
        for kind in ("kcp", "xhttp"):
            ob, _ = normalize_outbound(vless(transport={"type": kind}))
            self.assertNotIn("transport", ob, kind)

    def test_ws_and_grpc_get_defaults(self):
        ob, _ = normalize_outbound(vless(transport={"type": "ws"}))
        self.assertEqual(ob["transport"]["path"], "/")
        ob, _ = normalize_outbound(vless(transport={"type": "grpc"}))
        self.assertEqual(ob["transport"]["service_name"], "")
        ob, _ = normalize_outbound(vless(transport={"type": "httpupgrade"}))
        self.assertEqual(ob["transport"], {"type": "httpupgrade"})

    def test_legacy_fields_are_stripped(self):
        ob, notes = normalize_outbound(vless(
            mux={"enabled": True}, multiplex={"enabled": True},
            packet_encoding="xudp", encryption="none"))
        self.assertNotIn("mux", ob)
        self.assertNotIn("multiplex", ob)
        self.assertNotIn("packet_encoding", ob)
        self.assertNotIn("encryption", ob)
        self.assertEqual(sorted(notes), ["encryption:dropped", "multiplex:dropped",
                                         "mux:dropped", "packet_encoding:dropped"])

    def test_flow_is_stripped_from_non_vless(self):
        ob, notes = normalize_outbound({"type": "trojan", "tag": "t", "server": "1.2.3.4",
                                        "server_port": 443, "password": "x",
                                        "flow": "xtls-rprx-vision"})
        self.assertNotIn("flow", ob)
        self.assertEqual(notes, ["flow:xtls-rprx-vision->dropped"])


class IdempotencyTests(unittest.TestCase):
    def test_second_pass_is_silent(self):
        cases = [
            vless(flow="xtls-rprx-vision-udp443", mux={"enabled": True},
                  transport={"type": "h2"}),
            vless(flow="xtls-rprx-direct",
                  tls={"enabled": True, "insecure": True,
                       "utls": {"enabled": True}}),
            {"type": "trojan", "server": "1.2.3.4", "server_port": 443,
             "password": "p", "transport": {"type": "ws"}},
            vless(transport={"type": "grpc"}),
        ]
        for raw in cases:
            with self.subTest(raw=raw.get("type")):
                first, _ = normalize_outbound(raw)
                second, notes = normalize_outbound(first)
                self.assertEqual(second, first)
                self.assertEqual(notes, [])

    def test_input_is_not_mutated(self):
        raw = vless(flow="xtls-rprx-vision-udp443")
        snapshot = copy.deepcopy(raw)
        normalize_outbound(raw)
        self.assertEqual(raw, snapshot)


class BatchTests(unittest.TestCase):
    def test_normalize_outbounds_keeps_order_and_drops_invalid(self):
        items = [vless(tag="a", flow="xtls-rprx-vision-udp443"),
                 {"type": "ssr", "tag": "bad", "server": "1.2.3.4", "server_port": 1},
                 vless(tag="c")]
        out, notes = normalize_outbounds(items)
        self.assertEqual([ob["tag"] for ob in out], ["a", "c"])
        self.assertIn("a:flow:xtls-rprx-vision-udp443->xtls-rprx-vision", notes)
        self.assertIn("bad:unsupported-type:ssr", notes)


class ConfigTests(unittest.TestCase):
    def _cfg(self):
        return {
            "log": {"level": "error"},
            "dns": {"servers": [{"type": "local", "tag": "local"},
                                {"type": "https", "server": "1.1.1.1", "tag": "doh",
                                 "detour": "g0"}],
                    "final": "local"},
            "outbounds": [
                {"type": "selector", "tag": "auto", "outbounds": ["g0", "g1"],
                 "default": "g0"},
                {"type": "urltest", "tag": "grp-any", "outbounds": ["g0"]},
                vless(tag="g0", flow="xtls-rprx-vision-udp443"),
                {"type": "ssr", "tag": "g1", "server": "1.2.3.4", "server_port": 1},
                {"type": "direct", "tag": "direct"},
            ],
            "route": {"final": "grp-any",
                      "rules": [{"domain_suffix": ["grok.com"], "outbound": "auto"}]},
        }

    def test_duplicate_tag_is_dropped(self):
        """重复 tag 是 decode 阶段硬错误，必须在这里挡住。

        2026-12-02 实测：`singbox_pinned.json`（bestroute --apply 的产物）里已经有
        5 个 site-* selector，`tun_mode` 又追加了一遍 → TUN 报
        `duplicate outbound/endpoint tag: site-chatgpt-codex` 直接起不来。
        """
        cfg = self._cfg()
        cfg["outbounds"].append(
            {"type": "selector", "tag": "auto", "outbounds": ["g0"], "default": "g0"})
        cfg["outbounds"].append(dict(vless(tag="g0")))
        fixed, notes = normalize_config(cfg)
        tags = [ob.get("tag") for ob in fixed["outbounds"]]
        self.assertEqual(tags.count("auto"), 1)
        self.assertEqual(tags.count("g0"), 1)
        self.assertTrue(any("duplicate-tag-dropped" in n for n in notes), notes)

    def test_broken_member_is_dropped_from_groups(self):
        cfg, notes = normalize_config(self._cfg())
        tags = [ob["tag"] for ob in cfg["outbounds"]]
        self.assertNotIn("g1", tags)
        selector = next(ob for ob in cfg["outbounds"] if ob.get("tag") == "auto")
        self.assertEqual(selector["outbounds"], ["g0"])
        self.assertEqual(selector["default"], "g0")
        self.assertTrue(any("members-2->1" in n for n in notes), notes)
        self.assertEqual(cfg["outbounds"][2]["flow"], "xtls-rprx-vision")

    def test_emptied_group_is_removed_and_references_go_to_direct(self):
        cfg = self._cfg()
        cfg["outbounds"] = [ob for ob in cfg["outbounds"] if ob.get("tag") != "g0"]
        cfg["outbounds"][2] = vless(tag="g0", server_port=0)      # 唯一成员也坏
        fixed, notes = normalize_config(cfg)
        tags = [ob.get("tag") for ob in fixed["outbounds"]]
        self.assertNotIn("grp-any", tags)
        self.assertNotIn("auto", tags)
        self.assertEqual(fixed["route"]["final"], "direct")
        self.assertEqual(fixed["dns"]["servers"][1]["detour"], "direct")
        self.assertTrue(any("group-dropped-empty" in n for n in notes), notes)

    def test_dangling_reference_without_direct_is_left_alone(self):
        cfg = {"outbounds": [{"type": "ssr", "tag": "g1", "server": "1.2.3.4",
                              "server_port": 1}],
               "route": {"final": "g1"}}
        fixed, _ = normalize_config(cfg)
        self.assertEqual(fixed["outbounds"], [])
        self.assertEqual(fixed["route"]["final"], "g1")   # 没有 direct 可指，跳过

    def test_config_normalization_is_idempotent(self):
        cfg, _ = normalize_config(self._cfg())
        again, notes = normalize_config(cfg)
        self.assertEqual(again, cfg)
        self.assertEqual(notes, [])

    def test_direct_and_block_survive(self):
        """direct 没有 server，按出站规则校验会被误删 —— 兜底引用就全断了。"""
        for kind in ("direct", "block"):
            ob, notes = normalize_outbound({"type": kind, "tag": "x"})
            self.assertEqual((ob, notes), ({"type": kind, "tag": "x"}, []))
        cfg, notes = normalize_config({"outbounds": [
            {"type": "direct", "tag": "direct"},
            vless(tag="g0", server_port=0)], "route": {"final": "g0"}})
        self.assertEqual([ob["tag"] for ob in cfg["outbounds"]], ["direct"])
        self.assertEqual(cfg["route"]["final"], "direct")
        self.assertIn("route.final:g0->direct", notes)

    def test_endpoints_are_kept_and_bad_ones_dropped(self):
        cfg = {"outbounds": [{"type": "direct", "tag": "direct"}],
               "endpoints": [{"type": "wireguard", "tag": "wg", "address": ["10.0.0.2/32"]},
                             {"type": "kcp", "tag": "junk"}]}
        fixed, notes = normalize_config(cfg)
        self.assertEqual([ep["tag"] for ep in fixed["endpoints"]], ["wg"])
        self.assertIn("junk:unsupported-endpoint-type:kcp", notes)


@unittest.skipUnless(BIN.is_file(), "no sing-box binary")
class RealSingBoxCheck(unittest.TestCase):
    """把「线上那种 udp443 节点」真的丢给 sing-box check 跑一遍。"""

    def test_udp443_nodes_pass_check(self):
        # 与线上 pool-candidate.json 的两条坏节点同形（vless + reality + udp443）
        raw = [
            {"type": "vless", "tag": "maint-000001", "server": "1.2.3.4", "server_port": 443,
             "uuid": UUID, "flow": "xtls-rprx-vision-udp443",
             "tls": {"enabled": True, "server_name": "a.example.com",
                     "reality": {"enabled": True, "public_key": "P" * 43, "short_id": "ab"},
                     "utls": {"enabled": True, "fingerprint": "chrome"}}},
            {"type": "vless", "tag": "maint-000002", "server": "5.6.7.8", "server_port": 8443,
             "uuid": UUID, "flow": "xtls-rprx-vision-udp443",
             "tls": {"enabled": True, "server_name": "b.example.com"},
             "transport": {"type": "ws", "path": "/ws"}},
        ]
        outbounds, _ = normalize_outbounds(raw)
        self.assertEqual(len(outbounds), 2)
        cfg = {"log": {"level": "error"},
               "outbounds": outbounds + [{"type": "selector", "tag": "auto",
                                          "outbounds": [ob["tag"] for ob in outbounds]
                                          + ["direct"], "default": outbounds[0]["tag"]},
                                         {"type": "direct", "tag": "direct"}]}
        fd, path = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        try:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(cfg, f)
            r = subprocess.run([str(BIN), "check", "-c", path],
                               capture_output=True, text=True, errors="replace", timeout=120)
            self.assertEqual(r.returncode, 0,
                             ((r.stdout or "") + (r.stderr or "")).strip()[-800:])
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
