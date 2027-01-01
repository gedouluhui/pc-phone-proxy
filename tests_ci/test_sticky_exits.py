"""Regression tests for sticky, verified AI exits (no random mid-use switching)."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

import bestroute
import google_gate
from maintenance import MaintenanceRunner


def _row(port, proto="trojan"):
    uri = "%s://synthetic@example%s.invalid:%d?security=tls#fixture" % (
        proto, port, port)
    return {"uri": uri, "dl_kbps": 500, "ul_kbps": 100,
            "github_ok": True, "chatgpt_ok": True}


class SplitModePinTests(unittest.TestCase):
    def test_split_build_restores_each_sites_own_pin_and_probe(self):
        rows = [_row(8441), _row(8442), _row(8443)]
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            # server:port keys differ by port because example<port>.invalid hostnames differ too
            pins = {
                "google_pin.json": {"key": "example8442.invalid:8442", "tag": "stale-tag"},
                "site_pin_chatgpt.json": {"key": "example8441.invalid:8441"},
                "site_pin_claude.json": {"key": "example8443.invalid:8443"},
            }
            for name, payload in pins.items():
                (root / name).write_text(json.dumps(payload), encoding="utf-8")

            def data(*parts):
                return str(root.joinpath(*parts))

            with mock.patch.object(bestroute, "lok", return_value=False), \
                    mock.patch.object(bestroute.control_secret, "get_or_create", return_value="s"), \
                    mock.patch.object(bestroute.A, "data", side_effect=data), \
                    mock.patch.object(google_gate, "load", return_value={}):
                cfg, _, _, _ = bestroute.build_config(rows, rows)

            sels = {o["tag"]: o for o in cfg["outbounds"]
                    if o.get("type") == "selector"}
            gsel = sels["site-gemini-aistudio"]
            cg = sels["site-chatgpt-codex"]
            cc = sels["site-claude"]
            by_tag = {o["tag"]: o for o in cfg["outbounds"]}
            self.assertEqual(by_tag[gsel["default"]]["server"], "example8442.invalid")
            self.assertEqual(by_tag[cg["default"]]["server"], "example8441.invalid")
            self.assertEqual(by_tag[cc["default"]]["server"], "example8443.invalid")
            # site-* selector 切换只断开本 selector 名下的旧连接（保证换节点立即生效），
            # 而探针组 grp-probe / 普通组 grp-any 绝不断连。
            for stag in ("site-gemini-aistudio", "site-chatgpt-codex", "site-claude"):
                self.assertTrue(by_tag[stag].get("interrupt_exist_connections"), stag)
            self.assertFalse(by_tag["grp-probe"].get("interrupt_exist_connections"))
            # 探针入站已挂好，第一条规则强制走 grp-probe，不影响用户流量
            self.assertIn("in-probe", {i["tag"] for i in cfg["inbounds"]})
            self.assertEqual(cfg["route"]["rules"][0].get("inbound"), ["in-probe"])
            self.assertEqual(cfg["route"]["rules"][0].get("outbound"), "grp-probe")
            # Google AI 域全部指向同一个 selector，不走 grp-google / grp-any 分裂路由
            google_rules = [r for r in cfg["route"]["rules"]
                            if "gemini.google.com" in (r.get("domain_suffix") or [])]
            self.assertEqual(len(google_rules), 1)
            self.assertEqual(google_rules[0]["outbound"], "site-gemini-aistudio")

            sb = os.environ.get("SINGBOX_BIN", "").strip()
            if sb and os.path.isfile(sb):
                p = root / "split_check.json"
                p.write_text(json.dumps(cfg), encoding="utf-8")
                r = subprocess.run([sb, "check", "-c", str(p)],
                                   capture_output=True, text=True, timeout=60)
                self.assertEqual(r.returncode, 0, r.stderr + r.stdout)

    def test_split_maintenance_auto_runs_all_pin_guards(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "singbox_pinned.json").write_text(json.dumps({
                "inbounds": [{"type": "mixed", "tag": "in-probe",
                              "listen": "127.0.0.1", "listen_port": 19094}],
                "outbounds": [
                    {"type": "selector", "tag": "grp-probe", "outbounds": ["g0"]},
                    {"type": "vless", "tag": "g0", "server": "1.2.3.4", "server_port": 443},
                ]}), encoding="utf-8")
            from site_health import load_config
            cfg = load_config(ROOT / "pc" / "_proxy" / "maintenance.json")
            cfg["intervals_seconds"] = dict(cfg["intervals_seconds"], live_probe=99999,
                                            candidate_probe=99999, browser_canary=99999)
            runner = MaintenanceRunner(root, cfg)
            with mock.patch.object(runner, "guard_ai_exit",
                                   return_value={"action": "keep"}) as ga, \
                    mock.patch.object(runner, "guard_site_exit",
                                      return_value={"action": "keep"}) as gs, \
                    mock.patch.object(runner, "guard_google_gate_refresh",
                                      return_value={"action": "throttled"}) as gf, \
                    mock.patch.object(runner.pool, "due", return_value=None):
                runner.run_once("auto")
            ga.assert_called_once()
            self.assertEqual(gs.call_count, 2)
            gf.assert_called_once()


if __name__ == "__main__":
    unittest.main()


class ProbeSwitchAndPacRound2Tests(unittest.TestCase):
    def test_probe_switch_failure_never_fetches_stale_probe_node(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cfg = json.loads((Path(__file__).resolve().parent.parent /
                              "pc" / "_proxy" / "maintenance.json").read_text(encoding="utf-8"))
            cfg["limits"]["ai_guard_interval"] = 120
            runner = MaintenanceRunner(root, cfg)
            fake_cfg = {
                "inbounds": [{"tag": "in-probe", "listen": "127.0.0.1"}],
                "outbounds": [
                    {"tag": "grp-probe", "type": "selector", "outbounds": ["g1", "g2"]},
                    {"tag": "g1", "type": "vless", "server": "1.1.1.1", "server_port": 443},
                    {"tag": "g2", "type": "vless", "server": "2.2.2.2", "server_port": 443},
                ],
            }
            with mock.patch.object(runner, "_tun_config", return_value=fake_cfg), \
                    mock.patch.object(runner, "_has_probe_inbound", return_value=True), \
                    mock.patch("maintenance.control_api.json_request") as req, \
                    mock.patch("maintenance.ai_exit_guard._fetch") as fetch:
                def fake_req(method, url, **kw):
                    if method == "PUT":
                        return {}
                    # Simulate selector stuck on old node g2 while we asked for g1
                    return {"now": "g2"}
                req.side_effect = fake_req
                res = runner._verify_via_probe("g1", "google")
            self.assertEqual(res["verdict"], "err")
            self.assertEqual(res["detail"].get("reason"), "probe_switch_failed")
            fetch.assert_not_called()

    def test_pac_chatgpt_and_gemini_both_land_on_guarded_main_instance(self):
        import pacroute
        pac = pacroute.render_pac("127.0.0.1:2101", "127.0.0.1:2103",
                                  steam="127.0.0.1:2096", gai="127.0.0.1:2098")
        self.assertNotIn("chatgpt.com", pacroute.STEAM)
        self.assertIn('"chatgpt.com"', pac)
        self.assertIn('"gemini.google.com"', pac)

    def test_google_apis_and_auth_share_gemini_selector_domain_rule(self):
        import site_routing
        rules = site_routing.domain_rules()
        hit = [r for r in rules
               if any(d in r.get("domain_suffix", [])
                      for d in ("googleapis.com", "google.com", "gemini.google.com"))]
        self.assertTrue(hit)
        outs = {r["outbound"] for r in hit}
        self.assertEqual(outs, {"site-gemini-aistudio"})
