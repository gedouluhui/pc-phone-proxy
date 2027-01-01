"""Regression tests for AI region rules, probe inbound, site pin guard and pool scheduling."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

import ai_exit_guard
import maintenance as M
import probe_inbound
import region_rules
import site_guard
from pool_manager import PoolManager


class RegionRulesTests(unittest.TestCase):
    def test_chinese_region_block_is_bad_even_with_200_and_gemini_marker(self):
        body = ("<html>Gemini — 目前不支持你所在的国家/地区，请查看帮助</html>").encode("utf-8")
        self.assertEqual(
            region_rules.classify_site_page("google_gemini", 200, "https://gemini.google.com/app", body),
            "bad")
        self.assertEqual(
            ai_exit_guard.classify_surface(200, "https://gemini.google.com/app", body), "bad")

    def test_region_redirect_url_is_bad(self):
        self.assertTrue(region_rules.looks_region_url(
            "https://gemini.google.com/available-regions?hl=en"))
        self.assertEqual(
            region_rules.classify_site_page("google_gemini", 200, "https://gemini.google.com/available-regions", b"gemini"),
            "bad")

    def test_help_link_mentioning_available_regions_is_not_false_positive(self):
        body = b'<html>Gemini app <a href="/help/available-regions">available regions</a></html>'
        self.assertFalse(region_rules.looks_region_blocked(body))
        self.assertFalse(region_rules.looks_region_url("https://gemini.google.com/app"))

    def test_429_is_never_ok(self):
        self.assertEqual(
            region_rules.classify_site_page("chatgpt", 429, "https://chatgpt.com/", b"rate limited"),
            "err")
        self.assertEqual(
            ai_exit_guard.classify_surface(429, "https://gemini.google.com/app", b"gemini 429"),
            "err")

    def test_gl_country_filter_excludes_unsupported(self):
        self.assertFalse(region_rules.country_ok("HK"))
        self.assertFalse(region_rules.country_ok("CN"))
        self.assertTrue(region_rules.country_ok("US"))
        self.assertTrue(region_rules.country_ok("jp"))
        self.assertIsNone(region_rules.country_ok(""))


class ProbeInboundTests(unittest.TestCase):
    def sample_cfg(self):
        return {
            "inbounds": [{"type": "tun", "tag": "tun-in"}],
            "outbounds": [
                {"type": "direct", "tag": "direct"},
                {"type": "urltest", "tag": "grp-any", "outbounds": ["n1"]},
                {"type": "vless", "tag": "n1", "server": "1.2.3.4", "server_port": 443},
                {"type": "trojan", "tag": "n2", "server": "5.6.7.8", "server_port": 443},
            ],
            "route": {"rules": [
                {"action": "sniff"},
                {"port": 80, "outbound": "direct"},
            ]},
        }

    def test_attach_adds_isolated_probe_channel_before_other_rules(self):
        cfg = probe_inbound.attach(self.sample_cfg())
        inbounds = [i["tag"] for i in cfg["inbounds"]]
        self.assertIn(probe_inbound.PROBE_INBOUND, inbounds)
        self.assertEqual(cfg["inbounds"][-1]["listen"], "127.0.0.1")
        self.assertEqual(cfg["inbounds"][-1]["listen_port"], probe_inbound.PROBE_PORT)
        self.assertEqual(cfg["route"]["rules"][0],
                         {"inbound": [probe_inbound.PROBE_INBOUND], "outbound": probe_inbound.PROBE_GROUP})
        grp = next(o for o in cfg["outbounds"] if o.get("tag") == probe_inbound.PROBE_GROUP)
        self.assertEqual(grp["outbounds"], ["n1", "n2"])
        self.assertNotIn("direct", grp["outbounds"])
        self.assertNotIn("grp-any", grp["outbounds"])
        # user rules untouched apart from probe rule first
        self.assertIn({"port": 80, "outbound": "direct"}, cfg["route"]["rules"])

    def test_attach_is_idempotent_and_passes_singbox_check(self):
        cfg = probe_inbound.attach(probe_inbound.attach(self.sample_cfg()))
        tags = [o["tag"] for o in cfg["outbounds"]]
        self.assertEqual(len(tags), len(set(tags)))
        sb = os.environ.get("SINGBOX_BIN") or str(
            ROOT / "pc" / "_proxy" / "bin" / "sing-box.exe")
        if not Path(sb).is_file():
            portable = Path(r"C:/Users/lyj20/Desktop/代理便携版-v4/_proxy/bin/sing-box.exe")
            sb = str(portable) if portable.is_file() else ""
        if sb:
            with tempfile.TemporaryDirectory() as d:
                p = Path(d) / "probe.json"
                p.write_text(json.dumps(cfg), encoding="utf-8")
                r = subprocess.run([sb, "check", "-c", str(p)], capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr or r.stdout)


class SitePinGuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.outbounds = {
            "g0": {"tag": "g0", "type": "vless", "server": "10.0.0.1", "server_port": 443},
            "g1": {"tag": "g1", "type": "vless", "server": "10.0.0.2", "server_port": 443},
            "g2": {"tag": "g2", "type": "vless", "server": "10.0.0.3", "server_port": 443},
        }
        self.current = {"tag": "grp-chatgpt-auto"}
        self.now = [10000.0]
        self.verdicts = {}

    def tearDown(self):
        self.tmp.cleanup()

    def make_guard(self, verify_fn=None):
        def verify(tag, ob):
            v = self.verdicts.get(tag, "ok")
            return {"verdict": v, "surfaces": {"chatgpt": v}}

        return site_guard.SitePinGuard(
            site_key="chatgpt", selector_tag="site-chatgpt-codex",
            members_fn=lambda: ["g0", "g1", "g2"],
            outbound_fn=lambda t: self.outbounds.get(t) or {},
            switch_fn=self._switch,
            current_fn=lambda: self.current["tag"],
            state_path=str(self.root / "site_pin_chatgpt.json"),
            verify_fn=verify_fn or verify,
            now=lambda: self.now[0],
            cooldown=600, min_interval=60)

    def _switch(self, tag):
        if tag in self.outbounds:
            self.current["tag"] = tag
            return True
        return False

    def test_pins_first_verified_ok_candidate_from_group(self):
        guard = self.make_guard()
        self.verdicts.update(g0="bad", g1="err", g2="ok")
        res = guard.run_once()
        self.assertEqual(res["action"], "switch")
        self.assertEqual(self.current["tag"], "g2")
        state = json.loads((self.root / "site_pin_chatgpt.json").read_text(encoding="utf-8"))
        self.assertEqual(state["key"], "10.0.0.3:443")
        self.assertEqual(state["surfaces"]["chatgpt"], "ok")

    def test_never_pins_unverified_when_all_err(self):
        guard = self.make_guard()
        self.verdicts.update(g0="err", g1="err", g2="err")
        res = guard.run_once()
        self.assertEqual(res["action"], "no-pin")
        self.assertEqual(self.current["tag"], "grp-chatgpt-auto")

    def test_persistent_failures_required_before_switching_pinned_node(self):
        guard = self.make_guard()
        self.verdicts.update(g0="ok", g1="ok", g2="ok")
        guard.run_once()  # pins g0
        self.assertEqual(self.current["tag"], "g0")

        # err（超时/挑战抖动）前两次都保持不动，第三次才换
        self.verdicts["g0"] = "err"
        self.now[0] += 120
        res1 = guard.run_once()
        self.assertEqual(res1["action"], "keep")
        self.assertEqual(self.current["tag"], "g0")

        self.now[0] += 120
        res2 = guard.run_once()
        self.assertEqual(res2["action"], "keep")
        self.assertEqual(self.current["tag"], "g0")

        self.now[0] += 120
        res3 = guard.run_once()
        self.assertEqual(res3["action"], "switch")
        self.assertEqual(self.current["tag"], "g1")

    def test_two_explicit_bad_strikes_switch_on_second(self):
        guard = self.make_guard()
        self.verdicts.update(g0="ok", g1="ok")
        guard.run_once()
        self.assertEqual(self.current["tag"], "g0")
        self.verdicts["g0"] = "bad"
        self.now[0] += 120
        self.assertEqual(guard.run_once()["action"], "keep")
        self.now[0] += 120
        self.assertEqual(guard.run_once()["action"], "switch")
        self.assertEqual(self.current["tag"], "g1")

    def test_lock_file_prevents_auto_switch(self):
        guard = self.make_guard()
        self.verdicts.update(g0="ok", g1="ok")
        guard.run_once()
        (self.root / "CHATGPT_PIN_LOCK").write_text("lock", encoding="utf-8")
        self.verdicts["g0"] = "bad"
        self.now[0] += 120
        guard.now = lambda: self.now[0]
        # fresh instance so min_interval window passes cleanly
        guard2 = self.make_guard()
        res = guard2.run_once()
        self.assertEqual(res["action"], "keep")
        self.assertEqual(self.current["tag"], "g0")


class PoolSchedulingTests(unittest.TestCase):
    def test_harvest_due_not_postponed_by_candidate_probe(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pool-candidate.json").write_text('{"schema":1,"candidates":[]}', encoding="utf-8")
            cfg = {"intervals_seconds": {"harvest": 3600, "deep_test": 3600, "candidate_probe": 900},
                   "backoff_seconds": [10, 30]}
            mgr = PoolManager(root, cfg)
            # 10 minutes ago a full refresh succeeded; 1 minute ago candidate_probe ran
            state = {"schema": 1, "last_success_at": 10000.0 - 600,
                     "last_success_by_reason": {"harvest": 10000.0 - 600},
                     "last_candidate_probe_at": 10000.0 - 60}
            (root / "pool-state.json").write_text(json.dumps(state), encoding="utf-8")
            self.assertIsNone(mgr.due(10000.0))
            # 61 minutes after the last harvest it must be due, despite recent candidate probes
            state["last_success_at"] = 10000.0 + 3660 - 600
            (root / "pool-state.json").write_text(json.dumps(state), encoding="utf-8")
            self.assertEqual(mgr.due(10000.0 + 3660), "harvest")

    def test_backoff_uses_failure_finish_time(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "pool-candidate.json").write_text('{"schema":1,"candidates":[]}', encoding="utf-8")
            cfg = {"intervals_seconds": {"harvest": 1}, "backoff_seconds": [10, 30, 60]}
            mgr = PoolManager(root, cfg)
            clock = [1000.0]

            def boom(_reason):
                clock[0] = 1300.0
                raise RuntimeError("boom")

            with mock.patch.object(mgr, "_run_probe_pipeline", side_effect=boom):
                with mock.patch("pool_manager.time.time", side_effect=lambda: clock[0]):
                    with self.assertRaises(RuntimeError):
                        mgr.refresh("harvest")
            # finished failing at t=1300, backoff index 1 -> delay 30s -> still cooling at 1315
            self.assertIsNone(mgr.due(1315.0))
            self.assertIsNotNone(mgr.due(1335.0))


class MaintenanceSchedulingTests(unittest.TestCase):
    def test_auto_spawns_pool_refresh_instead_of_running_inline(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            runner = M.MaintenanceRunner.__new__(M.MaintenanceRunner)
            runner.root = root
            runner.config = {"intervals_seconds": {
                "live_probe": 3600, "candidate_probe": 900,
                "browser_canary": 21600, "harvest": 3600}}
            runner._site_health = lambda: {"checked_at": 1e12}
            runner._route_state = lambda: {}
            runner.pool = mock.Mock()
            runner.pool.candidate_path.is_file.return_value = False
            runner.pool.due.return_value = "harvest"
            runner.guard_ai_exit = mock.Mock(return_value={"action": "keep"})
            runner.guard_site_exit = mock.Mock(return_value={"action": "keep"})
            runner.SITE_GUARD_KINDS = {}
            spawned = []
            runner.spawn_pool_refresh = lambda reason: spawned.append(reason) or True
            runner.pool_refresh = mock.Mock(side_effect=AssertionError("must not run inline"))
            (root / "TUN_ACTIVE").write_text("1", encoding="utf-8")
            with mock.patch("tun_supervisor.maintain", create=True):
                res = runner.run_once("auto")
            self.assertEqual(spawned, ["harvest"])
            runner.pool_refresh.assert_not_called()
            self.assertEqual(res.details.get("pool_spawn"), {"reason": "harvest", "spawned": True})

    def test_site_guard_no_probe_returns_cleanly(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            runner = M.MaintenanceRunner.__new__(M.MaintenanceRunner)
            runner.root = root
            runner.config = {"limits": {"ai_guard_interval": 45}}
            runner._tun_config = lambda: {"outbounds": []}
            runner._tun_outbounds_by_tag = lambda: {}
            runner._guard_log = lambda *_a: None
            res = runner.guard_site_exit("chatgpt")
            self.assertEqual(res["action"], "no-probe")


if __name__ == "__main__":
    unittest.main()
