# -*- coding: utf-8 -*-
"""体检真实性回归：地区封锁识别、出口身份判据、failover 逃逸与 preferred 收紧。

2026-12-01 用户的两个实报症状（「体检全绿但 Gemini 说地区不支持」「Claude 桌面端
没网」）背后是四个互不报错的缺陷，这个文件把每一个都钉死：

  1. doctor 的出口身份在 TUN 模式下探 ipinfo.io，而它在 pacroute.DIRECT 里被强制
     直连 —— 测到的永远是本机 IP 却判 OK；
  2. doctor 的逐站实测只看状态码，Gemini 的「HTTP 200 + 地区不支持」被判 OK，
     而同一时刻 site-health.json 已经把 claude/grok 记成 failed；
  3. failover 在没有 eligible 候选时返回 None，调用方于是不做任何事，站点永久钉在
     坏节点上（failures 涨到 100/101）；
  4. live_probe 无条件把 failover 结果写进 preferred，等于把坏节点固化成以后
     每次重建配置的默认出口。

全部用打桩，不联网、不起进程。
"""
import contextlib
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

import doctor
import pacroute
import site_health
from browser_canary import BrowserResult
from maintenance import MaintenanceRunner
from pool_manager import Candidate
from route_controller import ANY_GROUP, ESCAPE_TAG, RouteController
from site_health import ProbeResult, classify, looks_region_blocked, site_spec


def candidate(node, verdict="usable", download=100.0, site="grok", **kwargs):
    return Candidate(node, {"tag": node}, "example/24", {site: verdict},
                     download, 20.0, 0.0, latency_ms=100.0, **kwargs)


class RegionBlockedMarkerTests(unittest.TestCase):
    """地区封锁必须是「文本指纹」，因为封锁页就是 HTTP 200 + 正常 HTML。"""

    def test_google_region_page_is_detected(self):
        body = (b"<html><body><h1>Gemini</h1><p>Gemini isn't currently supported "
                b"in your country.</p></body></html>")
        self.assertTrue(looks_region_blocked(body))

    def test_anthropic_region_page_is_detected(self):
        body = b"<html>Claude is not currently supported in your country</html>"
        self.assertTrue(looks_region_blocked(body))

    def test_short_region_phrases_are_detected(self):
        for body in (b"Not available in your region",
                     b"service is not available in your region",
                     b"unavailable in your country",
                     b'{"error":"region_not_supported"}',
                     b"http://x/?not_available_in_your_country=1",
                     b"App unavailable in region | Claude by Anthropic"):
            with self.subTest(body=body):
                self.assertTrue(looks_region_blocked(body))

    def test_chinese_region_page_is_detected(self):
        for text in ("目前不支持你所在的国家/地区",
                     "目前不支持你所在的地区",
                     "无法在你所在的国家/地区使用"):
            with self.subTest(text=text):
                self.assertTrue(looks_region_blocked(text.encode("utf-8")))

    def test_normal_page_is_not_region_blocked(self):
        body = (b"<html><head><title>ChatGPT</title></head><body>"
                b"ChatGPT is currently supported in your country. Sign in"
                b"</body></html>")
        self.assertFalse(looks_region_blocked(body))
        self.assertFalse(looks_region_blocked(b""))
        self.assertFalse(looks_region_blocked(None))


class ExitProbeDomainTests(unittest.TestCase):
    """出口探测域名必须确定走代理，不能再命中强制直连名单。"""

    def _listed(self, host):
        pools = (pacroute.DIRECT, pacroute.DOMESTIC, pacroute.SENSITIVE,
                 pacroute.STEAM_DIRECT)
        return any(host == domain or host.endswith("." + domain)
                   for pool in pools for domain in pool)

    def test_exit_probes_are_never_force_directed(self):
        for url in doctor.EXIT_PROBES:
            host = url.split("//", 1)[1].split("/", 1)[0].lower()
            with self.subTest(url=url):
                self.assertFalse(self._listed(host),
                                 "%s 会命中强制直连名单，测到的不是代理出口" % host)

    def test_ipinfo_is_no_longer_used(self):
        # ipinfo.io 在 pacroute.DIRECT 里：TUN 模式下用它测出口等于测本机
        self.assertIn("ipinfo.io", pacroute.DIRECT)
        self.assertFalse(any("ipinfo.io" in url for url in doctor.EXIT_PROBES))


class ExitIdentityTests(unittest.TestCase):
    """出口身份：IP 必须真的换了，国家码不能在 AI 站点封禁地区。"""

    def check(self, tun, exit_row, direct_ip):
        with mock.patch.object(doctor, "tun_on", return_value=tun), \
                mock.patch.object(doctor, "probe_exit", return_value=exit_row), \
                mock.patch.object(doctor, "cn_ip", return_value=direct_ip):
            return doctor.check_exit_identity()

    def test_same_ip_as_direct_is_a_failure(self):
        state, detail = self.check(True, ("175.153.160.165", "CN"), "175.153.160.165")
        self.assertEqual(state, "FAIL")
        self.assertIn("代理没生效", detail)
        # 两个 IP 都要打印出来，否则用户无法判断是「没走代理」还是「走错了节点」
        self.assertIn("175.153.160.165", detail)

    def test_unsupported_exit_country_is_a_failure(self):
        state, detail = self.check(True, ("45.1.2.3", "CN"), "175.153.160.165")
        self.assertEqual(state, "FAIL")
        self.assertIn("地区不支持", detail)
        self.assertIn("45.1.2.3", detail)

    def test_hong_kong_exit_is_a_failure(self):
        state, _ = self.check(False, ("45.1.2.3", "HK"), "175.153.160.165")
        self.assertEqual(state, "FAIL")

    def test_overseas_exit_is_ok(self):
        state, detail = self.check(True, ("45.1.2.3", "US"), "175.153.160.165")
        self.assertEqual(state, "OK")
        self.assertIn("45.1.2.3", detail)
        self.assertIn("175.153.160.165", detail)

    def test_missing_exit_ip_is_a_failure(self):
        state, detail = self.check(True, ("", ""), "175.153.160.165")
        self.assertEqual(state, "FAIL")
        self.assertIn("拿不到出口 IP", detail)

    def test_unknown_direct_baseline_does_not_fake_a_pass(self):
        # 直连基线拿不到时只跳过 IP 对比，国家码照样要判
        state, _ = self.check(False, ("45.1.2.3", "CN"), "?")
        self.assertEqual(state, "FAIL")
        state, _ = self.check(False, ("45.1.2.3", "US"), "?")
        self.assertEqual(state, "OK")


class FailoverEscapeTests(unittest.TestCase):
    """failover 必须分级逃逸，永远不能返回 None 把站点钉死。"""

    def test_no_candidates_at_all_escapes(self):
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", []), ESCAPE_TAG)
            self.assertEqual(controller.last_failover_tier, "escape")
        self.assertFalse(any(call.args[0] == "PUT" for call in request.call_args_list))

    def test_only_the_failed_node_escapes(self):
        # 候选池里只有那颗已经坏掉的节点：不能「换到自己」
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", [candidate("g0")]),
                             ESCAPE_TAG)
        self.assertFalse(any(call.args[0] == "PUT" for call in request.call_args_list))

    def test_blocked_candidates_never_used_in_failover(self):
        # blocked（含地区封锁/被拒）候选绝不作为第二层降级目标切过去：宁可留在当前节点，
        # 由真页面守卫去验证新候选，也不能把会话丢到已知被拒的节点上。
        blocked = candidate("g1", verdict="blocked")
        with mock.patch("route_controller.json_request") as request:
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", [blocked]), ESCAPE_TAG)
            self.assertEqual(controller.last_failover_tier, "escape")
            self.assertFalse(any(call.args[0] == "PUT" for call in request.call_args_list))

    def test_avoid_prefers_a_node_other_sites_are_not_using(self):
        taken = candidate("g1", download=900.0)
        free = candidate("g2", download=100.0)
        with mock.patch("route_controller.json_request") as request:
            request.side_effect = [{}, {"name": "site-grok", "type": "Selector", "now": "g2"}]
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("grok", "g0", [taken, free],
                                                 avoid=("g1",)), "g2")

    def test_release_switches_to_the_shared_group(self):
        with mock.patch("route_controller.json_request") as request:
            request.side_effect = [{}, {"name": "site-claude", "type": "Selector",
                                        "now": ANY_GROUP}]
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertTrue(controller.release("claude"))
        put = [call for call in request.call_args_list if call.args[0] == "PUT"][0]
        self.assertEqual(put.kwargs["json_body"], {"name": ANY_GROUP})

    def test_release_reports_failure_when_selector_refuses(self):
        with mock.patch("route_controller.json_request") as request:
            request.side_effect = [{}, {"name": "site-claude", "type": "Selector",
                                        "now": "g0"}]
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertFalse(controller.release("claude"))


class LiveProbePreferredTests(unittest.TestCase):
    """live_probe 只能在「真的切换成功」时写 preferred。"""

    def config(self):
        return {
            "schema": 1,
            "intervals_seconds": {"live_probe": 60, "candidate_probe": 900,
                                  "harvest": 21600, "deep_test": 43200,
                                  "browser_canary": 21600},
            "limits": {"min_candidates_per_site": 2, "probe_workers": 4,
                       "site_timeout": 8, "deep_node_timeout": 65,
                       "failure_strikes": 2,
                       "browser_verified_failure_strikes": 5,
                       "browser_verified_ttl_seconds": 21600,
                       "lock_wait": 1,
                       "hot_switch_target": 2, "long_operation_notice": 15},
            "backoff_seconds": [1, 2, 3],
        }

    def failing_probe(self, spec):
        if spec.key == "claude":
            # 真的连不上（不是握手被 Cloudflare 掐断），这样才能验 failover 路径
            return ProbeResult("claude", "maint-000000", True, 0,
                               "https://claude.ai/", b"", 0.0,
                               error="curl: (7) Failed to connect to claude.ai port 443")
        return ProbeResult(spec.key, "maint-000000", True, 200, spec.probe_url,
                           b"site marker", 10.0)

    def test_guarded_ai_never_released_and_preferred_preserved(self):
        # claude 属于 pin 守卫独占管理的站点：即使 curl 连续失败、failover 返回 ESCAPE_TAG，
        # live_probe 也绝不释放到未验证的 grp-any、绝不删 preferred、绝不改 selector。
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "route-state.json").write_text(json.dumps({
                "schema": 1, "preferred": {"claude": "maint-000000"}}), encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site",
                                      side_effect=self.failing_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="negative"), \
                    mock.patch.object(runner.route, "failover", return_value=ESCAPE_TAG) as failover, \
                    mock.patch.object(runner.route, "release", return_value=True) as release, \
                    mock.patch.object(runner.route, "switch", return_value=True) as switch, \
                    mock.patch.object(runner.route, "current",
                                      return_value="maint-000000"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                for _ in range(4):
                    runner.run_once("live")
            release.assert_not_called()
            failover.assert_not_called()
            switch.assert_not_called()
            state = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
            self.assertEqual((state.get("preferred") or {}).get("claude"), "maint-000000")

    def test_unconfirmed_switch_does_not_write_preferred(self):
        # grok（非 pin 守卫站点）走 live_probe failover 时，只有回读确认真的切过去才写 preferred。
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "route-state.json").write_text(json.dumps({
                "schema": 1, "preferred": {}}), encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())

            def probe_grok(spec):
                if spec.key == "grok":
                    return ProbeResult("grok", "g0", True, 0, spec.probe_url, b"", 0.0,
                                       error="curl: (7) Failed to connect")
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)

            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site", side_effect=probe_grok), \
                    mock.patch.object(runner.route, "failover", return_value="g1"), \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot",
                                      return_value=(candidate("g1"),)):
                runner.run_once("live")
                runner.run_once("live")
            state = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
            self.assertNotIn("grok", state.get("preferred") or {})
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertEqual(health["sites"]["grok"]["switch_unconfirmed"], "g1")

    def test_confirmed_switch_writes_preferred(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "route-state.json").write_text(json.dumps({
                "schema": 1, "preferred": {}}), encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())

            def probe_grok(spec):
                if spec.key == "grok":
                    return ProbeResult("grok", "g0", True, 0, spec.probe_url, b"", 0.0,
                                       error="curl: (7) Failed to connect")
                return ProbeResult(spec.key, "g0", True, 200, spec.probe_url,
                                   b"site marker", 10.0)

            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site", side_effect=probe_grok), \
                    mock.patch.object(runner.route, "failover", return_value="g1"), \
                    mock.patch.object(runner.route, "current", return_value="g1"), \
                    mock.patch.object(runner.pool, "load_snapshot",
                                      return_value=(candidate("g1"),)):
                runner.run_once("live")
                runner.run_once("live")
            state = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
            self.assertEqual((state.get("preferred") or {}).get("grok"), "g1")

    def test_failure_counter_is_capped(self):
        # 旧版会一路涨到 100/101，把报表污染成噪音
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "site-health.json").write_text(json.dumps({
                "schema": 1, "checked_at": 0,
                "sites": {"claude": {"verdict": "failed", "failures": 101}}}),
                encoding="utf-8")
            runner = MaintenanceRunner(root, self.config())
            # 这几条只关心 preferred 的写入条件，把复核限频关掉
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site",
                                      side_effect=self.failing_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="negative"), \
                    mock.patch.object(runner.route, "failover", return_value=ESCAPE_TAG), \
                    mock.patch.object(runner.route, "release", return_value=False), \
                    mock.patch.object(runner.route, "current",
                                      return_value="maint-000000"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                runner.run_once("live")
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertLessEqual(health["sites"]["claude"]["failures"], 6)


class DoctorSiteVerdictTests(unittest.TestCase):
    """逐站实测必须和站点路由用同一套判定（HTTP 200 也可能被地区封锁）。"""

    def fake_probe(self, url, port=None, **kwargs):
        if "gemini.google.com" in url:
            body = (b"<html><body>Gemini isn't currently supported in your country"
                    b"</body></html>")
            code, final = 200, url
        elif "claude.ai" in url:
            body = b"<html><body>Just a moment...</body></html>"
            code, final = 403, url
        else:
            body = b"site marker " * 6000
            code, final = 200, url
        return {"code": code, "size": len(body), "ms": 12.0, "body": body,
                "challenge": site_health.looks_challenge(body),
                "region": looks_region_blocked(body), "final": final, "err": ""}

    def test_region_blocked_page_is_reported_as_failure(self):
        with mock.patch.object(doctor, "tun_on", return_value=False), \
                mock.patch.object(doctor, "probe", side_effect=self.fake_probe):
            worst, _, rows = doctor.check_sites()
        by_name = {row["name"]: row for row in rows}
        self.assertEqual(worst, "FAIL")
        self.assertEqual(by_name["Gemini"]["state"], "FAIL")
        self.assertEqual(by_name["Gemini"]["verdict"], "blocked")
        self.assertIn("地区封锁", by_name["Gemini"]["note"])
        # Claude 的挑战页算 reachable（SiteSpec.allow_challenge_as_reachable），
        # 不能误判成 FAIL —— 否则用户会被引导去换一颗本来就正常的节点。
        self.assertEqual(by_name["Claude"]["state"], "WARN")
        self.assertEqual(by_name["Claude"]["verdict"], "reachable")

    def test_cloudflare_tls_rejection_is_skipped_not_failed(self):
        """curl 的 TLS 指纹被 Cloudflare 拒掉时，doctor 只能判「未知」，不能判 FAIL。"""
        def probe(url, port=None, **kwargs):
            if "claude.ai" in url:
                return {"code": 0, "size": 0, "ms": 0.4, "body": b"",
                        "challenge": False, "region": False, "final": url,
                        "err": "URLError: <urlopen error [SSL: UNEXPECTED_EOF]>"}
            body = b"site marker " * 6000
            return {"code": 200, "size": len(body), "ms": 12.0, "body": body,
                    "challenge": False, "region": False, "final": url, "err": ""}
        with mock.patch.object(doctor, "tun_on", return_value=False), \
                mock.patch.object(doctor, "probe", side_effect=probe):
            worst, _, rows = doctor.check_sites()
        claude = next(row for row in rows if row["name"] == "Claude")
        self.assertEqual(claude["state"], "WARN")
        self.assertEqual(claude["verdict"], "inconclusive")
        self.assertIn("已跳过", claude["note"])
        self.assertNotEqual(worst, "FAIL")

    def test_every_row_carries_a_machine_readable_verdict(self):
        with mock.patch.object(doctor, "tun_on", return_value=True), \
                mock.patch.object(doctor, "probe", side_effect=self.fake_probe):
            _, _, rows = doctor.check_sites()
        self.assertEqual(len(rows), len(site_health.SITE_SPECS) + len(doctor.LINK_SITES))
        for row in rows:
            with self.subTest(name=row["name"]):
                self.assertIn(row["verdict"],
                              {"usable", "reachable", "blocked", "failed"})


class AntiBotFalseNegativeTests(unittest.TestCase):
    """反爬站点的握手失败是探针假阴性，不能当节点坏了。

    2026-12-01 实测：10 颗节点用 curl 访 claude 全部 403 / schannel 握手失败，
    同一批节点用 headless Edge 能过 Cloudflare 挑战页。
    """

    def claude(self, error, tls_ok=False):
        return ProbeResult("claude", "g0", tls_ok, 0, "https://claude.ai/",
                           b"", 0.0, error=error)

    def spec(self, key):
        return site_spec(key)

    def test_handshake_failure_on_antibot_site_is_inconclusive(self):
        for error in ("curl: (35) schannel: failed to receive handshake",
                      "curl: (35) SSL connect error",
                      "curl: (35) TLS handshake timeout"):
            with self.subTest(error=error):
                self.assertEqual(classify(self.spec("claude"), self.claude(error)),
                                 "inconclusive")

    def test_handshake_failure_on_plain_site_is_still_failed(self):
        # 没有反爬的站点握手失败就是真的坏了
        result = ProbeResult("grok", "g0", False, 0, "https://grok.com/", b"", 0.0,
                             error="curl: (35) schannel: failed to receive handshake")
        self.assertEqual(classify(self.spec("grok"), result), "failed")

    def test_non_handshake_failure_is_still_failed(self):
        # 连接被拒不是指纹问题，浏览器复核也救不回来
        self.assertEqual(classify(self.spec("claude"),
                                  self.claude("curl: (7) Failed to connect")),
                         "failed")

    def test_chatgpt_and_codex_are_flagged_for_browser_confirmation(self):
        for key in ("claude", "chatgpt", "codex"):
            with self.subTest(key=key):
                self.assertTrue(self.spec(key).needs_browser_confirmation)
        for key in ("gemini", "aistudio", "grok", "x"):
            with self.subTest(key=key):
                self.assertFalse(self.spec(key).needs_browser_confirmation)


class BrowserRecheckTests(unittest.TestCase):
    """_browser_recheck 的三态判定。"""

    def runner(self):
        directory = tempfile.mkdtemp(prefix="recheck-")
        config = {"limits": {"long_operation_notice": 15, "lock_wait": 1},
                  "backoff_seconds": [1], "schema": 1}
        return MaintenanceRunner(Path(directory), config)

    def test_missing_browser_is_inconclusive(self):
        runner = self.runner()
        with mock.patch("maintenance.find_browser", return_value=None):
            self.assertEqual(runner._browser_recheck(site_health.SITE_SPECS[2], "g0"),
                             "inconclusive")

    def test_missing_outbound_is_inconclusive(self):
        runner = self.runner()
        with mock.patch("maintenance.find_browser", return_value=Path("msedge.exe")), \
                mock.patch.object(runner, "_live_outbound", return_value=None):
            self.assertEqual(runner._browser_recheck(site_health.site_spec("claude"), "g0"),
                             "inconclusive")

    def test_shadow_failure_is_inconclusive(self):
        runner = self.runner()
        with mock.patch("maintenance.find_browser", return_value=Path("msedge.exe")), \
                mock.patch.object(runner, "_live_outbound", return_value={"tag": "g0"}), \
                mock.patch.object(runner, "_shadow_for",
                                  side_effect=RuntimeError("shadow proxy not ready")):
            self.assertEqual(runner._browser_recheck(site_health.site_spec("claude"), "g0"),
                             "inconclusive")

    def test_browser_verified_page_is_ok(self):
        runner = self.runner()
        with mock.patch("maintenance.find_browser", return_value=Path("msedge.exe")), \
                mock.patch.object(runner, "_live_outbound", return_value={"tag": "g0"}), \
                mock.patch.object(runner, "_shadow_for",
                                  side_effect=lambda ob: contextlib.nullcontext(29001)), \
                mock.patch("maintenance.run_canary",
                           return_value=BrowserResult("claude", "g0", True, "Claude", "claude")):
            self.assertEqual(runner._browser_recheck(site_health.site_spec("claude"), "g0"),
                             "ok")

    def test_challenge_page_is_a_real_negative(self):
        for marker, error in (("challenge", ""), ("region_blocked", ""),
                              ("timeout", "browser canary timed out"),
                              ("browser_error", "cannot start")):
            runner = self.runner()
            with self.subTest(marker=marker):
                with mock.patch("maintenance.find_browser", return_value=Path("msedge.exe")), \
                        mock.patch.object(runner, "_live_outbound", return_value={"tag": "g0"}), \
                        mock.patch.object(runner, "_shadow_for",
                                          side_effect=lambda ob: contextlib.nullcontext(29001)), \
                        mock.patch("maintenance.run_canary",
                                   return_value=BrowserResult("claude", "g0", False, "", marker,
                                                              error)):
                    got = runner._browser_recheck(site_health.site_spec("claude"), "g0")
                expected = "inconclusive" if error else "negative"
                self.assertEqual(got, expected)


class InconclusiveLiveProbeTests(unittest.TestCase):
    """inconclusive 既不累加 failures 也不触发 failover，但连续太多次要降级。"""

    def config(self):
        return {
            "schema": 1,
            "intervals_seconds": {"live_probe": 60, "candidate_probe": 900,
                                  "harvest": 21600, "deep_test": 43200,
                                  "browser_canary": 21600},
            "limits": {"min_candidates_per_site": 2, "probe_workers": 4,
                       "site_timeout": 8, "deep_node_timeout": 65,
                       "failure_strikes": 2,
                       "browser_verified_failure_strikes": 5,
                       "browser_verified_ttl_seconds": 21600,
                       "lock_wait": 1,
                       "hot_switch_target": 2, "long_operation_notice": 15},
            "backoff_seconds": [1, 2, 3],
        }

    def handshake_probe(self, spec):
        # 注意：握手阶段被掐断的 claude 在 classify 里已经是 inconclusive 了，
        # 这里用「连不上」制造真正的 failed，用来验浏览器复核这条升级路径。
        if spec.key == "claude":
            return ProbeResult("claude", "g0", True, 0, "https://claude.ai/", b"", 0.0,
                               error="curl: (7) Failed to connect to claude.ai port 443")
        return ProbeResult(spec.key, "g0", True, 200, spec.probe_url, b"site marker", 10.0)

    def test_inconclusive_does_not_count_as_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site",
                                      side_effect=self.handshake_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="inconclusive"), \
                    mock.patch.object(runner.route, "failover") as failover, \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                for _ in range(3):
                    runner.run_once("live")
            failover.assert_not_called()
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertEqual(health["sites"]["claude"]["verdict"], "inconclusive")
            self.assertEqual(health["sites"]["claude"]["failures"], 0)
            self.assertEqual(health["sites"]["claude"]["inconclusive"], 3)
            self.assertEqual(health["sites"]["claude"]["browser_recheck"], "inconclusive")

    def test_repeated_inconclusive_degrades_to_failed(self):
        from maintenance import INCONCLUSIVE_LIMIT
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site",
                                      side_effect=self.handshake_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="inconclusive"), \
                    mock.patch.object(runner.route, "failover",
                                      return_value=ESCAPE_TAG) as failover, \
                    mock.patch.object(runner.route, "release", return_value=True), \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                for _ in range(INCONCLUSIVE_LIMIT):
                    runner.run_once("live")
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            # 攒够次数后必须降级成 failed，否则真故障永远不报
            self.assertEqual(health["sites"]["claude"]["verdict"], "failed")
            self.assertEqual(health["sites"]["claude"]["inconclusive"], 0)
            self.assertEqual(health["sites"]["claude"]["failures"], 1)
            failover.assert_not_called()

    def test_browser_confirmation_upgrades_to_usable(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            with mock.patch("maintenance.RECHECK_MIN_INTERVAL", 0), \
                    mock.patch.object(runner, "_probe_live_site",
                                      side_effect=self.handshake_probe), \
                    mock.patch.object(runner, "_browser_recheck", return_value="ok"), \
                    mock.patch.object(runner.route, "failover") as failover, \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                runner.run_once("live")
            failover.assert_not_called()
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertEqual(health["sites"]["claude"]["verdict"], "usable")
            self.assertEqual(health["sites"]["claude"]["failures"], 0)
            state = json.loads((root / "route-state.json").read_text(encoding="utf-8"))
            self.assertIn("g0", state.get("browser_verified") or {})

    def test_reachable_candidate_outranks_inconclusive(self):
        # 排序口径：usable > reachable > inconclusive。reachable 是「页面确实回来了」，
        # 比「握手阶段什么都没测到」更可信。
        degraded = candidate("g1", verdict="inconclusive", download=900.0, site="claude")
        reachable = candidate("g2", verdict="reachable", download=100.0, site="claude")
        with mock.patch("route_controller.json_request") as request:
            request.side_effect = [{}, {"name": "site-claude", "type": "Selector",
                                        "now": "g2"}]
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("claude", "g0",
                                                 [degraded, reachable]), "g2")

    def test_inconclusive_candidate_not_switched_without_usable(self):
        # inconclusive 只是「没测明白」，不是「验证能用」：failover 不再把它切上用户会话。
        degraded = candidate("g1", verdict="inconclusive", site="claude")
        with mock.patch("route_controller.json_request") as request:
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertEqual(controller.failover("claude", "g0", [degraded]), ESCAPE_TAG)
            self.assertFalse(any(call.args[0] == "PUT" for call in request.call_args_list))

    def test_browser_recheck_is_rate_limited(self):
        """同一站点 10 分钟内只拉一次浏览器，否则 60 秒一轮的 live_probe 会把浏览器拉爆。"""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            with mock.patch.object(runner, "_probe_live_site",
                                   side_effect=self.handshake_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="negative") as recheck, \
                    mock.patch.object(runner.route, "failover") as failover, \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                runner.run_once("live")
                runner.run_once("live")
                runner.run_once("live")
            self.assertEqual(recheck.call_count, 1)
            # 限频期内不再把「curl 测不出来」当证据，记成 skipped / 未知
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertEqual(health["sites"]["claude"]["browser_recheck"], "skipped")
            self.assertEqual(health["sites"]["claude"]["verdict"], "inconclusive")
            self.assertEqual(health["sites"]["claude"]["failures"], 1)
            failover.assert_not_called()

    def test_recheck_timestamp_is_persisted(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            runner = MaintenanceRunner(root, self.config())
            with mock.patch.object(runner, "_probe_live_site",
                                   side_effect=self.handshake_probe), \
                    mock.patch.object(runner, "_browser_recheck",
                                      return_value="negative"), \
                    mock.patch.object(runner.route, "current", return_value="g0"), \
                    mock.patch.object(runner.pool, "load_snapshot", return_value=()):
                runner.run_once("live")
            health = json.loads((root / "site-health.json").read_text(encoding="utf-8"))
            self.assertGreater(health["sites"]["claude"].get("recheck_at", 0), 0)

    def test_inconclusive_candidate_is_usable_for_non_claude_sites(self):
        degraded = candidate("g1", verdict="inconclusive")
        controller = RouteController("http://127.0.0.1:19092", {})
        self.assertEqual(controller.choose("grok", [degraded]), "g1")

    def test_usable_candidate_outranks_inconclusive(self):
        usable = candidate("g1", verdict="usable", download=10.0)
        degraded = candidate("g2", verdict="inconclusive", download=900.0)
        controller = RouteController("http://127.0.0.1:19092", {})
        self.assertEqual(controller.choose("grok", [degraded, usable]), "g1")


if __name__ == "__main__":
    unittest.main()
