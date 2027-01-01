"""AI 出口守卫：页面级判定、挑点规则、以及不重启隧道的热切换状态机。"""
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

import ai_exit_guard as guard_mod
from ai_exit_guard import (Guard, SURFACES, classify_surface, overall, pick,
                           pin_key, verify_outbound)
from control_api import ControlApiError

REGION_DOC = "https://ai.google.dev/gemini-api/docs/available-regions"
GEMINI = "https://gemini.google.com/app"


class ClassifySurfaceTests(unittest.TestCase):
    def test_aistudio_redirected_to_available_regions_is_bad_even_with_brand_text(self):
        # 封锁页正文里就有 "Google AI Studio" —— 拿它当成功标记正是老事故的根因。
        body = b"<title>Available regions</title> Google AI Studio is not available..."
        self.assertEqual(classify_surface(200, REGION_DOC, body), "bad")

    def test_aistudio_welcome_page_is_ok(self):
        body = b"<html><title>Welcome to Google AI Studio</title></html>"
        self.assertEqual(classify_surface(200, "https://aistudio.google.com/welcome", body), "ok")

    def test_gemini_real_page_is_ok(self):
        self.assertEqual(classify_surface(200, GEMINI, b"<html>gemini app</html>"), "ok")

    def test_chinese_region_block_is_bad(self):
        body = "<html>Gemini 目前不支持你所在的国家/地区</html>".encode("utf-8")
        self.assertEqual(classify_surface(200, GEMINI, body), "bad")

    def test_chinese_region_block_alternate_wording_is_bad(self):
        # 2026-12-13 回归：Google 中文界面的实际语序是「在」你所在的国家/地区「不可用」，
        # 不是「不支持你所在的…」。原来六条中文匹配词一条都对不上，封锁页被判 ok，
        # 守护就把出口钉在封锁节点上 —— 用户浏览器里看到的就是「地区不支持」。
        for text in ("Gemini 目前在你所在的国家/地区不可用",
                     "Gemini 在你所在的国家/地区不可用",
                     "Gemini 在你所在的国家/地区无法使用",
                     "Gemini 无法在你所在的国家/地区使用"):
            with self.subTest(text=text):
                body = ("<html>" + text + "</html>").encode("utf-8")
                self.assertEqual(classify_surface(200, GEMINI, body), "bad")

    def test_english_region_block_is_bad(self):
        body = b"Gemini isn't currently supported in your country"
        self.assertEqual(classify_surface(200, GEMINI, body), "bad")

    def test_transport_failure_is_err(self):
        self.assertEqual(classify_surface(0, "", b""), "err")

    def test_portal_page_without_markers_is_err(self):
        # 200 但拿到的是运营商/公司门户：链路通、结论不明，不能当「能用」。
        self.assertEqual(classify_surface(200, GEMINI, b"<html>portal login</html>"), "err")

    def test_non_200_without_region_marker_is_err(self):
        self.assertEqual(classify_surface(403, GEMINI, b"forbidden"), "err")

    def test_surfaces_declares_both_google_faces(self):
        names = {name for name, _url, _markers in SURFACES}
        self.assertEqual(names, {"gemini", "aistudio"})


class OverallTests(unittest.TestCase):
    def test_any_bad_wins(self):
        self.assertEqual(overall({"gemini": "ok", "aistudio": "bad"}), "bad")

    def test_all_ok(self):
        self.assertEqual(overall({"gemini": "ok", "aistudio": "ok"}), "ok")

    def test_one_err_is_not_ok(self):
        self.assertEqual(overall({"gemini": "err", "aistudio": "ok"}), "err")

    def test_empty_is_err(self):
        self.assertEqual(overall({}), "err")


class PickTests(unittest.TestCase):
    def test_skips_bad_and_err(self):
        self.assertEqual(pick(["g4", "g5", "g6"],
                              {"g4": "bad", "g5": "err", "g6": "ok"}, 1000, 600), "g6")

    def test_keeps_members_order(self):
        self.assertEqual(pick(["g6", "g5"], {"g6": "ok", "g5": "ok"}, 1000, 600), "g6")

    def test_skips_node_in_cooldown(self):
        failed = {"g6": 950}
        self.assertEqual(pick(["g6", "g5"], {"g6": "ok", "g5": "ok"}, 1000, 600, failed), "g5")

    def test_node_outside_cooldown_is_usable_again(self):
        failed = {"g6": 300}
        self.assertEqual(pick(["g6", "g5"], {"g6": "ok", "g5": "ok"}, 1000, 600, failed), "g6")

    def test_none_when_nothing_qualifies(self):
        self.assertIsNone(pick(["g4"], {"g4": "bad"}, 1000, 600))
        self.assertIsNone(pick([], {}, 1000, 600))


class VerifyOutboundTests(unittest.TestCase):
    def test_two_faces_are_classified_separately(self):
        def fetch(url, port, timeout):
            if "aistudio" in url:
                return 200, REGION_DOC, b"Google AI Studio"
            return 200, GEMINI, b"gemini app"

        result = verify_outbound({"server": "1.2.3.4", "server_port": 443}, 1234,
                                 fetch=fetch)
        self.assertEqual(result["surfaces"], {"gemini": "ok", "aistudio": "bad"})
        self.assertEqual(result["verdict"], "bad")
        self.assertEqual(result["detail"]["key"], "1.2.3.4:443")

    def test_fetch_failure_is_err_not_exception(self):
        def fetch(url, port, timeout):
            raise RuntimeError("ssl eof")

        result = verify_outbound({}, 1234, fetch=fetch)
        self.assertEqual(result["verdict"], "err")
        self.assertEqual(result["surfaces"], {"gemini": "err", "aistudio": "err"})


class FakeApi:
    """最小的 Clash API 替身：只实现 selector 的 GET/PUT 与回读。"""

    def __init__(self, groups=None, apply_groups=None, fail_methods=()):
        self.groups = dict(groups or {})
        self.apply_groups = apply_groups  # None = 全部生效
        self.fail_methods = set(fail_methods)
        self.puts = []

    def __call__(self, method, url, **kwargs):
        group = url.rsplit("/", 1)[-1]
        if method == "PUT":
            if "PUT" in self.fail_methods:
                raise ControlApiError("put failed", 500)
            name = (kwargs.get("json_body") or {}).get("name")
            self.puts.append((group, name))
            if self.apply_groups is None or group in self.apply_groups:
                self.groups[group] = name
            return {}
        if "GET" in self.fail_methods:
            raise ControlApiError("get failed", 500)
        return {"now": self.groups.get(group, "")}


class GuardTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.state_path = os.path.join(self.tmp.name, "google_pin.json")
        self.calls = []

    def outbound(self, tag):
        return {"server": "%s.example" % tag, "server_port": 443}

    def verifier(self, verdicts):
        def verify(tag, ob):
            self.calls.append(tag)
            value = verdicts.get(tag, "err")
            return {"verdict": value, "surfaces": {"gemini": value, "aistudio": value},
                    "detail": {}}
        return verify

    def make(self, api, members, verdicts, now=1000.0, **kwargs):
        return Guard("http://127.0.0.1:19092", "secret", lambda: members,
                     self.outbound, self.state_path,
                     verify=self.verifier(verdicts), log=lambda *_a: None,
                     now=lambda: now, **kwargs)

    def read_state(self):
        with open(self.state_path, encoding="utf-8") as f:
            return json.load(f)

    def test_throttled_when_checked_recently(self):
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4"], {"g4": "ok"})
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            self.assertEqual(g.run_once()["action"], "keep")
            self.calls.clear()
            result = g.run_once()
        self.assertEqual(result["action"], "throttled")
        self.assertEqual(self.calls, [])  # 节流期一次验证都不做
        self.assertEqual(api.puts, [])

    def test_current_resolves_nested_group(self):
        """selector 的 now 是分组时要继续往下钻，否则每次都白跑一轮逐颗验证。

        实测：隧道刚重建、pin 还没建立时 `grp-google` 的默认值就是 `grp-google-auto`，
        直接拿这个字符串去 verify 只能得到 err，然后遍历全部成员重试一遍。
        """
        api = FakeApi({"grp-google": "grp-google-auto", "grp-google-auto": "g4"})

        def outbound(tag):
            if tag == "grp-google-auto":
                return {"type": "urltest", "tag": tag, "outbounds": ["g4", "g5"]}
            return {"type": "vless", "server": "%s.example" % tag, "server_port": 443}

        g = Guard("http://127.0.0.1:19092", "secret", lambda: ["g4", "g5"], outbound,
                  self.state_path, verify=self.verifier({"g4": "ok"}),
                  log=lambda *_a: None, now=lambda: 1000.0)
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            self.assertEqual(g.current(), "g4")

    def test_other_process_start_marker_throttles_this_one(self):
        """两个维护进程同时起来时，后到的那一轮必须被挡住。

        实测 2026-12-02 01:03：两个进程都读到旧的 at，于是各跑了一整轮，
        把同一批候选节点验了两遍，单轮耗时从 20 秒变成 70 秒。
        """
        with open(self.state_path, "w", encoding="utf-8") as f:
            json.dump({"start_ts": 990.0}, f)
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4", "g5"], {"g4": "ok"}, now=1000.0)
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "throttled")
        self.assertEqual(self.calls, [])

    def test_ok_current_keeps_and_persists(self):
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4", "g5"], {"g4": "ok", "g5": "ok"})
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "keep")
        self.assertEqual(result["from"], "g4")
        self.assertEqual(api.puts, [])
        state = self.read_state()
        self.assertEqual(state["tag"], "g4")
        self.assertEqual(state["key"], "g4.example:443")
        self.assertEqual(g.state()["tag"], "g4")
        self.assertEqual(self.calls, ["g4"])  # 当前出口 ok 就不去打扰别的节点

    def test_err_streak_keeps_until_third_failure_across_processes(self):
        """err（超时/429/挑战抖动）连续 3 次才换；且失败计数跨进程实例累计。

        真实维护每轮都新建 Guard 实例，旧版 _cur_fail 只在内存里，永远停在第 1 次，
        导致当前节点死透了也不换；或者反过来一次抖动就切走。两种极端都必须钉死。
        """
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4",
                       "grp-main": "grp-any"})
        clock = [1000.0]
        verdicts = {"g4": "err", "g5": "ok"}

        def run_new_instance():
            g = Guard("http://127.0.0.1:19092", "s", lambda: ["g4", "g5"],
                      self.outbound, self.state_path,
                      verify=self.verifier(verdicts), log=lambda *_a: None,
                      now=lambda: clock[0], min_interval=90)
            with mock.patch.object(guard_mod.control_api, "json_request", api):
                return g.run_once()

        r1 = run_new_instance()
        self.assertEqual((r1["action"], r1["to"]), ("keep", "g4"))
        self.assertFalse(api.puts)
        clock[0] += 130
        r2 = run_new_instance()
        self.assertEqual((r2["action"], r2["to"]), ("keep", "g4"))
        self.assertFalse(api.puts)
        clock[0] += 130
        r3 = run_new_instance()
        self.assertEqual((r3["action"], r3["to"]), ("switch", "g5"))
        # 只切 Google 站点 selector，绝不动全局默认出口 grp-main
        self.assertEqual({grp for grp, _ in api.puts}, {"site-gemini-aistudio"})
        self.assertEqual(api.groups["grp-main"], "grp-any")

    def test_two_consecutive_bad_switch_on_second(self):
        api = FakeApi({"site-gemini-aistudio": "g4", "grp-main": "grp-any"})
        clock = [1000.0]
        verdicts = {"g4": "bad", "g5": "ok"}

        def run_new_instance():
            g = Guard("http://127.0.0.1:19092", "s", lambda: ["g4", "g5"],
                      self.outbound, self.state_path,
                      verify=self.verifier(verdicts), log=lambda *_a: None,
                      now=lambda: clock[0], min_interval=90)
            with mock.patch.object(guard_mod.control_api, "json_request", api):
                return g.run_once()

        self.assertEqual(run_new_instance()["action"], "keep")  # 第一次地区拒绝先复核
        self.assertFalse(api.puts)
        clock[0] += 130
        res = run_new_instance()  # 连续第二次明确地区拒绝才换
        self.assertEqual(res["action"], "switch")
        self.assertEqual(api.groups["site-gemini-aistudio"], "g5")
        self.assertEqual(api.groups["grp-main"], "grp-any")

    def test_bad_current_switches_both_selectors_to_next_ok_member(self):
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4", "g5", "g6"],
                      {"g4": "bad", "g5": "err", "g6": "ok"})
        g._cur_fail = 1   # 2026-12-14：连续两次失败才切，这里代表「第二次」
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "switch")
        self.assertEqual(result["to"], "g6")
        groups = {group for group, _name in api.puts}
        self.assertEqual(groups, {"site-gemini-aistudio"})
        self.assertNotIn("grp-main", api.groups)
        self.assertTrue(all(name == "g6" for _g, name in api.puts))
        self.assertEqual(self.read_state()["tag"], "g6")

    def test_no_pin_when_every_member_fails_keeps_current(self):
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4", "g5"], {"g4": "bad", "g5": "err"})
        g._cur_fail = 1   # 2026-12-14：连续两次失败才切，这里代表「第二次」
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "no-pin")
        self.assertEqual(api.puts, [])  # 绝不切到未验证节点
        # 状态文件可能因为「本轮已开始」的跨进程节流标记而存在，但绝不能有 tag
        self.assertNotIn("tag", self.read_state())

    def test_unconfirmed_switch_is_reported_and_not_pinned(self):
        # PUT 到 site-gemini-aistudio 不生效 -> 两个 selector 分叉，必须报出来。
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"},
                      apply_groups={"grp-google"})
        g = self.make(api, ["g4", "g5"], {"g4": "bad", "g5": "ok"})
        g._cur_fail = 1   # 2026-12-14：连续两次失败才切，这里代表「第二次」
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "error")
        self.assertIn("unconfirmed", g.last_error)
        self.assertNotIn("tag", self.read_state())

    def test_api_failure_becomes_error_without_raising(self):
        api = FakeApi(fail_methods={"GET"})
        g = self.make(api, ["g4"], {"g4": "ok"})
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "error")
        self.assertEqual(api.puts, [])

    def test_candidate_in_cooldown_is_skipped(self):
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g4"})
        g = self.make(api, ["g4", "g5", "g6"], {"g4": "bad", "g5": "ok", "g6": "ok"})
        g._failed["g5"] = 990.0  # 10s 前刚失败过，仍在 600s 冷却期内
        g._cur_fail = 1   # 2026-12-14：连续两次失败才切，这里代表「第二次」
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["to"], "g6")

    def test_site_selector_not_overridden_by_grp_google(self):
        # 关键回归：site-gemini-aistudio 正钉在 g5 上工作正常，grp-google 的自动组选了 g4，
        # 守卫绝不能再以「两组不一致」为由把 Gemini 从 g5 拽到 g4。
        api = FakeApi({"grp-google": "g4", "site-gemini-aistudio": "g5",
                       "grp-main": "grp-any"})
        g = self.make(api, ["g4", "g5"], {"g4": "ok", "g5": "ok"})
        with mock.patch.object(guard_mod.control_api, "json_request", api):
            result = g.run_once()
        self.assertEqual(result["action"], "keep")
        self.assertEqual(result["from"], "g5")
        self.assertEqual(self.calls, ["g5"])  # 验的是 site selector 正在用的 g5
        self.assertEqual(api.groups["site-gemini-aistudio"], "g5")
        self.assertEqual(api.puts, [])

    def test_candidate_cooldown_persists_across_instances(self):
        # 候选 g5 验证失败一次后进入冷却，下一轮换一个新 Guard 实例也不会反复拿它试错。
        api = FakeApi({"site-gemini-aistudio": "g4"})
        clock = [1000.0]
        verdicts = {"g4": "bad", "g5": "err", "g6": "err"}
        calls = []

        def verify(tag, ob):
            calls.append(tag)
            v = verdicts[tag]
            return {"verdict": v, "surfaces": {"gemini": v}, "detail": {}}

        actions = []
        for round_idx in range(3):
            g = Guard("http://127.0.0.1:19092", "s", lambda: ["g5", "g6"],
                      self.outbound, self.state_path, verify=verify,
                      log=lambda *_a: None, now=lambda: clock[0], min_interval=90)
            with mock.patch.object(guard_mod.control_api, "json_request", api):
                res = g.run_once()
            actions.append(res["action"])
            clock[0] += 130
        # 第 1 次 bad（2 分）先 keep 复核；第 2、3 次进入候选搜索并得出 no-pin
        self.assertEqual(actions, ["keep", "no-pin", "no-pin"])
        # g5 在第 2 轮失败后进入 600s 冷却，第 3 轮换新实例后不再重复测试它
        self.assertEqual(calls.count("g5"), 1)
        # 但当前出口 g4 每轮都会被真页面复验（冷却只针对备选候选，不豁免当前出口）
        self.assertEqual(calls.count("g4"), 3)


class StateValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, "google_pin.json")

    def guard(self):
        return Guard("http://127.0.0.1:19092", "s", lambda: ["g4"],
                     lambda tag: {"server": "new.example", "server_port": 443},
                     self.path, log=lambda *_a: None)

    def write(self, data):
        with open(self.path, "w", encoding="utf-8") as f:
            json.dump(data, f)

    def test_corrupt_state_is_empty(self):
        with open(self.path, "w", encoding="utf-8") as f:
            f.write("{not json")
        self.assertEqual(self.guard().state(), {})

    def test_tag_key_mismatch_is_expired(self):
        # tag 还叫 g4，但出站已经换成另一台机器 —— key 对不上就是过期 pin。
        self.write({"tag": "g4", "key": "old.example:443", "at": 1})
        self.assertEqual(self.guard().state(), {})

    def test_unknown_tag_is_expired(self):
        self.write({"tag": "gone", "key": "new.example:443", "at": 1})
        guard = Guard("http://127.0.0.1:19092", "s", lambda: [],
                      lambda tag: None, self.path, log=lambda *_a: None)
        self.assertEqual(guard.state(), {})

    def test_pin_key_normalizes(self):
        self.assertEqual(pin_key({"server": "Example.COM", "server_port": 443}),
                         "example.com:443")
        self.assertEqual(pin_key({}), "")


if __name__ == "__main__":
    unittest.main()
