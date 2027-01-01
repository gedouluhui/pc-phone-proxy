"""Shared per-site selectors and ordered domain route rules."""
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "pc" / "_proxy"))

from site_routing import domain_rules, group_for, load_route_defaults, selector_outbounds


class SiteRoutingTests(unittest.TestCase):
    def test_each_site_group_gets_a_selector(self):
        groups = selector_outbounds(["g0", "g1"], {"grok": "g0", "x": "g1"})
        tags = {item["tag"] for item in groups}
        self.assertIn("site-grok", tags)
        self.assertIn("site-x", tags)
        self.assertIn("site-chatgpt-codex", tags)
        self.assertIn("site-claude", tags)
        self.assertIn("site-gemini-aistudio", tags)

    def test_default_must_be_an_available_node(self):
        groups = selector_outbounds(["g0", "g1"], {"grok": "missing"})
        grok = next(item for item in groups if item["tag"] == "site-grok")
        self.assertEqual(grok["default"], "g0")

    def test_route_defaults_are_loaded_and_filtered(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "route-state.json"
            path.write_text(json.dumps({"preferred": {
                "claude": "g1", "grok": "missing"}}), encoding="utf-8")
            self.assertEqual(load_route_defaults(path, {"g0", "g1"}),
                             {"claude": "g1"})

    def test_grok_rule_points_to_site_group(self):
        rules = domain_rules()
        grok = next(rule for rule in rules if "grok.com" in rule.get("domain_suffix", []))
        self.assertEqual(grok["outbound"], "site-grok")
        self.assertEqual(group_for("x"), "site-x")

    def test_rules_are_ordered_and_deduplicated(self):
        rules = domain_rules()
        tags = [rule["outbound"] for rule in rules]
        self.assertEqual(tags, ["site-chatgpt-codex", "site-claude",
                                "site-gemini-aistudio", "site-grok", "site-x"])
        flattened = [domain for rule in rules for domain in rule["domain_suffix"]]
        self.assertEqual(len(flattened), len(set(flattened)))


class SiteSelectorDefaults(unittest.TestCase):
    """selector 默认值只信「浏览器实测验证过」，其余交给组自愈。

    2026-12-01 事故：`preferred` 里写着的 maint-000000 对 claude/grok 是 TLS 握手
    就断，站点被钉死在它上面，`failures` 涨到 100 都不换 —— 用户侧就是「Claude 没网」。
    """

    def setUp(self):
        import tun_mode
        self.T = tun_mode

    def test_site_group_is_the_default_without_verification(self):
        """没验证过的节点不配当默认值，退回**这个站自己的**探测组。

        2026-12-09：Claude 曾默认走 grp-any（探针是 gstatic），urltest 只看延迟，
        必然挑中 131.123.13.211 —— 它对 gstatic 是 200、对 claude.ai 是 000。
        现在每个 AI 站有按自己地址探测的专用组。
        """
        groups = self.T.site_selectors(["g0", "g1"], {"claude": "g1"}, verified=set())
        claude = next(item for item in groups if item["tag"] == "site-claude")
        self.assertEqual(claude["default"], "grp-claude")
        self.assertEqual(claude["outbounds"][0], "grp-claude")
        self.assertIn("g1", claude["outbounds"])

    def test_verified_node_wins_over_group(self):
        groups = self.T.site_selectors(["g0", "g1"], {"claude": "g1"}, verified={"g1"})
        claude = next(item for item in groups if item["tag"] == "site-claude")
        self.assertEqual(claude["default"], "g1")

    def test_google_site_falls_back_to_google_group(self):
        groups = self.T.site_selectors(["g0"], {}, verified=set())
        gemini = next(item for item in groups if item["tag"] == "site-gemini-aistudio")
        self.assertEqual(gemini["default"], "grp-google")

    def test_no_google_group_never_falls_back_to_unverified_any(self):
        # Google 出口绝不退回未验证地区的 grp-any：退到具体节点，等守卫真页面验证后热切换。
        groups = self.T.site_selectors(["g0"], {}, verified=set(), have_google_group=False)
        gemini = next(item for item in groups if item["tag"] == "site-gemini-aistudio")
        self.assertEqual(gemini["default"], "g0")
        self.assertNotEqual(gemini["default"], "grp-any")

    def test_stale_verification_expires(self):
        import json
        import tempfile
        import time
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "route-state.json"
            path.write_text(json.dumps({"browser_verified": {
                "g1": time.time() - 7 * 3600, "g2": time.time() - 60}}), encoding="utf-8")
            old = self.T.A.data
            try:
                self.T.A.data = lambda *parts: str(path) if parts == ("route-state.json",) \
                    else old(*parts)
                self.assertEqual(self.T.browser_verified_tags(), {"g2"})
            finally:
                self.T.A.data = old


if __name__ == "__main__":
    unittest.main()
