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


if __name__ == "__main__":
    unittest.main()
