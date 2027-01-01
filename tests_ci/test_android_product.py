"""Android product packaging and per-app proxy must be wired through secure storage."""
import hashlib
import json
import re
import runpy
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHONE = ROOT / "phone"
sys.path.insert(0, str(PHONE / "src" / "com" / "luhui" / "phoneproxy"))


class AndroidProductTests(unittest.TestCase):
    def test_target_sdk_is_36(self):
        manifest = (PHONE / "AndroidManifest.xml").read_text(encoding="utf-8")
        self.assertIn('android:targetSdkVersion="36"', manifest)
        self.assertIn('android:usesCleartextTraffic="false"', manifest)

    def test_per_app_selection_is_read_from_secure_store(self):
        service = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ProxyVpnService.java").read_text(encoding="utf-8")
        self.assertIn('SecureStore.get(this, "allowed_apps")', service)
        self.assertIn("addAllowedApplication", service)

    def test_apk_is_checked_for_16kb_alignment(self):
        builder = (PHONE / "build_apk.py").read_text(encoding="utf-8")
        self.assertIn('"-P", "16"', builder)
        self.assertIn('"-c", "-P", "16", "4"', builder)

    def test_node_search_filter_and_favorites_are_wired(self):
        activity = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                    "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn("搜索节点 / 地区 / 协议", activity)
        self.assertIn("toggleFavorite", activity)
        self.assertIn("ConfigBuilder.saveFavorites", activity)

    def test_subscription_crud_uses_secure_catalog(self):
        activity = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                    "MainActivity.java").read_text(encoding="utf-8")
        builder = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ConfigBuilder.java").read_text(encoding="utf-8")
        self.assertIn("showSubscriptionManager", activity)
        self.assertIn("SubscriptionCatalog.touch", activity)
        self.assertIn('SecureStore.put(ctx, KEY_SUBSCRIPTIONS', builder)

    def test_secure_catalog_read_failures_do_not_become_empty_writes(self):
        builder = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ConfigBuilder.java").read_text(encoding="utf-8")
        subscriptions = builder.split("public static List<SubscriptionCatalog.Record> loadSubscriptions", 1)[1]
        subscriptions = subscriptions.split("public static boolean saveSubscriptions", 1)[0]
        favorites = builder.split("public static java.util.Set<String> loadFavorites", 1)[1]
        favorites = favorites.split("public static boolean saveFavorites", 1)[0]
        self.assertNotIn("catch", subscriptions)
        self.assertNotIn("catch", favorites)
        activity = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                    "MainActivity.java").read_text(encoding="utf-8")
        manager = activity.split("private void showSubscriptionManager()", 1)[1]
        manager = manager.split("private void updateSubscription", 1)[0]
        self.assertIn("catch", manager)
        self.assertIn("订阅读取失败", manager)

    def test_ci_prepares_pinned_json_jar_before_catalog_proof(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("json-20240303.jar", workflow)
        self.assertIn("3cf6cd6892e32e2b4c1c39e0f52f5248a2f5b37646fdfbb79a66b46b618414ed", workflow)
        self.assertLess(workflow.index("json-20240303.jar"),
                        workflow.index("python phone/tests/run_catalog_poc.py"))

    def test_catalog_proof_verifies_json_jar_hash(self):
        runner = runpy.run_path(str(PHONE / "tests" / "run_catalog_poc.py"))
        with tempfile.TemporaryDirectory() as directory:
            jar = Path(directory) / "json.jar"
            jar.write_bytes(b"synthetic jar")
            digest = hashlib.sha256(jar.read_bytes()).hexdigest()
            runner["verify_jar"](jar, digest)
            with self.assertRaises(ValueError):
                runner["verify_jar"](jar, "0" * 64)

    def test_ci_builds_with_api_36(self):
        workflow = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
        self.assertIn("platforms;android-36", workflow)
        self.assertIn("build-tools;36.0.0", workflow)


if __name__ == "__main__":
    unittest.main()


class AndroidRound2HardeningTests(unittest.TestCase):
    def test_version_chip_is_dynamic_not_hardcoded(self):
        activity = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                    "MainActivity.java").read_text(encoding="utf-8")
        self.assertNotIn('verChip.setText("v4.', activity)
        self.assertIn("appVersionName()", activity)
        self.assertIn("getPackageInfo", activity)

    def test_first_run_empty_dialog_has_immediate_start(self):
        activity = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                    "MainActivity.java").read_text(encoding="utf-8")
        self.assertIn('setPositiveButton("立即启动"', activity)
        # Dialog CTA must use the VPN-consent-aware entry (fresh installs need prepare()).
        seg = activity.split('setPositiveButton("立即启动"', 1)[1].split("})", 1)[0]
        self.assertIn("startWithVpnConsent()", seg)
        self.assertNotIn("applyStart(", seg)

    def test_pin_reload_is_inplace_with_rollback_not_full_restart(self):
        service = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ProxyVpnService.java").read_text(encoding="utf-8")
        self.assertIn("applyPinsInPlace", service)
        self.assertIn("rollbackCoreLocked", service)
        self.assertIn("lastAppliedConfigJson", service)
        # pinChangedReload must never force a full startVpn teardown path
        tail = service.split("private void pinChangedReload", 1)[1].split("}", 1)[0]
        self.assertNotIn("requestReload", tail)
        self.assertIn("requestPinApply", tail)
        # network pin check captures generation before sleeping
        seg = service.split("private void triggerNetworkPinCheck", 1)[1].split("private void startTrafficPoll", 1)[0]
        self.assertIn("final int gen = maintGen.get();", seg)
        self.assertLess(seg.index("final int gen = maintGen.get();"), seg.index("Thread.sleep(3000)"))

    def test_traffic_rate_uses_delta_not_cumulative_totals(self):
        service = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ProxyVpnService.java").read_text(encoding="utf-8")
        seg = service.split("private void startTrafficPoll", 1)[1].split("private void stopTrafficPoll", 1)[0]
        self.assertIn("prevUp", seg)
        self.assertIn("prevDown", seg)
        self.assertIn("long delta", seg)


class AndroidSecurityAndIdempotencyTests(unittest.TestCase):
    def test_vpn_service_is_not_exported_and_requires_bind_permission(self):
        manifest = (PHONE / "AndroidManifest.xml").read_text(encoding="utf-8")
        seg = manifest.split('android:name=".ProxyVpnService"', 1)[1].split("</service>", 1)[0]
        self.assertIn('android:exported="false"', seg)
        self.assertIn('android:permission="android.permission.BIND_VPN_SERVICE"', seg)

    def test_same_selection_start_is_idempotent_guard_present(self):
        service = (PHONE / "src" / "com" / "luhui" / "phoneproxy" /
                   "ProxyVpnService.java").read_text(encoding="utf-8")
        self.assertIn("state == STATE_RUNNING && sel.equals(currentSelection) && !force", service)
        self.assertIn("代理已在运行且节点未变，保持当前连接", service)
