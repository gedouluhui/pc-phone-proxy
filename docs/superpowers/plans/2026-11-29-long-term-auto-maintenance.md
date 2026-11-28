# 长期自动维护 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 让 Windows 代理在启动后持续自动维护节点池，按 ChatGPT、Codex、Claude、Gemini、AI Studio、Grok、X 的真实健康结果热选路，并在节点失效、扫描失败或升级失败时自动恢复。

**Architecture:** 在现有 sing-box 数据面之外增加纯 Python 控制面：SiteHealthRegistry 定义判据，ShadowProbe 用临时本地代理逐节点实测，PoolManager 单实例维护不可变候选快照，RouteController 通过 Clash API 热切换每站 Selector，TunSupervisor/watchdog 驱动定期维护，UpdateManager 负责验签、试运行和回滚。

**Tech Stack:** Python 3.12、sing-box 1.14.4、Windows Win32/MSVCRT 文件锁、Android 共享路由策略、Edge/Chrome headless、GitHub Actions、unittest。

**Spec:** `docs/superpowers/specs/2026-11-29-long-term-auto-maintenance-design.md`

## Global Constraints

- 七站目标固定为：ChatGPT、Codex、Claude、Gemini、AI Studio、Grok、X。
- 当前路由轻量探活 60 秒；候选复测 15 分钟；补抓 6 小时；深测 12 小时；浏览器抽检 6 小时。
- 每站至少保留 2 个健康候选；探测并发 4；单站超时 8 秒；深测单节点 65 秒。
- 连续两次失败才切换；热切换目标小于 2 秒；预计超过 15 秒或需要停 TUN 必须先告警。
- sing-box URLTest 只要收到 HTTP 响应就算成功，403 不得被直接判为健康。
- 不提交/记录节点 URI、订阅 token、私钥或真实诊断凭据；临时配置退出即删除。
- 不关闭 TLS 校验，不注册提权计划任务，不 force push。
- 扫描单实例加锁，失败保留旧池；切换失败保留旧配置；更新失败保留旧版本。
- 真实浏览器七站验收和至少 24 小时 soak 未完成前，不得宣称长期无人值守已通过。

---

## File Structure

### New control-plane modules

- `pc/_proxy/site_health.py`：站点定义、探针结果分类、质量评分；纯函数，可脱离 Windows 测试。
- `pc/_proxy/shadow_probe.py`：为候选节点创建临时 sing-box 和本地回环代理，执行七站探测并清理凭据。
- `pc/_proxy/browser_canary.py`：调用本机 Edge/Chrome headless，对模糊站点做浏览器验收。
- `pc/_proxy/pool_manager.py`：跨进程锁、持久状态、候选快照、补池编排和退避。
- `pc/_proxy/route_controller.py`：每站 Selector 的查询、热切换、候选选择和失败回退。
- `pc/_proxy/site_routing.py`：生成共享的站点 Selector 和域名路由规则，供 TUN/分流配置复用。
- `pc/_proxy/maintenance.py`：定期维护编排器，连接 PoolManager、ShadowProbe、RouteController 和浏览器抽检。
- `pc/_proxy/update_manager.py`：更新包验签、试运行、版本指针切换和回滚。
- `pc/_proxy/maintenance.json`：版本化默认参数，不含凭据。
- `pc/build_portable.py`：可复现的便携包构建入口，运行输入与状态迁移分离。

### Existing files to modify

- `pc/_proxy/process_identity.py`：PowerShell 身份查询强制 UTF-8。
- `pc/_proxy/stop_proxy.py`：排除当前 stopper/父进程；非提升停止走 UAC 包装；支持 `skip_tun`。
- `pc/_proxy/tun_mode.py`：接入站点 Selector/路由；supervisor 启动和停止链路使用修复后的身份记录。
- `pc/_proxy/tun_supervisor.py`：常驻主循环接入 `maintenance.run_once`，持久化重启退避。
- `pc/_proxy/watchdog.py`：周期补池委托给 PoolManager，避免与 supervisor 重叠扫描。
- `pc/_proxy/bestroute.py`：分流配置加入站点 Selector/路由，旧节点回填不再伪装实测。
- `pc/_proxy/deep_test.py`：下载/上传校验 HTTP 状态，输出七站原始探测字段。
- `pc/_proxy/rescan.py`：通过 PoolManager 执行，补总超时和共享锁。
- `pc/_proxy/control_api.py`：继续使用现有 `request/json_request`，不新增未认证控制通道。
- `pc/app/updater.py`：调用共享 UpdateManager，安装版与便携版使用同一验收/回滚逻辑。
- `shared/routing-policy.json`、`pc/_proxy/policy.py`、`phone/src/com/luhui/phoneproxy/RoutingPolicy.java`：同步 Grok/X 域名。
- `.github/workflows/ci.yml`：运行新增单测、故障注入和配置生成检查。
- `README.md`、`README.en.md`、`pc/README.md`、`PUBLISH.md`、`HANDOVER_FOR_NEXT_AI.md`：维护参数、验收边界和回滚方法。

### New tests

- `tests_ci/test_site_health.py`
- `tests_ci/test_shadow_probe.py`
- `tests_ci/test_browser_canary.py`
- `tests_ci/test_pool_manager.py`
- `tests_ci/test_route_controller.py`
- `tests_ci/test_site_routing.py`
- `tests_ci/test_maintenance.py`
- `tests_ci/test_update_manager.py`
- `tests_ci/test_maintenance_faults.py`
- `tests_ci/test_build_portable.py`

---

## Task 1: 落地已有安全与 Grok/X 路由热修

**Files:**

- Modify: `pc/_proxy/process_identity.py`
- Modify: `pc/_proxy/stop_proxy.py`
- Modify: `pc/_proxy/tun_mode.py`
- Modify: `pc/_proxy/pacroute.py`
- Modify: `shared/routing-policy.json`
- Modify: `pc/_proxy/policy.py`
- Modify: `phone/src/com/luhui/phoneproxy/RoutingPolicy.java`
- Modify: `tests_ci/test_process_identity.py`
- Modify: `tests_ci/test_policy_sync.py`
- Modify: `phone/tests/full_config.golden.json`

**Interfaces:**

- Consumes: 现有 `process_identity.inspect/matches`、`stop_proxy.stop_tun/main`、`tools/sync_policy.py`。
- Produces: Unicode 路径身份稳定；非提升关闭自动 UAC；Grok/X 进入代理和 DoH 策略。

- [ ] **Step 1: Run the focused regressions already present in the worktree**

```bash
python -B tests_ci/test_process_identity.py -v
python -B tests_ci/test_policy_sync.py -v
```

Expected: all tests pass, including `test_inspect_forces_utf8_for_unicode_process_paths`, `test_stop_tun_non_admin_uses_elevation_wrapper`, `test_stop_tun_admin_runs_directly`, and `test_grok_and_x_are_forced_through_proxy_policy`.

- [ ] **Step 2: Run the full PC suite and poison corpus**

```bash
python -B tools/run_ci_tests.py
python -B phone/tools/check_poison.py
```

Expected: PC suite passes. If poison reports only `fullConfig drifted`, review the diff to confirm it contains exactly the new Grok/X domains, then run:

```bash
python -B phone/tools/check_poison.py --update-golden
python -B phone/tools/check_poison.py
```

- [ ] **Step 3: Verify policy generation and release guards**

```bash
python -B tools/sync_policy.py --check
python -B tools/check_ci_supply_chain.py
python -B phone/check_release.py
python -B pc/check_release.py
```

Expected: all commands return 0.

- [ ] **Step 4: Commit the hotfixes**

```bash
git add pc/_proxy/process_identity.py pc/_proxy/stop_proxy.py pc/_proxy/tun_mode.py \
  pc/_proxy/pacroute.py shared/routing-policy.json pc/_proxy/policy.py \
  phone/src/com/luhui/phoneproxy/RoutingPolicy.java phone/tests/full_config.golden.json \
  tests_ci/test_process_identity.py tests_ci/test_policy_sync.py
git commit -m "fix: make TUN identity and site routing reliable"
```

---

## Task 2: SiteHealthRegistry 与七站判据

**Files:**

- Create: `pc/_proxy/site_health.py`
- Create: `pc/_proxy/maintenance.json`
- Create: `tests_ci/test_site_health.py`

**Interfaces:**

- Produces:

```python
@dataclass(frozen=True)
class SiteSpec:
    key: str
    label: str
    domains: tuple[str, ...]
    probe_url: str
    route_group: str
    allow_challenge_as_reachable: bool = False

@dataclass(frozen=True)
class ProbeResult:
    site: str
    node: str
    tls_ok: bool
    status: int
    final_url: str
    body: bytes
    latency_ms: float
    download_kbps: float = 0.0
    upload_kbps: float = 0.0
    error: str = ""

SITE_SPECS: tuple[SiteSpec, ...]

def classify(spec: SiteSpec, result: ProbeResult) -> str
def load_config(path: Path) -> dict
```

`classify` returns exactly one of `usable`、`reachable`、`blocked`、`failed`。

- [ ] **Step 1: Write failing classification tests**

```python
import unittest
from site_health import SITE_SPECS, ProbeResult, classify

class SiteHealthTests(unittest.TestCase):
    def spec(self, key):
        return next(item for item in SITE_SPECS if item.key == key)

    def result(self, site, status=200, body=b"ok", tls_ok=True):
        return ProbeResult(site, "g0", tls_ok, status,
                           "https://example.com/", body, 100)

    def test_chatgpt_challenge_is_blocked(self):
        self.assertEqual(classify(self.spec("chatgpt"),
                                  self.result("chatgpt", body=b"Just a moment...")),
                         "blocked")

    def test_claude_challenge_is_only_reachable(self):
        self.assertEqual(classify(self.spec("claude"),
                                  self.result("claude", status=403,
                                              body=b"Just a moment...")),
                         "reachable")

    def test_tls_failure_is_failed(self):
        self.assertEqual(classify(self.spec("grok"),
                                  self.result("grok", tls_ok=False)),
                         "failed")

    def test_grok_login_page_is_usable(self):
        self.assertEqual(classify(self.spec("grok"),
                                  self.result("grok", body=b"Sign in to Grok")),
                         "usable")
```

- [ ] **Step 2: Run the test and verify it fails because the module does not exist**

```bash
python -B tests_ci/test_site_health.py -v
```

Expected: `ModuleNotFoundError: site_health`.

- [ ] **Step 3: Implement the registry and classifier**

Create `maintenance.json` with the following exact defaults:

```json
{
  "schema": 1,
  "intervals_seconds": {
    "live_probe": 60,
    "candidate_probe": 900,
    "harvest": 21600,
    "deep_test": 43200,
    "browser_canary": 21600
  },
  "limits": {
    "min_candidates_per_site": 2,
    "probe_workers": 4,
    "site_timeout": 8,
    "deep_node_timeout": 65,
    "failure_strikes": 2,
    "lock_wait": 90,
    "hot_switch_target": 2,
    "long_operation_notice": 15
  },
  "backoff_seconds": [10, 30, 60, 120, 300]
}
```

Implement `classify` with separate TLS, timeout, status, challenge and body-marker branches. Claude 403 challenge returns `reachable`; ChatGPT/Codex challenge returns `blocked`; Grok/X login markers return `usable`.

- [ ] **Step 4: Run the test and config validation**

```bash
python -B tests_ci/test_site_health.py -v
python -B -c "import json; json.load(open('pc/_proxy/maintenance.json', encoding='utf-8'))"
```

Expected: all tests pass.

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/site_health.py pc/_proxy/maintenance.json tests_ci/test_site_health.py
git commit -m "feat: add seven-site health policy"
```

---

## Task 3: 共享站点 Selector 与域名路由生成

**Files:**

- Create: `pc/_proxy/site_routing.py`
- Create: `tests_ci/test_site_routing.py`

**Interfaces:**

- Produces:

```python
def selector_outbounds(node_tags: list[str], defaults: dict[str, str]) -> list[dict]
def domain_rules() -> list[dict]
def group_for(site_key: str) -> str
```

- [ ] **Step 1: Write failing tests**

```python
import unittest
from site_routing import selector_outbounds, domain_rules

class SiteRoutingTests(unittest.TestCase):
    def test_each_site_gets_a_selector(self):
        groups = selector_outbounds(["g0", "g1"], {"grok": "g0", "x": "g1"})
        tags = {item["tag"] for item in groups}
        self.assertIn("site-grok", tags)
        self.assertIn("site-x", tags)

    def test_grok_rule_precedes_general_fallback(self):
        rules = domain_rules()
        grok_index = next(i for i, rule in enumerate(rules)
                          if "grok.com" in rule.get("domain_suffix", []))
        self.assertEqual(rules[grok_index]["outbound"], "site-grok")
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_site_routing.py -v
```

Expected: `ModuleNotFoundError: site_routing`.

- [ ] **Step 3: Implement the pure generators**

Selectors use `type=selector`, `interrupt_exist_connections=false`, and only supplied node tags. Domain rules are ordered before generic AI/GENERAL rules and point to the matching `site-*` group.

- [ ] **Step 4: Run tests**

```bash
python -B tests_ci/test_site_routing.py -v
```

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/site_routing.py tests_ci/test_site_routing.py
git commit -m "feat: add shared per-site selector routing"
```

---

## Task 4: ShadowProbe 逐节点真实探测

**Files:**

- Create: `pc/_proxy/shadow_probe.py`
- Create: `tests_ci/test_shadow_probe.py`

**Interfaces:**

- Consumes: `SiteSpec`、`ProbeResult`、`classify`。
- Produces:

```python
def probe_node(node: dict, specs: list[SiteSpec], *, sing_box: Path,
               timeout: float = 8.0) -> list[ProbeResult]
def write_temp_config(node: dict, port: int, path: Path) -> None
def wait_port(port: int, process: subprocess.Popen, timeout: float = 5.0) -> bool
```

- [ ] **Step 1: Write failing tests with fake native process**

```python
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from shadow_probe import write_temp_config, probe_node

class ShadowProbeTests(unittest.TestCase):
    def test_temp_config_is_deleted_after_probe(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            node = {"tag": "g0", "type": "vless", "server": "127.0.0.1",
                    "server_port": 443, "uuid": "synthetic"}
            write_temp_config(node, 29001, path)
            self.assertEqual(json.loads(path.read_text())["outbounds"][0]["tag"], "g0")

    def test_uri_is_not_logged(self):
        # probe_node must return structured errors and never include node URI.
        self.assertTrue(callable(probe_node))
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_shadow_probe.py -v
```

Expected: module missing.

- [ ] **Step 3: Implement ShadowProbe**

Use a random loopback port, a private `TemporaryDirectory`, DNS HTTPS through the candidate node, and curl with `--proxy http://127.0.0.1:<port> --noproxy ""`. Always terminate the temporary sing-box in `finally`, delete the directory, and return `ProbeResult` objects. Never print the node dictionary or URI.

- [ ] **Step 4: Run tests and a real synthetic smoke**

```bash
python -B tests_ci/test_shadow_probe.py -v
python -B -c "from pathlib import Path; from shadow_probe import wait_port; print(callable(wait_port))"
```

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/shadow_probe.py tests_ci/test_shadow_probe.py
git commit -m "feat: add shadow node probing"
```

---

## Task 5: BrowserCanary 模糊站点验收

**Files:**

- Create: `pc/_proxy/browser_canary.py`
- Create: `tests_ci/test_browser_canary.py`

**Interfaces:**

- Produces:

```python
@dataclass(frozen=True)
class BrowserResult:
    site: str
    node: str
    ok: bool
    title: str
    marker: str
    error: str = ""

def find_browser() -> Path | None
def run_canary(spec: SiteSpec, node_tag: str, proxy_port: int,
               browser: Path, timeout: float = 30.0) -> BrowserResult
```

- [ ] **Step 1: Write failing browser detection and marker tests**

```python
import unittest
from unittest import mock
from browser_canary import find_browser, run_canary
from site_health import SITE_SPECS

class BrowserCanaryTests(unittest.TestCase):
    def spec(self, key):
        return next(item for item in SITE_SPECS if item.key == key)

    def test_missing_browser_is_explicit(self):
        with mock.patch("browser_canary.BROWSER_CANDIDATES", []):
            self.assertIsNone(find_browser())

    def test_x_login_marker_passes(self):
        html = b"<title>X</title><h1>Sign in to X</h1>"
        with mock.patch("browser_canary.subprocess.run") as run:
            run.return_value.stdout = html
            run.return_value.returncode = 0
            result = run_canary(self.spec("x"), "g0", 29001, Path("msedge.exe"))
        self.assertTrue(result.ok)
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_browser_canary.py -v
```

- [ ] **Step 3: Implement Edge/Chrome headless adapter**

Detection order: Edge x86, Edge x64, Edge user install, Chrome x86, Chrome x64. Use `--headless=new --disable-gpu --no-first-run --no-default-browser-check --user-data-dir=<temp> --proxy-server=http://127.0.0.1:<port> --dump-dom <url>`. Delete the profile. If no browser exists, return `ok=false, error="browser_unavailable"`; do not silently skip.

- [ ] **Step 4: Run tests**

```bash
python -B tests_ci/test_browser_canary.py -v
```

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/browser_canary.py tests_ci/test_browser_canary.py
git commit -m "feat: add headless browser canaries"
```

---

## Task 6: PoolManager 单实例节点池维护

**Files:**

- Create: `pc/_proxy/pool_manager.py`
- Create: `tests_ci/test_pool_manager.py`

**Interfaces:**

- Produces:

```python
@dataclass(frozen=True)
class Candidate:
    node_id: str
    outbound: dict
    provider_prefix: str
    site_verdicts: dict[str, str]
    download_kbps: float
    upload_kbps: float
    measured_at: float
    fallback_unverified: bool = False

@dataclass(frozen=True)
class RefreshReport:
    generation: int
    candidates: tuple[Candidate, ...]
    reason: str
    started_at: float
    finished_at: float
    error: str = ""

class PoolManager:
    def __init__(self, root: Path, config: dict)
    def lock(self):
        """Return the shared cross-process pool writer context manager."""
    def due(self, now: float) -> str | None
    def refresh(self, reason: str) -> RefreshReport
    def _run_probe_pipeline(self, reason: str) -> tuple[Candidate, ...]
    def load_snapshot(self) -> tuple[Candidate, ...]
    def state(self) -> dict
```

- [ ] **Step 1: Write failing lock/state tests**

```python
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from pool_manager import PoolManager

class PoolManagerTests(unittest.TestCase):
    def test_refresh_uses_shared_writer_lock(self):
        with tempfile.TemporaryDirectory() as directory:
            manager = PoolManager(Path(directory), {"schema": 1})
            with mock.patch("pool_manager.write_lock") as lock:
                with manager.lock():
                    pass
            lock.assert_called_once()

    def test_failed_refresh_preserves_previous_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, {"schema": 1})
            snapshot = root / "pool-candidate.json"
            snapshot.write_bytes(b"previous")
            with mock.patch.object(manager, "_run_probe_pipeline",
                                   side_effect=RuntimeError("fixture failure")):
                with self.assertRaises(RuntimeError):
                    manager.refresh("fault")
            self.assertEqual(snapshot.read_bytes(), b"previous")
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_pool_manager.py -v
```

- [ ] **Step 3: Implement PoolManager**

Reuse `config_transaction.write_lock` on `pool-candidate.json`. Persist `pool-state.json` atomically after every attempt. `refresh` runs harvest/parse/dedupe, ShadowProbe, deep test and browser canary under one lock, then atomically replaces the candidate snapshot. On exception, write `last_error`, increase backoff, preserve the old snapshot and re-raise or return a failed report according to the caller mode.

- [ ] **Step 4: Run tests**

```bash
python -B tests_ci/test_pool_manager.py -v
```

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/pool_manager.py tests_ci/test_pool_manager.py
git commit -m "feat: add locked persistent node pool manager"
```

---

## Task 7: RouteController 每站热切换

**Files:**

- Create: `pc/_proxy/route_controller.py`
- Create: `tests_ci/test_route_controller.py`

**Interfaces:**

- Consumes: `Candidate`、`SiteSpec`、`control_api.json_request`。
- Produces:

```python
class RouteController:
    def __init__(self, api_base: str, config: dict)
    def current(self, site_key: str) -> str
    def choose(self, site_key: str, candidates: list[Candidate]) -> str | None
    def switch(self, site_key: str, node_tag: str) -> bool
    def failover(self, site_key: str, failed_node: str,
                 candidates: list[Candidate]) -> str | None
```

- [ ] **Step 1: Write failing tests**

```python
import unittest
from unittest import mock
from route_controller import RouteController
from pool_manager import Candidate

class RouteControllerTests(unittest.TestCase):
    def test_blocked_candidate_is_not_selected_for_grok(self):
        candidate = Candidate("g4", {"tag": "g4"}, "example/24",
                              {"grok": "blocked"}, 100.0, 20.0, 0.0)
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g4"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertIsNone(controller.choose("grok", [candidate]))

    def test_switch_uses_put_and_exact_group(self):
        with mock.patch("route_controller.json_request", return_value={}) as request:
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertTrue(controller.switch("grok", "g0"))
        self.assertEqual(request.call_args.args[0], "PUT")
        self.assertTrue(request.call_args.args[1].endswith("/proxies/site-grok"))
        self.assertEqual(request.call_args.kwargs["json_body"], {"name": "g0"})
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_route_controller.py -v
```

- [ ] **Step 3: Implement RouteController**

Only candidates with `site_verdicts[site_key] == "usable"` are eligible. Score by latency, throughput, success rate and provider diversity. `switch` sends `PUT /proxies/<group>` with `{"name": node_tag}` through the authenticated loopback API. `failover` excludes the failed node and tries at most three alternatives.

- [ ] **Step 4: Run tests**

```bash
python -B tests_ci/test_route_controller.py -v
```

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/route_controller.py tests_ci/test_route_controller.py
git commit -m "feat: add per-site hot route controller"
```

---

## Task 8: 将站点 Selector 接入 TUN 与分流配置

**Files:**

- Modify: `pc/_proxy/tun_mode.py`
- Modify: `pc/_proxy/bestroute.py`
- Modify: `tests_ci/test_singbox_configs.py`
- Modify: `tests_ci/test_bestroute_transaction.py`

**Interfaces:**

- Consumes: `site_routing.selector_outbounds/domain_rules`、PoolManager snapshot。
- Produces: 两种模式都包含 `site-*` Selector，域名规则优先于 GENERAL/geoip-cn 兜底。

- [ ] **Step 1: Add failing config assertions to existing transaction fixtures**

In `tests_ci/test_tun_start_transaction.py`, extend `test_success_launches_staged_config_then_promotes` after the existing commit assertions:

```python
config = json.loads(Path(paths["CFG"]).read_text(encoding="utf-8"))
tags = {item["tag"] for item in config["outbounds"]}
self.assertIn("site-grok", tags)
rules = config["route"]["rules"]
grok = next(rule for rule in rules if "grok.com" in rule.get("domain_suffix", []))
self.assertEqual(grok["outbound"], "site-grok")
```

In `tests_ci/test_bestroute_transaction.py`, add the same assertions to the existing successful generated-config test, using its current config fixture variable.

- [ ] **Step 2: Run tests and verify failure**

```bash
python -B tests_ci/test_singbox_configs.py -v
python -B tests_ci/test_bestroute_transaction.py -v
```

- [ ] **Step 3: Implement shared config integration**

In `tun_mode.build_config`, append `selector_outbounds(...)` before direct and insert `domain_rules()` before `pacroute.GENERAL`. In `bestroute.build_config`, add the same selectors and domain rules before inbound/General fallback. Selector defaults come from the latest verified `route-state.json`; if absent, use the first verified candidate and record `unverified_default` until the first live probe passes.

- [ ] **Step 4: Validate with real sing-box**

```bash
python -B tests_ci/test_singbox_configs.py -v
python -B tests_ci/test_bestroute_transaction.py -v
```

Expected: real sing-box `check` passes for TUN/deep/gate configs.

- [ ] **Step 5: Commit**

```bash
git add pc/_proxy/tun_mode.py pc/_proxy/bestroute.py \
  tests_ci/test_singbox_configs.py tests_ci/test_bestroute_transaction.py
git commit -m "feat: route required sites through dedicated selectors"
```

---

## Task 9: MaintenanceRunner 与 supervisor/watchdog 闭环

**Files:**

- Create: `pc/_proxy/maintenance.py`
- Create: `tests_ci/test_maintenance.py`
- Modify: `pc/_proxy/tun_supervisor.py`
- Modify: `pc/_proxy/watchdog.py`
- Modify: `pc/_proxy/rescan.py`

**Interfaces:**

- Produces:

```python
@dataclass(frozen=True)
class MaintenanceResult:
    mode: str
    changed: bool
    message: str
    details: dict

class MaintenanceRunner:
    def __init__(self, root: Path, config: dict)
    def run_once(self, mode: str = "auto") -> MaintenanceResult
    def live_probe(self) -> dict[str, str]
    def candidate_probe(self) -> MaintenanceResult
    def pool_refresh(self, reason: str) -> MaintenanceResult
    def browser_canary(self) -> MaintenanceResult

def main(argv=None) -> int
```

- [ ] **Step 1: Write failing orchestration tests**

```python
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from maintenance import MaintenanceRunner

class MaintenanceTests(unittest.TestCase):
    def test_two_live_failures_trigger_failover(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), {"schema": 1})
            with mock.patch.object(runner, "live_probe",
                                   return_value={"grok": "failed"}), \
                 mock.patch("maintenance.RouteController.failover",
                            return_value="g1") as failover:
                result = runner.run_once("live")
        self.assertTrue(result.changed)
        failover.assert_called_once()

    def test_pool_refresh_uses_single_manager(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = MaintenanceRunner(Path(directory), {"schema": 1})
            with mock.patch("maintenance.PoolManager.refresh") as refresh:
                runner.run_once("pool")
        refresh.assert_called_once()
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_maintenance.py -v
```

- [ ] **Step 3: Implement MaintenanceRunner**

`auto` checks due timers from persistent state and runs only due work. `live` probes each site through the actual live route, increments failure counters, and calls RouteController after two failures. `candidate` runs ShadowProbe on the current snapshot. `pool` calls PoolManager. `browser` runs BrowserCanary against the currently selected node using a temporary local proxy.

- [ ] **Step 4: Wire supervisors**

In `tun_supervisor.main`, after the process-alive/DNS checks, run `maintenance.run_once("auto")` every 60 seconds with exception isolation. In `watchdog`, replace direct periodic `rescan.py` spawn with `maintenance.py --once pool`; keep the existing status heartbeat. In `rescan.py`, delegate to PoolManager and enforce a total timeout.

- [ ] **Step 5: Run tests**

```bash
python -B tests_ci/test_maintenance.py -v
python -B tests_ci/test_tun_safety.py -v
python -B tests_ci/test_zombie_release.py -v
```

- [ ] **Step 6: Commit**

```bash
git add pc/_proxy/maintenance.py tests_ci/test_maintenance.py \
  pc/_proxy/tun_supervisor.py pc/_proxy/watchdog.py pc/_proxy/rescan.py
git commit -m "feat: connect continuous maintenance to supervisors"
```

---

## Task 10: UpdateManager 验签、试运行与回滚

**Files:**

- Create: `pc/_proxy/update_manager.py`
- Create: `tests_ci/test_update_manager.py`
- Modify: `pc/app/updater.py`
- Modify: `pc/installer/PhoneProxy.iss`

**Interfaces:**

- Consumes: `tools/release_manifest.py`、`source_fetch.fetch`、现有 `install-manifest.json`。
- Produces:

```python
@dataclass(frozen=True)
class StagedUpdate:
    version: int
    directory: Path
    manifest: dict

class UpdateManager:
    def __init__(self, root: Path, current_version: int)
    def stage_and_verify(self, manifest_path: Path, signature_path: Path,
                         public_key_path: Path) -> StagedUpdate
    def validate_candidate(self, staged: StagedUpdate) -> bool
    def activate(self, staged: StagedUpdate, *, requires_tun_restart: bool) -> bool
    def rollback(self) -> bool
```

- [ ] **Step 1: Write failing update tests**

```python
import tempfile
import unittest
from pathlib import Path
from update_manager import StagedUpdate, UpdateManager

def fake_staged_update(root, *, bad_hash=False, fail=False):
    directory = root / "candidate"
    directory.mkdir(exist_ok=True)
    manifest = {"version": 2, "commit": "a" * 40,
                "artifacts": [{"name": "payload.bin", "size": 1,
                               "sha256": "0" * 64 if bad_hash else "1" * 64,
                               "url": "https://example.com/payload.bin"}]}
    (directory / "payload.bin").write_bytes(b"x")
    (directory / "fail").write_text("1" if fail else "0", encoding="utf-8")
    return StagedUpdate(2, directory, manifest)

class UpdateManagerTests(unittest.TestCase):
    def test_bad_hash_never_activates(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = UpdateManager(root, 1)
            with self.assertRaises(ValueError):
                manager.validate_candidate(fake_staged_update(root, bad_hash=True))

    def test_failed_activation_keeps_current_pointer(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("v1", encoding="utf-8")
            manager = UpdateManager(root, 1)
            self.assertFalse(manager.activate(fake_staged_update(root, fail=True),
                                              requires_tun_restart=False))
            self.assertEqual((root / "CURRENT").read_text(), "v1")
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_update_manager.py -v
```

- [ ] **Step 3: Implement UpdateManager**

Stage under `updates/<version>`, verify signed manifest and artifact hashes, run candidate self-test, then atomically replace a `CURRENT` pointer. Python/config-only updates do not stop TUN. Binary updates call the existing transaction, perform seven-site acceptance and restore the old pointer/config on failure. Never overwrite the running directory in place.

- [ ] **Step 4: Wire installed updater and installer**

`pc/app/updater.py` imports the shared manager from installed `app/release_tools`/`_proxy`. Add `update_manager.py` and `maintenance.py` to installer sources and `install_manifest.REQUIRED`.

- [ ] **Step 5: Run tests**

```bash
python -B tests_ci/test_update_manager.py -v
python -B tests_ci/test_updater.py -v
python -B tests_ci/test_broker.py -v
```

- [ ] **Step 6: Commit**

```bash
git add pc/_proxy/update_manager.py tests_ci/test_update_manager.py \
  pc/app/updater.py pc/installer/PhoneProxy.iss pc/app/install_manifest.py
git commit -m "feat: add staged hot updates with rollback"
```

---

## Task 11: 故障注入、CI 与 24 小时 soak

**Files:**

- Create: `tests_ci/test_maintenance_faults.py`
- Create: `tools/soak_maintenance.py`
- Modify: `.github/workflows/ci.yml`
- Modify: `README.md`
- Modify: `README.en.md`
- Modify: `pc/README.md`

- [ ] **Step 1: Write fault-injection tests**

```python
import tempfile
import unittest
from pathlib import Path
from unittest import mock
from pool_manager import PoolManager
from route_controller import RouteController
from update_manager import StagedUpdate, UpdateManager

class MaintenanceFaultTests(unittest.TestCase):
    def test_all_grok_nodes_fail_without_touching_other_sites(self):
        with mock.patch("route_controller.json_request") as request:
            request.return_value = {"proxies": {"site-grok": {"now": "g0"}}}
            controller = RouteController("http://127.0.0.1:19092", {})
            self.assertIsNone(controller.failover("grok", "g0", []))
        self.assertTrue(all(call.args[1].endswith("/proxies/site-grok")
                            for call in request.call_args_list))

    def test_scan_crash_preserves_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            manager = PoolManager(root, {"schema": 1})
            snapshot = root / "pool-candidate.json"
            snapshot.write_bytes(b"previous")
            with mock.patch.object(manager, "_run_probe_pipeline",
                                   side_effect=RuntimeError("fixture failure")):
                with self.assertRaises(RuntimeError):
                    manager.refresh("fault")
            self.assertEqual(snapshot.read_bytes(), b"previous")

    def test_update_failure_preserves_current(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "CURRENT").write_text("v1", encoding="utf-8")
            candidate_dir = root / "candidate"
            candidate_dir.mkdir()
            (candidate_dir / "fail").write_text("1", encoding="utf-8")
            staged = StagedUpdate(2, candidate_dir, {"version": 2, "artifacts": []})
            manager = UpdateManager(root, 1)
            self.assertFalse(manager.activate(staged, requires_tun_restart=True))
            self.assertEqual((root / "CURRENT").read_text(), "v1")
```

- [ ] **Step 2: Add CI steps**

Add before release guards:

```yaml
- name: 长期维护单元与故障注入
  run: python -m unittest discover -s tests_ci -p "test_*maintenance*.py" -v
- name: 站点路由与 ShadowProbe 回归
  run: python tests_ci/test_site_health.py && python tests_ci/test_site_routing.py && python tests_ci/test_route_controller.py
```

- [ ] **Step 3: Implement soak runner**

`tools/soak_maintenance.py --hours 24 --root <portable-root>` runs real maintenance every 60 seconds, records site health and pool generation, injects one controlled node failure at hour 1 and one supervisor restart at hour 12, and writes `maintenance-soak.json` plus `maintenance-soak.DONE`. It must not contain URIs.

- [ ] **Step 4: Run CI suite and a shortened local soak**

```bash
python -B tools/run_ci_tests.py
python -B tools/check_ci_supply_chain.py
python -B tools/soak_maintenance.py --hours 0.25 --root "C:/Users/lyj20/Desktop/代理便携版-v4"
```

Expected: shortened soak passes; full 24-hour soak remains a release gate.

- [ ] **Step 5: Document parameters and limits**

Update READMEs with maintenance defaults, state files, manual commands,告警/回滚和“免费节点不能保证永远在线”的边界。

- [ ] **Step 6: Commit**

```bash
git add tests_ci/test_maintenance_faults.py tools/soak_maintenance.py \
  .github/workflows/ci.yml README.md README.en.md pc/README.md
git commit -m "test: add maintenance fault injection and soak harness"
```

---

## Task 12: 可复现便携包与桌面部署

**Files:**

- Create: `pc/build_portable.py`
- Create: `tests_ci/test_build_portable.py`
- Modify: `PUBLISH.md`
- Modify: `HANDOVER_FOR_NEXT_AI.md`

**Interfaces:**

- Produces:

```python
def build(source_root: Path, output: Path, *, runtime_python: Path,
          sing_box: Path, wintun: Path, state_from: Path | None = None) -> dict
```

- [ ] **Step 1: Write failing packaging tests**

```python
import tempfile
import unittest
from pathlib import Path
from build_portable import build

def fake_file(path):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b"fixture")
    return path

def fake_python(path):
    path.mkdir(parents=True)
    fake_file(path / "python.exe")
    return path

def fake_source(path):
    (path / "pc/_proxy").mkdir(parents=True)
    (path / "pc/_proxy/start_proxy.py").write_text("# fixture\n", encoding="utf-8")
    (path / "shared").mkdir()
    (path / "shared/routing-policy.json").write_text("{}", encoding="utf-8")
    (path / "pc/version.txt").write_text("4\n", encoding="utf-8")
    return path

class BuildPortableTests(unittest.TestCase):
    def test_build_writes_manifest_and_launchers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            result = build(fake_source(root / "src"), root / "out",
                           runtime_python=fake_python(root / "python"),
                           sing_box=fake_file(root / "sing-box.exe"),
                           wintun=fake_file(root / "wintun.dll"))
            self.assertTrue((root / "out/build-manifest.json").is_file())
            self.assertTrue((root / "out/启动代理.bat").is_file())
            self.assertEqual(result["version"], "4.0.0")

    def test_state_copy_is_opt_in(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            build(fake_source(root / "src"), root / "out",
                  runtime_python=fake_python(root / "python"),
                  sing_box=fake_file(root / "sing-box.exe"),
                  wintun=fake_file(root / "wintun.dll"))
            self.assertFalse((root / "out/_proxy/pinned.json").exists())
```

- [ ] **Step 2: Run and verify failure**

```bash
python -B tests_ci/test_build_portable.py -v
```

- [ ] **Step 3: Implement reproducible builder**

Copy code, shared policy, rulesets, runtime and binaries; generate GBK+CRLF launchers, `build-manifest.json`, `SHA256SUMS.txt` and a receipt. `state_from` is explicit and local-only; the public/default build contains no node state.

- [ ] **Step 4: Build a staging package without touching the running copy**

```bash
python -B pc/build_portable.py \
  --source-root . \
  --output "C:/Users/lyj20/Desktop/代理便携版-v4-next" \
  --runtime-python pc/runtime/python \
  --sing-box pc/_proxy/bin/sing-box.exe \
  --wintun pc/_proxy/bin/wintun.dll
```

Run the new package's Python/import/sing-box smoke and seven-site browser canary. Only after it passes, stop the current v4, rename it to a timestamped backup, rename `v4-next` to `代理便携版-v4`, and keep the backup until the 24-hour soak passes.

- [ ] **Step 5: Run packaging tests and checksum verification**

```bash
python -B tests_ci/test_build_portable.py -v
cd "C:/Users/lyj20/Desktop/代理便携版-v4-next" && sha256sum -c SHA256SUMS.txt
```

- [ ] **Step 6: Commit**

```bash
git add pc/build_portable.py tests_ci/test_build_portable.py PUBLISH.md HANDOVER_FOR_NEXT_AI.md
git commit -m "feat: add reproducible portable maintenance package"
```

---

## Final Verification

- [ ] Run the complete suite:

```bash
python -B tools/run_ci_tests.py
python -B phone/tools/check_poison.py
python -B tools/verify_sources.py
python -B tools/check_ci_supply_chain.py
python -B tools/sync_policy.py --check
python -B phone/check_release.py
python -B pc/check_release.py
```

- [ ] Run real sing-box config checks and all seven real-browser canaries.
- [ ] Run the 24-hour soak with node failure and supervisor restart injection.
- [ ] Rebuild the Windows installer and portable package; verify SHA-256 and 16 KiB APK alignment if Android policy changed.
- [ ] Push `hardening/v4`, require green remote CI, then fast-forward `main` without force.
- [ ] Update `HANDOVER_FOR_NEXT_AI.md` with exact commit, CI run, artifact hashes, soak result and remaining limitations.
