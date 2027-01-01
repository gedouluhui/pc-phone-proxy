# -*- coding: utf-8 -*-
"""Periodic seven-site maintenance, candidate refresh and supervised failover."""
import argparse
import concurrent.futures
import contextlib
import dataclasses
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.parse
from pathlib import Path

from browser_canary import find_browser, run_canary
from config_transaction import TransactionError, write_lock
from control_secret import get_or_create
from pool_manager import PoolManager, _atomic_json
import ai_exit_guard
import google_gate
import probe_inbound
import region_rules
import site_guard
from route_controller import ANY_GROUP, ESCAPE_TAG, RouteController
from shadow_probe import _free_port, _USER_AGENT, probe_node, wait_port, write_temp_config
from site_health import SITE_SPECS, ProbeResult, classify, load_config, site_spec

import ai_exit_guard
import control_api


def _safe_console_stream():
    """Never abort a maintenance round with UnicodeEncodeError on cp1252 pipes."""
    import sys as _sys
    for _s in (getattr(_sys, "stdout", None), getattr(_sys, "stderr", None)):
        _rc = getattr(_s, "reconfigure", None)
        if callable(_rc):
            try:
                _rc(errors="replace")
            except Exception:
                pass


_safe_console_stream()


@dataclasses.dataclass(frozen=True)
class MaintenanceResult:
    mode: str
    changed: bool
    message: str
    details: dict


# 连续多少次「探针测不出来」之后按真的坏了处理。免费池里几乎所有节点都会被
# Cloudflare 挑战，如果把「探测不了」当成「节点坏了」，系统会永远在无意义地切节点；
# 但完全不降级又会让真故障永远不报，所以留一个上限。
INCONCLUSIVE_LIMIT = 6
# 由专用真页面 pin 守卫全权负责切换的站点：live_probe 只做观测记录，绝不改 selector。
GUARDED_AI_SITES = frozenset({"gemini", "aistudio", "chatgpt", "codex", "claude"})

# 同一站点两次浏览器复核之间的最小间隔（秒）。复核要起一次 sing-box + 一次
# headless 浏览器，live_probe 默认 60 秒一轮，不限频会一直拉浏览器。
RECHECK_MIN_INTERVAL = 600


def _read_json(path, default):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return dict(default)


def _api_base(root):
    config_name = "singbox_tun.json" if (root / "TUN_ACTIVE").is_file() else "singbox_pinned.json"
    data = _read_json(root / config_name, {})
    controller = data.get("experimental", {}).get("clash_api", {}).get("external_controller")
    controller = controller or "127.0.0.1:19092"
    if "://" not in controller:
        controller = "http://" + controller
    return controller


def _hidden_startupinfo():
    if os.name != "nt":
        return None
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    return startup


def _curl_live(spec, proxy_port, body_path, timeout):
    command = ["curl", "-sS", "-L", "--connect-timeout", str(max(1, int(timeout))),
               "--max-time", str(max(2, int(timeout) + 4)), "--max-filesize", "2097152",
               "-A", _USER_AGENT]
    env = dict(os.environ)
    if proxy_port:
        command += ["--proxy", "http://127.0.0.1:%d" % proxy_port, "--noproxy", ""]
    else:
        command += ["--noproxy", "*"]
        for key in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy",
                    "https_proxy", "all_proxy"):
            env.pop(key, None)
    command += ["-o", str(body_path), "-w",
                "%{http_code}|%{url_effective}|%{time_total}", spec.probe_url]
    try:
        result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                                errors="replace", env=env, timeout=timeout + 6,
                                creationflags=0x08000000 if os.name == "nt" else 0,
                                startupinfo=_hidden_startupinfo())
    except subprocess.TimeoutExpired:
        # 2026-12-10：这行以前没接住。节点掉到 2~30 KB/s 时访问 chatgpt.com
        # 必然超过 curl 的 --max-time，TimeoutExpired 直接抛到顶层，
        # **整轮维护当场中止**，看门狗一分钟后再拉起来、再撞一次 —— 用户看到的
        # 就是「自动维护好像完全失效了」。单个站点测不到是数据，不是事故。
        return 0, spec.probe_url, 0.0, b"", False, "timeout"
    except OSError as error:  # curl 不存在/被杀，同样只算这一次失败
        return 0, spec.probe_url, 0.0, b"", False, str(error)
    parts = (result.stdout or "").strip().split("|")
    status = int(parts[0]) if len(parts) >= 3 and parts[0].isdigit() else 0
    final_url = parts[1] if len(parts) >= 3 else spec.probe_url
    try:
        latency = float(parts[2]) * 1000.0 if len(parts) >= 3 else 0.0
    except ValueError:
        latency = 0.0
    try:
        body = body_path.read_bytes()[:2 * 1024 * 1024]
    except OSError:
        body = b""
    stderr = (result.stderr or "").strip()
    tls_ok = not any(word in stderr.lower() for word in ("schannel", "ssl", "tls"))
    error = "" if result.returncode == 0 else stderr[-200:] or "curl_rc_%d" % result.returncode
    return status, final_url, latency, body, tls_ok, error


class MaintenanceRunner:
    def __init__(self, root, config):
        self.root = Path(root)
        self.config = config
        self.pool = PoolManager(self.root, config)
        self.route = RouteController(_api_base(self.root), config)
        self.site_health_path = self.root / "site-health.json"
        self.route_state_path = self.root / "route-state.json"

    def _site_health(self):
        return _read_json(self.site_health_path,
                          {"schema": 1, "checked_at": 0, "sites": {}})

    def _route_state(self):
        return _read_json(self.route_state_path,
                          {"schema": 1, "last_candidate_at": 0,
                           "last_browser_at": 0, "sites": {}})

    def _save_route_state(self, updates, *, merge_maps=(), drop_preferred=()):
        """合并写 route-state.json。

        drop_preferred 的存在理由：merge 语义只能加不能删，而「这个站点已无可用
        专用出口」必须真的把 preferred 里的旧值删掉 —— 否则 tun_mode 每次重建
        都会把坏节点当成默认值（2026-12-01 用户机器上所有站点都钉在 maint-000000）。
        """
        with write_lock(str(self.route_state_path)):
            latest = self._route_state()
            for key, value in updates.items():
                if key in merge_maps and isinstance(value, dict):
                    current = latest.get(key)
                    if not isinstance(current, dict):
                        current = {}
                    current.update(value)
                    latest[key] = current
                else:
                    latest[key] = value
            if drop_preferred:
                preferred = latest.get("preferred")
                if isinstance(preferred, dict):
                    for key in drop_preferred:
                        preferred.pop(key, None)
            _atomic_json(self.route_state_path, latest)

    def _proxy_port(self):
        return None if (self.root / "TUN_ACTIVE").is_file() else 2090

    def _probe_live_site(self, spec):
        node = self.route.current(spec.key) or "live"
        with tempfile.TemporaryDirectory(prefix="phoneproxy-live-") as directory:
            body = Path(directory) / "body.bin"
            status, final_url, latency, content, tls_ok, error = _curl_live(
                spec, self._proxy_port(), body,
                float(self.config.get("limits", {}).get("site_timeout", 8)))
        return ProbeResult(spec.key, node, tls_ok, status, final_url,
                           content, latency, error=error)

    def _browser_recheck(self, spec, node_tag):
        """对「curl 探针判 failed」的反爬站点做一次真实浏览器复核。

        返回三态：
          "ok"           浏览器真的把站点打开了 -> 站点没问题
          "negative"     浏览器跑通了、但页面是挑战页/地区封锁/缺关键标记 -> 真失败
          "inconclusive" 找不到浏览器、起不了临时出口、浏览器自己崩了/超时
                        -> 探测能力不足，不能当成节点坏了

        为什么必须分开：curl 的 TLS 指纹不是浏览器，Cloudflare 在握手阶段就断连；
        2026-12-01 实测同一批 10 颗节点用 curl 访 claude 全失败，用 headless Edge
        则能过挑战页。把「探测不了」当成「节点坏了」，系统就会永远在无意义地切节点。

        临时出口复用 `_canary_results()`（也就是 `_shadow_for` 起的那套），
        不再另写一套 sing-box 启动逻辑。
        """
        browser = find_browser()
        if browser is None:
            return "inconclusive"
        outbound = self._live_outbound(node_tag)
        if not outbound:
            return "inconclusive"
        results = self._canary_results(outbound, node_tag, [spec], browser)
        if not results:
            return "inconclusive"
        result = results.get(spec.key)
        if result is None:
            return "inconclusive"
        if result.ok:
            return "ok"
        # browser_error / timeout / browser_exit 都是「浏览器自己没跑完」
        if result.error or result.marker in ("browser_error", "timeout", "browser_exit"):
            return "inconclusive"
        return "negative"

    def _site_pin_fresh(self, spec_key, now):
        """SitePinGuard 最近实测过且结论为 ok 时，live_probe 不抢它的 selector。

        chatgpt 与 codex 共用 site-chatgpt-codex；它们共用同一份 site_pin_chatgpt.json。
        """
        pin_site = {"chatgpt": "chatgpt", "codex": "chatgpt", "claude": "claude"}.get(spec_key)
        if not pin_site:
            return False
        try:
            data = json.loads((self.root / ("site_pin_%s.json" % pin_site)).read_text(encoding="utf-8"))
        except Exception:
            return False
        if not isinstance(data, dict):
            return False
        age = now - float(data.get("at") or 0)
        surfaces = data.get("surfaces") or {}
        return 0 <= age < 900 and surfaces.get(pin_site) == "ok" and bool(data.get("tag"))

    def live_probe(self):
        now = time.time()
        health = self._site_health()
        route_state = self._route_state()
        sites = health.setdefault("sites", {})
        verdicts = {}
        changed = False
        failovers = {}
        # 本轮已被占用的节点 + 需要从 preferred 里删掉的站点。单点故障的典型形态是
        # 「6 个站点全钉在同一颗节点上，而那颗节点对 claude 是 TLS 直接失败」，
        # 所以换节点时优先挑本轮还没被别的站点用到的。
        used_nodes = set()
        dropped = set()
        base_threshold = int(self.config.get("limits", {}).get("failure_strikes", 2))
        verified_threshold = int(self.config.get("limits", {}).get(
            "browser_verified_failure_strikes", 5))
        for spec in SITE_SPECS:
            result = self._probe_live_site(spec)
            verdict = classify(spec, result)
            previous = sites.get(spec.key, {})
            recheck = ""
            recheck_at = float(previous.get("recheck_at", 0) or 0)
            if verdict in ("failed", "inconclusive") and spec.needs_browser_confirmation:
                # 反爬站点先让真实浏览器复核：curl 判死很可能是探针的假阴性。
                # 复核要拉一次 sing-box + 一次浏览器（十几秒），live_probe 默认 60 秒
                # 一轮，不限频会把浏览器拉起来没完，所以同一站点 10 分钟内只复核一次。
                if now - recheck_at >= RECHECK_MIN_INTERVAL:
                    recheck = self._browser_recheck(spec, result.node)
                    recheck_at = now
                    if recheck == "ok":
                        verdict = "usable"
                    elif recheck == "inconclusive":
                        verdict = "inconclusive"
                    else:
                        # negative：浏览器跑通了，但页面是挑战页/地区封锁/缺标记，
                        # 这是真失败，可以计入 failures。
                        verdict = "failed"
                else:
                    # 限频期内不再拉浏览器，但也不能拿「curl 测不出来」当证据：
                    # 记为 inconclusive（未知），由 6 次上限决定什么时候认输。
                    recheck = "skipped"
                    verdict = "inconclusive"
            verdicts[spec.key] = verdict
            failures = int(previous.get("failures", 0) or 0)
            inconclusive = int(previous.get("inconclusive", 0) or 0)
            if verdict in ("failed", "blocked"):
                failures += 1
                inconclusive = 0
            elif verdict == "inconclusive":
                # 探测不了既不算坏也不算好：单独计数，攒够次数才降级成 failed，
                # 避免「真的坏了」永远不报。
                inconclusive += 1
                if inconclusive >= INCONCLUSIVE_LIMIT:
                    verdict = "failed"
                    verdicts[spec.key] = "failed"
                    failures += 1
                    inconclusive = 0
            else:
                failures = 0
                inconclusive = 0
            candidates = self.pool.load_snapshot() if verdict in (
                "failed", "blocked", "reachable") else ()
            threshold = base_threshold
            verified_at = float((route_state.get("browser_verified") or {}).get(
                result.node, 0) or 0)
            verification_ttl = float(self.config.get("limits", {}).get(
                "browser_verified_ttl_seconds", 21600))
            route_verified = bool(verified_at > 0
                                  and now - verified_at <= verification_ttl)
            if verdict == "reachable" and route_verified:
                verdict = "usable"
                verdicts[spec.key] = "usable"
                failures = 0
            if verdict in ("failed", "blocked") and (route_verified or any(
                    item.node_id == result.node
                    and self.route.is_browser_verified(item)
                    for item in candidates)):
                threshold = verified_threshold
            # 计数封顶：旧版会一路涨到 100/101，把报表污染成噪音，也让「连续失败
            # 多久」这件事失去意义（阈值上界就是 threshold*3）。
            failures = min(failures, threshold * 3)
            record = {"verdict": verdict, "status": result.status,
                      "latency_ms": round(result.latency_ms, 1),
                      "node": result.node, "failures": failures,
                      "inconclusive": inconclusive,
                      "checked_at": now, "error": result.error}
            if recheck:
                record["browser_recheck"] = recheck
            if recheck_at:
                record["recheck_at"] = recheck_at
            if result.node == "live":
                record["route_error"] = self.route.last_error
            if recheck == "ok" and result.node not in ("", "live"):
                # 浏览器真的打开了：这次复核结果就是最有价值的证据，记下来
                # （tun_mode 重建配置时会优先用 browser_verified 的节点）。
                route_state.setdefault("browser_verified", {})[result.node] = now
            # 当前节点「探测不了」但池里已有浏览器验证过可用的 claude 出口时，也升级：
            # 未知不等于好，能确认的出口优先。
            pin_managed = spec.key in GUARDED_AI_SITES or self._site_pin_fresh(spec.key, now)
            if pin_managed:
                record["managed_by"] = "pin_guard"
            if (not pin_managed and verdict in ("reachable", "inconclusive")
                    and spec.key == "claude"):
                verified = [item for item in candidates
                            if self.route.is_browser_verified(item)
                            and not item.fallback_unverified
                            and item.site_verdicts.get("claude") == "usable"]
                replacement = self.route.choose("claude", verified) if verified else None
                if (replacement and replacement != result.node
                        and self.route.switch(spec.key, replacement)
                        and self.route.current(spec.key) == replacement):
                    changed = True
                    failures = 0
                    record["failures"] = failures
                    record["node"] = replacement
                    route_state.setdefault("sites", {})[spec.key] = {
                        "node": replacement, "changed_at": now,
                        "reason": "browser_verified_upgrade"}
                    route_state.setdefault("preferred", {})[spec.key] = replacement
            # Gemini / AI Studio / ChatGPT / Claude 由专用真页面 pin 守卫独占切换权：
            # live_probe 的 curl 超时/429 只是弱证据，绝不能在这里把守卫钉好的出口换掉。
            if pin_managed:
                record["failures"] = min(failures, threshold * 3)
            elif failures >= threshold:
                # 仅 grok / x 等无专用 pin 守卫的站点走这条路，且绝不降级切到未验证节点。
                replacement = self.route.failover(spec.key, result.node, candidates,
                                                  avoid=tuple(used_nodes))
                if replacement and replacement != ESCAPE_TAG:
                    confirmed = (replacement != result.node
                                 and self.route.current(spec.key) == replacement)
                    if confirmed:
                        changed = True
                        failures = 0
                        record["failures"] = 0
                        record["node"] = replacement
                        failovers[spec.key] = replacement
                        route_state.setdefault("sites", {})[spec.key] = {
                            "node": replacement, "changed_at": now,
                            "reason": "live_probe_failure"}
                        route_state.setdefault("preferred", {})[spec.key] = replacement
                    else:
                        record["switch_unconfirmed"] = replacement
                else:
                    # 没有合格替代就保持当前出口（不释放到未验证的 grp-any、不清 preferred）。
                    record["reason"] = "keep_current_no_verified_replacement"
            sites[spec.key] = record
            if record["node"] not in ("live", "", ANY_GROUP):
                used_nodes.add(record["node"])
        health["checked_at"] = now
        _atomic_json(self.site_health_path, health)
        self._save_route_state(
            route_state, merge_maps=("preferred", "browser_verified", "sites"),
            drop_preferred=tuple(dropped))
        return {"verdicts": verdicts, "changed": changed, "failovers": failovers}

    def _canary_results(self, outbound, node_tag, specs, browser):
        """起一个只含该出口的临时 sing-box，用真实浏览器逐个访问 specs。

        返回 {spec.key: BrowserResult}；临时出口起不来/整体异常返回 {}（调用方据此
        判定「这次复核本身没做成」）。live_probe 的即时复核和 candidate_probe 的
        批量复核都走这里，避免两套「起 sing-box + 拉浏览器」的代码各自漂移。
        """
        timeout = float(self.config.get("limits", {}).get("long_operation_notice", 15)) + 15
        results = {}
        try:
            with self._shadow_for(outbound) as port:
                for spec in specs:
                    results[spec.key] = run_canary(spec, node_tag, port, browser,
                                                   timeout=timeout)
        except Exception:
            return {}
        return results

    def _browser_verify_candidate(self, candidate, ambiguous, browser):
        if browser is None or not ambiguous:
            return {}
        results = self._canary_results(candidate.outbound, candidate.node_id,
                                       ambiguous, browser)
        if not results:
            return {}
        return {spec.key: bool(results[spec.key].ok)
                for spec in ambiguous if spec.key in results}

    def candidate_probe(self):
        snapshot = self.pool.load_snapshot()
        if not snapshot:
            return MaintenanceResult("candidate", False, "no candidate snapshot", {})
        route_state = self._route_state()
        batch = max(1, int(self.config.get("limits", {}).get(
            "candidate_probe_batch", 6)))
        by_id = {item.node_id: item for item in snapshot}
        order = route_state.get("candidate_order")
        if (not isinstance(order, list)
                or len(order) != len(by_id)
                or set(order) != set(by_id)):
            ranked = sorted(snapshot, key=lambda item: (
                -(item.download_kbps + 1.5 * item.upload_kbps
                  - max(0.0, item.latency_ms - 400.0) / 20.0),
                item.provider_prefix, item.node_id))
            order = [item.node_id for item in ranked]
        ordered = [by_id[node_id] for node_id in order]
        batch = min(batch, len(ordered))
        cursor = int(route_state.get("candidate_cursor", 0) or 0) % len(ordered)
        selected = ordered[cursor:cursor + batch]
        if len(selected) < batch:
            selected += ordered[:batch - len(selected)]
        next_cursor = (cursor + batch) % len(ordered)
        sing_box = self.root / "bin" / "sing-box.exe"
        timeout = float(self.config.get("limits", {}).get("site_timeout", 8))
        workers = int(self.config.get("limits", {}).get("probe_workers", 4))
        browser = find_browser()

        def probe(candidate):
            results = probe_node(candidate.outbound, list(SITE_SPECS),
                                 sing_box=sing_box, timeout=timeout)
            verdicts = {spec.key: classify(spec, result)
                        for spec, result in zip(SITE_SPECS, results)}
            # inconclusive 也要交给浏览器：这正是「curl 测不出来但浏览器能开」的那类
            # 节点，复核通过就升级成 usable，否则保持「未知」而不是判死。
            ambiguous = [spec for spec in SITE_SPECS
                         if verdicts.get(spec.key) in ("reachable", "inconclusive")]
            browser_verified = self._browser_verify_candidate(
                candidate, ambiguous, browser)
            for site, ok in browser_verified.items():
                if ok:
                    verdicts[site] = "usable"
            latency = sum(result.latency_ms for result in results) / len(results) if results else 0.0
            now = time.time()
            verified_now = any(browser_verified.values())
            ttl = float(self.config.get("limits", {}).get(
                "browser_verified_ttl_seconds", 21600))
            keep_verification = bool(
                candidate.browser_verified and candidate.browser_verified_at > 0
                and now - candidate.browser_verified_at <= ttl)
            return dataclasses.replace(candidate, site_verdicts=verdicts,
                                       latency_ms=latency, measured_at=now,
                                       browser_verified=verified_now or keep_verification,
                                       browser_verified_at=(now if verified_now else
                                                             candidate.browser_verified_at
                                                             if keep_verification else 0.0))

        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            updated = tuple(pool.map(probe, selected))
        with self.pool.lock():
            state = self.pool.state()
            generation = int(state.get("generation", 0) or 0) + 1
            replacements = {item.node_id: item for item in updated}
            merged = tuple(replacements.get(item.node_id, item) for item in snapshot)
            _atomic_json(self.pool.candidate_path,
                         {"schema": 1, "generation": generation,
                          "created_at": time.time(),
                          "candidates": [dataclasses.asdict(item) for item in merged]})
            # 候选重测不是全量抓取：单独记时间，别把 harvest/deep_test 的时钟往后拨。
            state.update(generation=generation, last_candidate_probe_at=time.time())
            self.pool._save_state(state)
        route_state["last_candidate_at"] = time.time()
        route_state["candidate_cursor"] = next_cursor
        route_state["candidate_order"] = order
        self._save_route_state(
            # candidate/browser 两条路径不写 preferred：它们只更新自己的游标和实测时间，
            # 没真正切过 selector 就回写 preferred 会把旧值重新固化。
            route_state, merge_maps=("browser_verified", "sites"))
        return MaintenanceResult("candidate", True,
                                 "candidate snapshot refreshed",
                                 {"generation": generation, "candidates": len(merged),
                                  "probed": len(updated)})

    def _ensure_live_stack(self):
        """兜底：端口掉了就把上一份已验证的配置重新拉起来。

        2026-12-12 实测：自动维护判定「不健康」后调 bestroute --apply，而 bestroute
        是「先停旧栈、再起候选」；候选没过门禁、回滚又没起来时，一份本来能用的配置
        就被自己拆掉了 —— 用户侧是「突然全断，而且再也起不来」。
        任何一次重建之后都必须过这一关。
        """
        try:
            import proxyctl as _P
            if all(_P.listen_ok(p) for p in (2101, 2103, 2090)):
                return True
        except Exception:
            pass
        try:
            import bestroute as _B
            proc = _B.start(str(self.root / "singbox_pinned.json"))
            if proc is not None:
                self._guard_log("兜底恢复：已重新拉起上一份配置 pid=%s" % proc.pid)
                return True
            self._guard_log("兜底恢复失败：singbox_pinned.json 起不来（配置本身有问题）")
        except Exception as error:
            self._guard_log("兜底恢复异常：%r" % (error,))
        return False

    def _tun_looks_healthy(self):
        """隧道还通不通 —— 通了就别重建。

        2026-12-12 实测：TUN 分支以前**无条件**写 REBUILD_REQUEST，于是每轮池子刷新
        都把正在工作的隧道拆掉重来。12:17 那次重建停在「已提交、网卡没起来」，
        结果 TUN 直接没了、外网全断。

        判据必须走 Clash 接口（在 sing-box 内部发起、由节点远端解析域名），
        不能在本机 curl：国内 DNS 被污染，`gstatic.com/generate_204` 直连也能
        返回 204（实测 0.2 秒），拿它当判据等于永远"健康"，反过来也会永远误判。
        """
        # delay 探针分不清 200 和 429；直接经隧道抓 Gemini 真页面，检查正文与地区封锁文案。
        # （只查 gemini.google.com，不用会被国内 DNS 污染的 gstatic 204。）
        for _ in range(2):
            status, final_url, body = ai_exit_guard._fetch(
                "https://gemini.google.com/app", None, 18, direct=True)
            if region_rules.classify_site_page("google_gemini", status, final_url, body) == "ok":
                return True
            time.sleep(1.0)
        # 直连探测拿不到（例如本地回环被策略拦截）再退回 Clash delay 兜底。
        base = _api_base(self.root)
        query = urllib.parse.urlencode(
            {"url": "https://gemini.google.com/app", "timeout": "25000"})
        try:
            data = control_api.json_request(
                "GET", "%s/proxies/grp-main/delay?%s" % (base, query), timeout=20)
            return int((data or {}).get("delay") or 0) > 0
        except Exception:
            return False

    def _speed_gap(self):
        """新池最快 vs 当前出口：返回 (best_kbps, current_kbps)。

        2026-12-14 01:5x：用户重扫出 746 KB/s 的节点，隧道却还在用 10 KB/s 那颗 ——
        因为 _tun_looks_healthy() 只判「通不通」，能打开 gstatic 就算健康。
        判据里必须带吞吐，否则「扫到了」永远不等于「用上了」。
        """
        best, cur = 0.0, 0.0
        try:
            with open(os.path.join(str(self.root), "node_deep.json"), encoding="utf-8") as f:
                rows = (json.load(f) or {}).get("rows") or []
        except (OSError, ValueError):
            return 0.0, 0.0
        for row in rows:
            if row.get("dl_status") == 200:
                best = max(best, float(row.get("dl_kbps") or 0))
        try:
            with open(os.path.join(str(self.root), "singbox_tun.json"), encoding="utf-8") as f:
                cfg = json.load(f)
        except (OSError, ValueError):
            return best, 0.0
        speed = {str(r.get("server") or "").lower(): float(r.get("dl_kbps") or 0)
                 for r in rows}
        for out in cfg.get("outbounds") or []:
            if out.get("tag") in ("grp-any", "grp-google"):
                continue
            server = str(out.get("server") or "").lower()
            if server in speed:
                cur = max(cur, speed[server])
        return best, cur

    def _after_pool_refresh(self, reason="scheduled"):
        """后台池子刷新只补充候选与验证数据，绝不主动拆掉正在使用的隧道/分流栈。

        旧机制的问题：TUN 下「新池测速快 3 倍」就写 REBUILD_REQUEST 重建整隧道；
        分流下 2101 的 general 探针挂两次就 bestroute --apply 先停旧栈再启新栈 ——
        用户的 Gemini 明明在另一个钉选出口上用得好好的，也被迫跟着断流换节点。
        现在统一只落盘新候选池：运行中的 AI 出口由 pin 守卫经 Clash API 热切换维护；
        整栈只在进程真死（看门狗负责）或用户在界面/脚本显式重扫时重建。
        """
        print("[maintenance] 新候选池已落盘（reason=%s）；当前运行中的出口保持不动，"
              "由 AI 钉选守护按需热切换吸收新节点" % reason, flush=True)
        return

    def pool_lock(self):
        """Full pool refresh uses its own lock, never blocking fast AI guards."""
        return write_lock(str(self.root / "pool-refresh-run"))

    def spawn_pool_refresh(self, reason="scheduled"):
        """Spawn `maintenance.py --once pool` detached unless one is already running."""
        try:
            with self.pool_lock():
                pass
        except TransactionError:
            return False
        runtime_py = self.root.parent / "runtime" / "python" / "python.exe"
        executable = str(runtime_py) if runtime_py.is_file() else sys.executable
        script = Path(__file__).resolve()
        log_dir = self.root / "logs"
        log_dir.mkdir(parents=True, exist_ok=True)
        handle = open(log_dir / "maintenance_pool.log", "ab")
        try:
            creation = 0
            if os.name == "nt":
                creation = 0x00000008 | 0x00000200 | 0x08000000  # DETACHED | NEW_GROUP | NO_WINDOW
            proc = subprocess.Popen(
                [executable, str(script), "--root", str(self.root),
                 "--once", "pool", "--pool-reason", str(reason or "scheduled")],
                cwd=str(self.root), stdout=handle, stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL, creationflags=creation,
                close_fds=(os.name != "nt"))
            return True
        except OSError as exc:
            self._guard_log("派生节点池刷新进程失败: %s" % type(exc).__name__)
            return False
        finally:
            handle.close()

    def pool_refresh(self, reason="scheduled"):
        # 2026-12-10：TUN 开着且没有 2103 可用时，重扫等于让 harvest 走隧道，
        # 78 个源必然拖到 600 秒超时，然后 [失败] 抛给用户。自动维护也会撞同一个墙，
        # 所以在这里统一拦掉并说清楚，而不是让它在超时里耗掉十分钟。
        if (self.root / "TUN_ACTIVE").is_file():
            import socket
            probe = socket.socket()
            try:
                reachable = probe.connect_ex(("127.0.0.1", 2103)) == 0
            finally:
                probe.close()
            if not reachable:
                # 2026-12-13：这里原来强压 HARVEST_FAST（每源 10 秒、不重试）。
                # 后果是「另一位把扫描改成不设限」也没用——源列表本身就被砍掉了，
                # 池子一直换不了血（实测一晚上 23 颗里 15 颗 err）。
                # 现在只提示，不降级：harvest 自己按 HARVEST_BUDGET 控总时长。
                self._guard_log("TUN 模式没有 bootstrap 代理（2103）：本轮按时间预算全量抓取")
                os.environ.pop("HARVEST_FAST", None)
        report = self.pool.refresh(reason)
        self._after_pool_refresh(reason)
        return MaintenanceResult("pool", True, "node pool refreshed",
                                 {"generation": report.generation,
                                  "candidates": len(report.candidates)})

    def _live_outbound(self, node_tag):
        name = "singbox_tun.json" if (self.root / "TUN_ACTIVE").is_file() else "singbox_pinned.json"
        data = _read_json(self.root / name, {})
        for outbound in data.get("outbounds", []):
            if outbound.get("tag") == node_tag and outbound.get("type") not in (
                    "selector", "urltest", "fallback", "direct"):
                return outbound
        return None

    @contextlib.contextmanager
    def _shadow_for(self, outbound):
        with tempfile.TemporaryDirectory(prefix="phoneproxy-canary-") as directory:
            root = Path(directory)
            port = _free_port()
            config = root / "config.json"
            write_temp_config(outbound, port, config)
            # DETACHED_PROCESS prevents sing-box from allocating its own
            # conhost window when maintenance itself has no console.
            flags = 0x00000008 if os.name == "nt" else 0
            process = subprocess.Popen([str(self.root / "bin" / "sing-box.exe"),
                                        "run", "-c", str(config)], cwd=str(root),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                       stderr=subprocess.DEVNULL, creationflags=flags)
            try:
                if not wait_port(port, process, timeout=5.0):
                    raise RuntimeError("shadow proxy not ready")
                yield port
            finally:
                if process.poll() is None:
                    process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)

    def browser_canary(self):
        browser = find_browser()
        if browser is None:
            return MaintenanceResult("browser", False, "browser_unavailable", {})
        route_state = self._route_state()
        results = {}
        for spec in SITE_SPECS:
            node = self.route.current(spec.key)
            outbound = self._live_outbound(node)
            if not outbound:
                results[spec.key] = {"ok": False, "error": "current_outbound_missing"}
                continue
            try:
                with self._shadow_for(outbound) as port:
                    result = run_canary(spec, node, port, browser,
                                        timeout=float(self.config.get("limits", {}).get(
                                            "long_operation_notice", 15)) + 15)
                results[spec.key] = {"ok": result.ok, "title": result.title,
                                     "marker": result.marker, "error": result.error,
                                     "node": node, "checked_at": time.time()}
            except Exception as error:
                results[spec.key] = {"ok": False, "error": str(error)[:200],
                                     "node": node, "checked_at": time.time()}
        route_state["last_browser_at"] = time.time()
        verification = route_state.setdefault("browser_verified", {})
        for site, result in results.items():
            node = result.get("node")
            if not node:
                continue
            if result.get("ok"):
                verification[node] = time.time()
            else:
                verification.pop(node, None)
        route_state.setdefault("sites", {}).update(results)
        self._save_route_state(
            # candidate/browser 两条路径不写 preferred：它们只更新自己的游标和实测时间，
            # 没真正切过 selector 就回写 preferred 会把旧值重新固化。
            route_state, merge_maps=("browser_verified", "sites"))
        ok = sum(1 for value in results.values() if value.get("ok"))
        return MaintenanceResult("browser", ok > 0,
                                 "browser canary %d/%d" % (ok, len(results)), results)

    def _tun_config(self):
        """当前真正在跑的配置：分流模式是 pinned，TUN 模式是 tun。

        2026-12-12：以前无条件读 singbox_tun.json。用户跑的是分流模式（启动代理 → 1），
        在跑的是 singbox_pinned.json，于是 AI 守护拿着 TUN 的成员表去切一个不存在的分组，
        自动维护在分流模式下等于没有。
        """
        if (self.root / "TUN_ACTIVE").is_file():
            return _read_json(self.root / "singbox_tun.json", {})
        pinned = _read_json(self.root / "singbox_pinned.json", {})
        return pinned or _read_json(self.root / "singbox_tun.json", {})

    def _tun_outbounds_by_tag(self):
        data = self._tun_config()
        return {o.get("tag"): o for o in (data.get("outbounds") or [])
                if isinstance(o, dict) and o.get("tag")}

    def _google_members(self, by_tag):
        """Google 家族的候选出口。

        配置结构有两种：TUN 有 grp-google，分流模式的 pinned 只有 site-gemini-aistudio。
        按可用性依次回退，别让「换个模式就没有候选」把守护变成空转。
        """
        data = self._tun_config()
        for want in ("site-gemini-aistudio", "grp-google", "grp-general"):
            for outbound in data.get("outbounds") or []:
                if isinstance(outbound, dict) and outbound.get("tag") == want:
                    members = [tag for tag in (outbound.get("outbounds") or [])
                               if isinstance(tag, str) and tag in by_tag
                               and probe_inbound.is_node_outbound(by_tag[tag])]
                    if members:
                        return members
        # 兜底：所有具体出站节点（绝不包含 urltest / selector 组 tag）
        return probe_inbound.node_tags_from_config(data)

    def _has_probe_inbound(self):
        cfg = self._tun_config() or {}
        return any(isinstance(i, dict) and i.get("tag") == probe_inbound.PROBE_INBOUND
                   for i in cfg.get("inbounds") or []) and any(
            isinstance(o, dict) and o.get("tag") == probe_inbound.PROBE_GROUP
            for o in cfg.get("outbounds") or [])

    def _switch_probe(self, tag):
        base = _api_base(self.root)
        endpoint = "%s/proxies/%s" % (base, urllib.parse.quote(probe_inbound.PROBE_GROUP, safe=""))
        control_api.json_request("PUT", endpoint, timeout=4, json_body={"name": tag})
        # 必须回读确认 grp-probe 真的切到了 tag！若 PUT 未生效就发起请求，
        # 测到的会是 grp-probe 上一轮残留的节点，把「A 的结论」错记到「B」头上。
        for _ in range(4):
            try:
                data = control_api.json_request("GET", endpoint, timeout=3) or {}
            except Exception:
                data = {}
            item = data
            if isinstance(data, dict) and isinstance(data.get("proxies"), dict):
                item = data["proxies"].get(probe_inbound.PROBE_GROUP, {})
            elif isinstance(data, dict) and probe_inbound.PROBE_GROUP in data:
                item = data[probe_inbound.PROBE_GROUP]
            if isinstance(item, dict) and item.get("now") == tag:
                return True
            time.sleep(0.15)
        raise RuntimeError("probe selector did not switch to %s" % tag)

    def _selector_member_nodes(self, by_tag, selector_tags):
        """返回目标 selector 成员表中真实存在的具体出站节点（排除 urltest/嵌套组 tag）。

        selector 的成员表在配置生成时固定，运行时 PUT 一个不在成员表里的 tag 必然失败。
        守卫只能验证并切换 selector 真正拥有的成员，否则会出现「测通过却切不上」。
        """
        data = self._tun_config()
        for want in selector_tags:
            for ob in data.get("outbounds") or []:
                if not (isinstance(ob, dict) and ob.get("tag") == want):
                    continue
                members = [t for t in (ob.get("outbounds") or [])
                           if isinstance(t, str) and t in by_tag
                           and probe_inbound.is_node_outbound(by_tag[t])]
                if members:
                    return members
        return []

    def _fetch_region_gl(self, port):
        """取 YouTube GL（Google 服务端按出口 IP 判定的国家）。"""
        try:
            op = urllib.request.build_opener(urllib.request.ProxyHandler(
                {"http": "http://127.0.0.1:%d" % port, "https": "http://127.0.0.1:%d" % port}))
            req = urllib.request.Request(google_gate.YT_URL, headers={
                "User-Agent": google_gate.UA, "Accept-Language": "en-US,en;q=0.9",
                "Cookie": "SOCS=CAI; CONSENT=YES+1"})
            with op.open(req, timeout=8) as resp:
                m = google_gate.GL_RE.search(resp.read(1500000))
                return m.group(1).decode() if m else None
        except Exception:
            return None

    def _verify_via_probe(self, tag, kind):
        """在运行实例里把专用探针组切到 tag，经探针端口抓真页面。

        不碰用户正在用的任何 selector；测到的就是该候选出口自己的出口质量，
        能区分 200 与 429，也能看到「不支持你所在的国家/地区」正文与跳转。
        """
        if not self._has_probe_inbound():
            return None
        try:
            self._switch_probe(tag)
        except Exception as exc:
            # 探针没切过去就绝不发请求（否则会拿旧节点的结果冒充新节点结论）
            return {"verdict": "err", "surfaces": {},
                    "detail": {"reason": "probe_switch_failed",
                               "error": type(exc).__name__}}
        # 给 selector 切换留出极短生效时间；grp-probe 已设 interrupt_exist_connections=False，
        # 不会掐断别的请求，这里只是避免紧接着的 connect 撞到旧选择。
        time.sleep(0.35)
        port = probe_inbound.PROBE_PORT
        if kind == "google":
            gst, gurl, gbody = ai_exit_guard._fetch("https://gemini.google.com/app", port, 12)
            gem_v = region_rules.classify_site_page("google_gemini", gst, gurl, gbody)
            surfaces = {"gemini": gem_v}
            detail = {"google_gemini": {"status": gst, "final_url": gurl, "bytes": len(gbody or b"")}}
            if gem_v == "bad":
                return {"verdict": "bad", "surfaces": surfaces, "detail": detail}
            gl = self._fetch_region_gl(port)
            detail["gl"] = gl or ""
            gl_ok = region_rules.country_ok(gl)
            if gl_ok is False:
                surfaces["gl"] = "bad"
                return {"verdict": "bad", "surfaces": surfaces, "detail": detail}
            ast, aurl, abody = ai_exit_guard._fetch("https://aistudio.google.com/", port, 10)
            ai_v = region_rules.classify_site_page("google_aistudio", ast, aurl, abody)
            surfaces["aistudio"] = ai_v
            detail["google_aistudio"] = {"status": ast, "final_url": aurl, "bytes": len(abody or b"")}
            if ai_v == "bad":
                return {"verdict": "bad", "surfaces": surfaces, "detail": detail}
            # Gemini 真页面 ok + GL 非封锁国家 = 可用（AI Studio 跳登录 err 不否决 Gemini）。
            verdict = "ok" if gem_v == "ok" else "err"
            return {"verdict": verdict, "surfaces": surfaces, "detail": detail}
        url = ("https://chatgpt.com/" if kind == "chatgpt" else "https://claude.ai/")
        status, final_url, body = ai_exit_guard._fetch(url, port, 20)
        verdict = region_rules.classify_site_page(kind, status, final_url, body)
        return {"verdict": verdict, "surfaces": {kind: verdict},
                "detail": {kind: {"status": status, "final_url": final_url,
                                  "bytes": len(body or b"")}}}

    def _verify_ai_outbound(self, tag, outbound):
        """先走探针入站拿真实页面；配置还没有探针入站时退回旧路径。"""
        try:
            probed = self._verify_via_probe(tag, "google")
        except Exception as error:
            self._guard_log("探针入站验证异常（%s）" % type(error).__name__)
            probed = None
        if probed is not None:
            # 同步沉淀 google_gate（err 不覆盖 ok），让持久地区库反映守卫的真页面结论
            verdict = probed.get("verdict")
            key = google_gate.node_key(outbound or {})
            if key and verdict in ("ok", "bad"):
                try:
                    google_gate.save({key: verdict})
                except Exception:
                    pass
            return probed
        return {"verdict": "err", "surfaces": {}, "detail": {"reason": "probe_unavailable"}}

    AI_SURFACE_URLS = (
        ("gemini", "https://gemini.google.com/app"),
        ("aistudio", "https://aistudio.google.com/app/prompts/new_chat"),
    )

    def _verify_via_api(self, tag):
        """TUN 模式下用运行实例的 Clash 接口逐颗测，不起影子进程。

        为什么必须换一种验证方式：TUN 接管默认路由之后，影子 sing-box 自己的
        出站连接也被隧道捕获，变成「节点套节点」。实测 g0 要 24.5 秒、两面全 err，
        g1 直接 1.7 秒失败 —— 守护因此永远 no-pin，Gemini 的出口实际上没人管，
        节点一死就再也回不来（2026-12-12 12:12 实测）。

        Clash 的 /proxies/<tag>/delay 是在**运行中的实例内部**发起探测，不会再经过
        隧道，所以能反映真实可用性。代价是拿不到「地区不支持」的页面证据（那要看正文），
        因此只要两面都通就判 ok，任何一面不通就判 err —— 宁可不动，也不乱切。
        """
        base = _api_base(self.root)
        surfaces, detail, ok = {}, {}, 0
        for name, url in self.AI_SURFACE_URLS:
            # 12 秒：实测 aistudio 走隧道要 8.5 秒才回，8 秒会把好节点判死
            # （2026-12-12 12:20 实测：g1 用 8s 超时全 err，用 10s 两个面都过）。
            query = urllib.parse.urlencode({"url": url, "timeout": "25000"})
            endpoint = "%s/proxies/%s/delay?%s" % (
                base, urllib.parse.quote(tag, safe=""), query)
            delay = 0
            for attempt in range(2):
                try:
                    data = control_api.json_request("GET", endpoint, timeout=20)
                    delay = int((data or {}).get("delay") or 0)
                    detail[name] = {"delay": delay}
                    break
                except Exception as error:  # noqa: BLE001 - 探测失败就是 err
                    detail[name] = {"error": "%s: %s" % (type(error).__name__, error)}
                    delay = 0
                    if attempt == 0:
                        time.sleep(1.0)   # 503 多为瞬时，再给一次机会
            surfaces[name] = "ok" if 0 < delay <= 25000 else "err"
            if surfaces[name] == "ok":
                ok += 1
        verdict = "ok" if ok == len(self.AI_SURFACE_URLS) else "err"
        return {"verdict": verdict, "surfaces": surfaces, "detail": detail}

    def guard_ai_exit(self, force=False, max_candidates=None):
        """把 AI / Google 家族钉在一颗实测可用的出口上，掉线就换。

        为什么需要它：grp-google 的默认值是 urltest（按延迟选），而被 Google 判
        「地区不支持」的免费节点延迟往往更低，于是它会稳定地待在最差的那颗上 ——
        用户看到的就是「AI Studio 打不开 / Gemini 地区不支持」。而且 `GATE_REBUILD`
        是关的，成员变坏后运行期没有任何纠正，只能等十几分钟的重扫。
        这里用 Clash API 热切换（不断流、不重启隧道），每 min_interval 秒最多检查一次。
        """
        if not self._has_probe_inbound():
            return {"action": "no-probe", "reason": "运行配置无探针入站，不凭状态码盲切"}
        by_tag = self._tun_outbounds_by_tag()
        sel_members = self._selector_member_nodes(
            by_tag, ("site-gemini-aistudio", "grp-google"))
        raw_members = sel_members or self._google_members(by_tag)
        # 只从目标 selector 真实拥有的具体节点里挑候选（避免验完却因不在成员表切不上）。
        # 若 selector 里含 urltest 兜底组，其组内具体节点也已在 selector 成员表中的才入选。
        all_nodes = probe_inbound.node_tags_from_config(self._tun_config())
        pool = [t for t in all_nodes if (t in set(raw_members))] if sel_members else list(
            dict.fromkeys(list(raw_members) + all_nodes))
        gate_ok_keys = {k for k, v in (google_gate.load() or {}).items() if v == "ok"}
        combined = list(dict.fromkeys(pool))
        preferred = [t for t in combined if google_gate.node_key(by_tag.get(t) or {}) in gate_ok_keys]
        others = [t for t in combined if t not in set(preferred)]
        members = (preferred + others)[:24]
        if not members:
            return {"action": "no-pin", "reason": "配置里没有具体候选出口"}
        try:
            secret = get_or_create()
        except Exception:
            return {"action": "error", "reason": "本地控制密钥不可用"}
        guard = ai_exit_guard.Guard(
            api_base=_api_base(self.root),
            secret=secret,
            members_fn=lambda: members,
            outbound_fn=by_tag.get,
            state_path=str(self.root / "google_pin.json"),
            verify=self._verify_ai_outbound,
            log=self._guard_log,
            min_interval=(0 if force else max(90, int(self.config.get("limits", {}).get("ai_guard_interval", 120)))),
        )
        if max_candidates is not None:
            guard.max_candidates = max(1, int(max_candidates))
        return guard.run_once()

    def guard_google_gate_refresh(self, max_nodes=10):
        """定期用探针入站刷新 google_gate.json，避免 6 小时 TTL 后地区闸门形同虚设。

        原来 google_gate 只在启动时跑一轮：开启 TUN 六小时后 load() 全部过期，
        tun_mode 重建时拿不到 ok 名单、ai_exit_guard 的 bad 名单也失效。
        这里直接用探针入站抓真页面 + YouTube GL，不起任何影子 sing-box。
        """
        if not self._has_probe_inbound():
            return {"action": "no-probe"}
        marker = self.root / "google_gate_refresh.json"
        now = time.time()
        try:
            prev = json.loads(marker.read_text(encoding="utf-8"))
        except Exception:
            prev = {}
        if now - float(prev.get("at") or 0) < 1800:
            return {"action": "throttled"}
        try:
            marker.write_text(json.dumps({"at": now, "start": now}), encoding="utf-8")
        except OSError:
            pass
        cfg = self._tun_config() or {}
        outbounds = cfg.get("outbounds") or []
        node_tags = probe_inbound.node_tags_from_config(cfg)
        # 优先刷新当前已在 grp-google 里的节点，再补其它节点
        preferred = []
        for ob in outbounds:
            if isinstance(ob, dict) and ob.get("tag") == "grp-google":
                preferred = [t for t in (ob.get("outbounds") or []) if t in node_tags]
        pinned_now = ""
        try:
            pinned_now = json.loads((self.root / "google_pin.json").read_text(encoding="utf-8")).get("tag") or ""
        except Exception:
            pinned_now = ""
        ordered_all = [t for t in dict.fromkeys(preferred + node_tags) if t != pinned_now]
        ordered = ordered_all[:max(1, int(max_nodes))]
        by_tag = {o.get("tag"): o for o in outbounds if isinstance(o, dict)}
        verdicts = {}
        counts = {"ok": 0, "bad": 0, "err": 0}
        for tag in ordered:
            try:
                res = self._verify_via_probe(tag, "google") or {}
            except Exception:
                res = {}
            v = res.get("verdict")
            if v not in ("ok", "bad", "err"):
                v = "err"
            # 注意：429/403/超时一律保持 err，绝不升格成 ok；google_gate.save 也不会用 err 覆盖 ok。
            key = google_gate.node_key(by_tag.get(tag) or {})
            if key:
                verdicts[key] = v
                counts[v] = counts.get(v, 0) + 1
        if verdicts:
            google_gate.save(verdicts)
        try:
            marker.write_text(json.dumps({"at": time.time(), "counts": counts}),
                              encoding="utf-8")
        except OSError:
            pass
        return {"action": "refreshed", "counts": counts, "checked": len(verdicts)}

    SITE_GUARD_KINDS = {
        "chatgpt": ("site-chatgpt-codex", "chatgpt"),
        "claude": ("site-claude", "claude"),
    }

    def guard_site_exit(self, site_key, force=False):
        """让 ChatGPT / Claude 也有 Google 那样的自动钉出口守护。

        以前 ChatGPT 和 Claude 只靠 urltest 探 ``/cdn-cgi/trace`` 与 ``robots.txt``——
        这两个地址在地区被拒或风控时照样 200，于是站点会被留在「探针通、页面打不开」
        的节点上。现在用探针入站抓真页面验证，不合格就热切换到实测通过的节点。
        """
        selector_tag, kind = self.SITE_GUARD_KINDS[site_key]
        by_tag = self._tun_outbounds_by_tag()
        # 候选必须来自该 selector 的实际成员表（具体节点，剔除组 tag），
        # 否则真页面验完 PUT 也会因非成员失败。
        members = self._selector_member_nodes(by_tag, (selector_tag,)) \
            or probe_inbound.node_tags_from_config(self._tun_config())

        def verify(tag, _ob):
            return self._verify_via_probe(tag, kind)

        guard = site_guard.SitePinGuard(
            site_key=site_key, selector_tag=selector_tag,
            members_fn=lambda: members,
            outbound_fn=lambda t: by_tag.get(t) or {},
            switch_fn=lambda t: self.route.switch(site_key, t),
            current_fn=lambda: self.route.current(site_key),
            state_path=str(self.root / ("site_pin_%s.json" % site_key)),
            verify_fn=verify if self._has_probe_inbound() else None,
            log=self._guard_log,
            min_interval=(0 if force else max(120, int(self.config.get("limits", {}).get("ai_guard_interval", 120)))),
        )
        if not self._has_probe_inbound():
            return {"action": "no-probe", "site": site_key}
        return guard.run_once()

    def _guard_log(self, message):
        path = self.root / "logs" / "maintenance_auto.log"
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            with open(path, "a", encoding="utf-8") as stream:
                stream.write("%s [ai-guard] %s\n" % (
                    time.strftime("%Y-%m-%d %H:%M:%S"), message))
        except OSError:
            pass

    def run_once(self, mode="auto"):
        if mode == "live":
            details = self.live_probe()
            return MaintenanceResult("live", details["changed"],
                                     "live probe complete", details)
        if mode == "candidate":
            return self.candidate_probe()
        if mode == "pool":
            return self.pool_refresh("manual")
        if mode == "browser":
            return self.browser_canary()
        if mode != "auto":
            raise ValueError("unsupported maintenance mode")
        now = time.time()
        report = {}
        if (self.root / "TUN_ACTIVE").is_file():
            try:
                import tun_supervisor
                tun_supervisor.maintain(now)
            except Exception as error:
                report["tun_maintain_error"] = type(error).__name__
        # 钉选守卫在 TUN 和分流模式下都要跑（分流模式也有 in-probe + Clash API 19090）。
        for label, fn in (("ai_exit", self.guard_ai_exit),):
            try:
                report[label] = fn()
            except Exception as error:
                report["%s_error" % label] = type(error).__name__
        for site_key in self.SITE_GUARD_KINDS:
            try:
                report["site_guard_%s" % site_key] = self.guard_site_exit(site_key)
            except Exception as error:
                report["site_guard_%s_error" % site_key] = type(error).__name__
        try:
            report["google_gate"] = self.guard_google_gate_refresh()
        except Exception as error:
            report["google_gate_error"] = type(error).__name__
        # 仅在 Google 守卫确认「当前配置里一个能验证通过的替代都没有」（no-pin），
        # 且当前隧道 Gemini 真页面也确实不通时，才请求一次整池重建（每小时最多一次）。
        if ((self.root / "TUN_ACTIVE").is_file()
                and (report.get("ai_exit") or {}).get("action") == "no-pin"
                and not self._tun_looks_healthy()):
            req_marker = self.root / "pool_rebuild_request.json"
            last_req = 0.0
            try:
                last_req = float(json.loads(req_marker.read_text(encoding="utf-8")).get("at") or 0)
            except Exception:
                pass
            if now - last_req >= 3600:
                try:
                    req_marker.write_text(json.dumps({"at": now}), encoding="utf-8")
                    (self.root / "REBUILD_REQUEST").write_text("no_verified_pin", encoding="utf-8")
                    self._guard_log("当前配置所有候选均验证不过且 Gemini 不通，请求受控重建节点池")
                except OSError:
                    pass
        results = []
        health = self._site_health()
        intervals = self.config.get("intervals_seconds", {})
        if now - float(health.get("checked_at", 0) or 0) >= int(intervals["live_probe"]):
            results.append(self.run_once("live"))
        route_state = self._route_state()
        if self.pool.candidate_path.is_file():
            if now - float(route_state.get("last_candidate_at", 0) or 0) >= int(intervals["candidate_probe"]):
                results.append(self.run_once("candidate"))
            if now - float(route_state.get("last_browser_at", 0) or 0) >= int(intervals["browser_canary"]):
                results.append(self.run_once("browser"))
        pool_reason = self.pool.due(now)
        if pool_reason:
            # 全量抓取 + 深测最长十几分钟，绝不能在 auto 里同步跑：
            # auto 由看门狗/TUN 守护以 --once 短进程周期拉起，同步跑会长时间占用
            # maintenance-run.lock 并挡住下一轮 AI 出口守护。改为派生独立子进程，
            # 用 pool-refresh-run.lock 保证同一时刻只有一轮全量刷新在跑。
            spawned = self.spawn_pool_refresh(pool_reason)
            report["pool_spawn"] = {"reason": pool_reason, "spawned": spawned}
        if not results and not report:
            return MaintenanceResult("auto", False, "no maintenance due", {})
        details = {item.mode: item.details for item in results}
        details.update(report)
        msg = ("; ".join(item.message for item in results) if results
               else "guards checked")
        return MaintenanceResult("auto", any(item.changed for item in results),
                                 msg, details)


def _write_status(root, event, detail=""):
    """把「自动维护最近一次到底干了什么」写成可读状态，别只留在日志里。

    2026-12-08：maintenance_auto.log 里积了 1677 条
    `another maintenance run is active`，而界面只显示一行 [失败]，
    用户以为后台一直在维护，实际已经三天没成功过一次。
    """
    path = Path(root) / "logs" / "maintenance_status.json"
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            old = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            old = {}
        streak = int(old.get("blocked_streak") or 0)
        if event == "blocked":
            streak += 1
        elif event == "ok":
            streak = 0
        data = {
            "at": time.strftime("%Y-%m-%dT%H:%M:%S"),
            "event": event,
            "detail": str(detail)[:400],
            "blocked_streak": streak,
            "last_ok_at": (time.strftime("%Y-%m-%dT%H:%M:%S") if event == "ok"
                           else old.get("last_ok_at")),
            "last_error": ("" if event == "ok" else str(detail)[:400] or old.get("last_error")),
        }
        temporary = path.with_suffix(".tmp")
        temporary.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                             encoding="utf-8")
        os.replace(temporary, path)
        # 2026-12-10：状态文件没人看就等于没有。连续失败 3 次就落一个显眼的
        # logs/ALERT.txt，体检和报告都会把它顶到最前面；成功一次就自动清掉。
        alert = Path(root) / "logs" / "ALERT.txt"
        try:
            if event == "ok":
                if alert.exists():
                    alert.unlink()
            elif streak >= 3:
                alert.write_text(
                    "自动维护连续失败 %d 次，最近一次：%s\n时间：%s\n"
                    "（节点池可能已经过期，先跑一次「重新扫描节点」或关闭再启动代理）\n"
                    % (streak, str(detail)[:200] or event, data["at"]),
                    encoding="utf-8", newline="\n")
        except OSError:
            pass
    except Exception:
        pass


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--config")
    parser.add_argument("--once", choices=("auto", "live", "candidate", "pool", "browser"))
    parser.add_argument("--pool-reason", default="manual")
    args = parser.parse_args(argv)
    root = Path(args.root)
    config = load_config(Path(args.config) if args.config else root / "maintenance.json")
    runner = MaintenanceRunner(root, config)
    if args.once:
        lock_target = (str(root / "pool-refresh-run") if args.once == "pool"
                       else str(root / "maintenance-run.lock"))
        try:
            with write_lock(lock_target):
                if args.once == "pool":
                    runner.pool_refresh(args.pool_reason)
                    result = MaintenanceResult("pool", True, "node pool refreshed", {})
                else:
                    result = runner.run_once(args.once)
        except TransactionError:
            _write_status(root, "blocked", "another maintenance run is active")
            print(json.dumps({"mode": args.once, "changed": False,
                              "message": "another maintenance run is active"},
                             ensure_ascii=False))
            return 3
        except Exception as error:
            _write_status(root, "error", "%s: %s" % (type(error).__name__, error))
            raise
        _write_status(root, "ok", result.message)
        print(json.dumps({"mode": result.mode, "changed": result.changed,
                          "message": result.message}, ensure_ascii=False))
        return 0
    while True:
        try:
            with write_lock(str(root / "maintenance-run.lock")):
                result = runner.run_once("auto")
            print(json.dumps({"mode": result.mode, "changed": result.changed,
                              "message": result.message}, ensure_ascii=False), flush=True)
        except Exception as error:
            print("maintenance error: %s" % type(error).__name__, flush=True)
        time.sleep(int(config["intervals_seconds"]["live_probe"]))


if __name__ == "__main__":
    raise SystemExit(main())
