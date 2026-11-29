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
from pathlib import Path

from browser_canary import find_browser, run_canary
from config_transaction import TransactionError, write_lock
from pool_manager import PoolManager, _atomic_json
from route_controller import RouteController
from shadow_probe import _free_port, _USER_AGENT, probe_node, wait_port, write_temp_config
from site_health import SITE_SPECS, ProbeResult, classify, load_config, site_spec


@dataclasses.dataclass(frozen=True)
class MaintenanceResult:
    mode: str
    changed: bool
    message: str
    details: dict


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
    result = subprocess.run(command, capture_output=True, text=True, encoding="utf-8",
                            errors="replace", env=env, timeout=timeout + 6,
                            creationflags=0x08000000 if os.name == "nt" else 0,
                            startupinfo=_hidden_startupinfo())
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

    def _save_route_state(self, updates, *, merge_maps=()):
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

    def live_probe(self):
        now = time.time()
        health = self._site_health()
        route_state = self._route_state()
        sites = health.setdefault("sites", {})
        verdicts = {}
        changed = False
        failovers = {}
        base_threshold = int(self.config.get("limits", {}).get("failure_strikes", 2))
        verified_threshold = int(self.config.get("limits", {}).get(
            "browser_verified_failure_strikes", 5))
        for spec in SITE_SPECS:
            result = self._probe_live_site(spec)
            verdict = classify(spec, result)
            verdicts[spec.key] = verdict
            previous = sites.get(spec.key, {})
            failures = int(previous.get("failures", 0) or 0)
            if verdict in ("failed", "blocked"):
                failures += 1
            else:
                failures = 0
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
            record = {"verdict": verdict, "status": result.status,
                      "latency_ms": round(result.latency_ms, 1),
                      "node": result.node, "failures": failures,
                      "checked_at": now, "error": result.error}
            if result.node == "live":
                record["route_error"] = self.route.last_error
            if verdict == "reachable" and spec.key == "claude":
                verified = [item for item in candidates
                            if self.route.is_browser_verified(item)
                            and not item.fallback_unverified
                            and item.site_verdicts.get("claude") == "usable"]
                replacement = self.route.choose("claude", verified) if verified else None
                if replacement and replacement != result.node and self.route.switch(
                        spec.key, replacement):
                    changed = True
                    failures = 0
                    record["node"] = replacement
                    route_state.setdefault("sites", {})[spec.key] = {
                        "node": replacement, "changed_at": now,
                        "reason": "browser_verified_upgrade"}
                    route_state.setdefault("preferred", {})[spec.key] = replacement
            if failures >= threshold:
                replacement = self.route.failover(spec.key, result.node, candidates)
                if replacement:
                    changed = True
                    failures = 0
                    failovers[spec.key] = replacement
                    record["node"] = replacement
                    route_state.setdefault("sites", {})[spec.key] = {
                        "node": replacement, "changed_at": now,
                        "reason": "live_probe_failure"}
                    route_state.setdefault("preferred", {})[spec.key] = replacement
            sites[spec.key] = record
        health["checked_at"] = now
        _atomic_json(self.site_health_path, health)
        self._save_route_state(
            route_state, merge_maps=("preferred", "browser_verified", "sites"))
        return {"verdicts": verdicts, "changed": changed, "failovers": failovers}

    def _browser_verify_candidate(self, candidate, ambiguous, browser):
        if browser is None or not ambiguous:
            return {}
        verified = {}
        try:
            with self._shadow_for(candidate.outbound) as port:
                for spec in ambiguous:
                    result = run_canary(spec, candidate.node_id, port, browser,
                                        timeout=float(self.config.get("limits", {}).get(
                                            "long_operation_notice", 15)) + 15)
                    verified[spec.key] = result.ok
        except Exception:
            return {}
        return verified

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
            ambiguous = [spec for spec in SITE_SPECS
                         if verdicts.get(spec.key) == "reachable"]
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
            state.update(generation=generation, last_success_at=time.time())
            self.pool._save_state(state)
        route_state["last_candidate_at"] = time.time()
        route_state["candidate_cursor"] = next_cursor
        route_state["candidate_order"] = order
        self._save_route_state(
            route_state, merge_maps=("preferred", "browser_verified", "sites"))
        return MaintenanceResult("candidate", True,
                                 "candidate snapshot refreshed",
                                 {"generation": generation, "candidates": len(merged),
                                  "probed": len(updated)})

    def _after_pool_refresh(self):
        if (self.root / "TUN_ACTIVE").is_file():
            request = self.root / "REBUILD_REQUEST"
            temporary = request.with_suffix(".tmp")
            temporary.write_text("maintenance\n", encoding="utf-8")
            temporary.replace(request)
        else:
            self.pool._run_script("bestroute.py", ["--apply"], 600)

    def pool_refresh(self, reason="scheduled"):
        report = self.pool.refresh(reason)
        self._after_pool_refresh()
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
            route_state, merge_maps=("preferred", "browser_verified", "sites"))
        ok = sum(1 for value in results.values() if value.get("ok"))
        return MaintenanceResult("browser", ok > 0,
                                 "browser canary %d/%d" % (ok, len(results)), results)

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
        if (self.root / "TUN_ACTIVE").is_file():
            try:
                import tun_supervisor
                tun_supervisor.maintain(now)
            except Exception as error:
                report = {"tun_maintain_error": type(error).__name__}
            else:
                report = {}
        else:
            report = {}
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
            results.append(self.run_once("pool"))
        if not results:
            return MaintenanceResult("auto", False, "no maintenance due", {})
        details = {item.mode: item.details for item in results}
        details.update(report)
        return MaintenanceResult("auto", any(item.changed for item in results),
                                 "; ".join(item.message for item in results), details)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", default=str(Path(__file__).resolve().parent))
    parser.add_argument("--config")
    parser.add_argument("--once", choices=("auto", "live", "candidate", "pool", "browser"))
    args = parser.parse_args(argv)
    root = Path(args.root)
    config = load_config(Path(args.config) if args.config else root / "maintenance.json")
    runner = MaintenanceRunner(root, config)
    if args.once:
        try:
            with write_lock(str(root / "maintenance-run.lock")):
                result = runner.run_once(args.once)
        except TransactionError:
            print(json.dumps({"mode": args.once, "changed": False,
                              "message": "another maintenance run is active"},
                             ensure_ascii=False))
            return 3
        print(json.dumps({"mode": result.mode, "changed": result.changed,
                          "message": result.message}, ensure_ascii=False))
        return 0
    while True:
        try:
            result = runner.run_once("auto")
            print(json.dumps({"mode": result.mode, "changed": result.changed,
                              "message": result.message}, ensure_ascii=False), flush=True)
        except Exception as error:
            print("maintenance error: %s" % type(error).__name__, flush=True)
        time.sleep(int(config["intervals_seconds"]["live_probe"]))


if __name__ == "__main__":
    raise SystemExit(main())
