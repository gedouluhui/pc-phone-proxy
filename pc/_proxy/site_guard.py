# -*- coding: utf-8 -*-
"""Per-site exit guard: keep ChatGPT and Claude on a verified node.

Google had ``ai_exit_guard`` already; ChatGPT and Claude relied on ``urltest``
probes (``chatgpt.com/cdn-cgi/trace`` and ``claude.ai/robots.txt``) which return
200 for exits that get a Cloudflare challenge or a region block on the real page.
This guard pins ``site-chatgpt-codex`` / ``site-claude`` to an exit verified by a
real page fetch (status + body + final URL), and moves it only when that exit
fails repeatedly or has been pinned to a dead node.

Like ``ai_exit_guard.Guard``, it never restarts sing-box and never throws; it only
uses authenticated Clash API calls plus an injected ``verify_fn(tag, outbound)``
so unit tests run without any real process.
"""

import json
import os
import time
from pathlib import Path

COOLDOWN = 600
MIN_INTERVAL = 120
MAX_CANDIDATES_PER_CYCLE = 5


class SitePinGuard:
    def __init__(self, site_key, selector_tag, members_fn, outbound_fn,
                 switch_fn, current_fn, state_path, verify_fn,
                 log=print, now=time.time, cooldown=COOLDOWN,
                 min_interval=MIN_INTERVAL):
        self.site_key = site_key
        self.selector_tag = selector_tag
        self.members_fn = members_fn
        self.outbound_fn = outbound_fn
        self.switch_fn = switch_fn
        self.current_fn = current_fn
        self.state_path = Path(state_path)
        self.verify_fn = verify_fn
        self.log = log or (lambda *_a: None)
        self.now = now
        self.cooldown = float(cooldown)
        self.min_interval = float(min_interval)
        self.last_error = ""

    def _load(self):
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            return data if isinstance(data, dict) else {}
        except Exception:
            return {}

    def _save(self, data):
        try:
            self.state_path.parent.mkdir(parents=True, exist_ok=True)
            tmp = self.state_path.with_suffix(".tmp")
            tmp.write_text(json.dumps(data, ensure_ascii=False, indent=1),
                           encoding="utf-8")
            os.replace(tmp, self.state_path)
            return True
        except OSError as exc:
            self.last_error = "state write failed: %s" % exc
            return False

    def _lock_path(self):
        return self.state_path.parent / ("AI_PIN_LOCK" if self.site_key == "google"
                                        else "%s_PIN_LOCK" % self.site_key)

    def _verify(self, tag):
        try:
            ob = self.outbound_fn(tag)
        except Exception:
            ob = None
        if not isinstance(ob, dict) or not ob.get("server"):
            return {"verdict": "err"}
        try:
            res = self.verify_fn(tag, ob)
        except Exception as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            res = None
        if not isinstance(res, dict):
            return {"verdict": "err"}
        verdict = res.get("verdict")
        if verdict not in ("ok", "bad", "err"):
            verdict = "err"
        out = dict(res)
        out["verdict"] = verdict
        return out

    def _is_node_tag(self, tag):
        """True if tag is a concrete outbound (not a group selector)."""
        if not tag:
            return False
        try:
            ob = self.outbound_fn(tag)
        except Exception:
            return False
        return isinstance(ob, dict) and bool(ob.get("server")) and "outbounds" not in ob

    def run_once(self):
        result = {"site": self.site_key, "action": "error", "from": "", "to": "",
                  "verdict": "", "checked_at": 0.0}
        try:
            now = float(self.now())
            result["checked_at"] = now
            raw = self._load()
            last = max(float(raw.get("at") or 0), float(raw.get("start_ts") or 0))
            if last and now - last < self.min_interval:
                result["action"] = "throttled"
                return result
            raw["start_ts"] = now
            self._save(raw)

            try:
                cur = self.current_fn() or ""
            except Exception as exc:
                self.last_error = str(exc)
                cur = ""
            result["from"] = cur

            failed_map = {k: float(v) for k, v in (raw.get("failed") or {}).items()
                          if isinstance(v, (int, float))}
            locked = self._lock_path().is_file()
            if locked:
                result.update(action="keep", to=cur)
                return result
            if self.verify_fn is None:
                result.update(action="no-probe", to=cur)
                return result
            cur_fails = int(raw.get("cur_fails") or 0)

            def cooled(tag):
                at = failed_map.get(tag)
                return at is not None and now - at < self.cooldown

            # 1. Verify the current exit when it is already pinned to a node.
            if self._is_node_tag(cur):
                res = self._verify(cur)
                result["verdict"] = res["verdict"]
                if res["verdict"] == "ok":
                    cur_fails = 0
                    raw.update(tag=cur, key=_pin_key(self.outbound_fn(cur)),
                               at=now, start_ts=now, cur_fails=0,
                               surfaces=res.get("surfaces") or {}, failed=failed_map)
                    self._save(raw)
                    result["action"] = "keep"
                    result["to"] = cur
                    return result
                # bad（明确地区拒绝）权重 2、err（超时/挑战/429 抖动）权重 1；
                # 累计 >=3（连续 2 次地区拒绝或连续 3 次 err）才换，计数持久化在 state 里。
                cur_fails += 2 if res["verdict"] == "bad" else 1
                if locked or cur_fails < 3:
                    raw.update(cur_fails=cur_fails, failed=failed_map)
                    self._save(raw)
                    result["action"] = "keep"
                    result["to"] = cur
                    return result
                failed_map[cur] = now
                self.log("%s 当前出口 %s 持续异常（%s，失败分 %d），找替代"
                         % (self.site_key, cur, res["verdict"], cur_fails))

            # 2. Try candidates in preference order (only tags that the selector actually has).
            try:
                members = list(dict.fromkeys(self.members_fn() or []))
            except Exception:
                members = []
            try:
                sel_ob = self.outbound_fn(self.selector_tag) or {}
                raw_sel = sel_ob.get("outbounds") or sel_ob.get("all") or []
                if raw_sel:
                    allowed = set()
                    for t in raw_sel:
                        sub = self.outbound_fn(t) or {}
                        if isinstance(sub, dict) and not sub.get("outbounds"):
                            allowed.add(t)
                    members = [t for t in members if t in allowed]
            except Exception:
                pass
            tried = 0
            for tag in members:
                if tag == cur or cooled(tag) or not self._is_node_tag(tag):
                    continue
                if tried >= MAX_CANDIDATES_PER_CYCLE:
                    break
                tried += 1
                res = self._verify(tag)
                if res["verdict"] != "ok":
                    failed_map[tag] = now
                    continue
                if self.switch_fn(tag):
                    try:
                        confirmed = self.current_fn() == tag
                    except Exception:
                        confirmed = False
                    if confirmed:
                        raw.update(tag=tag, key=_pin_key(self.outbound_fn(tag)),
                                   at=now, start_ts=now, cur_fails=0,
                                   surfaces=res.get("surfaces") or {}, failed=failed_map)
                        self._save(raw)
                        result.update(action="switch", to=tag, verdict="ok")
                        self.log("%s 已钉到实测可用出口 %s" % (self.site_key, tag))
                        return result
                # 切不过去或回读不一致：记失败并继续试下一颗，最多试满本轮上限。
                failed_map[tag] = now

            # 3. Nobody verified: leave the current exit alone (never pin unverified).
            raw.update(failed=failed_map, cur_fails=cur_fails)
            self._save(raw)
            result.update(action="no-pin", to=cur)
            return result
        except Exception as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            result["action"] = "error"
            return result


def _pin_key(ob):
    if not isinstance(ob, dict):
        return ""
    server = str(ob.get("server") or "").strip().lower()
    port = ob.get("server_port")
    return "%s:%s" % (server, port) if server and port else ""
