# -*- coding: utf-8 -*-
"""Hot-switch per-site selectors using the authenticated loopback Clash API."""
import time
import urllib.parse

from control_api import ControlApiError, json_request
from site_routing import group_for

# 通用出口组的 tag（tun_mode 里一定存在）。站点没有可用的专用出口时释放回这里：
# 走「能用但不是专门为它挑的」出口，好过永久钉在一颗坏节点上。
ANY_GROUP = "grp-any"

# failover() 的第三层返回值：该站点已无任何可用候选，调用方应把它释放回通用组。
# 用哨兵值而不是 None，是因为 None 会被调用方当成「没换」从而继续钉住坏节点
# （2026-12-01 实测：claude/grok 的 failures 涨到 100/101，route 一直没变）。
ESCAPE_TAG = "__any__"


def _score(candidate):
    return (candidate.download_kbps + 1.5 * candidate.upload_kbps
            - max(0.0, candidate.latency_ms - 400.0) / 20.0)


# 候选的降级顺序：usable > reachable > inconclusive。
# reachable 是「页面确实回来了，只是没认出关键标记」，属于实测过；inconclusive 是
# 「探针在握手阶段就被 Cloudflare 掐断，什么都没测到」，只有在前两级都没有候选时
# 才用它 —— 但绝不能当成「不可用」，否则全网都是挑战页时候选池为空，站点又会被钉死。
_VERDICT_RANK = {"usable": 0, "reachable": 1, "inconclusive": 2}


class RouteController:
    def __init__(self, api_base, config):
        self.api_base = api_base.rstrip("/")
        self.config = config
        self.last_error = ""
        # 最近一次 failover 走的层级（site_verdict / unverified / escape），给日志用。
        # 单独一个字段而不是改返回值，是为了不破坏 failover 的既有签名。
        self.last_failover_tier = ""

    def _url(self, site_key):
        return self.api_base + "/proxies/" + urllib.parse.quote(group_for(site_key), safe="")

    def current(self, site_key):
        self.last_error = ""
        try:
            data = json_request("GET", self._url(site_key), timeout=3)
            group = group_for(site_key)
            proxies = data.get("proxies")
            if isinstance(proxies, dict):
                item = proxies.get(group, {})
            elif "now" in data:
                # sing-box returns the Selector object directly for
                # /proxies/<name>; older wrappers used a group-keyed map.
                item = data
            else:
                item = data.get(group, {})
            return item.get("now", "") if isinstance(item, dict) else ""
        except (ControlApiError, ValueError, TypeError) as exc:
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            return ""

    def is_browser_verified(self, candidate):
        ttl = float(self.config.get("limits", {}).get(
            "browser_verified_ttl_seconds", 21600))
        return bool(candidate.browser_verified and candidate.browser_verified_at > 0
                    and time.time() - candidate.browser_verified_at <= ttl)

    def _eligible(self, site_key, candidates):
        """按降级顺序返回可用候选：usable -> reachable（仅 claude）-> inconclusive。"""
        usable = [item for item in candidates
                  if item.site_verdicts.get(site_key) == "usable"]
        degraded = [item for item in candidates
                    if item.site_verdicts.get(site_key) == "inconclusive"]
        if site_key == "claude":
            reachable = [item for item in candidates
                         if item.site_verdicts.get(site_key) == "reachable"]
            return usable + reachable + degraded
        return usable + degraded

    def choose(self, site_key, candidates):
        eligible = self._eligible(site_key, candidates)
        if not eligible:
            return None
        preferred = [item for item in eligible if not item.fallback_unverified] or eligible
        return self._ranked(preferred, site_key)[0].node_id

    def switch(self, site_key, node_tag):
        try:
            json_request("PUT", self._url(site_key), timeout=3,
                         json_body={"name": node_tag})
            return True
        except (ControlApiError, ValueError, TypeError):
            return False

    def _ranked(self, items, site_key, failed_node=None, avoid=()):
        """排序：verdict 等级 > 避开本轮已占用 > 浏览器验证过 > 评分。"""
        blocked = set(avoid or ())
        pool = [item for item in items if item.node_id != failed_node]
        # avoid 只是「优先避开」，不做硬排除：宁可复用一颗同类节点，也不要因为
        # 避让而把站点逼进 escape。
        pool.sort(key=lambda item: (
            _VERDICT_RANK.get(item.site_verdicts.get(site_key), 9),
            item.node_id in blocked,
            not self.is_browser_verified(item),
            -_score(item),
            item.provider_prefix,
            item.node_id,
        ))
        return pool

    def _apply(self, site_key, ordered, limit=3):
        """逐个尝试切换，并且必须回读确认真的切过去了。"""
        for candidate in ordered[:limit]:
            if not self.switch(site_key, candidate.node_id):
                continue
            if self.current(site_key) == candidate.node_id:
                return candidate.node_id
        return ""

    def failover(self, site_key, failed_node, candidates, avoid=()):
        """只切到「该站点实测 verdict 合格」的候选；没有合格候选就返回 ESCAPE_TAG 但**不改 selector**。

        旧版的第二层 tier2 会从「非 fallback_unverified」的候选里挑 —— 里面混着
        该站 verdict 为 failed/blocked（包括地区封锁）的节点，一切过去用户就撞上
        「地区不支持」。现在删掉 tier2：宁可保持当前出口等待守护验证新候选，
        也不拿用户的会话去试未验证节点。调用方收到 ESCAPE_TAG 时保留现状即可。
        """
        self.last_failover_tier = ""
        tier1 = self._ranked(self._eligible(site_key, candidates), site_key,
                             failed_node, avoid)
        def _good(item):
            if item.fallback_unverified:
                return False
            v = item.site_verdicts.get(site_key)
            return v == "usable" or (site_key == "claude" and v == "reachable")
        tier1 = [item for item in tier1 if _good(item)]
        node = self._apply(site_key, tier1)
        if node:
            self.last_failover_tier = "site_verdict"
            return node
        self.last_failover_tier = "escape"
        return ESCAPE_TAG

    def release(self, site_key):
        """把站点的 selector 释放回通用组 grp-any；切不过去返回 False。

        为什么要它：ESCAPE_TAG 只说明「没有专用出口」，调用方还需要一个动作把
        站点从坏节点上摘下来 —— 否则 tun_mode 重建配置时仍会用旧 preferred
        把站点钉回那颗坏节点。
        """
        if not self.switch(site_key, ANY_GROUP):
            return False
        return self.current(site_key) == ANY_GROUP
