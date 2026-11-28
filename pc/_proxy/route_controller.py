# -*- coding: utf-8 -*-
"""Hot-switch per-site selectors using the authenticated loopback Clash API."""
import urllib.parse

from control_api import ControlApiError, json_request
from site_routing import group_for


def _score(candidate):
    return (candidate.download_kbps + 1.5 * candidate.upload_kbps
            - max(0.0, candidate.latency_ms - 400.0) / 20.0)


class RouteController:
    def __init__(self, api_base, config):
        self.api_base = api_base.rstrip("/")
        self.config = config

    def _url(self, site_key):
        return self.api_base + "/proxies/" + urllib.parse.quote(group_for(site_key), safe="")

    def current(self, site_key):
        try:
            data = json_request("GET", self._url(site_key), timeout=3)
            group = group_for(site_key)
            item = data.get(group) or data.get("proxies", {}).get(group, {})
            return item.get("now", "")
        except (ControlApiError, ValueError, TypeError):
            return ""

    def _eligible(self, site_key, candidates):
        eligible = [item for item in candidates
                    if item.site_verdicts.get(site_key) == "usable"]
        if site_key == "claude" and not eligible:
            eligible = [item for item in candidates
                        if item.site_verdicts.get(site_key) == "reachable"]
        return eligible

    def choose(self, site_key, candidates):
        eligible = self._eligible(site_key, candidates)
        if not eligible:
            return None
        verified = [item for item in eligible if not item.fallback_unverified]
        eligible = verified or eligible
        eligible.sort(key=lambda item: (-_score(item), item.provider_prefix, item.node_id))
        return eligible[0].node_id

    def switch(self, site_key, node_tag):
        try:
            json_request("PUT", self._url(site_key), timeout=3,
                         json_body={"name": node_tag})
            return True
        except (ControlApiError, ValueError, TypeError):
            return False

    def failover(self, site_key, failed_node, candidates):
        eligible = [item for item in self._eligible(site_key, candidates)
                    if item.node_id != failed_node
                    and not item.fallback_unverified]
        eligible.sort(key=lambda item: (-_score(item), item.provider_prefix, item.node_id))
        for candidate in eligible[:3]:
            if not self.switch(site_key, candidate.node_id):
                continue
            if self.current(site_key) == candidate.node_id:
                return candidate.node_id
        return None
