# -*- coding: utf-8 -*-
"""Generate shared sing-box selectors and ordered rules for required sites."""
import json
import re
from pathlib import Path

from site_health import SITE_SPECS, site_spec
from singbox_compat import normalize_outbound


def load_candidate_outbounds(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return []
    if not isinstance(data, dict) or data.get("schema") != 1:
        return []
    rows = data.get("candidates")
    if not isinstance(rows, list):
        return []
    output = []
    seen = set()
    for row in rows[:100]:
        if not isinstance(row, dict):
            continue
        outbound = row.get("outbound")
        if not isinstance(outbound, dict):
            continue
        # 这些候选会直接拼进 TUN 主配置：一条字段写错就整份 check 不过，
        # 用户当场断网。这里逐个过兼容层，救不了的整条跳过。
        outbound, _ = normalize_outbound(outbound)
        if not isinstance(outbound, dict):
            continue
        tag = outbound.get("tag")
        if not isinstance(tag, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", tag):
            continue
        if tag in seen or outbound.get("type") in ("direct", "selector", "urltest", "fallback"):
            continue
        seen.add(tag)
        output.append(dict(outbound))
    return output


def group_for(site_key):
    return site_spec(site_key).route_group


def load_route_defaults(path, node_tags):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, ValueError, TypeError):
        return {}
    preferred = data.get("preferred") if isinstance(data, dict) else None
    if not isinstance(preferred, dict):
        return {}
    available = set(node_tags)
    return {key: value for key, value in preferred.items()
            if isinstance(value, str) and value in available}


def selector_outbounds(node_tags, defaults):
    tags = list(dict.fromkeys(node_tags))
    if not tags:
        return []
    groups = {}
    for spec in SITE_SPECS:
        groups.setdefault(spec.route_group, []).append(spec.key)
    output = []
    for group, site_keys in groups.items():
        default = next((defaults.get(key) for key in site_keys
                        if defaults.get(key) in tags), tags[0])
        output.append({
            "type": "selector",
            "tag": group,
            "outbounds": tags,
            "default": default,
            "interrupt_exist_connections": False,
        })
    return output


def domain_rules():
    rules = []
    for spec in SITE_SPECS:
        existing = next((rule for rule in rules
                         if rule["outbound"] == spec.route_group), None)
        if existing is None:
            existing = {"domain_suffix": [], "outbound": spec.route_group}
            rules.append(existing)
        for domain in spec.domains:
            if domain not in existing["domain_suffix"]:
                existing["domain_suffix"].append(domain)
    return rules
