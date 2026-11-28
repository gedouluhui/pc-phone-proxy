# -*- coding: utf-8 -*-
"""Generate shared sing-box selectors and ordered rules for required sites."""
from site_health import SITE_SPECS, site_spec


def group_for(site_key):
    return site_spec(site_key).route_group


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
