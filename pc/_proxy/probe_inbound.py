# -*- coding: utf-8 -*-
"""Dedicated loopback probe inbound and selector for AI exit verification.

Why this exists (the documented TUN pitfall):

In TUN mode ``maintenance._verify_via_api`` used Clash's ``/proxies/<tag>/delay``.
That probe cannot tell HTTP 200 from HTTP 429, and cannot see the "country not
supported" page text — it only returns milliseconds. Meanwhile spinning up a
separate shadow sing-box to read real pages fails under TUN because the shadow
process's own outbound traffic gets captured by the tunnel ("节点套节点").

The fix is a private channel inside the *running* instance:

  * ``in-probe`` (mixed inbound on 127.0.0.1, loopback only, never exposed to LAN)
  * ``grp-probe`` (selector over concrete node outbounds, referenced by NO user
    routing rule and NO user's selector)
  * first route rule: ``inbound in-probe -> outbound grp-probe``

Switching ``grp-probe`` through the Clash API touches nobody's live traffic. Fetches
sent through ``127.0.0.1:<PROBE_PORT>`` then leave the running instance through the
candidate outbound directly, so we get real status codes, real bodies and real
redirects without spawning a process or disturbing the user's connection.
"""

import copy

PROBE_PORT = 19094
PROBE_GROUP = "grp-probe"
PROBE_INBOUND = "in-probe"

_NON_NODE_TYPES = ("direct", "block", "dns", "selector", "urltest", "fallback", "pass")


def is_node_outbound(ob):
    """True if ``ob`` is a concrete proxy outbound (not a group or direct)."""
    return isinstance(ob, dict) and ob.get("server") and ob.get("type") not in _NON_NODE_TYPES


def node_tags_from_config(cfg):
    """Concrete node tags in config order (deduplicated)."""
    seen, out = set(), []
    for ob in (cfg or {}).get("outbounds") or []:
        tag = ob.get("tag") if isinstance(ob, dict) else None
        if not is_node_outbound(ob) or not isinstance(tag, str) or tag in seen:
            continue
        seen.add(tag)
        out.append(tag)
    return out


def attach(cfg):
    """Return a copy of ``cfg`` with the probe inbound and selector attached."""
    cfg = copy.deepcopy(cfg or {})
    inbounds = cfg.setdefault("inbounds", [])
    if not any(i.get("tag") == PROBE_INBOUND for i in inbounds if isinstance(i, dict)):
        inbounds.append({"type": "mixed", "tag": PROBE_INBOUND,
                         "listen": "127.0.0.1", "listen_port": PROBE_PORT})

    tags = node_tags_from_config(cfg)
    outbounds = cfg.setdefault("outbounds", [])
    outbounds = [o for o in outbounds
                 if not (isinstance(o, dict) and o.get("tag") == PROBE_GROUP)]
    if tags:
        outbounds.append({"type": "selector", "tag": PROBE_GROUP,
                          "outbounds": tags, "default": tags[0],
                          "interrupt_exist_connections": False})
    cfg["outbounds"] = outbounds

    route = cfg.setdefault("route", {})
    rules = list(route.get("rules") or [])
    rules = [r for r in rules
             if not (isinstance(r, dict) and PROBE_INBOUND in (r.get("inbound") or []))]
    if tags:
        # Must come before sniff and every direct/domestic rule: the probe has to
        # traverse the candidate outbound, never a direct shortcut.
        rules.insert(0, {"inbound": [PROBE_INBOUND], "outbound": PROBE_GROUP})
    route["rules"] = rules
    return cfg
