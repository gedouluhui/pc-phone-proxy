# -*- coding: utf-8 -*-
"""Seven-site health definitions and credential-free result classification."""
import json
import urllib.parse
from dataclasses import dataclass
from pathlib import Path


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


SITE_SPECS = (
    SiteSpec("chatgpt", "ChatGPT", ("chatgpt.com", "openai.com"),
             "https://chatgpt.com/", "site-chatgpt-codex"),
    SiteSpec("codex", "Codex", ("chatgpt.com", "openai.com"),
             "https://chatgpt.com/codex/", "site-chatgpt-codex"),
    SiteSpec("claude", "Claude", ("claude.ai", "claude.com", "anthropic.com"),
             "https://claude.ai/", "site-claude", True),
    SiteSpec("gemini", "Gemini", ("gemini.google.com", "google.com"),
             "https://gemini.google.com/app", "site-gemini-aistudio"),
    SiteSpec("aistudio", "AI Studio", ("aistudio.google.com", "google.com"),
             "https://aistudio.google.com/", "site-gemini-aistudio"),
    SiteSpec("grok", "Grok", ("grok.com",), "https://grok.com/", "site-grok"),
    SiteSpec("x", "X", ("x.com", "twitter.com", "t.co", "twimg.com"),
             "https://x.com/", "site-x"),
)

_CHALLENGE = (b"just a moment", b"challenge-platform", b"cf-chl-",
              b"__cf_chl", b"unsupported_country", b"cf-mitigated")
_REGION = (b"unsupported_country", b"not available in your country",
           b"location=unsupported", b"available regions",
           b"app unavailable in region", b"unavailable in your region")


def site_spec(key):
    for spec in SITE_SPECS:
        if spec.key == key:
            return spec
    raise KeyError(key)


def _body_has(body, markers):
    lowered = body.lower()
    return any(marker in lowered for marker in markers)


def _google_host(url):
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host == "google.com" or host.endswith(".google.com")


def classify(spec, result):
    """Classify one real probe without treating an HTTP error as health."""
    if result.site != spec.key:
        raise ValueError("probe result does not match site")
    body = result.body or b""
    partial_timeout = bool(result.status == 200 and len(body) >= 1000
                           and "timed out" in (result.error or "").lower())
    if not result.tls_ok or (result.error and not partial_timeout) or result.status <= 0:
        return "failed"
    if result.status >= 500:
        return "failed"
    challenge = _body_has(body, _CHALLENGE)
    region = _body_has(body, _REGION)
    if spec.key in ("chatgpt", "codex"):
        if challenge or region or result.status == 403:
            return "blocked"
        if result.status == 200 and len(body) >= 50000 and _body_has(
                body, (b"chatgpt", b"openai")):
            return "usable"
        return "reachable"
    if spec.key == "claude":
        if challenge or result.status == 403:
            return "reachable" if spec.allow_challenge_as_reachable else "blocked"
        if region:
            return "blocked"
        if result.status == 200 and len(body) >= 1000 and _body_has(
                body, (b"claude", b"anthropic")):
            return "usable"
        return "reachable"
    if spec.key in ("gemini", "aistudio"):
        if region or result.status == 403:
            return "blocked"
        markers = (b"gemini",) if spec.key == "gemini" else (
            b"aistudio", b"google ai studio", b"makersuite")
        if result.status == 200 and _google_host(result.final_url) and _body_has(body, markers):
            return "usable"
        return "reachable"
    if spec.key == "grok":
        if result.status == 200 and _body_has(body, (b"grok", b"sign in", b"log in")):
            return "usable"
        return "blocked" if result.status == 403 else "reachable"
    if spec.key == "x":
        if result.status == 200 and _body_has(body, (b"sign in", b"log in", b"<title>x")):
            return "usable"
        return "blocked" if result.status == 403 else "reachable"
    return "reachable"


def _positive_int(value, name):
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError("%s must be a positive integer" % name)
    return value


def load_config(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or data.get("schema") != 1:
        raise ValueError("unsupported maintenance config schema")
    intervals = data.get("intervals_seconds")
    limits = data.get("limits")
    if not isinstance(intervals, dict) or not isinstance(limits, dict):
        raise ValueError("intervals_seconds and limits must be objects")
    for key in ("live_probe", "candidate_probe", "harvest", "deep_test", "browser_canary"):
        _positive_int(intervals.get(key), "intervals_seconds.%s" % key)
    for key in ("min_candidates_per_site", "probe_workers", "site_timeout",
                "deep_node_timeout", "failure_strikes",
                "browser_verified_failure_strikes", "browser_verified_ttl_seconds",
                "lock_wait",
                "hot_switch_target", "long_operation_notice"):
        _positive_int(limits.get(key), "limits.%s" % key)
    backoff = data.get("backoff_seconds")
    if not isinstance(backoff, list) or not backoff:
        raise ValueError("backoff_seconds must be a non-empty list")
    for value in backoff:
        _positive_int(value, "backoff_seconds item")
    return data
