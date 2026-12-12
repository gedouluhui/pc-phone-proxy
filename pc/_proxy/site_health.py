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
    # 该站点前面挂着 Cloudflare 之类的人机校验：curl 的 TLS 指纹（JA3）不是浏览器，
    # 握手阶段就会被直接断连。2026-12-01 实测：同一颗节点用 headless Edge 能过
    # Cloudflare 挑战，用 curl 十颗节点全报 "schannel: failed to receive handshake"。
    # 所以这类站点的「握手失败」不能当「节点坏了」，必须先让浏览器复核一次。
    needs_browser_confirmation: bool = False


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
             "https://chatgpt.com/", "site-chatgpt-codex",
             needs_browser_confirmation=True),
    SiteSpec("codex", "Codex", ("chatgpt.com", "openai.com"),
             "https://chatgpt.com/codex/", "site-chatgpt-codex",
             needs_browser_confirmation=True),
    SiteSpec("claude", "Claude", ("claude.ai", "claude.com", "anthropic.com"),
             "https://claude.ai/", "site-claude", True,
             needs_browser_confirmation=True),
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
# 地区封锁的文案指纹。Google / Anthropic / OpenAI 拒服务时给的是「HTTP 200 +
# 一张正常页面」，页面正文只写一句「你所在的地区不支持」。只看状态码永远判不出来，
# 所以必须按文本识别；这里的清单是全项目唯一的一份（doctor.py 复用，避免两套标准）。
_REGION = (
    b"unsupported_country",
    b"not available in your country",
    b"isn't currently supported in your country",
    b"is not currently supported in your country",
    b"unavailable in your country",
    b"not available in your region",
    b"unavailable in your region",
    b"service is not available in your region",
    b"not_available_in_your_country",
    b"region_not_supported",
    b"location=unsupported",
    b"available regions",
    b"app unavailable in region",
    # 中文界面下 Gemini / AI Studio 的实际文案。Google 会按语言加斜杠/「或」，
    # 所以除了整句，还留一条「目前不支持你所在的 / 无法在你所在的」短词根兜底。
    "目前不支持你所在的国家/地区".encode("utf-8"),
    "目前不支持你所在的".encode("utf-8"),
    "无法在你所在的国家/地区使用".encode("utf-8"),
    "无法在你所在的".encode("utf-8"),
    # 2026-12-13：补「在你所在的国家/地区不可用」这条语序（Google 中文界面的实际文案），
    # 原来的四条都要求「不支持/无法」，对不上。
    "在你所在的国家/地区".encode("utf-8"),
    "你所在的国家/地区".encode("utf-8"),
    "国家/地区不可用".encode("utf-8"),
    "在你所在的地区不可用".encode("utf-8"),
)


def site_spec(key):
    for spec in SITE_SPECS:
        if spec.key == key:
            return spec
    raise KeyError(key)


def _body_has(body, markers):
    lowered = body.lower()
    return any(marker in lowered for marker in markers)


def looks_region_blocked(body):
    """纯函数：正文是否写着「你所在的地区不支持」。

    单独抽出来的原因：体检（doctor）以前自己维护一套指纹，只看状态码 + 12000
    字节就判 OK，而站点健康（site_health）在同一时刻判 blocked —— 同一个现象
    两套标准，用户看到的是「体检全绿但 Gemini 说地区不支持」。判定标准只能有一份，
    doctor 直接调这里。
    """
    return _body_has(body or b"", _REGION)


def looks_challenge(body):
    """纯函数：是不是 Cloudflare / 反爬挑战页。doctor.py 复用同一份指纹。"""
    return _body_has(body or b"", _CHALLENGE)


def _google_host(url):
    try:
        host = (urllib.parse.urlsplit(url).hostname or "").lower()
    except ValueError:
        return False
    return host == "google.com" or host.endswith(".google.com")


# 失败停在 TLS 握手阶段的文案指纹（curl + schannel 的原文）。
_HANDSHAKE = ("schannel", "handshake", "ssl", "tls")


def handshake_only_failure(result):
    """纯函数：这次失败是不是「握手阶段就被掐断」。

    典型来源：claude.ai / chatgpt.com 前面的 Cloudflare 按 JA3 指纹拒掉 curl
    的 TLS 握手（error 35 schannel: failed to receive handshake）。这是探针的
    局限，不是节点坏了 —— 必须交给真实浏览器复核，不能直接判 failed。
    """
    error = (result.error or "").lower()
    return bool(error) and any(marker in error for marker in _HANDSHAKE)


def classify(spec, result):
    """Classify one real probe without treating an HTTP error as health."""
    if result.site != spec.key:
        raise ValueError("probe result does not match site")
    body = result.body or b""
    partial_timeout = bool(result.status == 200 and len(body) >= 1000
                           and "timed out" in (result.error or "").lower())
    if not result.tls_ok or (result.error and not partial_timeout) or result.status <= 0:
        # 反爬站点上「握手被拒」只是探针测不出来，不代表节点坏了：返回
        # inconclusive，由调用方用真实浏览器复核，避免把所有节点都判死。
        if (spec.needs_browser_confirmation and not result.tls_ok
                and handshake_only_failure(result)):
            return "inconclusive"
        return "failed"
    if result.status >= 500:
        return "failed"
    challenge = _body_has(body, _CHALLENGE)
    region = looks_region_blocked(body)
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
