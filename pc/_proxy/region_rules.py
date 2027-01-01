# -*- coding: utf-8 -*-
"""Region-block and site-page classification shared by every PC component.

There used to be three separate lists of region-block wording in this codebase
(``site_health``, ``google_gate``, ``ai_exit_guard``) with different Chinese phrases.
Each list drifted on its own, which is why Google showing a 200 "country not
supported" page could still be classified as healthy by one component and bad by
another. All PC components now use this module.

Verdicts:
  * ``ok``  — the real page came back, not region-blocked, not a challenge, not 429
  * ``bad`` — explicit region block evidence (wording or redirect URL or GL country)
  * ``err`` — anything else (transport error, 403/429 rate limit, portal page, challenge)

429 is deliberately never ``ok`` anywhere in live routing: a node that answers 429/403
cannot serve a user session right now. ``err`` (timeout/429/403/challenge) never erases a
previously verified ``ok`` either — only explicit region-block evidence (``bad``) revokes
a node's region qualification.
"""

# Google / OpenAI / Anthropic send users to an "available regions" or "unsupported"
# page via a server-side redirect. The URL is stronger evidence than body text,
# because even the blocked page mentions brand names.
URL_REGION = (
    "available-regions",
    "available_regions",
    "location=unsupported",
    "unsupported_country",
    "not-available-in",
    "region-not-supported",
    "region_not_supported",
    "not_available_in_your_country",
)

BODY_REGION_TEXT = (
    "not available in your country",
    "not available in your region",
    "not available in your area",
    "isn't currently supported in your country",
    "is not currently supported in your country",
    "isn't available in your country",
    "is not available in your country",
    "not supported in your country",
    "unsupported_country",
    "unsupported region",
    "region is not supported",
    "service is not available in your region",
    "app unavailable in region",
    # Google 中文界面的各种实际语序（斜杠/「或」/「国家/地区」变体）。
    "目前不支持你所在的国家/地区",
    "目前不支持你所在的",
    "在你所在的国家/地区不可用",
    "在你所在的国家/地区无法使用",
    "无法在你所在的国家/地区使用",
    "不支持你所在的地区",
    "在你所在的国家/地区",
    "你所在的国家/地区不可用",
    "国家/地区不可用",
    "国家/地区无法使用",
    "你所在的国家/地区",
    "所在国家/地区",
    "在你所在的地区不可用",
    "无法在你所在的",
)

BODY_REGION = tuple(text.encode("utf-8") for text in BODY_REGION_TEXT)
CHALLENGE = (b"just a moment", b"challenge-platform", b"cf-chl-", b"__cf_chl",
             b"attention required")

# Countries Google treats as unsupported for Gemini / AI Studio. Used together with
# YouTube's server-rendered "GL" country field (never alone, because GL can be absent).
GOOGLE_UNSUPPORTED_COUNTRIES = frozenset(
    {"CN", "HK", "MO", "IR", "KP", "SY", "CU", "RU", "BY"})

# Cloudflare trace country that means the exit is in mainland China / Hong Kong /
# Macau — such nodes cannot reach blocked sites and are disqualified everywhere.
MAINLAND_COUNTRIES = frozenset({"CN", "HK", "MO"})


def looks_region_blocked(body):
    """Pure: body contains a region-block phrase (Chinese or English)."""
    low = (body or b"").lower()
    return any(marker in low for marker in BODY_REGION)


def looks_region_url(url):
    """Pure: final URL points to an explicit unsupported-region page."""
    low = (url or "").lower()
    return any(marker in low for marker in URL_REGION)


def country_ok(gl):
    """Pure: Google GL country -> True ok / False unsupported / None unknown."""
    if not gl:
        return None
    return gl.strip().upper() not in GOOGLE_UNSUPPORTED_COUNTRIES


def classify_site_page(kind, status, final_url, body):
    """Classify one fetched page for an AI surface.

    kind: ``google_gemini`` | ``google_aistudio`` | ``chatgpt`` | ``claude``
    Returns ``ok`` / ``bad`` / ``err``.
    """
    try:
        code = int(status or 0)
    except (TypeError, ValueError):
        code = 0
    raw = body or b""
    low = raw.lower()
    if code == 0:
        return "err"
    if looks_region_url(final_url) or looks_region_blocked(raw):
        return "bad"
    if kind in ("google_gemini", "google_aistudio"):
        if code == 200:
            from urllib.parse import urlsplit
            host = (urlsplit(final_url or "").hostname or "").lower()
            if "google" not in host and host:
                return "err"
            if any(m in low for m in CHALLENGE):
                return "err"
            markers = (b"gemini",) if kind == "google_gemini" else (
                b"aistudio", b"google ai studio", b"makersuite")
            if any(m in low for m in markers):
                return "ok"
        # 403 / 429 / 5xx：节点被限流或拒答，不能当可用（也不是地区证据，判 err）。
        return "err"
    if kind == "chatgpt":
        # ChatGPT 在登录/地区被拒时给 403（Cloudflare 拦截）或 200 拦截页。
        if code == 403:
            # 若正文明确是地区拒绝仍判 bad；上面的 looks_region_blocked 已处理文案。
            return "err"
        if code == 200 and not any(m in low for m in CHALLENGE):
            if len(raw) >= 50000 and any(m in low for m in (b"chatgpt", b"openai")):
                return "ok"
            # 短页面但确实含 chatgpt 标记且非挑战页：给 reachable 级的证据不足 -> err
            return "err"
        return "err"
    if kind == "claude":
        if code == 200 and not any(m in low for m in CHALLENGE):
            if len(raw) >= 1000 and any(m in low for m in (b"claude", b"anthropic")):
                return "ok"
        return "err"
    return "err"
