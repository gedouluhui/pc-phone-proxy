# pc-phone-proxy

[中文说明](README.md) · **English**

<p>
<img alt="release" src="https://img.shields.io/github/v/release/gedouluhui/pc-phone-proxy?label=release">
<img alt="license" src="https://img.shields.io/badge/license-MIT-blue">
<img alt="platform" src="https://img.shields.io/badge/platform-Windows%20%7C%20Android-lightgrey">
</p>

An auto-selecting proxy for **Windows (portable + installed, sing-box)** and **Android (own app, Xray)**.
It harvests public nodes, benchmarks them itself (TCP → download → upload → a region gate), picks the
fastest working egress, switches when a node dies, and keeps domestic traffic direct.
No account, no telemetry, no paid tier. Current release line: **v4.2.0** (Android versionCode 15).

> **This repository ships no usable nodes.** Node credentials are someone else's password. The public APK
> contains no nodes but does contain **one-tap import from public lists** (URLs only, fetched at runtime).
> The Windows side builds its own pool from public sources automatically.

> **Two APKs, don't mix them up.** `PhoneProxy-public.apk` is the credential-free build: tap
> *Import → From public sources* and it fetches a pool, then benchmarks it. Want zero taps after install?
> Build the private variant yourself (`assets/nodes.json` is git-ignored and must never be committed).
> Both are signed with the same key, so they install over each other.

**v4.2.0 (2026-12-31)** makes AI exit pinning strictly sticky and removes every mechanism that used to swap a working Gemini/AI exit mid-session.

- **Single concrete egress per AI site**: Android AI domains now route via `outboundTag` directly to one pinned concrete node (no `leastLoad` balancer, no duplicated `gg-*`/`cg-*` outbounds, observatory probes `proxy-` only every 5m). On PC all Google AI domains route to one canonical selector (`site-gemini-aistudio`); `ai_exit_guard` never overrides it from `grp-google` and never moves `grp-main`. Site selectors (`site-*`) use `interrupt_exist_connections=true` so switching away from a persistently failing exit also drops that site's stale HTTP/2 connections (no "log says switched but browser still broken"); `grp-main`/`grp-any`/`grp-probe` stay `false` so unrelated traffic and probes are never interrupted.
- **Tri-state gate results**: `err` (timeout/429/403/challenge) never revokes a previously verified `ok` (neither Android gate whitelists nor `google_gate.json`), and 429/403 are never classified `ok`. Only explicit region-block evidence (`bad`) revokes eligibility.
- **Switch only after confirmed failure and pre-verified target**: failure score persists across processes (`bad`=2, `err`=1, switch at >=3), and a replacement is switched in only if it verifies `ok` on real pages right now. If none qualifies, the current exit stays put — never falls back to `grp-any`, an unverified urltest group, or tier-2 `blocked` candidates. Pins survive config rebuilds by `server:port` (PC) and content key (Android), and never yield to a "2x/3x faster" node on background pool refreshes.
- **Manual actions & background maintenance are non-disruptive**: Android public-source rescan/import and manual speed tests never restart the VPN; pressing AI gate keeps the current connection if the pin is still valid. Manual node selection is respected for all traffic (no `ai-block` blackhole). PC guards run in both TUN and split mode, `live_probe` only observes guarded AI sites, background maintenance windows never stop TUN into direct mode, and cold start runs an immediate Google real-page pin verification before reporting ready.

**v4.2.0 round-2 audit hardening (2027-01-01)** fixes deeper real-world gaps:

- **Android applies pin updates in place with instant rollback**: no full VPN teardown / no pool re-test / no fallback re-pick. Members and the general `fallback` stay untouched; only the kernel is restarted with the updated pin config, and if the new config fails to start it immediately rolls back to the last known-good config JSON. Guards also converge pending `AiPins` drift to the running core (45s coalescing, max 3 auto reloads per 10 minutes).
- **Android accuracy/UX**: version chip reads `PackageInfo.versionName` dynamically; first-run empty-pool dialog has a one-tap 「立即启动」 CTA; traffic speed and active egress use per-tag byte deltas instead of cumulative totals.
- **PC split-mode PAC no longer misroutes AI traffic**: OpenAI domains removed from `STEAM` (they no longer detour to Steam port 2096); `GOOGLE_APP` uses only the guarded main instance's `general/fast` endpoints (never hardcoded 2103/2101/2096 or retired 2098, never `DIRECT`).
- **PC probe switch is read-back confirmed**: `_switch_probe` verifies `grp-probe.now == tag` before fetching; otherwise returns `err(probe_switch_failed)` without sending any request (no stale-node false verdicts).
- **PC guards only verify/switch concrete members of the target selector**: candidate lists are intersected with the selector's actual member tags; group tags are never probed or kept as pins. TUN rules put `site_routing.domain_rules()` + `GOOGLE_APP` ahead of `STEAM_TUN`/catch-alls, and `site-gemini-aistudio` covers shared `GOOGLE_AI_DOMAINS` (`google.com`/`googleapis.com` auth+API same egress IP as Gemini pages).

**v4.1.0 (2026-12-31)** adds region-verified AI exit pinning and hands-off pool maintenance on both platforms.

- **PC**: a dedicated loopback probe inbound (`in-probe` on 127.0.0.1:19094, selector `grp-probe`, routed first and never used by user traffic) lets guards read real HTTP status codes, redirect URLs, page bodies (Chinese/English region blocks) and YouTube's server-side `GL` country — no shadow sing-box under TUN, no touching live traffic. ChatGPT (`site-chatgpt-codex`) and Claude (`site-claude`) now get pin guards (`site_guard.py`) alongside Google's `ai_exit_guard.py`. Pins persist by `server:port` across TUN rebuilds. Full harvest + `deep_test` run hourly in a separate detached subprocess with their own lock, never blocking AI guards; `deep_test` runs under TUN via physical-interface binding. `google_gate.json` refreshes every 30 minutes via the probe inbound. Region wording is unified in `region_rules.py`.
- **Android**: replaces `measureOutboundDelay` probes of `cdn-cgi/trace` / `robots.txt` (which return HTTP 200 even in unsupported countries) with real HTTPS page fetches (`RegionGate` / `RegionProbeRunner`): a temporary `CoreController` per 6-node batch, one loopback SOCKS5 inbound per candidate, SOCKS5 domain CONNECT (remote DNS) + TLS hostname verification, body/redirect/chunked/gzip parsing and YouTube `GL` checks. 429/403/challenge responses are never treated as ok. Public sources are re-harvested every 90 minutes even when the pool looks healthy; AI gate pools re-verify every 6 hours (12-hour exact TTL instead of epoch-day rounding) and reload per-site independently. Verified on Android 16 / API 36 emulator including live VPN tunnel and positive real-page ChatGPT gate hits. Also redesigned the phone UI (light/dark card design system, state-aware hero CTA, styled dropdowns, dark live-log console, rounded themed dialogs), the PC HTML report dashboard (`report.html`, with TUN mode label) and localized the Windows `.bat` launch menus.

**v4.0.0 (2026-11-28)** adds a least-privilege Windows TUN broker, install hash/ACL verification,
DPAPI-protected loopback control credentials, transactional config replacement, a tray shell and signed
update staging. Android adds Keystore-encrypted credentials, DNS-pinned HTTPS subscriptions, signed source
manifests, subscription CRUD, node search/filter/favorites, per-app routing and cancellation-safe lifecycle.
Release tooling emits CycloneDX 1.6 SBOMs, SLSA v1 provenance and signed monotonic update manifests.
Offline builds and CI checks pass; real-device VPN/Keystore/network tests and real Windows TUN/UAC/upgrade
acceptance remain required. There is no Windows installer any more; the APK uses the existing test key;
production publishing still requires production signing and legal/compliance review.

**v4.0 maintenance fixes (2026-12-01)** — see [`docs/INCIDENT-2026-12-01.md`](docs/INCIDENT-2026-12-01.md).

- **TUN refused to start** after a restart with `unsupported flow: xtls-rprx-vision-udp443`: one Xray-only
  field in one subscription node invalidated the whole sing-box config (sing-box validates configs as a unit).
  New `singbox_compat` layer translates/normalises every egress before it reaches the core, and `start_admin`
  now drops the offending egress by the index sing-box reports instead of failing the tunnel.
- **Per-site selectors never applied.** `GOOGLE_APP` / `GOOGLE_FAMILY` were matched first, so the `site-*`
  rules were dead code; selector defaults also trusted an unproven `preferred` history and could pin a site to
  a dead node forever. Site rules now precede family rules, and defaults fall back to a self-healing group
  unless the node has passed a **real browser** check.
- **Region gate lied.** It only read YouTube's `GL` country and never fetched Gemini itself; nodes whose
  `gemini.google.com` page cannot even complete a TLS handshake were still marked `ok`. The gate now requires
  a real 200 Gemini page first, then the country check, and stamps verdicts with a method version so stale
  wrong verdicts expire immediately.
- **"Doctor" reported all-green while nothing worked**: it probed `ipinfo.io`, which is force-routed direct,
  and it could not recognise region-block pages (HTTP 200 with normal HTML). Exit probing now uses IP-echo
  services with an explicit proxy rule, and region/challenge detection is shared with `site_health`.
- **Android crashed on any button** (`SecurityException: Starting FGS with type specialUse ... requires
  FOREGROUND_SERVICE_SPECIAL_USE`). Permission added, foreground start made non-throwing with graded
  degradation.
- **Android could not persist imported nodes**: Keystore GCM keys forbid caller-supplied nonces
  (`CALLER_NONCE_PROHIBITED`); `SecureEnvelope` now lets the Keystore generate the IV.

![Android app](docs/phone-connected.png)

## What it does

**Android (7.0+, v4.0)**

- One-tap start: benchmarks the whole pool concurrently, then Xray's observatory re-checks it every 10
  minutes with a 16 KB probe and fails over automatically
- Split tunnelling: `geosite:cn` / `geoip:cn` / private ranges direct, everything else through the proxy
- **AI egress gate (v2.5)**: one tap probes `chatgpt.com` and `claude.ai` through the fastest nodes on the
  device; only nodes that answer 200/204 to *both* join `cg-balancer`, which is the only path for
  ChatGPT/Claude domains. Results are keyed by node fingerprint and kept 1 day (the list shows `AI✓`).
  Without it, publicly imported nodes have no region qualification at all and AI traffic lands on a random
  egress — the classic "internet works but ChatGPT returns 403"
- **Kernel pre-check / quarantine (v2.6)**: imports and every start validate configs with the real Xray
  kernel in a zero-network dry run; nodes the kernel rejects are skipped instead of taking the tunnel down
- Import: `vless://` `vmess://` `trojan://` `ss://` `hysteria2://` share links, HTTPS-only subscriptions,
  or the signed public-source importer (raw + mirrors, runtime fetch, on-device validation)
- Subscription manager (add/update/enable/disable/delete), node search, protocol filters and favorites;
  URLs and credentials are stored as Android Keystore AES-256-GCM envelopes
- TUN mode, no root; four ABIs (arm64-v8a, armeabi-v7a, x86, x86_64)
- Manual node selection or auto; live up/down rate; clear guidance when the pool is empty

**Windows (10/11 x64, portable)**

- One command to build a pool: harvest public sources → TCP pre-filter → deep test (download/upload/ChatGPT
  region gate) → pick the fastest egress
- Three channels: `general 2101/2100` (ChatGPT/Claude), `fast 2103/2102` (Google/GitHub/HF/web),
  `cli 2090` (git/pip/curl/npm); optional Reddit `2086/2085` and Steam `2096/2097`
- TUN mode builds the Google-AI and Amazon groups inside the main sing-box instance; `2098/2099` is
  split-mode only, `19090`/`19091` are the two Clash APIs, `8891` serves PAC
- PAC-based browser split tunnelling; shell proxy variables set for you
- Watchdog: repairs dead ports, broken PAC, unreachable sites — and degrades instead of tearing down the
  only surviving stack. Large transfers are protected, but a >60 s flow below 30 KB/s is released when a
  3x-faster deep-tested exit exists, so a stalled "zombie" stream cannot block rebuilds forever
- Periodic re-scan every 12 hours (`PROXY_REFRESH_HOURS`), so faster nodes replace slower ones
- Every listener binds `127.0.0.1`; one command removes PAC and env vars

## Quick start

**Android** — install `PhoneProxy-public.apk` from [Releases](../../releases), open it, allow notifications,
then *Import → From public sources* → *Start*. Or paste your own subscription.

**Windows**

```
pc/
├─ _proxy/
│  ├─ bin/sing-box.exe      ← download the official release yourself
│  ├─ harvest.py            ← harvest public sources
│  ├─ deep_test.py          ← deep test (download/upload/ChatGPT gate)
│  ├─ bestroute.py          ← pick egress, write pinned.json + PAC
│  ├─ start_proxy.py        ← start egress groups, install PAC, re-verify
│  ├─ stop_proxy.py         ← remove proxy, back to direct
│  ├─ watchdog.py           ← background self-healing
│  ├─ pacroute.py           ← local PAC server + split lists
│  ├─ doctor.py             ← one-shot health check (ports → PAC → sites → egress IP → watchdog)
│  ├─ privacy_check.py      ← read-only privacy audit
│  └─ proxy_diag.py         ← why is this domain direct/proxied, and which path works
├─ start-proxy.bat
├─ check-proxy.bat          ← health check entry point
└─ stop-proxy.bat
```

```bat
pip install -r pc\_proxy\requirements.txt
cd pc\_proxy
python harvest.py
python deep_test.py
python bestroute.py --apply
python start_proxy.py
```

## Privacy design

On by default: sensitive domains (banking, payment, government, social security, tax, education — 29 entries,
shared by PC and Android) bypass the tunnel; plain HTTP(80) and DNS(53) go direct; proxied UDP is rejected;
private ranges never enter the tunnel. `privacy_check.py` audits the exit IP, plaintext leaks, list coverage
and system root certificates (MITM).

What no proxy client can protect you from: the node operator sees your real IP, the domains you visit
(TLS SNI / CONNECT host), timing and volume. **Don't log into banking, payment or work systems through a
free node** — this project routes those domains direct for that reason.

## How it works

```
public sources ──harvest──> candidates.jsonl
                                │
                    deep_test (TCP / download / upload / ChatGPT gate)
                                │
                         node_deep.json
                                │
        ┌───────────────────────┴───────────────────────┐
        │ bestroute.py --apply                          │ gen_pool.py
        ▼                                               ▼
  sing-box egress + PAC                        assets/nodes.json
  general 2101 / fast 2103                     (private APK only)
  cli 2090 / reddit 2086
```

The Android app doesn't reimplement protocols: it embeds **Xray-core** via AndroidLibXrayLite, and share
links and bundled nodes go through the same parser.

## Build

- **APK**: see [`phone/README.md`](phone/README.md) — no Gradle; `build_apk.py` runs
  `javac → d8 → aapt2 → zip → zipalign → apksigner`. Needs JDK 17, Android SDK build-tools and
  `libv2ray.aar` from [AndroidLibXrayLite](https://github.com/2dust/AndroidLibXrayLite/releases).
- **Windows**: portable only — plain Python, no installer. `python pc/build_portable.py --output <dir>`
  assembles `pc/_proxy`, `runtime/python`, `shared` and `_proxy/bin` into a copy-anywhere folder with
  `build-manifest.json` (per-file hashes) and `VERSION.txt`. The Inno Setup installer, tray, broker and
  updater were removed on 2026-12-02.

## Split-routing self-healing (2026-11-18)

Four defects, each harmless on its own, combined into "all egresses are up but Claude will not
open in a browser": `autoroute.py --apply` called `apply_pac()` without arguments and fell back to
static default ports (`9910` Geph not running, `2086` not an inbound in the pinned config); `apply_pac()`
never checked whether those ports were listening and still wrote a **fail-closed** `GENERAL` rule;
the watchdog's PAC self-heal only compared the registry URL and server liveness, so it never noticed
the content was wrong; and `autoroute`'s probes sent only a User-Agent, so `claude.ai` answered 403 to
the probe (302 with `Accept` / `Accept-Language` / `sec-ch-ua`), which dropped the whole anthropic group
from `route_map.json`.

Now: `apply_pac()` resolves `general/fast` to ports that actually listen and **refuses to write** when
none do; the watchdog parses the served PAC and re-applies if any `GENERAL` port is dead; `autoroute`
skips exits whose upstream is dead and keeps the previous routing for a group it cannot measure;
both probes send browser headers; `autoroute` holds a single-instance lock; the PAC fallback chain is
de-duplicated. `doctor.py` / `check-proxy.bat` gives a layered verdict (ports → PAC → system proxy →
7 sites → egress identity → watchdog), and `tests_ci/test_route_selfheal.py` pins all of it in CI.

## Long-term automatic maintenance

The Windows control plane continuously validates ChatGPT, Codex, Claude, Gemini, AI Studio, Grok and X. Defaults are a 60-second live probe, 15-minute candidate recheck, 6-hour source refresh, 12-hour deep test and 6-hour Edge/Chrome browser canary. Maintenance runs as a single background process; failed scans preserve the old pool, and a live node is replaced only after two consecutive failures without blocking the TUN supervisor.

```bash
python pc/_proxy/maintenance.py --once live
python pc/_proxy/maintenance.py --once candidate
python pc/_proxy/maintenance.py --once pool
python pc/_proxy/maintenance.py --once browser
python tools/soak_maintenance.py --hours 24 --root <portable-root>
```

Free nodes cannot be guaranteed to stay online forever. The system continuously measures, refreshes and recovers; if no candidate is healthy it preserves the last configuration and reports the failure instead of pretending direct or an unknown public proxy is a working exit.

## Known limits

- Free public nodes are unstable; this project automates *selection and failover*, it can't guarantee speed
- ChatGPT's region gate eliminates some nodes; elimination doesn't mean the node is broken
- Android 7.0+ only; iOS and HarmonyOS NEXT are not supported
- The Windows side is only tested on Windows 10/11 x64
- v4.0.0 offline builds and automated checks do not replace real Windows TUN/UAC/upgrade acceptance or
  physical-device VPN/Keystore/network/DNS/IPv6/WebRTC/battery/accessibility testing
- The desktop APK uses the existing test keystore and the local Windows installer is unsigned. Production
  publishing requires production signing and legal/compliance review; hardening is not authorization to
  provide cross-border network services in mainland China

## License

MIT — see [`LICENSE`](LICENSE). Third-party components (Xray-core, AndroidLibXrayLite, sing-box,
geoip/geosite data) keep their own licences — see [`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md).

For personal study and accessing publicly available resources; follow the laws of your jurisdiction.

## Feedback

Open an [issue](../../issues) with your OS and version, the step that failed, and the output of
`proxy_diag.py` or `privacy_check.py`. **Never paste node links, subscription URLs or screenshots
containing credentials.**

---

## More from the same author

- [LuHui Player](https://github.com/gedouluhui/luhui-player) — a Windows video player built on mpv with a hand-drawn Fluent UI
- [LuHui Music Player](https://github.com/gedouluhui/luhui-music-player) — WinUI 3 shell + WASAPI exclusive-mode music player
- [Fanqie Alarm](https://github.com/gedouluhui/fanqie-alarm) — a Pomodoro timer that is one HTML file
