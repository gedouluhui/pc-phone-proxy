# -*- coding: utf-8 -*-
"""把 Gemini / AI Studio 的出口钉在一颗「已验证能用」的节点上。

为什么需要它（2026-12 实测）：`grp-google` 是 urltest，按延迟挑成员，每分钟换一次。
可「被 Google 判地区不支持」的免费节点往往离得近、延迟更低，于是 urltest 越挑越准地
挑中那颗坏节点：用户浏览器里看到 `ai.google.dev/gemini-api/docs/available-regions`
（「你所在的地区不支持」），而 `site-health.json` 说 usable —— 因为单次 HTTP 探测
根本追不上 urltest 每分钟换节点的节奏。`tun_supervisor.GATE_REBUILD = False`，运行期
没有任何纠正，唯一的补救是整权重扫（10~40 分钟）。

所以这里换一个思路：不去和 urltest 比速度，而是**把整个 Google 家族钉在同一颗经过
页面级验证的出口上**。切换只走 loopback 的 Clash API（PUT /proxies/<tag>），不重启
隧道、不断流；判定只看真实页面内容（最终 URL + 封锁文案），不看状态码 —— AI Studio
被地区封锁时是 302 到 available-regions 页，那一页正文里照样有 "Google AI Studio"，
拿它当成功标记就会把「不支持」判成「正常」（site_health 的老坑）。

本模块只依赖标准库 + control_api：不起进程、不读配置文件，验证函数由调用方注入，
单测里全部是纯函数和假 API。
"""
import io
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

from pathlib import Path

import control_api
import region_rules

# 整族 Google 站点共用这两个 selector。切换时两个必须一起动：只要 grp-google 和
# site-gemini-aistudio 落在不同出口上，Gemini 的登录态/风控会话就会跨 IP，
# 表现是「页面能开但一直转圈」——比直接封还难查。
GOOGLE_GROUP = "grp-google"
SITE_GROUP = "site-gemini-aistudio"
# 默认出口（route.final）。以前 final 指向 urltest 组 grp-any，它按延迟选 ——
# 选中一颗「gstatic 通、GitHub 不通」的节点时，所有没被站点规则接管的流量全挂，
# 用户感觉就是「代理开着但网站打不开」（2026-12-02：grp-any=g2，github 直接失败）。
# grp-main 是 selector，守卫可以把整条默认路径一起钉到验证过的出口上。
MAIN_GROUP = "grp-main"

UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0 Safari/537.36")

GEMINI_MARKERS = (b"gemini",)
AISTUDIO_MARKERS = (b"aistudio", b"google ai studio", b"makersuite")

# 每个面：名字、探测 URL、该面「真页面」的正文标记。
# ok_markers 是给调用方和日志看的说明性数据；classify_surface 的签名被固定成
# (status, final_url, body)，所以真正用哪组标记由最终 URL 的 host 决定（见 _ok_markers）：
# 被重定向到 ai.google.dev 时 host 已经变了，这个事实本身就值一个 bad。
SURFACES = (
    ("gemini", "https://gemini.google.com/app", GEMINI_MARKERS),
    ("aistudio", "https://aistudio.google.com/", AISTUDIO_MARKERS),
)

# 最终 URL 命中这些片段 = Google 自己把人赶到了「可用地区」页。
# 302 是服务端做的，所以最终 URL 比正文更可靠；正文档里也可能出现 available-regions
# 这个词（帮助链接），因此 URL 判据和正文判据分开维护。
URL_REGION = region_rules.URL_REGION
BODY_REGION = region_rules.BODY_REGION

DEFAULT_COOLDOWN = 600      # 刚失败过的节点 10 分钟内不再选（避免在一颗死节点上打转）
DEFAULT_MIN_INTERVAL = 120  # 两次检查之间至少隔 120s：给节点喘息，也让失败连击跨足够时间
# 一轮里最多验几颗候选（只统计真正测了的非冷却候选，不是先切片再过滤）。
MAX_CANDIDATES_PER_CYCLE = 5
# 2026-12-10：当前出口是死的（不是「不够快」）时，一轮只试 3 颗不够 ——
# 实测 10 颗里 3 颗都不通，看门狗要等好几轮（每轮 16 分钟）才换得动，
# 用户这段时间里 Gemini / AI Studio 全打不开。停机时多试几颗，代价只是
# 这一轮维护久一点。
MAX_CANDIDATES_ON_OUTAGE = 8


def _host(url):
    try:
        return (urllib.parse.urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def _ok_markers(final_url):
    """按最终 URL 的 host 决定「这一面该看到什么」。

    aistudio 的页面标记不能拿去判 gemini：available-regions 那一页正文里就有
    "Google AI Studio"，用它做成功标记等于把封锁页判成正常。
    """
    host = _host(final_url)
    if "aistudio" in host:
        return AISTUDIO_MARKERS
    if "gemini" in host:
        return GEMINI_MARKERS
    return GEMINI_MARKERS + AISTUDIO_MARKERS


def classify_surface(status, final_url, body):
    """单面判定 -> ok / bad / err。纯函数。

    | 输入 | 结论 | 理由 |
    |---|---|---|
    | status == 0 | err | 传输层就断了（SSL EOF/超时/连接重置），出口送不回页面 |
    | 最终 URL 含 available-regions / unsupported | bad | 服务端把我们赶到「可用地区」页 |
    | 正文含地区封锁文案（中英文） | bad | 页面自己说不支持 |
    | 200 且正文含该面 ok 标记 | ok | 拿到的是真页面，且没被地区封锁 |
    | 其余（含 200 但像门户页/拦截页） | err | 证据不足，不能当成「能用」 |

    注意「200 但正文没有标记 -> err」而不是 bad：门户页/公司拦截页说明链路通、
    但结论不明，判 err 会让调用方继续找下一颗，而不是把节点打成地区封锁。
    """
    try:
        status = int(status or 0)
    except (TypeError, ValueError):
        status = 0
    url = (final_url or "").lower()
    raw = body or b""
    low = raw.lower()

    if status == 0:
        return "err"
    if any(marker in url for marker in URL_REGION) or region_rules.looks_region_url(final_url):
        return "bad"
    if any(marker in low for marker in BODY_REGION) or region_rules.looks_region_blocked(raw):
        return "bad"
    if status == 200 and any(marker in low for marker in _ok_markers(final_url)) \
            and not any(m in low for m in region_rules.CHALLENGE):
        return "ok"
    return "err"


def overall(surfaces):
    """{name: verdict} -> ok / bad / err。纯函数。

    任一面 bad 就是 bad：Gemini 能用、AI Studio 被封锁，对用户来说仍然是
    「这个出口的 Google 身份不对」，钉上去只会换来一个更难解释的现象。
    两面都 ok 才算 ok；一面 err 一面 ok 只能算 err（证据不完整）。
    """
    if not isinstance(surfaces, dict) or not surfaces:
        return "err"
    values = list(surfaces.values())
    if any(v == "bad" for v in values):
        return "bad"
    if all(v == "ok" for v in values):
        return "ok"
    return "err"


def pick(members, verdicts, now, cooldown=DEFAULT_COOLDOWN, failed=None):
    """从 members 里挑一颗要钉的出口；挑不到返回 None。纯函数。

    只认 verdict == "ok"：ok 是「刚实测到真页面」，err 只是「没测明白」，
    bad 是「Google 说这里不支持」。把 err 当候选等于拿用户的会话来试错。
    冷却期的意义：一次 err 往往是节点抖动，但一颗刚失败过的节点立刻再选，
    只会让 run_once 在同一个坑里反复起 sing-box，白烧 90s 一次的预算。

    顺序即优先级（members 是 grp-google 的顺序 = 运维给的偏好），不按延迟重排：
    本模块的目标是「稳定」而不是「最快」，挑最快的正是产生这个故障的原因。
    """
    failed = failed or {}
    for tag in members or ():
        if verdicts.get(tag) != "ok":
            continue
        at = failed.get(tag)
        if at is not None and now - float(at) < float(cooldown):
            continue
        return tag
    return None


class Guard:
    """运行期的出口纠正器：验证当前出口，不合格就换到一颗验证过的，否则保持现状。"""

    def __init__(self, api_base, secret, members_fn, outbound_fn,
                 state_path, verify=None, log=print, now=time.time,
                 cooldown=DEFAULT_COOLDOWN, min_interval=DEFAULT_MIN_INTERVAL):
        self.api_base = (api_base or "").rstrip("/")
        # secret 保留是为了和调用方的参数表一致；真正的 Bearer 由 control_api 从
        # 本地密钥文件统一取，避免出现第二个鉴权来源（两套 secret 一定会漂移）。
        self.secret = secret
        self.members_fn = members_fn
        self.outbound_fn = outbound_fn
        self.state_path = state_path
        self.log = log or (lambda *_a, **_k: None)
        self.now = now
        self.cooldown = float(cooldown)
        self.min_interval = float(min_interval)
        # 没注入验证器时不假装能验证：返回 err，调用方（maintenance）必须注入真实实现，
        # 否则 run_once 会永远 no-pin —— 这比「没验就切」安全得多。
        self._verify = verify or self._no_verifier
        self.last_error = ""
        self._failed = {}        # tag -> 上次失败时间戳
        self._last_check = 0.0   # 本实例内的节流基准（跨进程靠 state 的 at）
        self.max_candidates = MAX_CANDIDATES_ON_OUTAGE  # 调用方可对冷启动首轮设更小上限

    # ---------- 纯工具 ----------

    @staticmethod
    def pin_key(ob):
        """节点身份：server 小写 + ':' + server_port。tag 会随重建变化，key 不会。"""
        return pin_key(ob)

    def _url(self, group):
        return self.api_base + "/proxies/" + urllib.parse.quote(group, safe="")

    def _no_verifier(self, _tag, _ob):
        self.log("ai_exit_guard：没有注入验证器，无法确认出口可用性，按 err 处理")
        return {"verdict": "err", "surfaces": {}, "detail": {}}

    # ---------- Clash API ----------

    def _now(self, group):
        """读某个 selector 的 now；失败返回 "" 并记 last_error。"""
        try:
            data = control_api.json_request("GET", self._url(group), timeout=3)
        except Exception as exc:  # noqa: BLE001 - API 是外部进程，任何异常都要收住
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            return ""
        if not isinstance(data, dict):
            self.last_error = "unexpected proxy payload"
            return ""
        proxies = data.get("proxies")
        if isinstance(proxies, dict):
            item = proxies.get(group)
        elif "now" in data:
            # sing-box 对 /proxies/<name> 直接回 Selector 对象；老包装回 group 映射表
            item = data
        else:
            item = data.get(group)
        if not isinstance(item, dict):
            return ""
        return item.get("now") or ""

    def current(self):
        """grp-google 现在实际用的是哪一颗节点。失败返回 ""。

        selector 的 now 可能是一个**分组**（默认值还是 grp-google-auto 时就是它）。
        分组本身没有出站配置，拿去 verify 只能得到 err，然后白白跑一整轮「逐颗试」。
        所以这里往下钻一层：只要 now 指向的还是分组，就再问一次它自己的 now。
        免费节点池里这很常见 —— 每次隧道重建后、pin 还没建立的那一轮都会遇到。
        """
        self.last_error = ""
        # 2026-12-12：分流模式跑的是 singbox_pinned.json，里面**没有 grp-google**
        # （Google 家族由 site-gemini-aistudio 直接承担）。以前这里只读 grp-google，
        # 分流模式下永远读到 ""，守护直接空转 —— Gemini 就一直停在默认的 g0 上，
        # 而 g0 是不是活的没人管。没有 grp-google 时退到站点 selector。
        # 以真正承接 Gemini/AI Studio 路由的 SITE_GROUP 为准，不再拿 grp-google
        # （urltest/自动组的当前成员）去覆盖用户正在正常使用的站点出口。
        name = self._now(SITE_GROUP) or self._now(GOOGLE_GROUP)
        for _ in range(3):            # 最多钻三层，防止配置里出现环
            if not name:
                return ""
            outbound = self._safe_outbound(name)
            if outbound is None or not outbound.get("outbounds"):
                return name           # 已经是具体节点
            inner = self._now(name)
            if not inner or inner == name:
                return name
            name = inner
        return name

    def _pin_locked(self):
        """AI_PIN_LOCK 存在时不再自动换出口。

        2026-12-14 案例：03:35 自动把出口切回 g2，03:45 还确认「两面都拿到真页面」，
        04:00 闸门又把 g2 标成 bad（第 2 次），用户在同一段时间里看到「能用一会，
        又地区不支持」。自动切换在「探测能过、用户被拒」的场景下只会来回折腾，
        这时正确做法是钉住一颗、由人来决定何时换。
        """
        try:
            return (Path(self.state_path).parent / "AI_PIN_LOCK").is_file()
        except Exception:
            return False

    def switch(self, tag):
        """把 Gemini/AI Studio 钉到已验证出口 tag。只动 Google 专用 selector。

        - 绝不动 grp-main（默认出口），Google 换节点不再拖累全电脑普通流量。
        - 先切主 selector 并回读确认；确认失败自动回滚原出口。
        - grp-google 若存在且包含 tag，只做尽力同步（失败不影响主 selector）。
        """
        if not tag:
            return False
        if self._pin_locked() and tag != self.current():
            self.log("ai_exit_guard：AI_PIN_LOCK 存在，不自动切换到 %s（需要时手动换）" % tag)
            return False
        site_present = bool(self._now(SITE_GROUP))
        google_present = bool(self._now(GOOGLE_GROUP))
        primary = SITE_GROUP if site_present else (GOOGLE_GROUP if google_present else "")
        if not primary:
            self.last_error = "no site selector to switch"
            self.log("ai_exit_guard：当前配置里找不到 %s，无法钉出口" % SITE_GROUP)
            return False
        prev = self._now(primary)
        try:
            control_api.json_request("PUT", self._url(primary), timeout=4,
                                     json_body={"name": tag})
        except Exception as exc:  # noqa: BLE001
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            self.log("ai_exit_guard：切换 %s -> %s 失败（%s）" % (primary, tag, exc))
            return False
        now_primary = self._now(primary)
        if now_primary != tag:
            self.last_error = "switch unconfirmed: %s=%r" % (primary, now_primary)
            if prev and prev != tag:
                try:  # 回滚到切换前出口，绝不把站点悬在半空
                    control_api.json_request("PUT", self._url(primary), timeout=4,
                                             json_body={"name": prev})
                except Exception:
                    pass
            self.log("ai_exit_guard：PUT 未生效，已回滚原出口（%s）" % self.last_error)
            return False
        if primary == SITE_GROUP and google_present and tag in (self._safe_outbound(GOOGLE_GROUP).get("outbounds") or []):
            try:  # 尽力让诊断用的 grp-google 也一致，失败不推翻已成功的钉选
                control_api.json_request("PUT", self._url(GOOGLE_GROUP), timeout=3,
                                         json_body={"name": tag})
            except Exception:
                pass
        return True

    # ---------- 状态 ----------

    def _load_raw(self):
        try:
            with io.open(self.state_path, encoding="utf-8") as f:
                data = json.load(f)
        except Exception:  # noqa: BLE001 - 文件不存在/坏了都当没有
            return {}
        return data if isinstance(data, dict) else {}

    def state(self):
        """读回 google_pin.json；tag 与 key 对不上（节点已被重建/换掉）视为过期。

        tag 只是 sing-box 里的名字，重建后会重新按顺序分配；真正的身份是
        server:port（pin_key）。所以这里必须拿 tag 现在的出站重新算一次 key，
        对不上就整份作废 —— 否则会「pin」到一颗完全不相干的新节点上。
        """
        data = self._load_raw()
        tag = data.get("tag")
        key = data.get("key")
        if not tag or not key:
            return {}
        try:
            ob = self.outbound_fn(tag)
        except Exception:  # noqa: BLE001
            return {}
        if not isinstance(ob, dict) or not ob.get("server"):
            return {}
        if pin_key(ob) != key:
            return {}
        return data

    def _atomic_state(self, data):
        try:
            parent = os.path.dirname(os.path.abspath(self.state_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            tmp = self.state_path + ".tmp"
            with io.open(tmp, "w", encoding="utf-8", newline="\n") as f:
                json.dump(data, f, ensure_ascii=False, indent=1)
            os.replace(tmp, self.state_path)
            return True
        except OSError as exc:
            self.last_error = "state write failed: %s" % exc
            self.log("ai_exit_guard：写 %s 失败（%s），下一轮会重新验证"
                     % (self.state_path, exc))
            return False

    def _mark_started(self, now):
        """记「本轮已开始」，只用于跨进程节流；不改变 tag/at 的语义。"""
        data = self._load_raw()
        if not isinstance(data, dict):
            data = {}
        data["start_ts"] = float(now)
        return self._atomic_state(data)

    def _write(self, tag, key, surfaces, now, confirmed=True):
        """原子写：临时文件 + os.replace（参考 google_gate.save）。"""
        failed = {k: float(v) for k, v in self._failed.items()}
        prev = self._load_raw()
        data = dict(prev) if isinstance(prev, dict) else {}
        data.update({"tag": tag, "key": key, "at": float(now),
                     "surfaces": dict(surfaces or {}), "confirmed": bool(confirmed),
                     "cur_fails": int(getattr(self, "_cur_fail", 0) or 0),
                     "failed": failed, "start_ts": float(now)})
        return self._atomic_state(data)

    def _save_progress(self, now):
        """保存连击计数与冷却表，跨进程重启也不丢失。"""
        prev = self._load_raw()
        data = dict(prev) if isinstance(prev, dict) else {}
        data.update({"start_ts": float(now), "cur_fails": int(getattr(self, "_cur_fail", 0) or 0),
                     "failed": {k: float(v) for k, v in self._failed.items()}})
        self._atomic_state(data)

    # ---------- 决策 ----------

    def _cooled(self, tag, now):
        at = self._failed.get(tag)
        return at is not None and now - float(at) < self.cooldown

    def _check(self, tag, now):
        """验证一颗节点，顺手维护失败时间。永不抛。"""
        try:
            ob = self.outbound_fn(tag)
        except Exception as exc:  # noqa: BLE001
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            ob = None
        if not isinstance(ob, dict) or not ob.get("server"):
            self.log("ai_exit_guard：%s 没有可用出站配置，跳过" % tag)
            self._failed[tag] = now
            return {"verdict": "err", "surfaces": {}, "detail": {}}
        try:
            res = self._verify(tag, ob)
        except Exception as exc:  # noqa: BLE001 - 注入的验证器可能起 sing-box 失败
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            res = {"verdict": "err", "surfaces": {}, "detail": {}}
        if not isinstance(res, dict):
            res = {"verdict": "err", "surfaces": {}, "detail": {}}
        verdict = res.get("verdict")
        if verdict not in ("ok", "bad", "err"):
            verdict = "err"
        res = dict(res)
        res["verdict"] = verdict
        if verdict == "ok":
            self._failed.pop(tag, None)
        else:
            self._failed[tag] = now
        return res

    def _members(self):
        try:
            items = self.members_fn() or []
        except Exception as exc:  # noqa: BLE001
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            return []
        seen = set()
        out = []
        for tag in items:
            if not isinstance(tag, str) or not tag or tag in seen:
                continue
            seen.add(tag)
            out.append(tag)
        return out

    def _gate_bad(self, tag):
        """google_gate 是否已把这颗判成「地区不支持」。

        2026-12-14 03:2x：看门狗把 grp-google 钉在 g2，而 google_gate.json 里
        g2 的结论就是 bad —— 两套判据各说各话，用户在 AI Studio 里连续看到
        "Region not supported."，关掉 grounding 也没用（根本不是工具的问题）。
        持久判据说 bad 的节点，不再拿来试用户会话。
        """
        try:
            import google_gate
            out = self._safe_outbound(tag) if hasattr(self, "_safe_outbound") else None
            if not out:
                return False
            # 2026-12-15：load() 返回的是 {key: "ok"/"bad"/"err"} 字符串，
            # 之前这里按 dict 取 `verdict.get("verdict")` 直接抛 AttributeError，
            # 被下面的 except 吞掉 → 这道「闸门判 bad 不许钉」从来没生效过。
            verdict = (google_gate.load() or {}).get(google_gate.node_key(out))
            return verdict == "bad"
        except Exception:
            return False

    def _concrete_selector_members(self, group_tag):
        """读取目标 selector 当前的具体出站成员列表（只含具体节点，不含嵌套组）。"""
        if not group_tag:
            return []
        ob = self._safe_outbound(group_tag)
        raw = ob.get("outbounds") or ob.get("all") or []
        out = []
        for t in raw:
            sub = self._safe_outbound(t)
            # 嵌套 selector/urltest（有 outbounds 且无 server）跳过，只留具体节点
            if isinstance(sub, dict) and sub.get("outbounds") and not sub.get("server"):
                continue
            if isinstance(sub, dict) and sub and "outbounds" in sub and not sub.get("server"):
                continue
            out.append(t)
        return out

    def _is_concrete(self, tag):
        if not tag:
            return False
        if self._is_group_tag(tag):
            return False
        ob = self._safe_outbound(tag)
        if not isinstance(ob, dict) or not ob:
            return True  # 不知道详情时不误判为组；探测阶段会给出真实结论
        return bool(ob.get("server")) or "server_port" in ob

    def _is_group_tag(self, tag):
        ob = self._safe_outbound(tag)
        return bool(isinstance(ob, dict) and (ob.get("outbounds") or ob.get("type") in
                                              ("Selector", "selector", "URLTest", "urltest")) and not ob.get("server"))

    def run_once(self):
        """检查一轮并（必要时）换出口。永不抛异常。

        粘性原则（2026-12-31）：
        - 当前出口 `ok`：绝不动，不去管别的节点是不是更快。
        - 当前出口 `bad`（明确地区拒绝）记 2 分、`err`（超时/429/挑战）记 1 分；
          累计 >=3 分（2 次地区拒绝或 3 次传输失败）才找替代；计数落盘，跨进程累计。
        - 替代候选必须现场真页面验证为 `ok` 才切；找不到合格候选就留在原出口继续试，
          绝不退回 urltest / 未验证组。
        """
        result = {"action": "error", "from": "", "to": "", "verdict": "",
                  "checked_at": 0.0}
        try:
            now = float(self.now())
            result["checked_at"] = now
            raw = self._load_raw()
            # 跨进程恢复冷却表与连续失败计数（短进程模式每轮新建实例，内存字段会清零）
            stored_failed = {k: float(v) for k, v in (raw.get("failed") or {}).items()
                            if isinstance(v, (int, float))}
            stored_failed.update(self._failed)
            self._failed = stored_failed
            last = self._last_check
            for key in ("at", "start_ts"):
                value = raw.get(key)
                if isinstance(value, (int, float)):
                    last = max(last, float(value))
            if last and now - last < self.min_interval:
                result["action"] = "throttled"
                return result
            self._last_check = now
            self._mark_started(now)

            target_group = SITE_GROUP if self._now(SITE_GROUP) else (
                GOOGLE_GROUP if self._now(GOOGLE_GROUP) else "")
            cur = self.current()
            result["from"] = cur
            if not cur:
                result["action"] = "error"
                self.log("ai_exit_guard：读不到当前 Google 出口（%s），本轮不动"
                         % (self.last_error or "空值"))
                return result

            cur_is_group = self._is_group_tag(cur) or not self._is_concrete(cur)
            if cur_is_group:
                # 当前 selector 指在自动组/嵌套组上，而不是具体已验证节点：
                # 不做失败分等待，直接进入候选验证，尽快把站点固定到一颗真页面 ok 的节点上。
                self.log("ai_exit_guard：当前 %s 落在非具体节点/自动组上，直接寻找可钉的具体出口" % cur)
                cur_res = {"verdict": "err", "surfaces": {}, "detail": {}}
                result["verdict"] = "group"
                self._cur_fail = 3
            else:
                cur_res = self._check(cur, now)
                result["verdict"] = cur_res["verdict"]
            prev_fails = max(int(raw.get("cur_fails") or 0),
                             int(getattr(self, "_cur_fail", 0) or 0))
            if cur_res["verdict"] == "ok":
                self._cur_fail = 0
                # 只有当 selector 当前指向的是某个自动组、或钉选记录缺失时才写入对齐，
                # 避免每 2 分钟无意义地反复 PUT 重置 selector。
                direct_now = self._now(SITE_GROUP) if self._now(SITE_GROUP) else cur
                if direct_now != cur:
                    if not self.switch(cur):
                        result.update(action="error", to=direct_now)
                        self._save_progress(now)
                        return result
                    result["action"] = "switch"
                else:
                    result["action"] = "keep"
                result["to"] = cur
                self._write(cur, pin_key(self._safe_outbound(cur)),
                            cur_res.get("surfaces"), now, True)
                self.log("ai_exit_guard：%s Gemini 真页面正常，继续钉着（不换节点）" % cur)
                return result

            step = 2 if cur_res["verdict"] == "bad" else 1
            cur_fails = prev_fails + step
            self._cur_fail = cur_fails
            self._save_progress(now)
            if not cur_is_group and cur_fails < 3:
                self.log("ai_exit_guard：当前出口 %s 本次 %s（累计失败分 %d/3），先不动，下轮再确认"
                         % (cur, cur_res["verdict"], cur_fails))
                result.update(action="keep", to=cur)
                return result

            self.log("ai_exit_guard：当前出口 %s 持续异常（%s，失败分 %d），开始寻找已验证替代"
                     % (cur, self._describe(cur_res), cur_fails))
            limit = max(1, int(getattr(self, "max_candidates", MAX_CANDIDATES_ON_OUTAGE) or MAX_CANDIDATES_ON_OUTAGE))
            tried = 0
            switch_error = False
            members_all = list(self._members() or [])
            target_members = self._concrete_selector_members(target_group)
            if target_members:
                tset = set(target_members)
                # Prefer selector's own concrete members, plus any member_fn items also in tset
                members_all = list(dict.fromkeys(
                    [t for t in target_members if t in set(members_all)] + target_members))
            for tag in members_all:
                if tried >= limit:
                    break
                if tag == cur or self._cooled(tag, now) or self._gate_bad(tag):
                    continue
                tried += 1
                res = self._check(tag, now)
                if res["verdict"] != "ok":
                    self.log("ai_exit_guard：候选 %s 不合格（%s）" % (tag, self._describe(res)))
                    continue
                if not self.switch(tag):
                    self._failed[tag] = now
                    switch_error = True
                    self._save_progress(now)
                    continue
                self._cur_fail = 0
                self._write(tag, pin_key(self._safe_outbound(tag)),
                            res.get("surfaces"), now, True)
                result.update(action="switch", to=tag, verdict="ok")
                self.log("ai_exit_guard：已热切换到真页面验证通过的出口 %s（旧连接自然收尾）" % tag)
                return result

            # 找不到合格替代：保留当前出口，绝不切到未验证节点，也不把失败分清零成失忆。
            self._save_progress(now)
            result.update(action="error" if switch_error else "no-pin", to=cur)
            self.log("ai_exit_guard：暂无真页面验证通过的新出口，保留当前 %s 继续重试（不乱跳）" % cur)
            return result
        except Exception as exc:  # noqa: BLE001 - run_once 契约：永不抛
            self.last_error = "%s: %s" % (type(exc).__name__, exc)
            result["action"] = "error"
            self.log("ai_exit_guard：本轮检查异常（%s），保持现状" % exc)
            return result

    # ---------- 小工具 ----------

    def _safe_outbound(self, tag):
        try:
            ob = self.outbound_fn(tag)
        except Exception:  # noqa: BLE001
            return {}
        return ob if isinstance(ob, dict) else {}

    @staticmethod
    def _describe(res):
        surfaces = res.get("surfaces") if isinstance(res, dict) else None
        if not isinstance(surfaces, dict) or not surfaces:
            return "无页面证据"
        return ", ".join("%s=%s" % (k, v) for k, v in sorted(surfaces.items()))


def pin_key(ob):
    """规范化节点身份：server 小写 + ':' + server_port；配置不完整返回 ""。"""
    if not isinstance(ob, dict):
        return ""
    server = str(ob.get("server") or "").strip().lower()
    port = ob.get("server_port")
    if not server or port in (None, ""):
        return ""
    return "%s:%s" % (server, port)


# ---------- 实测 ----------

def _fetch(url, port, timeout, direct=False):
    """经本地混合端口取一个页面 -> (status, final_url, body)。任何异常返回 (0, "", b"")。

    direct=True 时不走显式 HTTP 代理：TUN 模式下本机出流量会由隧道接管，
    测到的正是隧道当前选中的出口。
    """
    if direct or not port:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    else:
        proxy = "http://127.0.0.1:%d" % int(port)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler(
            {"http": proxy, "https": proxy}))
    req = urllib.request.Request(url, headers={
        "User-Agent": UA, "Accept-Language": "en-US,en;q=0.9,zh-CN;q=0.8"})
    try:
        with opener.open(req, timeout=timeout) as resp:
            return resp.status, resp.geturl(), resp.read(400000)
    except urllib.error.HTTPError as exc:
        # 4xx/5xx 也说明链路是通的；final URL 仍然能看出是不是被跳到「不支持」页。
        try:
            body = exc.read(400000)
        except Exception:  # noqa: BLE001
            body = b""
        return exc.code, exc.geturl() or url, body
    except Exception:  # noqa: BLE001 - SSL EOF / 超时 / 连接重置
        return 0, "", b""


def verify_outbound(ob, port, timeout=12.0, fetch=None):
    """对单个出站做两面实测 -> {"verdict", "surfaces", "detail"}。

    `port` 是已经起好、指向该出站的本地混合代理端口；本函数**不**起 sing-box
    （起进程属于调用方/maintenance 的职责，放这里会让单测和运行期耦合）。

    为什么两个面都要测：只测 gemini 会漏掉「AI Studio 被封锁」的出口，而用户在
    AI Studio 里看到的正是那个 available-regions 页。overall() 会把
    「一面 ok 一面 bad」判成 bad。
    """
    fetch = fetch or _fetch
    verdicts = {}
    detail = {}
    key = pin_key(ob)
    if key:
        detail["key"] = key
    for name, url, _markers in SURFACES:
        try:
            status, final_url, body = fetch(url, port, timeout)
        except Exception:  # noqa: BLE001 - 注入的 fetch 也不可信
            status, final_url, body = 0, "", b""
        verdicts[name] = classify_surface(status, final_url, body)
        detail[name] = {"status": status, "final_url": final_url or "",
                        "bytes": len(body or b"")}
    # Gemini 真页面 ok 即可承载 Gemini 会话（AI Studio 匿名根路径常跳登录页，正文标记
    # 对不上不应一票否决 Gemini）；但任一面明确 bad（地区拒绝）都必须判 bad。
    if verdicts.get("gemini") == "bad" or verdicts.get("aistudio") == "bad":
        verdict = "bad"
    elif verdicts.get("gemini") == "ok":
        verdict = "ok"
    else:
        verdict = "err"
    return {"verdict": verdict, "surfaces": verdicts, "detail": detail}
