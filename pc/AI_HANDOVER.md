# 代理便携版 V3.2.2 —— 交接说明

给下一个接手的人（或 AI）。**先读「当前必读」，再动手改代码。**

---

## 2026-12-31 v4.2.0 必读：AI 钉选粘性契约（不要退回旧机制）

用户反馈「Gemini 刚用能用，过一会儿突然地区不支持，点 AI 闸门/重扫后好一阵又复发」。根因不是单一 bug，而是多套“好意”的后台优化互相叠加、把正在工作的出口换掉：

1. **路由结构（双端一致）**
   - 手机：AI 域名（`GOOGLE_AI_DOMAINS` / `AI_CHATGPT_DOMAINS` / `AI_CLAUDE_DOMAINS` / `AI_GROK_DOMAINS`）在自动模式下全部 `outboundTag` 直达**一个具体出站**（`proxy-<内容哈希tag>`），由 `NodeConfigCodec.fullConfig(..., aiPins)` 的 `aiOutbound()` 选定：先看 `AiPins` pin tag → 再看该站白名单第一个 → 最后退到**单个具体兜底节点 `fallbackTag`**。绝不再用 balancerTag、绝不退回 `balancer`/`grp-any`、绝不复制 `gg-*`/`cg-*` 出站、绝不生成 `ai-block`。
   - PC：所有 Google AI 域统一走 **`site-gemini-aistudio`** 一个 selector（`site_routing.domain_rules()` 已并入 `policy.GOOGLE_AI_DOMAINS`，`tun_mode` 的 `GOOGLE_APP`/`GOOGLE_FAMILY` 规则不再指向 `grp-google`/`grp-general` 抢流量，剩余非 AI Google 视频流量走 `grp-main`）。`grp-google` 只保留作诊断兼容。
2. **改 `site-gemini-aistudio` 的唯一合法写入者是 `ai_exit_guard`（ChatGPT/Claude 同理归 `SitePinGuard`）**
   - `maintenance.live_probe` 对这些站只做观测写 `site-health.json`，禁止调用 `route.switch`/`failover`/`release`。
   - `ai_exit_guard.Guard.current()` 优先读 `SITE_GROUP`（不是 `GOOGLE_GROUP`）；`switch()` 只切 `site-gemini-aistudio`（失败自动回滚原出口），绝不碰 `grp-main`，`grp-google` 只尽力同步且失败不推翻主切换。
   - `Guard.run_once()` 必须从 state 恢复 `cur_fails` 和 `failed`（冷却表）——短进程维护每轮新建 `Guard` 实例，任何只存实例属性的计数器都会失忆。当前出口每轮都真验（不走冷却豁免）；`bad` 权重 2、`err` 权重 1、满 3 分才找替代；候选 `verdict != "ok"` 绝不切。
3. **持久化状态不可被 `err` 覆盖**
   - PC `google_gate.save`：`err` 不改已有 `ok`，无 `ok` 的 `err` 仅 10 分钟 TTL；`decide` 中 `status != 200` 绝不返回 `ok`（除非地区标记明确给 `bad`）。`VERDICT_METHOD` 改了就要递增。
   - Android `ConfigBuilder.saveGateVerdict(ctx, key, site, verdict)`：只有 `"ok"` 写白名单、`"bad"` 删白名单并记 2h 冷却，`"err"` 直接 return。旧布尔 `saveGoogleGate(false)` 已改成委托 `"err"`，**不要再让它删白名单**。
4. **禁止重新引入的“换更快节点/主动拆隧道”**
   - 禁止在 `build_config` 里因 `node_deep` 更快就改 `google_pick`；禁止把各 `site-*` selector 的 `default` 统一写成 `google_pick`（必须用 `_sel_pins` 各自的 pin）。
   - 禁止 `_after_pool_refresh` 因新池快 3 倍写 `REBUILD_REQUEST` 或在分流跑 `bestroute --apply`；禁止 `tun_supervisor.maintain` 后台自动调停隧道的 `maintenance_window`；`pool_switch_ok` 只数 `ok`（`bad` 不是可用容量），`REBUILD_REQ` 不允许 `speed_switch_ok` 绕过 Google `ok` 门槛。
   - 手机端禁止 `speedAndMaybeReload`/`kickPostStart` 测速重建；导入/重扫/测速/网络变化禁止 `requestReload(force)`；`requestReload` 必须保留 `AiPins` 且重载时 `skipPreGateOnce=true`（不再做连接前慢速预验）。`requestReload` 后 `runningAiTags` 与 `effectiveAiTags` 必须一致才避免无谓重建。

## 2027-01-01 v4.2.0 第二轮深度审查加固（同样禁止回退）

1. **手机端换 pin 只能走 `applyPinsInPlace`，禁止再走完整 `startVpn`**：
   - 保留 `runningMembers` 与 `runningFallbackBase`，只把新 pin 节点 append 进成员表；不重测整池、不重抓公开源、不改普通默认出口；
   - 重建 TUN 后重载内核，UI 始终保持 `STATE_RUNNING`；新配置失败必须先用 `lastAppliedConfigJson` 回滚，回滚失败才走完整恢复；
   - 自动重载有 45 秒合并窗口 + 10 分钟最多 3 次上限（`reloadTimes`）；`guardPins` 每轮先做 `AiPins` 与 `runningAiTags` 的收敛对齐；手动点 AI 闸门（`force=true`）可立即应用；
   - 后台闸门 `maintainOnce` 必须占用 `gating` 标志防止与手动闸门并发起两套探测核；`applyPinsInPlace` 遇 `gating` 非强制请求要 15 秒延迟重试而不是丢弃；应用成功后必须刷新 `runningNode` 并 `setState(STATE_RUNNING, "已连接 · " + runningNode)`。
2. **手机端启动入口统一走 `startWithVpnConsent()`**：任何新按钮（包括首次空池弹窗「立即启动」）都不得直接 `applyStart()`——全新安装未授权时 `establish()` 必返回 null。`ProxyVpnService` 保持 `android:exported="false"` + `BIND_VPN_SERVICE`（禁止导出给 shell/第三方）。
3. **手机端流量统计按出站累计字节的相邻增量计算**（速率 + 当前活跃节点），控制器切换时清空基线；禁止再用累计值除以 `dt`。
4. **PC 探针切换必须回读确认**：`maintenance._switch_probe` PUT 后轮询 `GET /proxies/grp-probe` 的 `now == tag`，4 次不一致直接抛错；`_verify_via_probe` 捕获后返回 `err(probe_switch_failed)` 且**绝不发起页面抓取**。
5. **PC 守卫候选只取目标 selector 真实成员表中的具体节点**（`_selector_member_nodes` / `_concrete_selector_members` / `site_guard` 过滤），不得把 `grp-*` 组 tag 或不在成员表里的节点拿去验证/切换；`ai_exit_guard` 当前出口落在组 tag 时立即进入已验证具体节点切换流程。
6. **PC 分流 PAC 与 TUN 规则顺序**：
   - `pacroute.STEAM` 不得包含 `chatgpt.com/openai.com` 等 OpenAI 域名；`GOOGLE_APP` 链只能是解析后的主栈 `[general, fast]`，不得写死 `2103/2101/2096`，不得优先旧 `2098`，不得追加 `DIRECT`；
   - `tun_mode` 的 `site_routing.domain_rules()` + `GOOGLE_APP` 必须排在 `STEAM_TUN`/`DIRECT`/`GOOGLE_FAMILY` 之前；`site-gemini-aistudio` 域名集并入 `policy.GOOGLE_AI_DOMAINS`（含 `googleapis.com` 全后缀）。
7. **selector 断连语义**：`site-*` 站点 selector `interrupt_exist_connections=true`（只在该站 selector 切换时断开本站旧 H2 连接，解决“日志已切、浏览器仍走坏 IP”假切换）；`grp-main`/`grp-any`/`grp-general`/`grp-fast`/`grp-google`/`grp-probe` 必须 `false`。

## 🔧 2026-12-12 「Gemini / AI Studio 时好时坏，断了再也起不来」（hardening-v4）

用户的原话是「点一次启动代理，后面就得一直能用」。查下来不是节点池的问题，是**自愈链路自己有洞**。
下面每一条都有实测证据，按「用户看到什么」排序。

### A. 分流模式（`singbox_pinned.json`）

1. **AI 出口守护在分流模式下 100% 空转**（最要命）
   `ai_exit_guard` 读的是 `singbox_tun.json` 里的 `grp-google`，而分流模式跑的是
   `singbox_pinned.json` —— 那份配置**没有 `grp-google`**。于是 `current()` 读到空、直接返回；
   就算读到，`switch()` 也无条件 PUT 一个不存在的分组，必然 404。
   结果 Gemini 永远停在 `site-gemini-aistudio` 的默认成员上，那颗死了没人管。
   → `current()` 缺 `grp-google` 时退到 `SITE_GROUP`；`switch()` 只往**真实存在**的分组 PUT；
     `maintenance._tun_config()` 按 `TUN_ACTIVE` 选配置，`_google_members()` 按
     `grp-google → site-gemini-aistudio → grp-general` 回退。
   **验证**：分流下 `switch('g1')` 返回 True，selector 从 `maint-000053` 真的变成 `g1`。

2. **只要 ChatGPT 不通，整份配置就不许提交**
   `proxyctl.gate_one()` 里 `general` 的唯一判据是 `chatgpt.com` 200 + >50 KB。ChatGPT 对机房 IP
   卡得极死，它一挂就判候选栈失败 → 回滚 → `rc=1` → 用户看到「节点池维护失败」，**连本来能用的
   Gemini 一起没有**。
   → `general = chatgpt_ok or google_ok`；`bestroute` 再加一层「没有 chatgpt 节点就退到
     github 可达节点」的兜底。**验证**：11:08 那次门禁是 `chatgpt:fail / google:ok`，能正常提交。

3. **自动维护会把好好的栈拆掉**（今天"突然全断"的真凶）
   - 一次探测 000 就判「不健康」→ 改成两次机会，且「Gemini 能开」也算健康；
   - 整栈全灭时重建冷却还拦着（日志连续 10 分钟 `rebuild skipped (cooldown 762s)`）→ 全灭时无视冷却；
   - 重建失败后不管了 → `_ensure_live_stack()` 三层兜底。
   **验证**：把 sing-box 杀掉，看门狗 28 秒重建成功。

4. **每次启动白弹一次 UAC**
   `tun_mode.adapter_present()` 只看 `netsh` 返回码，而接口不存在时 netsh 也返回 0（输出为空），
   于是「没有 TUN」被判成「TUN 还在接管流量」。
   → 要求输出里真有 IPv4 地址。

5. **2098「Google AI 专用出口」不再启动**
   它用 urltest 按延迟选人，正好会选中「延迟低但被 Google 判地区不支持」的节点；而且它一开，
   PAC 的 `GOOGLE_APP` 就全被它截走，主栈上的钉选白做。
   → `start_proxy` 改 `apply_pac(..., gai=None)`，Google AI 只走主栈 `site-gemini-aistudio`。

### B. TUN 模式（`singbox_tun.json`）

6. **刷新节点池后无条件重建隧道**（12:17 的断网就是这么来的）
   `_after_pool_refresh()` 的 TUN 分支以前**不问隧道通不通**，直接写 `REBUILD_REQUEST`。
   12:11 TUN 刚起来（Gemini 200 / AI Studio 200），12:17 维护刷新池子 → 隧道被拆 → 重建停在
   `verified configuration committed` 之后，网卡没起来 → TUN 没了、外网全断。
   → 先走 Clash 接口探 `grp-main`（在 sing-box 内部发起、域名由节点远端解析），通就只落盘不重建。

7. **TUN 下 AI 守护是废的**（影子验证变成「节点套节点」）
   守护用「临时起一个 sing-box」验证候选，但 TUN 接管默认路由后，那个影子进程自己的出站连接
   **又被隧道抓走**。实测：`g0` 要 24.5 秒然后两面全 err，`g1` 直接 1.7 秒失败 → 守护永远 `no-pin`。
   → TUN 下改用 Clash 的 `/proxies/<tag>/delay`（在运行实例内部探测，不二次过隧道）。
   **注意**：这条拿不到「地区不支持」的页面证据，所以判据是「两面都通才 ok」。
   **验证**：`keep g9 / ok` 判定正常；`g1` 两面 delay 1770/1525ms。

8. **`gstatic.com/generate_204` 不能当健康判据**
   国内 DNS 被污染，它直连也返回 204（实测 0.2 秒）。任何「隧道还通不通」的判断都必须走
   Clash 接口，不能在本机 curl。

   **并且：Clash 的 `/proxies/<tag>/delay` 分不清 429 和 200。** 它只回延迟毫秒数，
   拿不到状态码。实测同一批节点：`g0/g2` 对 `gemini.google.com/app` 返回 **429**
   （Google 限流机房 IP），但 delay 探针照样报成功 → 守护把出口钉在 429 的节点上，
   用户看到的是「Gemini 打不开」。`g1` 反而两个面都 200。
   **在 TUN 下想要真正可靠，只能「切过去 → 用真页面复核 → 不行再切下一颗」**，
   2026-12-31 v4.1.0 已解决此坑（不再是待办）：
   - `probe_inbound.py` 在运行实例里注入专用回环入站 `in-probe`（127.0.0.1:19094）和
     `grp-probe` selector，第一条路由规则把 `in-probe` 指到 `grp-probe`。
     不碰用户任何 selector，也不需要起影子 sing-box（无「节点套节点」）。
   - `maintenance._verify_via_probe` 把 `grp-probe` 切到候选节点后经探针端口抓真页面，
     拿到真实状态码（200 vs 429）、跳转 URL、中英文地区封锁正文与 YouTube GL 国家码。
   - 新增 `site_guard.py`（`SitePinGuard`）给 ChatGPT（`site-chatgpt-codex`）和 Claude
     （`site-claude`）做与 Google 同级的自动钉出口；落盘按 `server:port` 反查 tag，
     TUN 重建后仍能恢复，`live_probe` 在钉选新鲜有效时不抢切。
   - 同时修复：`PoolManager.due` 全量抓取时钟与候选重测混用、TUN 下跳过深测导致池子不更新、
     全量刷新同步阻塞 `run_once("auto")` 25 分钟占住锁、以及 `AI_PIN_LOCK` 在 str 路径下的 AttributeError。
   纯靠 delay 探针一定会踩这个坑。下次改这里记得先补状态码。

   另一个实测数字：**aistudio 冷启动要 21.5 秒**（之后 3.4 秒）。探针超时设 12 秒
   会把好节点全判死，现在是 25 秒。

9. **端口守护会和 TUN 启动抢路由**
   TUN 启动的 1～2 分钟里 `TUN_ACTIVE` 还没写、分流端口已经关了，`ensure_up` 会误判「端口全灭」
   去拉一套分流栈，和正在建的隧道抢默认路由。
   → `ensure_up` 同时看 `TUN_ACTIVE` 和 `tun_started.txt` 的 5 分钟时间窗。

### C. 新增：`_proxy/ensure_up.py` + 计划任务 `PhoneProxyKeepAlive`

看门狗进程里启动 `sing-box` 会稳定拿到 `rc=5`（访问被拒、零输出），而同 exe / 同配置 / 同参数
从普通进程启动完全正常，看门狗自己的 `sing-box check` 又是 `rc=0`。排除了 clean_env、三种
creationflags、端口占用、文件权限、配置损坏 —— **根因没找到**。

于是绕开：`ensure_up.py` 由 Windows 计划任务每 2 分钟跑一次（独立进程树），只做最保守的事 ——
三个端口缺任何一个就按原配置把栈拉起来，不重建、不换节点。
**实测三次杀进程：61 秒 / 60 秒 / 106 秒全部恢复**。`ENABLED` 不存在时它什么都不做（配合「关闭代理」）。

`start_proxy.ensure_keepalive()` 会自注册这个任务（`schtasks /create`）。

**10. 重启之后什么都打不开（两个独立原因）**

- **开机自启指向了一个已经不存在的目录。** 启动文件夹里的 `proxy-autostart.bat` 写死
  `C:\Users\lyj20\Desktop\代理便携版\启动代理.bat`，而那个目录后来改名成了 `代理便携版-v4`。
  重启后脚本报路径不存在，**没有任何东西启动代理**。已改成直接调 V4 的
  `pythonw.exe _proxy\start_proxy.py`（无窗口、不弹 UAC）。
  **以后改目录名，记得同步这个 bat。**
- **`ensure_up` 会把重启前残留的 `TUN_ACTIVE` 当成「TUN 还开着」。** 那个文件在磁盘上不会自己消失，
  于是端口守护直接返回，分流栈也不拉。已加 `tun_alive()`：`tun.pid` 里的进程不在、19092 也不通，
  就判定是残留，清掉标记后按分流模式接管。

### D. 顺带修的
- `pool_manager._run_script` 失败时把子进程 stderr 末 6 行带进异常（以前只报 `rc=1`，现场全丢）。
- `harvest.py` 加 `HARVEST_BUDGET`：78 个源 / 8 并发，首轮最坏 292 s + 重试轮 585 s，必然撞穿
  调用方的 600 s；现在剩余不足 60 s 就跳过重试轮。
- `rescan.proxy_reaches_sources()`：2103 在监听 ≠ 出口能用。池子全死时 2103 照样 listen，
  以前会把 78 个源全塞进一个死代理。现在先拿一条真实源站验证，不通退回直连。
- `bestroute` 门禁全 fail 时补一句「多半是候选出口不可达」，别让人以为是配置语法问题。

### E. 踩过的坑（别再犯）

**`curl --noproxy '*' -x http://127.0.0.1:PORT` 会绕过代理。** `--noproxy` 优先于 `-x`，
等于直连。第一轮据此误判「所有节点全死」，实际节点是好的。测代理只能写 `-x`，不要加 `--noproxy '*'`。

**`source_fetch.fetch(..., proxy=...)` 在 DNS 被污染时会全线失败。** 它会先在本地解析目标域名、
再把那个 IP 钉进 CONNECT —— 污染环境下钉到的是假地址，代理也救不回来。2026-12-12 20:55 实测：
78 个源全部 `source request failed`，而同一个 URL 用 `curl -x http://127.0.0.1:2103` 是 200（244 KB）。
绕过办法见 `pc/_proxy/fetch_via_curl.py`：让 curl 走代理（域名交给代理端解析），拿回原文自己解析。

**按 TCP 延迟排序会被「假节点」霸榜。** 公开源里混着 `vmess 8.8.8.8:53`、`vless 1.1.1.1:443` 这类条目 ——
那是 Google/Cloudflare 的 anycast 地址，握手最快（0~10ms），但根本不是代理。`nodes.BOGUS_SERVERS`
已经把常见公共解析器列进黑名单，`deep_test` 在截断前会先剔掉它们。

**延迟探测用 HTTP 还是 HTTPS 差别很大。** 原来探 `http://www.gstatic.com/generate_204`（80 端口），
很多节点只放 443。实测同一批 8000 个节点：HTTP 版 3/500 存活，HTTPS 版 5/300 —— 已改成 HTTPS。

**跑 `tests_ci` 会打死正在用的实例。** `test_bestroute_transaction.py` / `test_recovery_matrix.py` /
`test_tun_start_transaction.py` 会调 `stop_pinned()` / `wait_port_free()` / `stop_stack()`，这些是
**按端口**杀进程的，不看你把 `PHONEPROXY_DATA_DIR` 指到哪。本机实测：跑完整套测试后，
正在用的分流栈被杀、`ENABLED` 没了、看门狗也没了，节点池还被压缩成一颗节点。
**跑测试前先关掉正在用的代理**，或者至少确认 `2090/2101/2103/19090/19092` 上没有活的东西。

**免费池的真相（2026-12-12 22:30 实测，别再被抽样骗了）**：
一开始我按「TCP 可达取最快 800 个」测，只测出 2 个存活，误判成「节点池耗尽」。
**实际是全量测完之后 109 个存活、13 个能通 ChatGPT** —— 差的是抽样比例，不是节点。

| 口径 | 数字 |
|---|---|
| 38 个订阅源解析出的唯一节点 | 34,571 |
| TCP 可达 | 17,353 |
| 抽样 800（按延迟） | 2 存活 |
| 抽样 800（随机） | 0 存活 |
| **全量 17,353 逐个测** | **109 存活（约 0.6%）** |
| 其中能通 ChatGPT | 13 |
| 能打开 Gemini + AI Studio | 1 颗（NL，933 kbps） |

**结论：0.6% 的存活率意味着抽样 800 个期望只有 4.8 个，方差极大 —— 抽到 0~2 个很正常，
但这不代表池子空了。** 早上 09:00 同样抽样能拿到 64 个，是因为当时存活率约 8%（非高峰）。

所以 `deep_test` 的 `--cap` 不要设太小。晚高峰想凑够可用节点，cap 至少 3000，
最稳的是全量（17k 大约 20 分钟）。`DEEP_SAMPLE=random` 可以绕开「延迟最低=最拥堵」的偏差。

**Gemini 的额外门槛**：很多节点能开 AI Studio（200）但 Gemini 会 302 到
`google.com/sorry`（IP 被 Google 判异常流量）或 429。这不是节点不通，是 IP 信誉。
挑节点时必须**分别验证两个面**，只看 aistudio 会选到 Gemini 用不了的节点。

---

## 🔧 2026-12-01 TUN 起不来 / AI 站点不可用 / 手机闪退（hardening-v4，详见 `docs/INCIDENT-2026-12-01.md`）

四条独立故障，全部有实测证据，别再凭现象猜。按「用户能看到什么」排序：

1. **TUN 重启后报 `unsupported flow: xtls-rprx-vision-udp443` 起不来**
   - 订阅里两条 vless 带 Xray 专有 flow，sing-box 1.14 不认；`check`/`run` 以整份配置为单位，一条坏全盘失败。
   - 新增 `pc/_proxy/singbox_compat.py`（`normalize_outbound` / `normalize_outbounds` / `normalize_config`），
     接进 `nodes.parse_uri`、`site_routing.load_candidate_outbounds`、`deep_test`、`google_gate`、`shadow_probe`、
     `tun_mode.build_config`（入口 + 收尾）。
   - `tun_mode.start_admin()` 再加一层 `repair_config()`：check 失败时按报错里的 `initialize outbound[N]`
     删掉那颗、清掉所有引用、重试（最多 4 轮）。**改配置生成逻辑时不要绕过这两层。**

2. **站点专用 selector 从来没生效**
   - `route.rules` 里 `GOOGLE_APP`/`GOOGLE_FAMILY`/`AMAZON_DL` 排在 `site_routing.domain_rules()` 前面，
     `gemini.google.com` 先命中家族规则，`site-*` 是死代码。已把站点规则前置。
   - 改完后 `grp-google` 只服务「没有被站点规则覆盖的 Google 域名」，不要再往前挪回去。

3. **站点被永久钉死在一颗坏节点上（Claude 没网）**
   - `curl + schannel` 过不了 claude.ai 的 Cloudflare（JA3 指纹），**每颗节点**都判 failed；
     `failover()` 又只从 site_verdicts 合格的候选里挑 → 返回 None → 永远留在原地，failures 涨到 100。
   - 已加 `inconclusive` 状态 + 真实浏览器复核（`browser_canary`），`failover` 三级逃逸 + `ESCAPE_TAG` → `release()`。
   - `tun_mode.site_selectors()` 把 selector 默认值改成「组」（`grp-google` / `grp-any`），
     **只有 `browser_verified` 且 6 小时内验证过的节点才当默认值**；`preferred` 只是历史记录，不再自动成为默认。

4. **Google 地区闸门判错（Gemini「地区不支持」）**
   - 旧实现先读 YouTube `GL` 就返回，从不访问 Gemini；实测 g1/g5 的 `gemini.google.com/app` 是
     TLS 直接断开，闸门却判 ok，被 `grp-google-auto` 收进去。
   - 现在必须**先拿到 Gemini 页面 200 且正文含 gemini**，再判国家；结论带 `VERDICT_METHOD=2`，
     口径不一致的旧结论在 `load()` 阶段直接作废。改判据时**必须**递增这个常量。

5. **体检假绿**
   - 出口身份原来探 `ipinfo.io`，它在 `pacroute.DIRECT` 里被强制直连，永远测到本机 IP 还判 OK。
     已改用 `ipify.org` / `ifconfig.me` / `cloudflare trace`，并在 `tun_mode` 里给 `EXIT_PROBE_DOMAINS`
     加了一条显式 `grp-any` 规则 —— 这条规则不能删，删了体检立刻又开始撒谎。
   - 地区封锁页 = HTTP 200 + 普通 HTML，识别统一走 `site_health.looks_region_blocked()`，不要再各写一套。

**回归**：`python tools/run_ci_tests.py`（472 条）。已知环境性失败
`tests_ci/test_control_secret.py::test_acl_removes_inheritance_and_grants_only_current_user`
（icacls 输出为 None，与本项目逻辑无关）。

### 追加（2026-12-02）：AI 出口必须「钉死 + 守卫」，不能再交给 urltest

- **为什么**：`grp-google` 默认走 `grp-google-auto`（urltest，按**延迟**选）。
  被 Google 判地区不支持的免费节点延迟往往更低（离得近），于是 urltest **稳定地**
  选中最差的那颗。实测组成员 `['g4','g5','g6','g7']`，g6/g7 被判 bad，urltest 选的正是 g6，
  用户浏览器里就是 AI Studio 跳 `available-regions`、「Gemini 地区不支持」。
  单次探针追不上每分钟一次的重新选路，所以「探针说可用、浏览器说不行」会长期并存。
- **配置期**：`tun_mode.build_config()` 把 `grp-google` 的默认值设成
  **一颗闸门判 ok 的节点**（优先 `google_pin.json` 记录的），`site-gemini-aistudio`
  跟着同一颗。**不要**把默认值改回 `grp-google-auto`。
- **运行期**：`pc/_proxy/ai_exit_guard.py`，由 `maintenance.guard_ai_exit()` 每轮调用
  （内部限频 90~120s）。它验两面（Gemini + AI Studio），不合格就 Clash API 热切换，
  不重启隧道。**判定必须看最终 URL**：AI Studio 被封锁时 302 到
  `ai.google.dev/gemini-api/docs/available-regions`，那个页面里含 "Google AI Studio"，
  拿 "aistudio" 当成功标记会误判为可用。
- **不要打开 `tun_supervisor.GATE_REBUILD`** 来替代守卫：那会重启 sing-box、断掉所有连接，
  而守卫是热切换。
- **体检**多了「AI 出口」一行；`doctor._parse_exit` 需要 `country_code`（ip.sb 回的是
  `THE NETHERLANDS` 这种全名，直接和 ISO 码比较永远不成立）。
- **边界**：免费节点会持续换手，单颗 pin 不可能永远活着。守卫保证「不主动把你放到坏出口」
  与「坏了 1~2 分钟内换走」（间隔已调到 45s），不保证节点本身不抽风；要真稳定只能换节点源。

### 追加（2026-12-02 晚）：三个必须保持的约束

1. **`route.final` 必须是 `grp-main`（selector），不能是 `grp-any`（urltest）**。
   实测 urltest 会选中「gstatic 204 通、真实站点不通」的节点，`github.com` 直接失败，
   而所有没被站点规则接管的流量都走它 —— 表现是「代理开着，大半个互联网打不开」。
   `ai_exit_guard.switch()` 会同时切 `grp-main` / `grp-google` / `site-gemini-aistudio`。
2. **`google_pin.json` 必须用 `key`（server:port）反查 tag，不能只认 tag**。
   tag 是位置编号（g0..g9），池子一重建就整套重排；只认 tag 会把 AI 钉到一颗没验证过的节点。
3. **DNS `strategy` 保持 `ipv4_only`**。这台机器的公网 IPv6 有地址但出不去
   （本机 v6 就是 TUN 自己的 `fdfe:`，v6 请求 SSL EOF）；返回 AAAA 只会让浏览器先撞一次必失败的连接。

### 追加（2026-12-02 晚）：`stop_proxy` 的失败不再是致命的

分流栈的 sing-box / PAC 从没写过身份记录，`kill_port` 原来只认记录 → 全部 skip →
端口不释放 → 返回 2 → TUN 事务回滚，**重启多少次都是同一张报错**。
现在按「命令行含本目录」或「端口为本工具独占（2101/8891…）」自证后清理，
清不掉时 `stop_proxy` 自己提权重跑一次；`tun_mode` 只在端口真被占住时才失败。
`kill_pid` 会把杀不掉的 PID 记进 `_UNKILLABLE`，别去掉——否则 `free_ports` 的重试会让「关闭」卡几分钟。

### 手机端（2026-12-02）：Gemini/AI Studio 用独立闸门

- `RoutingPolicy.GOOGLE_AI_DOMAINS` 原来**没有任何代码读它**，Gemini/AI Studio 走默认 balancer
  （全节点按延迟+带宽选）—— 和 PC 同一根因。现在走 `gg-balancer`（`gate_gg` 标记的节点）。
- 闸门探针必须选**直接返回 200** 的地址：`gemini.google.com/app`、`aistudio.google.com/welcome`。
  裸 `aistudio.google.com/` 是 302，`Libv2ray.measureOutboundDelay` 只认 200/204，会把好节点全判死。
- **没有 `cg` 合格节点时绝不能走 `ai-block`（blackhole）**：否则「装好就连 → ChatGPT 永远转圈」，
  而闸门要跑一两分钟。现在退回默认 balancer，闸门验完自动重建配置（`reloadOnSuccess=true`）。
- **不要给 Android 加「CN 出口过滤」**：每次存活判定都是经节点请求
  `gstatic.com/generate_204`，国内出口连不通 → 永远判不成 alive，`alive.isEmpty()` 时直接拒绝建 VPN。
  这条是 2026-12-02 我误判过一次的结论，别再重复加。


---

## 🐢 2026-11-23 20:45 「Gemini 一直转圈、网很慢」排查（V3.2.2，main be2fc60，CI 全绿，便携版已部署）

- **现场**：10 个出口里只有 g0（SE hysteria2）、g1、g4 三个活的，实测延迟 1~2 秒；Google 分组当时选的 g1 已经超时，
  urltest 还没切走，所以 Gemini 一直转圈。20:10 经 clash API 让 grp-google-auto / grp-general / grp-any 立即重测，
  Google 切到 g4（678 ms），**没有重建隧道、没有断网**。之后 Gemini 首页约 11 秒能加载出来——仍然慢，根因见下。
- **根因 1（bestroute 选池）**：19:47 深测里真能用的 4 个节点（SE hy2 891 KB/s、FI 559、SG 518、IT 415）中有 3 个只因
  1 MB 上传 12 秒没传完（`ul_kbps=0`、`ul_err` 为空 = 超时）被 `min_ul=80` 排除；名额被沿用的旧节点占满（旧节点填的是
  假定值 dl=400/ul=120，假分数比实测新节点还高）。→ `ul_ok()`：上传超时不淘汰、只按 0 计分；`pick()` 候选分三档
  （本轮实测 > 近期好节点 > 沿用旧节点）。提交 `4de57bf`。
- **根因 2（好节点不留存）**：免费节点每轮能测通的就几个、轮轮不同，20:16 那轮只测出 1 个（NL），上一轮的好节点丢失，
  新池 2/9 能连上，被守护按「不得比当前差」拒绝切换（保险生效，隧道没动）。→ `merge_history()`：
  `_proxy/node_good_history.json` 记住 24 小时内实测合格的节点（最多 40 个）下一轮继续当候选。提交 `be2fc60`。
- **副作用（已知）**：重扫末尾 `bestroute --apply` 会重启分流用的 pinned sing-box（2101/2103），20:30 前后约 1 分钟里
  走 2101/2103 的程序（含 Quick 桌面端）会掉线，之后自动恢复；TUN 隧道本身不受影响。
- **天花板**：免费公开源里大陆能直连的节点很少（8993 个候选里 15 个可达，其中真正有带宽的 1~4 个，400~900 KB/s、
  延迟 0.5~2 秒）。代码层面已经尽量把能用的都留下，再快需要更好的节点来源（自建 / 付费机场订阅，可直接粘贴到 harvest 源）。


## ✅ 2026-11-23 19:50 当前状态（V3.2.1，main 已推送、CI 全绿、便携版已部署）

- **断网根因已修**：TUN 路由不再有 `process_name` 直连规则（`stack=system` 下所有连接在 Windows 上都归属
  sing-box 自己，等于全局直连；17:34、18:13 两次断网都是它）。`tests_ci` 断言该规则不得再出现。
- **测速进程自己绕开 TUN**：`nodes.bypass_route()` 给深测 / 闸门 / 预筛的临时 sing-box 加 `auto_detect_interface`
  （或自检选出的 `default_interface`）。`tun_supervisor.bypass_selftest()` 实测「被墙地址连通 < 2 个、国内对照能连」
  才算通过，结论写 `logs/bypass_mode.json`（6 小时有效）；不通过就不重扫。手动自检：放 `_proxy/SELFTEST_REQUEST`。
- **换池不得变差**：`switch_min_live(当前隧道上次闸门能连上数)` = max(2, min(当前, 3))；新池不够就拒绝切换并恢复
  `singbox_pinned.good.json`。
- **重建后外网自检 + 自动回滚**：`restart()` 用 `.new` 启动，然后经隧道对 google / github / cloudflare 做 TLS 握手
  （最多 3 轮）。境外全断、国内能通 → 杀掉新进程、用原配置重新拉起（坏配置存 `singbox_tun.json.broken`）；
  国内也不通 → 判为本机断网、不动；新配置 2 秒内退出 → 立刻用原配置拉回。成功前磁盘上的 `singbox_tun.json` 一直是旧的。
- **实机验证（19:33–19:50）**：自检通过（mode=auto）；重扫时测速路径未被转发（被墙 1/3）；8993 个候选里真实直连可达 15 个
  （之前那批「全是 1.8~2 MB/s」的结果是被隧道转发的假数据）；新池闸门 3 个能连上（= 当前隧道，门槛 3，放行）；
  19:50:18 切换，外网自检通过，19:50:41 新隧道就绪，整个过程断流约 20 秒、自动恢复。切换后 Google 判定地区 US，
  Gemini / AI Studio / ChatGPT / GitHub 均可打开，无「地区不可用」。
- 自动重扫已恢复（每 15 分钟闸门；能连上 < 3 或节点池超过 24 小时 → 重扫，3 小时最多一次）。
- **仍未做**：手机端真机验收；免费节点真实可达数偏少（当前 3 个能上 Google 的出口），需要更多大陆可直连的源。


## ⚠️ 2026-11-23 18:10 必读：17:34～18:02 整机外网中断事故（另一个会话留言）

**现象**：17:34 起 TUN 换上新节点池后外网全断（Google/GitHub/ChatGPT 全部超时，只有国内站能开），
`tun_supervisor` 每 1~3 分钟因「DNS 解析失败」换 DoH 出口重建一次隧道，持续约 30 分钟。

**根因链**（日志已核对）：
1. 17:09 `maintain()` 判定「隧道没有直连规则」→ `restart()`；`restart()` **先把新配置改名成 singbox_tun.json 再启动**，
   新进程立刻退出（旧隧道还占着网卡），但磁盘上的配置已是新的；
2. 17:10 下一轮 `running_has_direct_rule()` 读的是**磁盘文件**而不是正在跑的进程 → 误判已有规则 → 在旧隧道下开始重扫；
3. 深测子进程被旧隧道二次转发，`node_deep.json` 里一片 1.8~2.0 MB/s（与 05:11 那批污染数据同一特征）；
4. 17:32/17:34 `REBUILD_REQUEST`：闸门已经测出新池 **30 个出口全部 err**，旧逻辑仍「继续重建」→ 断网。

**已做的现场恢复**（只动了便携版运行数据，没停过任何进程）：
- `_proxy/singbox_pinned.json` 换回事故前的 10 个出口（URI 从 `raw/` 里按 server:port 找回），写 `REBUILD_REQUEST` 让守护重建；
  18:02 起恢复，18:07 闸门 8/10 可用；Google/ChatGPT/Gemini/YouTube 实测可开。
- `_proxy/tun_mode.py` 暂时回退为 `_bak_20261123b`（14:20 版，跑了 3 小时没问题的那份；**不含 process_name 直连规则**）。
- `_proxy/rescan.lock` 暂停自动重扫约 2 小时（到 19:55）。事故现场备份在 `_proxy/_bak_20261123e/`
  （`singbox_pinned_newpool.json` 就是那份 30 个全死的池）。

**已写进仓库工作区、尚未提交/推送的修复**（请接手的会话一并提交并跑 CI，再部署）：
- `pc/_proxy/tun_supervisor.py`：`pool_switch_ok()`——新池切换前闸门能连上（ok/bad）的不足 2 个就拒绝切换，
  并用 `singbox_pinned.good.json` 恢复上一份可用池；健康时 `save_good_pinned()` 自动存这份备份；
  `restart()` 改为用 `.new` 启动、进程活下来才改名（磁盘配置不再先于进程变化）。
- `pc/_proxy/rescan.py`：TUN 开着时先用测速同款的直连 SOCKS 探 3 个被墙地址（Google/Facebook 443），
  ≥2 个能连上 = 测速路径被转发 → 本轮不扫、节点池不动（`canary_contaminated()`）。
- `tests_ci/test_tun_safety.py`：上面两处的单测。

### 18:20 更新：根因确认 = `process_name: sing-box.exe → direct` 这条规则本身（不是只有节点池的问题）

- 18:06 另一个会话把带这条规则的 `tun_mode.py`（仓库同款，sha1 前缀 c4653d50）重新部署进便携版；18:13 守护按它重建后
  **外网再次全断**（节点池仍是那 10 个好节点，闸门 9/10 ok）。18:17 再换回 `_bak_20261123b/tun_mode.py`、18:18 重建，
  18:19 实测 Google 2.6s / ChatGPT 2.3s / Gemini 2.1s / GitHub 4.1s 全部恢复。
- 对照：所有带这条规则的隧道（17:34–18:02、18:13–18:18）都断网；所有不带的（14:23–17:34、18:02–18:13、18:18 起）都正常。
  17:09 第一次尝试带规则重建就「立即退出」，这条规则在 17:34 之前**从没真正跑起来过**。
- 推断原因：`stack: system` 下 TUN 的 TCP 连接会被 sing-box 自己的本地监听接住，Windows 上按连接查进程得到的是
  **sing-box.exe 本身**，于是所有流量命中 `process_name: sing-box.exe → direct`，等于全局直连（国内站能开、外网全超时）。
- **正确做法**（尚未实现）：删掉这条规则；让深测/闸门/预筛用的临时 sing-box 自己绕开 TUN——在这些临时配置的
  `route` 里加 `"auto_detect_interface": true`（或对出站设 `bind_interface` 为物理网卡），与主实例相同。
  改完必须在 TUN 开着的情况下实测「被墙地址直连不通 + 主隧道外网正常」两件事，再部署。
- 便携版现状：`tun_mode.py` = 14:20 版（无该规则）；`DO_NOT_DEPLOY_TUN_MODE.txt` 写明原因；自动重扫已暂停到 **11-24 18:2x**（做法：`logs/pool_health.json` 的 `last_rescan` 写成未来时间，附 `paused_note`；`rescan.lock` 不可靠——它挂的守护进程 18:05 已退出）。手动放 `RESCAN_REQUEST` 仍会绕过暂停，规则修好前别放；
  `tun_supervisor.py` / `rescan.py` 仍是另一个会话 17:27 的版本，我的防护修复只在仓库工作区。
- 已知副作用：Google 地区闸门每次判出 bad 节点都会重建隧道（18:07、18:13 各一次），每次断流数秒。
- 仓库 `pc/_proxy/tun_mode.py` 与 GitHub main（v3.2，`21911fe`）都还带着这条规则，**未修**。
- 18:22 出现约 1 分钟的外网超时，期间没有重建、配置不带该规则，18:24 自行恢复（Google 2.6s / ChatGPT 4.7s / GitHub 2.2s / YouTube 3.9s）：属免费节点抖动、urltest 切换，不是新事故。
- 18:17 另一个会话又把 `tun_supervisor.py` 部署进了便携版（sha1 前缀 7bffa731），说明它仍在工作；接手前先确认只剩一个会话在改电脑端。

- **「另一个会话」是谁**（18:26 查清）：不是别的程序，是**这同一个对话的分支**。16:19 和 16:21 用户发的「电脑端和手机端都改进到最好」各自开了一个分支；分支 `branch-b22efb63`（16:21 起）一直在改电脑端，用户在里面问过 Gemini 打不开（16:55、17:18）、18:15 回复「你继续就行，由你负责」，18:25 仍在活动。主线（本节作者）同时在做事故恢复。两边改的是同一批文件，所以才互相覆盖。另一个独立对话「Kaggle比赛全权接手与金牌冲击」只做比赛，不碰代理文件。**以后只在一个分支里改电脑端。**
**请不要两个会话同时改 PC 端**：本次事故就是在一边部署、一边自动重扫的时候发生的。


## 一、当前必读（2026-11-20 这一轮）

用户报「节点很多失效、TUN 一接管就没网、AI Studio 打不开、驱动下载不了」。
实机排查出五个根因，全部已修并推送：

1. **幽灵 TUN**：旧目录启动的提权 sing-box 不带本目录标记，关闭流程看不见它，
   它继续占着 `pcproxy` 网卡和控制端口，表现为「所有节点都像死了」。
   → `tun_mode.foreign_tun_pids()` 按网卡/控制端口/空命令行三重特征识别；
   分流模式启动前也会先关 TUN。
2. **控制端口撞车**：原来用公共 9090，被 Clash 系工具或旧副本占用时出口
   `bind` 失败 FATAL，日志却像节点全挂。→ 分流改 19090，TUN 改 19091。
3. **fast 组只有 1 个成员**：单节点抖动整条 2103 断。→ 不足 3 个时放宽阈值补齐。
4. **驱动下载被送进节点**：厂商按出口 IP 分配 CDN，走节点拿到境外源，几百 MB
   必断；Windows Update 过代理还会破坏 BITS。→ `DRIVER_DIRECT` 全部改直连。
5. **PAC 地址是固定 URL**：浏览器缓存旧表，补的规则永远不生效（命令行 200、
   浏览器打不开）。→ URL 加内容哈希 `?v=<sha1前8位>`。

另外新增两件事：

- **直连优先**：内置 `rulesets/geoip-cn.srs`，目标 IP 在中国境内一律直连。
  域名列表只负责需要提前分流的站点。Steam / 壁纸引擎在直连判定之前显式走代理。
- **Google AI 专用出口**：Google 按出口 IP 判定地区，同一批节点里有的被
  拒（notebooklm 返回 `location=unsupported`）。分流模式仍由 `start_proxy.py`
  在 `2098` 上用 `pinned.json` 里除 `google_bad.json` 之外的节点组成 urltest 组；
  **TUN 已不再依赖它**：`tun_mode.build_config()` 在主实例里直接建 `grp-google`
  （同样的过滤 + Gemini 探针）、`grp-amazon`（AWS 探针）和 `grp-dns`
  （`1.1.1.1` IP 字面量探针），DoH 的 detour 指向 `grp-dns`。

提交：`0035ed5` → `48e0bc3` → `7b9161c` → `fc43f9c` → `954272c`。

### 2026-11-23 17:00：Gemini / AI Studio 打不开（出口池耗尽）+ TUN 自动重扫

- 现场：TUN 10 个出口只剩 g2/g4 能上 Gemini（g0 超时，7 个全死）。节点池来自 05:11 那次在 TUN 下被二次转发
  污染的深测；**TUN 模式没有看门狗，节点池从不自动刷新**；DoH 出口被钉在单节点 g2。g2 一抖 Google 就打不开。
- `tun_supervisor.maintain()`（计划任务每分钟，隧道健在时才跑，异常只记日志）：每 15 分钟经 clash API
  （127.0.0.1:19091）实测能上 `gemini.google.com/robots.txt` 的出口数，写 `logs/pool_health.json`；
  `< 3` 个或 `node_deep.json` 超过 24 小时 → 自动重扫（3 小时最多一次，`rescan.lock` 防重入，日志
  `logs/rescan_auto.log`）。当前隧道配置没有「测速进程直连」规则时先重建一次再扫。
  也可手动放 `_proxy/RESCAN_REQUEST`（立即重扫）或 `_proxy/REBUILD_REQUEST`（按新池重建）。
- `rescan.py`：TUN 开着时扫完写 `REBUILD_REQUEST`，1 分钟内自动换新节点（先 `sing-box check`，坏配置不生效）。
- `rotate_dns_detour`：只在实测能到 1.1.1.1 的节点里挑。`restart()`：计划任务与常驻守护同时重建时，
  对方先成功则视为成功（17:09 实测撞车过一次，隧道本身没问题）。
- `nodes.tcp_prefilter`：TUN 开着时经「只有 direct 出站的 sing-box SOCKS（127.0.0.1:29099）」预筛。
- `tun_mode`：`GOOGLE_DNS` 域名的 80 端口走 `grp-any`（以前直连必超时）。
- 17:09 已在用户机器上自动重建（pid 100932，新配置含直连规则），17:10 自动开始重扫。
- 回滚：`代理便携版/_proxy/_bak_20261123c/`（v3.2 版）或 `_bak_20261123b/`（原版），`rollback_pc_update_20261123.bat`。

### 2026-11-23 傍晚：Hysteria2 / 新源 / 隧道重建不再断网

- `nodes.py`：新增 `parse_hysteria2`（`hysteria2://` / `hy2://` → sing-box `hysteria2` 出站，含 salamander、
  端口跳跃 `server_ports`、`insecure=1`），`tcp_prefilter` 对 UDP 节点直接放行交给 sing-box 实测。
  公开源里每天约 300 条 hysteria2，以前全部被当成「无法解析」丢掉。
- `harvest.py`：新增 6 个在本机网络实测存在的源（tony163 / Barabama clashmeta / free18 / aiboboxx sub /
  barry Sub1 / chengaopan）。
- `tun_mode.start_admin`：**先生成并 `sing-box check` 新配置，通过才停旧隧道**；以前先停再建，新配置一坏就断网。
- `tun_supervisor.restart`：先生成+校验新配置再停旧进程；新配置不过就回退到上一份能用的 `singbox_tun.json`。
- `tun_mode.build_config`：路由第一条 `process_name: sing-box.exe/xray.exe → direct`（TUN 开着扫描也测真实直连结果）。
- CI：`tests_ci/test_singbox_configs.py` 用与便携版同版本的真 sing-box 1.14.4 校验 TUN / 深测 / 延迟测三套
  生成配置（含 Hysteria2），任何生成器把配置写坏都会在 CI 失败，而不是在用户机器上重建时断网。
- 部署：CI 通过后才复制进 `代理便携版/_proxy`（覆盖前备份到 `_proxy/_bak_20261123b/`，回滚见
  `kaggle/PHONEPROXY_V3_HANDOVER_2026-11-23.md`）。正在运行的隧道进程不受影响，新代码在下次重建/扫描时生效。

### 2026-11-23 下午：TUN 开着扫描会测出假结果（手机端全灭的根因之一）

- 手机端 24 个内置节点、144 个节点池全部不可用。查 `logs/tun.log`：TUN 从 04:46:56 一直接管，
  `node_deep.json` 05:11 生成——深测用的 sing-box 子进程被 TUN 接管、经当前出口二次转发，测的是「节点套节点」。
  harvest 的 TCP 预筛在 system stack 下对任何 IP 都能连上，也失效。
- 修：`tun_mode.build_config()` 路由第一条 `{"process_name": ["sing-box.exe", "xray.exe"], "outbound": "direct"}`。
  主实例出站走 `auto_detect_interface`，不受影响。仓库与 `代理便携版/_proxy` 两份已同步，**下次启动 TUN 生效**。
- 之后要重新扫描节点 → `phone/gen_pool.py` → `phone/build_apk.py`，内置池才是真实大陆直连可用的。
- 手机端同时改为 v3.0（本机实测选线、节点池自维护），详见 `phone/README.md` 与
  `kaggle/PHONEPROXY_V3_HANDOVER_2026-11-23.md`。原文件备份在 `kaggle/_bak_phoneproxy_20261123/`。

### 2026-11-23 这一轮

- `tun_mode.py` 删除了 `gai` HTTP outbound、`gai_tag` 和启动前的 `ensure_gai()`；
  AI/Amazon 组直接使用主实例内的 pinned 节点。`tun_mode.py gai` 子命令一并删除，
  `修复AI出口.bat` 只对分流模式有意义。
- `watchdog.bulk_active()` 改为两次快照（间隔 4 秒）算实时速率；低速僵尸流
  在存在 3 倍以上深测备选时放行重建；`classify_bulk()` / `better_candidate()`
  有 `tests_ci/test_zombie_release.py` 覆盖。
- `nodes.py` 拒绝空主机/空端口/越界端口/空 UUID/空 SS 加密方式；
  `tests_ci/test_poison_parse.py` 覆盖 240+ 变异链接。
- `pacroute.py` 的 `winreg` 改条件导入，非 Windows 可 import。

---

## 二、入口与目录

```
代理便携版\
  启动代理.bat      选择模式并启动（1 分流 / 2 TUN）
  关闭代理.bat      完整关闭：进程、PAC、静态代理、环境变量、直连实测
  体检.bat          六层体检，第一个 FAIL 就是根因
  修复AI出口.bat    只重建分流模式的 2098，不动隧道（TUN 模式不需要）
  重新扫描节点.bat  重抓公开源 + 深测（10-40 分钟）
  命令行代理.bat    给 Codex/git/pip 用的终端（2090）
  查看代理报告.bat  打开 report.html
  runtime\          内嵌 CPython（不依赖系统 Python）
  _proxy\           全部代码与运行时数据
```

`_proxy` 里的关键文件：`start_proxy.py`（编排）、`bestroute.py`（选线+生成配置）、
`pacroute.py`（PAC 渲染/安装）、`tun_mode.py`（TUN 生命周期）、`watchdog.py`
（自愈）、`doctor.py`（体检）、`pinned.json`（当前出口组成员）、
`node_deep.json`（深测快照）、`google_bad.json`（被 Google 拒的节点）。

---

## 三、端口表

| 端口 | 用途 |
|---|---|
| 2101 | general 组（ChatGPT / Claude / OpenAI） |
| 2103 | fast 组（网页 / GitHub / HF / Google AI 回退） |
| 2090 | 命令行混合入口（静态兜底，按域名分流） |
| 2086 | 香港单节点（Reddit；深测池无 HK 时不存在） |
| 2096 | Steam 美国单节点 |
| 2098 / 2099 | Google AI 专用出口（**仅分流模式**；TUN 已内建同一组，不启动它） |
| 19090 / 19091 | 分流 / TUN 的 clash 控制端口（只绑 127.0.0.1） |
| 8891 | PAC 服务（`/proxy.pac?v=<hash>`） |

---

## 四、分流策略（直连优先）

1. 显式规则（按顺序）：Google AI → grp-google；AI 站 → grp-general；
   `DIRECT`（含驱动/Windows Update/Steam 下载 CDN）→ 直连；
   `STEAM`（商店/创意工坊）→ 代理；国内/银行/支付/政务 → 直连。
2. **兜底**：`geoip-cn` 规则集命中 → 直连。
3. 其余 → urltest 组。

命令行入口（2090）用同一套规则，另外把 Kaggle 固定直连。

---

## 五、故障处理顺序

1. 双击 `体检.bat`，按行序看第一个 FAIL。
2. 出口端口红 → 重跑 `启动代理.bat`（会重建出口组）。
3. PAC 红 → 重跑 `启动代理.bat`；浏览器要**完全退出**才会重读 PAC。
4. AI 站点打不开 → 分流模式点 `修复AI出口.bat`（只换 2098，不断网）；
   TUN 模式在 `tun-mode.bat` 里重建隧道即可，AI 组会随主配置一起换节点。
5. 节点普遍不行 → `重新扫描节点.bat`；看门狗平时每 12 小时自动做一次。
6. TUN 启动报「UAC 未确认」→ 看任务栏盾牌图标；报「已在运行」会自动重建。

日志：`_proxy\logs\`（`tun.log` 是 TUN 进度，`tun_singbox.log` 是 sing-box
自身错误，`watchdog.log` 是自愈记录，`doctor.json` 是体检结果）。

---

## 六、已知限制（别当 bug 反复查）

- 免费公开节点寿命几天到几周，失效是常态；机制只能做到「1 分钟切走、12 小时补新」。
- Reddit 在多数机房 IP 上 403；深测池经常没有香港节点。
- Google AI 的资格按**账号地区**判定，换节点无效（Antigravity 尤其明显）。
- 免费节点存在 TLS 中间人，不要用它们登录银行/政务；相关域名已强制直连。
- `node_deep.json` 里旧的 URI 可能是 300 字符截断值，需要重跑 `deep_test.py`。

## 2026-11-21 接手后的第一轮修改（DNS 污染 / Gemini 打不开 / 慢）

用户报「AI Studio 慢、Gemini 打不开」，实测定位到三件事，已改并验证：

1. **DNS 污染**（根因）。系统解析对 `gemini.google.com` 返回 Facebook 的
   `31.13.x` / `2a03:2880::`，`chatgpt.com` 返回 `157.240.0.35`，
   `huggingface.co` 返回 `103.252.115.53`。浏览器拿着假 IP 连，TLS 必然挂
   （表现为 SSL EOF / 证书主机名不匹配）。TUN 现在自己解析：
   `dns.servers` 加 `doh`（1.1.1.1, detour=grp-any）+ `local`；
   `DOMESTIC` 走 local，其余 final=doh；规则里 `{"protocol":"dns","action":"hijack-dns"}`。
   改完 `nslookup gemini.google.com` 返回 142.251.15x.2。
2. **Google 组按延迟挑节点 = 挑到最慢的**。实测同一批节点 1MB 下载
   389 / 122 / 75 / 43 / 33 / 6 / 5 KB/s，而 urltest 只看延迟，选中 33 KB/s 那颗。
   现在 `grp-google` 的探针改成 `https://gemini.google.com/robots.txt`
   （gstatic 谁都能过，但 Gemini 有独立地区判定），成员按 `GOOGLE_PREFER`
   实测吞吐排序，`gai` 放末尾兜底。
3. **TUN MTU 1500 → 1400**，并补 `route.default_domain_resolver: local`
   （sing-box 1.14 起不加会 FATAL）。

顺带修掉一个真 bug：`stop_proxy.stop_tun()` 调 `tun_mode.py stop` 时没带
`--admin/--result`，会把 `tun_result.json` 覆盖成「TUN 已停止」，导致
「启动代理」的等待方提前退出、建到一半的隧道没人等（现象：点启动只看到停止）。
现在 stop 写自己的 `logs/tun_stop_result.json`。

改动文件：`tun_mode.py`、`stop_proxy.py`、`google_bad.json`（加了
`subgift.gcorecdn.com`、`51.161.204.244`）、`singbox_tun.json`（生成物）。
原文件备份在 `_proxy/_bak_20261121/`，回滚＝覆盖回去再点一次「启动代理」。

验证：`doctor.py` 从 4/7 → **7/7 站点直通**（ChatGPT 1.6s / Gemini 3.9s /
AI Studio 2.6s / GitHub 1.6s / HuggingFace 1.8s）。

**仍未解决**：免费节点带宽抖动（同一颗节点 10 分钟内能从 389 KB/s 掉到
41 KB/s），大页面还是会转圈；要稳只能换付费/住宅出口。另外 `出口身份` 那行
仍显示 CN IP，是探针域名被归到直连规则，不影响上面 7 个站的实测结论。

**运行期注意（11:52 补）**：TUN 是提权进程，会被拉起它的控制台所在作业带走。
用脚本/AI 会话拉起时，会话结束隧道就消失（表现为突然全断）。要么由用户
双击 `启动代理.bat`（它自己的窗口，最稳），要么让拉起方一直保活。
`synchronize` 之外别用 `Start-Process -Verb RunAs` 起 sing-box，安全策略会拦。

## 12:00–12:15 第二轮：上传和大页面慢

用户反馈：20MB 传 AI Studio 传不上去，ChatGPT/Claude 一直转圈。又找到两个真问题：

1. **QUIC 被直连黑洞**（影响最大）。旧规则 `{"network":"udp","outbound":"direct"}`
   把 QUIC(UDP/443) 丢给直连，国内这方向是不通的；浏览器先发 QUIC、等超时才
   回落 TCP，页面就一直转。加 `{"network":"udp","port":443,"action":"reject"}`
   让它立刻回落 —— **ChatGPT 首页从 20s+ 降到 3.2s**，Gemini 从"超时"到能整页加载。
2. **gvisor 用户态栈拖吞吐**。同节点实测：直连 547 KB/s，经 gvisor 236 KB/s。
   改 `"stack": "system"`（内核 TCP）。回滚改回 gvisor 即可。

另外把分组从"10 颗按延迟选"收成**实测吞吐前 4 颗**（g9/g6/g8/g7），因为
urltest 会选中延迟 4004ms 的慢节点；grp-google 继续保持 gai 末尾兜底。

实测（12:13）：10MB 上传 **31.7s / 316 KB/s**（20MB 约 1 分钟）；
ChatGPT 3.2s、AI Studio 1.9s、Gemini 7–16s（节点下行抖）。

**Claude 是另一回事**：g6/g7/g8/g9 四颗对 `claude.ai` 全部 403（Cloudflare 拦
机房 IP），换节点没用；浏览器带 TLS 指纹可能能过，但真被拦只能换住宅/商业出口。

## 09:00–09:05 第三轮：扫描后反而变慢 / DNS 自锁

用户重新扫描节点并重启代理后，反而比之前更差。两个原因都是上一轮改动带出来的：

1. **静态 IP 表会失配**。上一轮把分组写死成 4 个 IP（昨天 12:05 实测），
   用户一跑 `重新扫描节点`，`pinned.json` 的 tag/服务器全换，表对不上，
   分组退化成"全量节点、只按延迟选"，吞吐过滤失效。
   现在改成读 `node_deep.json` 的 `dl_kbps` 动态排序（rescan.py 每次都写），
   取前 4 颗（且不低于最快那颗 1/4），静态表只在没有深测数据时兜底。
2. **DoH 自锁**。上一轮把 DNS 的 `detour` 指到 `grp-any`，而 grp-any 的
   urltest 探针本身要解析域名 —— 探针等 DoH、DoH 等探针，结果 DNS 全超时、
   整机断网。现在 `detour` 固定走 `gai`(2098)，它有独立的解析与兜底路径。

另外两处：
- `google_bad.json` 是 11-21 手写的"Gemini 拒绝"名单，里面 `94.183.164.176`
  现在是深测第一名且 `chatgpt_ok`。Google 组已用 `gemini.google.com/robots.txt`
  做探针，运行时自己会踢人，静态黑名单只留作没深测数据时的兜底。
- 分组保留慢节点垫后：深测是快照，免费节点半小时能死一半（实测 08:08 第一名
  的 g0，08:59 已连不上）。只留 4 颗会直接断网，慢了至少还能用。

验证（09:02）：`nslookup gemini` 返回 142.251.15x.2；Gemini 3.9s、AI Studio
3.4s、ChatGPT 3.6s；10MB 上行 41s（244 KB/s）、1MB 下行 3.5s（287 KB/s）。

**09:06 收尾**：用户双击 `启动代理.bat` 重新接管隧道（pid 44292），AI 会话里的
保活任务已全部撤掉，隧道继续由用户窗口托管。此时 `grp-google` 落到 `gai`(2098)：
免费 vless 节点这一刻都没过 `gemini.google.com/robots.txt` 探针，兜底按设计生效——
Gemini 3.5s、AI Studio 2.1s、ChatGPT 3.5s，`nslookup gemini` 正常返回 142.251.155.2。

## 22:20–22:30 Amazon / AWS 下载慢

用户要下 Amazon Quick，页面 30s 打不开、点了半天才动。实测（同一 URL
aws.amazon.com/quick/download/）：

- 经 TUN（urltest 选的 g7）：30s 只下 12 KB/s
- 经 gai(2098)：99~129 KB/s
- 逐节点测：g6 67~118 KB/s 最好，g7 17、g3 15、g5 1.4、g0/g2 直接失败
- 直连（绕过隧道）：10 KB/s —— 所以直连也救不了，不是纯路由问题

结论：gstatic 探针选出的"最快"节点对 AWS 可能是最慢的（探针和目标站不同源）。
处理：新增 `grp-amazon` 组，探针用 `aws.amazon.com/robots.txt`（13KB），
成员是全部节点 + gai；`AMAZON_DL`（amazon.com / amazonaws.com / awsstatic.com
等）走这个组。改完首页从 30s/12 KB/s 变成 5.3s/79 KB/s，但池子本身对 AWS
只有 10~80 KB/s，大文件依旧慢 —— 这是免费节点的上限。

### 追加（2026-12-08）：便携包的四条新约束

1. **进程归属不能只看身份记录**。`config_transaction` 提交时会原子重命名配置、回滚时又改回内容，
   身份记录里的 `config_sha256` 必然过期。`matches()` 现在只要**完整命令行逐字一致**就认；
   TUN 侧再加一条「管理员 + 可执行文件在本安装目录」的兜底。别把这两条当冗余删掉 ——
   删了就回到「关闭代理关不掉、端口被占死、TUN 再也起不来」。
2. **出口进程必须 DETACHED_PROCESS**（`0x00000008 | 0x00000200`）。用 `CREATE_NO_WINDOW`
   会挂在启动它的控制台上，用户关掉黑窗口代理就没了，而 PAC 还指着它。
3. **切换模式不要杀维护进程**：`stop_proxy.main(skip_tun=True, keep_maintenance=True)`。
   一轮 harvest+深测 10~40 分钟，被杀就白跑，节点池会一直停在几天前。
4. **池子刷新不等于要重建**。`_after_pool_refresh()` 在出口健康时只落盘，不重建；
   TUN 模式下改写成重建请求，由 supervisor 决定。状态写在 `_proxy/logs/maintenance_status.json`。

### 追加（2026-12-08）：速度与地区闸门是两件事

实测同一批节点：`g0` 1026 kB/s 但 Google 判 err，`g1` 722 kB/s 但 bad，`g7` 很慢却 ok。
所以 **普通流量按速度选、Google 家族按闸门选**，两条路必须分开：
电脑端 `grp-main → grp-any`（快）+ `grp-google → 过闸门那颗`；
手机端同理 —— `balancer`（leastLoad 按实测带宽加权）管普通流量，
`cg-balancer` / `gg-balancer` 管 ChatGPT 与 Gemini/AI Studio。不要把两边合成一个组。

### 追加（2026-12-10）：Gemini 的 1060 不是出口问题

现象：Gemini 网页能打开、旧对话能看、图片能传，但**一点发送就弹「尚未在你所在的地区推出 (1060)」**。

同一条出口上实测：`www.google.com/generate_204` 204、`aistudio.google.com` 200、`gemini.google.com/robots.txt` 200
—— 出口到 Google 完全正常，被拒的是 **Gemini 对登录会话的地区判定**。退出登录再登录即可恢复（2026-12-10 验证）。

三个坑，别再踩：

1. **不要用「页面里有没有 1060」判断地区**。`gemini.google.com/app` 的 HTML 里有 21 处 `1060`，
   全是功能开关编号（`45810605` 之类），据此判「全部节点 1060」是纯误判。
2. `google_gate` 的 ok 只代表「出口到 Google 通」（它探 notebooklm 跳转 + AI Studio），
   **不代表 Gemini 网页可用** —— 1060 是登录后才由前端弹的，匿名探测拿不到。
3. 用「AI Studio 返回 200」当「Google 出口健康」的判据是可靠的；用它当「Gemini 可用」的判据则不是。

### 追加（2026-12-13）：1060 的第三种成因 —— 浏览器会话，不是账号也不是 IP

现象：普通窗口打开 AI Studio 直接落 `/docs/available-regions`（"your region may not be supported"），
同一时刻**无痕窗口能正常登录使用，速度也正常**。

排错顺序（按证据走，别跳）：

1. **IP 层**：同一出口做匿名请求，落点是 `accounts.google.com/v3/signin`（登录页），不是地区页
   → 出口 IP 没被 Google 判地区。此时换节点、重扫、开维护窗口都是白费。
2. **账号层**：如果匿名也落地区页，才是账号/IP 组合被拒，需要改 Google 账号国家。
3. **浏览器会话层**（本次）：无痕能通、普通窗口不能通 → 是那个 profile 里的 Google cookie /
   会话被记成了不支持地区。修法：只清 google.com 的站点数据，或用无痕。

给用户的判定口令（10 秒）：无痕窗口打开 `aistudio.google.com/app`——
出现登录页/应用页 = 会话层；出现 available-regions = IP 层。

**PC 探针因此改过**：`surfaces_ok()` 现在跟随跳转，落点含 `available-regions/unsupported/sorry`
即判不可用；302 到登录页只算"不确定"，不能算健康（2026-12-13 之前就是因为把 302 当健康，
我连续两次告诉用户"两站都通"）。

### 手机端对照（2026-12-13 核查）

- 全仓 `grep WebView|CookieManager` 无命中：手机端不加载网页、不持有 cookie，
  因此**不存在**这个会话层问题；它只做 VpnService 转发。
- 手机会话层若要复现，只可能发生在手机浏览器里，与 App 无关；同样的无痕/清 cookie 结论适用。
- 手机端的 AI 探针本来就更严格：`GOOGLE_AI_PROBES` 用 `gemini.google.com/app` 和
  `aistudio.google.com/welcome`，且 libv2ray 的 `measureOutboundDelay` **只认 200/204**，
  裸域名 302 会被判失败（ConfigBuilder 注释里已写明）——比 PC 当年"302 算通"的判据正确。

模拟器验证（Medium_Phone_API_36，2026-12-13 06:00）：
`adb install -r` 成功 → `am start` 后 802ms 显示 → 进程 3782 存活 → logcat 无 AndroidRuntime/FATAL
→ 截图确认界面正常（标题「手机代理」、节点「自动·智能选线」、测速 / AI 闸门 / 导入节点 / 启动代理）。
未验证项：真实节点下的转发与测速（模拟器无可用节点，相关逻辑由 JVM 证明覆盖 13+20+46 条）。

### 追加（2026-12-14 ~ 12-15）：又踩过的几处，及现在的约定

- **自动换点必须是「不可用才换」**：单次探测失败 → 保持现状；连续两次失败才换；
  候选必须非闸门 bad。用户原话：「能用的时候不许自动换」。
- **选择器的成员只放闸门 ok 的节点**：原来把全部候选塞进 `grp-google`，pin 记录是 ok，
  但运行时一被 PUT 或缓存恢复就落到 bad 节点——用户看到「页面能开、模型地区不支持」。
- **破坏性动作（重建/切换）在数据缺失时一律不动**：`_speed_gap` 曾把「当前出口没有
  测速数据」当成「值得换」，导致刚起来的隧道被拆。现在 `cur>0 且 best>=3*cur` 才换。
- **纯 TUN 状态不要调 stop_proxy**：`[2/5] 停止分流模式的栈` 曾在没有分流栈时卡死，
  重建拆掉旧隧道却起不来。现在先看端口，没在跑就跳过。
- **深测预算要先分给延迟阶段**：原来延迟阶段吃掉全部预算（18k 节点），深测 0 行，
  等于没有速度数据。现在延迟阶段 45% 预算、最多 1500 颗。
- `AI_PIN_LOCK`：放这个文件在 `_proxy\` 下会禁止 AI 出口自动切换（12-14 临时启用，
  12-15 已移除；现在的自动切换已按上面的规则收紧）。

### 追加（2026-12-15 ~ 16）：这轮深度检查的结论

- **`google_gate.load()` 返回 `{key: verdict字符串}`**，不是 dict。`ai_exit_guard._gate_bad`
  曾写 `verdict.get("verdict")` → AttributeError 被 except 吞掉 → 「闸门 bad 不许钉」
  一直是死代码。已改（`152660a`）。以后再读这个模块先确认类型。
- **harvest 的 as_completed 截止**（`18539b1`）：到点收工、已收结果照常落盘；落盘后
  `os._exit(0)` 不让残留线程拖住进程。实测 6s 预算 6.7s 收工。
- **预检 `_all_exits_dead` 不许抽样**：之前只测前 3 颗（全死）就判「全部不可用」，
  同一份配置里 g4~g9 有 5 颗 TCP 是通的（`9a35cd9`）。现在并发测全部。
- **API delay 不能替代真实请求**：g9 的 delay 报 914ms，真实 aistudio 请求 15s 超时。
  用它选点前必须用真实页面请求复核。
- 已知环境限制（非代码问题）：2026-12-15 深夜旧池里只有 172.235.50.209 能走 Gemini，
  AI Studio 对它的 TLS 握手稳定超时；旧池其他节点到两站全部不通 —— 需要等池子换血重扫。
