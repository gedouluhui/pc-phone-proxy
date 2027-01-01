# 电脑端

## 便携版

- 免安装：整个目录拷走即可用，状态默认写在 `_proxy` 内，**不会注册提权计划任务**。
- **不提供 Windows 安装版**。安装包、Inno Setup 脚本、托盘、broker/updater 已于 2026-12-02 整体移除，
  仓库里不再保留相关代码与发布产物；需要开机自启就给 `启动代理.bat` 建一个快捷方式。
- 打包：`python pc/build_portable.py --output <目录>`，产物附带 `build-manifest.json`（全部文件哈希）
  与 `VERSION.txt`，拷走即用。

一套运行在 Windows 10/11 x64 上的本地代理栈：

- 从公开节点源抓取候选，自动做 TCP 初筛、延迟、下载、上传、ChatGPT 地区闸门深测；
- 选出 `general`（ChatGPT/Claude）与 `fast`（Google/GitHub/HF/网页）两组出口；
- 用 sing-box 在 `127.0.0.1` 上开端口，浏览器通过本地 PAC 自动分流，命令行通过环境变量分流；
- 看门狗在后台自愈：端口掉线、站点打不开、PAC 被别的软件改掉，都会自动修复；
- 默认免管理员分流；可选 TUN 全局模式（wintun 虚拟网卡，UAC 一次），覆盖不认系统代理的程序；
- 除 PAC 外同时写静态代理 `127.0.0.1:2090`，NVIDIA/打印机等只读 ProxyServer 的下载器也能走代理；
- 一键关闭：撤 PAC/静态代理、杀全部自家进程、还原环境变量，并逐项验证直连。

## v4.2.0：AI 出口粘性钉选，杜绝「后台换好为坏」（2026-12-31）

### 第二轮深度审查加固（2027-01-01）

- **探针切换回读确认**：`maintenance._switch_probe` 在 PUT 后轮询回读 `GET /proxies/grp-probe` 的 `now == tag`，4 次仍不一致即抛错；`_verify_via_probe` 捕获后直接返回 `err(probe_switch_failed)` 且**绝不发起页面抓取**，彻底杜绝“PUT 未生效却拿残留节点结果冒充候选结论”的假验证。
- **守卫候选对齐 selector 成员表**：`guard_ai_exit` / `guard_site_exit` 的候选只取目标 selector 实际拥有的具体出站节点（排除 `grp-*` 组 tag），`ai_exit_guard` / `site_guard` 内再按 selector 成员二次过滤；`ai_exit_guard` 当前出口若是自动组（非具体节点）立即进入已验证具体节点切换流程，不再拿组 tag 去探测。
- **分流 PAC 不再劫走 AI 流量**：`pacroute.STEAM` 移除 OpenAI/ChatGPT 全部域名（旧版 PAC 会把 ChatGPT 优先送到 `2096` 美国 Steam 出口，绕开 `site-chatgpt-codex` 守卫）；`GOOGLE_APP` 代理链改为只走主栈解析后的 `general/fast`（不再写死 `2103/2101/2096`，不再探测/优先 2098 旧 GAI 进程），且永不追加 `DIRECT`。
- **TUN 规则顺序与 Google AI 域范围**：`site_routing.domain_rules()` + `GOOGLE_APP` 提到 `STEAM_TUN`/`DIRECT`/`GOOGLE_FAMILY` 之前；`site-gemini-aistudio` 覆盖共享 `policy.GOOGLE_AI_DOMAINS`（`google.com`、`googleapis.com` 全后缀，登录/OAuth/Gemini API 与页面同 IP），YouTube/下载 CDN 仍走普通池。


- **单一出口与单一真相 selector**：所有 Google AI 域（含 `google.com`/`googleapis.com` 鉴权与 API）统一走 `site-gemini-aistudio` 一个 selector，不再拆成 `grp-google` 与 `site-gemini-aistudio` 两路互相覆盖。`ai_exit_guard` 以 `site-gemini-aistudio` 当前出口为准，绝不再拿 `grp-google`（自动测速组）的成员去覆盖它，也绝不再顺带切换 `grp-main`（普通默认流量）。`site-*` 站点 selector 设 `interrupt_exist_connections=true`（仅当该站出口持续确认坏掉/首次钉选时切换，切换时断开该 selector 名下旧连接让浏览器立即重连到新验证节点，不影响其它站点或默认流量）；`grp-main`/`grp-any`/`grp-google`/`grp-probe` 均保持 `interrupt_exist_connections=false`。
- **三态与持久计数**：`ai_exit_guard` 的 `cur_fails` 与失败冷却表持久化到 `google_pin.json`（旧版每次维护新建实例导致 `_cur_fail` 永远停在 1、冷却表永远为空）。`bad` 记 2 分、`err` 记 1 分，满 3 分才换；候选循环不再先切片再过滤冷却项；当前出口不受冷却豁免，每轮都真复验。
- **pin 跨重建粘性**：`tun_mode.build_config` 删除「pin 让位给快 2 倍节点」逻辑，按 `server:port` 恢复 `google_pin.json`（允许 TTL 过期沿用，只要不是最近明确 `bad`）；删除「把所有站点 selector 默认值统一改成 `google_pick`」的 bug（它会把 ChatGPT/Claude 自己的 pin 覆盖成 Google 节点）；`bestroute` 分流模式同样按 key 恢复 Google/ChatGPT/Claude 各自 pin。
- **非破坏后台维护**：
  - `maintenance.guard_ai_exit` / `guard_site_exit` 在**分流模式和 TUN 模式都运行**（分流配置同样挂了 `in-probe`/`grp-probe`），都通过专用探针入站抓真页面验证（不再退回只看状态码的 delay 探针盲切）。
  - `live_probe` 对 Gemini/AI Studio/ChatGPT/Claude 只做观测记录，绝不调用 `switch`/`failover`/`release`；`failover` 删除未验证/blocked 二层降级候选。
  - `_after_pool_refresh` 不再因「新池快 3 倍」或单次 `general` 门禁失败重建隧道；`tun_supervisor` 不再因匿名探测（常 429/跳登录）自动进入停隧道 6~15 分钟的 `maintenance_window`（后台改走不中断隧道的旁路刷新）；新池切换要求 Google 地区闸门 `ok` 数达标（`bad` 不再算可用容量），禁止用速度倍数绕过地区门槛。
  - `google_gate`：`429/403` 不再判 `ok`，`err` 不覆盖已有 `ok`（`VERDICT_METHOD=3`，`err` 结论仅 10 分钟有效），`guard_google_gate_refresh` 不再把 429 升格为 `ok`。
  - `watchdog` 在 `TUN_ACTIVE` 存在时不重建分流栈、不改 PAC/环境变量、不 nudge urltest；`tun_supervisor` 每 5 分钟才派生一次维护进程（旧版每 60 秒连续不停地跑）；`ai_guard_interval` 调整为 120s、`live_probe` 观测间隔 180s。
  - `start_proxy` 与 `tun_mode` 启动完成时立即做一轮 Google 真页面钉选（当前 ok 只复核续期，不合格当场热切到已验证候选）。

## v4.1.0：TUN 下不用管的自动维护与 AI 出口守护（2026-12-31）

- **专用探针入站**：`probe_inbound.py` 在 TUN 与分流配置里自动附加 `in-probe`（仅监听 `127.0.0.1:19094`）
  与 `grp-probe`（成员全部为具体节点出站），并在路由第一条规则把探针入站指向 `grp-probe`。
  用户流量永远不走它，守护切换 `grp-probe` 不影响任何连接，也不需要在 TUN 下另起会「节点套节点」的影子 sing-box。
- **三站 AI 各自钉出口**：
  - Google（Gemini + AI Studio）：`ai_exit_guard.py` 复核 `grp-google` / `site-gemini-aistudio`；
  - ChatGPT（`site-chatgpt-codex`）与 Claude（`site-claude`）：新增 `site_guard.py`（`SitePinGuard`），
    用探针入站抓 `chatgpt.com` / `claude.ai` 真页面（429、挑战页、地区封锁文案一律不算 ok）后热切换；
    连续两次实测失败才换，单轮最多试 5 颗候选，冷却期 10 分钟。
  - 钉选落盘记录同时保存 `tag` 和 `key=server:port`。TUN 重建配置时按 `server:port` 反查新 tag，
    绝不把旧位置 tag 直接当新节点用；`live_probe` 在最近 15 分钟内有有效钉选证据时不争抢 selector。
- **定期重扫与深测修复**：
  - 修复 `PoolManager.due` 把 `candidate_probe` 与 `harvest`/`deep_test` 混用同一个 `last_success_at` 的缺陷；
    候选重测单独记录，不再篡改全量抓取时钟。
  - 删除「TUN 下无 2103 引导端口就跳过深测」的过时逻辑：`deep_test` 已用 `nodes.bypass_route()` 绑物理网卡绕开 TUN。
  - 全量抓取 + 深测改为每 60 分钟派生独立后台子进程执行（`pool-refresh-run.lock` 单飞去重，失败按完成时间退避），
    不再同步阻塞 `run_once("auto")` 和 AI 出口守护。
  - `google_gate.json` 每 30 分钟经探针入站自动刷新，6 小时 TTL 不会在 TUN 开着期间静默过期。
- **判据统一与杂项**：新增 `region_rules.py` 统一地区封锁中英文文案与 URL 标记（`ai_exit_guard`、`watchdog`、
  `maintenance` 共用）；watchdog 的 Gemini 健康检查改为真页面判据而非 gstatic 204；修复 `AI_PIN_LOCK`
  在传入字符串路径时的 `AttributeError`；`tools/check_ci_supply_chain.py` 区分 `ci.yml` 核心 pin 与
  `scorecard.yml` 审查过的额外 pin，兼容 Scorecard 工作流。

## 目录与依赖

```
pc/
├─ _proxy/
│  ├─ bin/sing-box.exe     ← 自行下载（SagerNet/sing-box，Windows amd64）
│  ├─ harvest.py           抓公开源
│  ├─ deep_test.py         初筛 + 延迟 + 下载/上传/ChatGPT 深测
│  ├─ bestroute.py         打分选出口，--apply 写 pinned.json + PAC + 启进程
│  ├─ start_proxy.py       日常启动：复用/重建 -> 装 PAC -> 复验 -> 看门狗
│  ├─ stop_proxy.py        完整关闭并逐项验证（TUN/看门狗/进程/注册表/环境变量）
│  ├─ tun_mode.py          可选 TUN 全局模式（自提权，wintun 虚拟网卡）
│  ├─ watchdog.py          后台自愈
│  ├─ ensure_up.py         端口守护（计划任务每 2 分钟一次，独立进程树）
│  ├─ pacroute.py          本地 PAC HTTP 服务（默认 8891，被占用自动换 8892-8900）
│  ├─ sysstate.py          备份/恢复 WinINET、静态代理与环境变量
│  ├─ proxyctl.py          进程/PID/端口小工具
│  └─ ...                  站点探针、报告等
├─ start-proxy.bat
├─ tun-mode.bat
└─ stop-proxy.bat
```

Python 3.10+，依赖：

```bat
pip install -r _proxy\requirements.txt
```

（`requests`、`websocket-client`、`aiohttp`；`deep_test.py` 在函数内 import aiohttp，
旧文档漏写会导致 `ModuleNotFoundError`。）

`sing-box.exe`：<https://github.com/SagerNet/sing-box/releases> 下载 `sing-box-*-windows-amd64.zip`，把 `sing-box.exe` 放到 `pc/_proxy/bin/`。

TUN 模式还需要 `<https://www.wintun.net/>` 的 `wintun.dll`（0.14.1，WireGuard LLC 签名），同样放进 `pc/_proxy/bin/`；只做分流可以不装。

## 首次建立节点池

在 `pc/_proxy` 目录下：

```bat
python harvest.py
python deep_test.py
python bestroute.py --apply
```

- `harvest.py`：并行抓取内置的公开 HTTP/SOCKS/V2Ray 订阅源，写入 `candidates.jsonl`。默认直连；如果 GitHub raw 需要前置代理，先设置
  `set BOOT_PROXY=http://127.0.0.1:端口`。
- `deep_test.py`：TCP 初筛 → 延迟 → 下载/上传 → ChatGPT 地区闸门；结果写入 `node_deep.json`。默认 `--deep-k 96 --workers 4`，机器越好可以适当加大。
- `bestroute.py --apply`：按分数选出两组节点，生成 `pinned.json`、`proxy.pac`，启动 sing-box 出口组并复验。阈值可用 `--min-dl/--min-ul/--top` 调整。

> 深测和选路都会打印节点地区、协议、速度，不会打印 UUID/密码。

## 日常使用

```bat
start-proxy.bat
```

做四件事：

1. 如果出口已经在跑，直接复用；否则按 `pinned.json` 重建；
2. 启动本地 PAC 服务并把当前用户的 WinINET `AutoConfigURL` 指向它；
3. 逐个站点复验（ChatGPT / Google / GitHub / Kaggle / HuggingFace 等），失败时先原地重试，再按深测库重建；
4. 拉起 `watchdog.py`（单实例守护），后台每 60 秒检查端口、每 5 分钟检查关键站点；
5. 注册 `PhoneProxyKeepAlive` 计划任务（每 2 分钟跑一次 `ensure_up.py`）。

关于第 5 步：`watchdog.py` 拉起的 `sing-box` 在部分机器上会稳定拿到 `rc=5`
（访问被拒、零输出），同 exe / 同配置从普通进程启动却完全正常，根因未定位。
计划任务由系统调度器启动，是独立进程树，绕开了这个限制：三个端口缺任何一个就按
原配置把栈拉起来，不重建、不换节点。实测杀掉进程后 60～110 秒恢复。
用户点「关闭代理」会删除 `ENABLED`，它随即什么都不做。详见 `AI_HANDOVER.md` 2026-12-12 一节。

TUN 全局模式（可选，需管理员）：

```bat
tun-mode.bat
```

TUN 只启动一个 sing-box 实例：`grp-google`（Gemini 探针）、`grp-amazon`
（AWS 探针）和 `grp-dns`（IP 字面量探针）都由主配置内的节点组成，DoH 的
detour 指向 `grp-dns`。它不会再拉起分流模式的 `2098`；启动 TUN 时那个端口
会被一并收掉，停止 TUN 后由下次分流启动重新创建。

TUN 启动事务只清理分流栈，不会递归停止自己。旧副本即使仍占用旧控制端口且
Windows 拒绝终止，也不会阻止当前副本创建 `pcproxy` 网卡和使用 `19092`；只有
旧进程确实占着 `pcproxy` 网卡时才会拒绝冲突启动。每次事务使用唯一
`.new-<uuid>` 临时配置，提交后身份记录同时保留最终路径与启动临时路径；
supervisor 的自动重建复用同一套 `start_admin()` 提交/回滚事务。

关闭：

```bat
stop-proxy.bat
```

先删 `ENABLED` 权限标志，再按「TUN → 看门狗 → PAC/守卫 → 全部自家 sing-box → 还原注册表与环境变量」停止，最后逐项验证端口、进程、注册表和直连。TUN 运行时会再请求一次 UAC。

## 端口与分流

| 端口 | 用途 |
|---|---|
| 2101 http / 2100 socks | `general`：ChatGPT / Claude / OpenAI，只放能过地区闸门的节点 |
| 2103 http / 2102 socks | `fast`：Google / GitHub / HuggingFace / 普通网页 |
| 2090 mixed | 命令行（git/pip/curl/npm）与静态代理兜底：按域名再分流到上面两组 |
| 2086 http / 2085 socks | 香港单节点（Reddit；深测池没有 HK 时不存在） |
| 2096 http / 2097 socks | Steam 专用（可选；拿不到可用美国出口时回落到 2103） |
| 2098 http / 2099 socks | Google AI 专用出口：**仅分流模式**。TUN 已把 AI 组内建进主实例，不再启动这两个端口 |
| 8891（或 8892-8900） | 本地 PAC 服务，地址带内容哈希 `?v=<sha1前8位>` |
| 19090 / 19092 | sing-box Clash API（分流 / TUN，仅本机，供看门狗切换/观测） |

**直连优先**（2026-11-20 起）：内置 `rulesets/geoip-cn.srs`，目标 IP 在中国境内
一律直连，域名列表只负责需要提前分流的站点。`DRIVER_DIRECT`（NVIDIA/AMD/Intel/
HP/Canon/Epson/Brother/Dell、Windows Update、微软下载 CDN）强制直连——厂商按出口
IP 分配 CDN，走节点会拿到境外源，大文件必断。Steam 商店与壁纸引擎创意工坊在直连
判定之前显式走代理，`steamcontent` 等下载 CDN 仍直连。

分流规则在 `pacroute.py` 里维护：Google AI 域名优先走 2098，`general` 域名走
2101，`fast` 域名走 2103，其余按 `geoip-cn` 判定后决定直连或走 2103。

## 看门狗与自愈

- **单实例**：启动时读 `watchdog.pid`，若同 PID 文件指向另一个存活的 Python 进程，直接退出，避免双看门狗互相覆盖。
- **端口检查**：60 秒一次；连续失败才触发重建（有 900 秒冷却）。
- **站点闸门**：300 秒一次 ChatGPT / gstatic；连续 3 次失败才重建；检测到 Clash API 上有 >20 MB 活动下载时延后 10 分钟，不打断驱动安装包。
- **假死流放行**：延后前会取两次 Clash API 快照（间隔 4 秒）算实时速率。只有全部大流量都持续 ≥60 秒且低于 30 KB/s，并且 `node_deep.json` 里存在 3 倍以上速度的备选节点时，才放行重建，日志写「低速假死流放行」；正常下载仍然受保护。
- **PAC 检查**：120 秒一次，对比 `pac_url.txt` 里记录的实际地址，并确认本地 PAC 服务返回的内容与磁盘 `proxy.pac` **逐字节一致**；不一致会重装。静态代理被改掉也会写回。
- **整池失效**：最多 12 小时重扫一次公开源（`harvest.py` + `deep_test.py`）。
- **降级优先**：任何“检测失败就重建”的路径都不会先拆掉唯一存活的栈；`bestroute.py --apply` 在 fast 组检测不过时会把 fast 角色降级到 general 门，而不是拒绝应用导致全断。

## 长期自动维护

`maintenance.py` 按七站真实健康结果维护节点池和选路：60 秒探活、15 分钟轮转复测 6 个候选、6 小时补抓、12 小时深测、6 小时浏览器抽检。轮转按实测质量排序并持久化游标，保留完整快照，避免一次复测整池而长时间阻塞实时探活。`pool_manager.py` 使用跨进程锁和原子快照，失败不覆盖旧池；`route_controller.py` 只切换 `usable` 候选，并优先保留/选择未过期的 `browser_verified` 出口（默认 6 小时）；Claude 当前仅为 `reachable` 时会主动升级到浏览器已验证的 `usable` 节点。`route-state.json` 的 `preferred` 映射会在 TUN 重建时作为 Selector 默认出口，避免重启后跳回慢节点；`browser_verified` 时间戳独立于候选快照保存，节点池刷新不会丢掉真实浏览器验证记录。浏览器抽检明确把 Cloudflare 挑战和地区不可用页判为失败，不再把含站点名称的封锁页当成功。TUN supervisor 用单实例后台进程执行重活，自身继续监视隧道。Windows 下所有维护子进程都显式使用隐藏/脱离控制台标志，后台探活和候选复测不会弹黑窗。

```bat
runtime\python\python.exe _proxy\maintenance.py --once auto
runtime\python\python.exe _proxy\maintenance.py --once browser
```

`update_manager.py` 只接受验签、哈希匹配且自检通过的候选。代码/配置可热切换；二进制更新在 TUN 活动时拒绝，必须停 TUN 后升级，失败回滚。

## 常见问题

**浏览器打不开网页，但 `curl` 正常**
浏览器只在启动时读取 PAC。完全退出浏览器再打开；或在 `设置 → 网络 → 代理` 里确认“使用自动配置脚本”指向 `pac_url.txt` 里的地址。

**PAC 端口被别的程序占了**
`pacroute.py` 会从 8891 起向后找空端口（8892-8900），实际地址写在 `_proxy/pac_url.txt`。系统设置与看门狗都读这个文件，不要手工改回 8891。

**命令行不走代理**
已经打开的终端不会自动更新环境变量；关掉重开。新终端里 `HTTP_PROXY/HTTPS_PROXY/ALL_PROXY` 应指向 `127.0.0.1:2090`。

**节点全挂了**
重跑 `harvest.py` → `deep_test.py` → `bestroute.py --apply`。免费节点寿命有限，这是正常维护动作。

**想确认当前出口 IP**
在命令行代理窗口执行：

```bat
curl -s https://www.cloudflare.com/cdn-cgi/trace
```

看 `ip=` 与 `loc=`。

## 许可

脚本使用 MIT。sing-box 为 GPL-3.0-or-later，需自行下载；公开节点属于第三方。详见仓库根目录 `THIRD_PARTY_NOTICES.md`。
