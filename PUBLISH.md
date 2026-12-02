# 发布到 GitHub（维护者步骤）

本仓库已公开：<https://github.com/gedouluhui/pc-phone-proxy>。当前版本线为 **v4.0.0**。
不要 force push，不要用 `commit --amend` 改历史；新修复创建新提交，CI 全绿后才能非 force 快进 `main`。

## 0. 发布前自检

在仓库根目录执行：

```bash
python tools/check_ci_supply_chain.py
python tools/verify_sources.py
python tools/sync_policy.py --check
python tools/run_ci_tests.py
python phone/tests/run_catalog_poc.py
python phone/check_release.py
python pc/check_release.py
```

`phone/check_release.py` 与 `pc/check_release.py` 必须确认 git 没有跟踪节点凭据、keystore、APK 或 Windows 二进制。
真实 Windows TUN/UAC/安装升级卸载、托盘 GUI 与 Android 真机 VPN/Keystore/网络切换/泄漏/续航/无障碍未验收前，
不得把离线 CI 写成生产验收通过。

## 1. Android 公版 APK

公开构建必须同时满足：

- `PROXY_RELEASE=1`：要求已有 keystore 和非空、非演示口令 `PROXY_KS_PASS`，绝不自动生成密钥。
- `--public`：所选节点输入必须恰为空数组，最终 APK 内唯一的 `assets/nodes.json=[]`。
- JDK 17、Android SDK build-tools 与 `android-36` platform。
- `phone/libs/libv2ray.aar` 为 v26.11.9，SHA-256
  `cdfef146218233a31a8b52c8b1016557730d3b63fc121d4c84cacea50e669155`。

```bash
PROXY_RELEASE=1 \
PROXY_KEYSTORE=/secure/path/phoneproxy.keystore \
PROXY_KS_ALIAS=phoneproxy \
PROXY_KS_PASS='<non-demo password from a secret channel>' \
PROXY_NODES_JSON=phone/assets/nodes.sample.json \
PROXY_APK_OUT=dist/手机代理-公版.apk \
python phone/build_apk.py --public
python phone/check_release.py dist/手机代理-公版.apk
```

`build_apk.py` 会完成 javac、d8、aapt2、签名、验签和 16 KiB 对齐检查，验证成功后原子替换产物。
本机 2026-11-28 的桌面 APK 沿用既有测试 keystore，**不是**上述正式签名流程。

## 2. Windows 便携包

准备以下被 `.gitignore` 排除的构建输入：

- `pc/runtime/python/`：内嵌 CPython 与 `pc/_proxy/requirements.txt` 的依赖。
- `pc/_proxy/bin/sing-box.exe`：sing-box 1.14.4，ZIP SHA-256
  `99185d75d314a07dbba4a130c8ad986cbeb629a07927975636b341ca61f991df`。
- `pc/_proxy/bin/wintun.dll`：0.14.1，当前观察到的 DLL SHA-256
  `d694fa46ab4cfebcb2632d094c7aa97278eef2f8052438621766d863ae98a931`，并验证 WireGuard LLC 签名。

打包：

```bash
python pc/build_portable.py --output dist/PhoneProxy-portable
```

产物是免安装目录，附带 `build-manifest.json`（全部文件哈希）与 `VERSION.txt`，拷走即用。
2026-12-02 起不再提供 Inno Setup 安装包，也没有托盘/broker/updater；`python pc/check_release.py`
只做「仓库里不含凭据/密钥库/APK/Windows 二进制」的防泄漏检查。

## 3. 长期维护与便携包

`maintenance.py` 默认每 60 秒探活、每 15 分钟复测候选、每 6 小时补抓、每 12 小时深测、每 6 小时浏览器抽检。PoolManager 使用跨进程锁和原子快照；RouteController 只热切换 `usable` 候选；TUN supervisor 用单实例后台进程执行重活。

可复现便携包：

```bash
python pc/build_portable.py --output <staging-dir> \
  --runtime-python pc/runtime/python \
  --sing-box pc/_proxy/bin/sing-box.exe \
  --wintun pc/_proxy/bin/wintun.dll
```

`--state-from` 可显式迁移本地节点池和维护状态；默认构建不含用户数据。部署前必须完成 Python/依赖/sing-box 冒烟、真实 TUN 配置校验、七站浏览器抽检和至少 24 小时 soak。二进制更新在 TUN 活动时拒绝，必须停 TUN 后升级并保留回滚点。

## 4. GitHub Actions

- `.github/workflows/ci.yml`：每次 push/PR 跑 Windows/Android 编译、回归、Proof、投毒语料和发布闸门。
- `.github/workflows/phone-apk.yml`：手动构建公版 APK，可上传到指定 Release。
- `.github/workflows/release.yml`：推送 `v*` tag 或手动触发时构建并发布公版 APK。

`phone-apk.yml` 需要：

- `secrets.PHONE_KS_B64`：keystore 的 base64。
- `secrets.PHONE_KS_PASS`：keystore/key 口令。

`release.yml` 需要：

- `secrets.PROXY_KEYSTORE_BASE64`
- `secrets.PROXY_KS_PASS`
- `vars.PROXY_KS_ALIAS`
- `vars.RELEASE_SIGNING_READY=1`

 secret 缺失时不要绕过守卫，也不要把演示口令 `android` 改成生产口令。

## 5. 发布资产

Release 资产名使用 ASCII（如 `手机代理-公版.apk` 已在 CI 里按 ASCII 名 `PhoneProxy-public.apk` 上传），
上传后重新下载并核对 SHA-256。SBOM/provenance 由 `tools/generate_sbom.py` 与
`tools/generate_provenance.py` 生成；不要把生成物里的本机绝对路径当作可复现入口。

更新清单签名（`tools/release_manifest.py` 与 `PROXY_RELEASE` 校验）原本服务于安装版的托盘更新器；
安装版已于 2026-12-02 移除，这套工具不再接入任何产品路径，仅作为历史工具保留。
