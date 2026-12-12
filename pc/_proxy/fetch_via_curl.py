"""绕过 source_fetch 的 IP 钉死逻辑，直接经本地代理抓源站。

2026-12-12 20:55 实测：`source_fetch.fetch(..., proxy=...)` 对 78 个源全部
`source request failed`，而同样的 URL 用 `curl -x http://127.0.0.1:2103` 是 200
（244 KB / 1961 行）。原因是它会先在本地解析目标域名再钉住那个 IP —— 国内 DNS
被污染时钉到的是假地址，代理也救不回来。

所以这里改成：curl 走代理（域名交给代理端解析），拿回原文自己解析。
"""
import base64
import concurrent.futures as cf
import io
import json
import os
import re
import subprocess
import sys

import harvest
import nodes as N

PROXY = os.environ.get("BOOT_PROXY", "http://127.0.0.1:2103")
OUT = N.A.data("candidates.jsonl")
SCHEMES = ("vless://", "vmess://", "trojan://", "hysteria2://", "hy2://", "ss://", "ssr://")


def curl(url, timeout=25):
    p = subprocess.run(
        ["curl", "-s", "-L", "-m", str(timeout), "-x", PROXY, url],
        capture_output=True)
    return p.stdout or b""


def extract(body):
    """从订阅正文里挑出节点 URI。支持明文和整包 base64。"""
    if not body:
        return []
    text = body.decode("utf-8", "replace")
    found = [ln.strip() for ln in text.splitlines()
             if ln.strip().lower().startswith(SCHEMES)]
    if found:
        return found
    # 整包 base64（很多订阅就是这么发的）
    compact = re.sub(r"\s+", "", text)
    try:
        pad = compact + "=" * (-len(compact) % 4)
        decoded = base64.b64decode(pad, validate=False).decode("utf-8", "replace")
    except Exception:
        return []
    return [ln.strip() for ln in decoded.splitlines()
            if ln.strip().lower().startswith(SCHEMES)]


def one(src):
    name, kind, url = src[0], src[1], src[2]
    try:
        body = curl(url)
    except Exception as e:
        return name, []
    uris = extract(body)
    if kind in ("http", "socks4", "socks5"):
        # 这类源是 ip:port 明文列表，不是 URI；跳过（价值也低）
        return name, []
    return name, uris


def main():
    srcs = [s for s in harvest.SOURCES if s[1] == "sub"]
    print("sub sources:", len(srcs), flush=True)
    all_uris = []
    with cf.ThreadPoolExecutor(max_workers=8) as ex:
        for name, uris in ex.map(one, srcs):
            print("  %-24s %d" % (name, len(uris)), flush=True)
            all_uris.extend(uris)
    seen, out = set(), []
    for u in all_uris:
        if u in seen:
            continue
        seen.add(u)
        out.append(u)
    with io.open(OUT, "w", encoding="utf-8", newline="\n") as f:
        for u in out:
            f.write(json.dumps({"kind": "node", "uri": u}, ensure_ascii=False) + "\n")
    print("unique uris:", len(out), "->", OUT, flush=True)


if __name__ == "__main__":
    sys.exit(main())
