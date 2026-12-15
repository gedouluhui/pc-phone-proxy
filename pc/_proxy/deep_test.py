"""Deep-test subscription nodes for real usability, not just reachability.

Stages
  filter -> TCP prefilter of every parsed node (candidates.jsonl)
  delay  -> one sing-box holding all survivors; clash-API delay test
  deep   -> N parallel sing-box workers; for each node measure
              * sustained download 4 MB from speed.cloudflare.com
              * upload 1 MB to speed.cloudflare.com   (image upload / Codex)
              * ChatGPT gate (HTTP 200, >50 KB, no unsupported_country)
              * github.com reachable
              * Cloudflare trace loc= country of the exit

Writes node_deep.json.  Never touches the running proxy on 2080/2086.
"""
import argparse
import asyncio
import json
import os
import ssl
import subprocess
import time

import app_paths as A
import control_api
import control_secret
import process_identity as I
import bench
import nodes as N
import singbox_compat

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "bin", "sing-box.exe")
CFG = A.data("singbox_deep.json")
ALIVE = A.data("nodes_alive2.json")
OUT = A.data("node_deep.json")
PIDS = A.data("deep_pids.json")
UA = ("Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
      "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")


def log(*a):
    print(*a, flush=True)


def kill_stale():
    import glob
    for path in glob.glob(A.data("deep_*.identity.json")):
        record = I.load_record(path)
        if record:
            I.terminate_record(record)
        try:
            os.remove(path)
        except OSError:
            pass


def save_pids(pids):
    I.record_many([(pid, None) for pid in pids], PIDS)


def sanitize(n):
    """Drop fields sing-box 1.14 rejects, so one bad URI cannot kill the batch.

    具体规则全部收在 singbox_compat 里（以前这里手写了一份 flow 判断，和解析层、
    TUN 生成层各写一遍，漏一处就是整份配置 check 失败）。返回 False 表示这条节点
    怎么修都过不了 check，调用方直接丢掉。
    """
    fixed, _ = singbox_compat.normalize_outbound(n.get("outbound"))
    if fixed is None:
        return False
    n["outbound"] = fixed
    return True


def build_cfg(subset, socks, http, api):
    tags = [n["outbound"]["tag"] for n in subset]
    return {
        "log": {"level": "error"},
        "inbounds": [
            {"type": "socks", "tag": "in-s", "listen": "127.0.0.1", "listen_port": socks},
            {"type": "http", "tag": "in-h", "listen": "127.0.0.1", "listen_port": http},
        ],
        "outbounds": ([{"type": "selector", "tag": "auto", "outbounds": tags + ["direct"],
                        "default": tags[0]}] + [n["outbound"] for n in subset]
                      + [{"type": "direct", "tag": "direct"}]),
        "experimental": {"clash_api": {
            "external_controller": f"127.0.0.1:{api}",
            "secret": control_secret.get_or_create()}},
        # 自己绕开 TUN（见 nodes.bypass_route），否则 TUN 下测到的是「节点套节点」
        "route": N.bypass_route(),
    }


def cfg_path(api):
    return CFG if api == 9091 else CFG.replace(".json", f"_{api}.json")


def prepare(subset, socks, http, api):
    """Write a config that `sing-box check` accepts, dropping the nodes it blames."""
    subset = [n for n in subset if sanitize(n)]
    path = cfg_path(api)
    for _ in range(80):
        cfg = build_cfg(subset, socks, http, api)
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            json.dump(cfg, f)
        r = subprocess.run([BIN, "check", "-c", path], capture_output=True, text=True,
                           creationflags=0x08000000)
        if r.returncode == 0:
            return path, subset
        out = (r.stderr or "") + (r.stdout or "")
        import re as _re
        m = _re.search(r"outbound\[(\d+)\]", out)
        if not m:
            raise RuntimeError("check failed: " + out.strip()[-300:])
        idx = int(m.group(1)) - 1          # outbounds[0] is the selector
        if not (0 <= idx < len(subset)):
            raise RuntimeError("bad outbound index in " + out.strip()[-200:])
        bad = subset.pop(idx)
        log(f"  drop {bad['outbound']['server']}:{bad['outbound']['server_port']} "
            f"-> {out.strip().splitlines()[-1][:120]}")
    raise RuntimeError("config still invalid after 80 drops")


def start_singbox(path, extra=0):
    logp = A.data("logs", f"singbox_deep{extra}.log")
    with open(logp, "ab") as logf:
        p = subprocess.Popen([BIN, "run", "-c", path], stdout=logf, stderr=subprocess.STDOUT,
                             creationflags=0x08000000)
    I.record(p.pid, path, A.data("deep_%d.identity.json" % extra))
    return p


async def wait_api(api, proc, secs=45):
    import aiohttp
    t0 = time.time()
    while time.time() - t0 < secs:
        if proc.poll() is not None:
            return False
        try:
            async with aiohttp.ClientSession(headers=control_api.headers(), trust_env=False) as s:
                async with s.get(f"http://127.0.0.1:{api}/version",
                                 timeout=aiohttp.ClientTimeout(total=2)) as r:
                    if r.status == 200:
                        return True
        except Exception:
            await asyncio.sleep(0.6)
    return False


# ------------------------------------------------------------------ HTTP probes
async def open_tunnel(rec, host, timeout):
    return await bench.tunnel(rec, host, 443, timeout)


async def get_probe(rec, host, path, max_bytes, timeout, keep=262144):
    reader = writer = None
    t0 = time.perf_counter()
    try:
        reader, writer, marks = await open_tunnel(rec, host, timeout)
        writer.write((f"GET {path} HTTP/1.1\r\nHost: {host}\r\n"
                      f"User-Agent: {UA}\r\nAccept: */*\r\n"
                      "Accept-Language: en-US,en;q=0.9\r\nConnection: close\r\n\r\n").encode())
        await writer.drain()
        t1 = time.perf_counter()
        head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        status = int(head.split(b" ", 2)[1])
        hdrs = {}
        for line in head.split(b"\r\n")[1:]:
            if b":" in line:
                k, v = line.split(b":", 1)
                hdrs[k.strip().lower().decode(errors="replace")] = v.strip().decode(errors="replace")
        body = b""
        t_first = None
        t_last = t1
        while len(body) < max_bytes:
            chunk = await asyncio.wait_for(reader.read(65536), max(3.0, timeout))
            if not chunk:
                break
            if t_first is None:
                t_first = time.perf_counter()
            t_last = time.perf_counter()
            body += chunk
        dur = max(0.001, (t_last - t_first)) if t_first else 0.0
        return {"status": status, "bytes": len(body), "headers": hdrs,
                "ttfb_ms": round((t1 - t0) * 1000, 1), "total_ms": round((t_last - t0) * 1000, 1),
                "s": round(dur, 2), "kbps": round(len(body) / 1024 / dur, 1) if dur else 0.0,
                "body": body[:keep]}
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def post_upload(rec, host, path, nbytes, timeout):
    reader = writer = None
    t0 = time.perf_counter()
    try:
        reader, writer, _ = await open_tunnel(rec, host, timeout)
        head = (f"POST {path} HTTP/1.1\r\nHost: {host}\r\n"
                f"User-Agent: {UA}\r\nContent-Type: application/octet-stream\r\n"
                f"Content-Length: {nbytes}\r\nConnection: close\r\n\r\n").encode()
        writer.write(head)
        chunk = b"\0" * 65536
        left = nbytes
        while left > 0:
            piece = chunk if left >= len(chunk) else chunk[:left]
            writer.write(piece)
            left -= len(piece)
        # 计时必须覆盖"真正写出 + 等到响应头"，否则只量到写内存缓冲的几微秒，
        # 上传带宽会虚高几十倍，进而污染 bestroute.score() 的排序。
        await writer.drain()
        resp = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout)
        t1 = time.perf_counter()
        status = int(resp.split(b" ", 2)[1])
        dur = max(0.001, t1 - t0)
        return {"status": status, "bytes": nbytes, "s": round(dur, 2),
                "kbps": round(nbytes / 1024 / dur, 1)}
    finally:
        if writer is not None:
            try:
                writer.close()
            except Exception:
                pass


async def deep_probe(rec, timeout=10.0):
    r = {}
    # 0) exit country
    try:
        tr = await get_probe(rec, "www.cloudflare.com", "/cdn-cgi/trace", 4096, timeout)
        txt = tr["body"].decode(errors="replace")
        loc = ""
        for line in txt.splitlines():
            if line.startswith("loc="):
                loc = line[4:].strip()
        r["loc"] = loc
    except Exception as e:
        r["loc"] = ""
        r["trace_err"] = str(e)[:40]
    # Cloudflare 的 trace 对一部分免费节点拿不到（实测 96 条里 75 条为空），
    # 而「出口国家」是硬判据：落在中国大陆/香港/澳门的节点延迟再低也没法翻墙，
    # 没有 loc 就没法把它们从组里剔掉（2026-12-02：分流模式的「网页」组
    # 出口是 39.108.113.127/CN，用户侧就是「代理开着但网站打不开」）。
    # 所以再问一个纯 JSON 的 IP 库，两家都拿不到才留空。
    if not r.get("loc"):
        try:
            fb = await get_probe(rec, "api.ip.sb", "/geoip", 4096, timeout)
            data = json.loads(fb["body"].decode(errors="replace"))
            cc = str(data.get("country_code") or data.get("country") or "").upper()
            if len(cc) == 2:
                r["loc"] = cc
        except Exception as e:
            r.setdefault("trace_err", str(e)[:40])
    # 1) ChatGPT gate
    try:
        cg = await get_probe(rec, "chatgpt.com", "/", 400000, timeout)
        body = cg["body"]
        cf = ("cf-mitigated" in cg["headers"]
              or b"Just a moment" in body or b"challenge-platform" in body
              or b"__cf_chl" in body)
        region = b"unsupported_country" in body
        r.update({"cg_status": cg["status"], "cg_kb": round(cg["bytes"] / 1024, 1),
                  "cg_ttfb_ms": cg["ttfb_ms"]})
        r["chatgpt_ok"] = bool(cg["status"] == 200 and cg["bytes"] > 50000
                               and not region and not cf)
        r["chatgpt_verdict"] = ("ok" if r["chatgpt_ok"] else
                                "region" if region else
                                "cf" if cf or cg["status"] == 403 else
                                f"http{cg['status']}")
    except Exception as e:
        r["chatgpt_ok"] = False
        r["chatgpt_verdict"] = "err:" + str(e)[:30]
    # 2) sustained download 4 MB
    try:
        dl = await get_probe(rec, "speed.cloudflare.com", "/__down?bytes=4000000",
                             4000000, max(timeout, 12.0))
        r.update({"dl_status": dl["status"], "dl_kb": round(dl["bytes"] / 1024, 1),
                  "dl_s": dl["s"], "dl_kbps": dl["kbps"], "dl_ttfb_ms": dl["ttfb_ms"]})
    except Exception as e:
        r.update({"dl_kbps": 0, "dl_err": str(e)[:40]})
    # 3) upload 1 MB
    try:
        ul = await post_upload(rec, "speed.cloudflare.com", "/__up", 1000000, max(timeout, 12.0))
        r.update({"ul_status": ul["status"], "ul_s": ul["s"], "ul_kbps": ul["kbps"]})
    except Exception as e:
        r.update({"ul_kbps": 0, "ul_err": str(e)[:40]})
    # 4) github
    try:
        gh = await get_probe(rec, "github.com", "/", 2000, timeout)
        r["github_ok"] = 200 <= gh["status"] < 400
    except Exception as e:
        r["github_ok"] = False
    return r


# ------------------------------------------------------------------ worker
async def set_selector(api, tag):
    import aiohttp
    async with aiohttp.ClientSession(headers=control_api.headers(), trust_env=False) as s:
        async with s.put(f"http://127.0.0.1:{api}/proxies/auto",
                         json={"name": tag}, timeout=aiohttp.ClientTimeout(total=6)) as r:
            return r.status


async def worker(idx, subset, results, timeout, deadline=None, flush=None):
    socks = 2180 + idx * 10
    http = 2181 + idx * 10
    api = 9091 + idx
    try:
        path, subset = prepare(subset, socks, http, api)
    except Exception as e:
        log(f"  [w{idx}] {e}")
        return
    proc = start_singbox(path, extra=idx)
    ok = await wait_api(api, proc)
    if not ok:
        log(f"  [w{idx}] sing-box failed to start (rc={proc.poll()})")
        proc.terminate()
        return
    rec = {"proto": "socks5", "host": "127.0.0.1", "port": socks, "user": "", "pass": ""}
    try:
        for i, n in enumerate(subset, 1):
            # 2026-12-13：以前深测没有截止时间，只在全部跑完后写盘 —— 一个 17k 候选
            # 的池子会在 1800 秒被父进程杀掉，前面扫到的好节点全丢（用户看到
            # 「TimeoutExpired」然后打开还是没网）。现在到点就停，并且边跑边落盘。
            if deadline is not None and time.time() >= deadline:
                log(f"  [w{idx}] 到达时间预算，跳过剩余 {len(subset)-i+1} 颗")
                break
            tag = n["outbound"]["tag"]
            st = await set_selector(api, tag)
            if st != 204:
                results.append({"tag": tag, "ok": False, "err": f"selector{st}"})
                continue
            await asyncio.sleep(0.15)
            try:
                r = await asyncio.wait_for(deep_probe(rec, timeout), timeout * 4 + 25)
            except Exception as e:
                r = {"err": str(e)[:50], "dl_kbps": 0, "ul_kbps": 0,
                     "chatgpt_ok": False, "chatgpt_verdict": "timeout"}
            r.update({"tag": tag, "proto": n["meta"]["proto"],
                      "server": n["outbound"]["server"], "port": n["outbound"]["server_port"],
                      "delay_ms": n.get("delay_ms"), "uri": n["uri"],
                      "uri_short": n["uri"][:300]})
            results.append(r)
            if flush is not None and (i % 4 == 0 or time.time() >= (deadline or 0) - 5):
                flush(results)
            log(f"  [w{idx} {i}/{len(subset)}] {r['proto']:6s} {r['server']}:{r['port']:<6d} "
                f"loc={r.get('loc','??'):2s} cg={r.get('chatgpt_verdict','-'):7s} "
                f"dl={r.get('dl_kbps',0):7.1f} ul={r.get('ul_kbps',0):7.1f} kB/s "
                f"ttfb={r.get('cg_ttfb_ms',0)}ms")
    finally:
        try:
            proc.terminate()
            proc.wait(4)
        except Exception:
            try:
                proc.kill()
            except Exception:
                pass


def load_alive():
    a = json.load(open(ALIVE, encoding="utf-8"))
    rows = a.get("alive") or []
    by = {(r["server"], r["port"], r["proto"]): r for r in rows}
    nodes = []
    for x in N.load_nodes():
        ob = x["outbound"]
        k = (ob["server"], ob["server_port"], x["meta"]["proto"])
        if k in by:
            x["delay_ms"] = by[k]["delay_ms"]
            x["tcp_ms"] = by[k].get("tcp_ms")
            nodes.append(x)
    nodes.sort(key=lambda n: n["delay_ms"])
    return nodes


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--stage", default="all", choices=["filter", "delay", "deep", "all"])
    ap.add_argument("--deep-k", type=int, default=96)
    ap.add_argument("--workers", type=int, default=4)
    ap.add_argument("--timeout", type=float, default=10.0)
    ap.add_argument("--cap", type=int, default=0,
                    help="max survivors that enter delay test; 0 = no cap (use --budget)")
    ap.add_argument("--budget", type=float, default=0,
                    help="seconds allowed for the delay stage; 0 = unlimited. "
                         "用时间预算代替节点数上限：尽量测全，又不会被外层 timeout 杀掉")
    args = ap.parse_args()

    t0 = time.time()
    if not os.path.isfile(BIN):
        log("missing bin/sing-box.exe")
        return 2
    kill_stale()

    if args.stage in ("filter", "delay", "all"):
        nodes = N.load_nodes()
        log(f"parsed {len(nodes)} unique nodes")
        from collections import Counter
        log("  " + str(dict(Counter(n["meta"]["proto"] for n in nodes))))
        nodes = asyncio.run(N.tcp_prefilter(nodes))
        # 2026-12-12：按 TCP 延迟排序会被「假节点」霸榜。公开源里混着大量
        # `vmess 8.8.8.8:53` / `1.1.1.1:443` 这种条目 —— 那是 Google/Cloudflare 的
        # anycast 地址，TCP 握手当然最快（0~10ms），但它们根本不是代理。
        # 实测：28710 个 TCP 可达节点里取前 600，全是这类垃圾，延迟测试 0/600 存活，
        # 看着像「节点池全死」，实际是真节点压根没进候选。
        bogus = N.BOGUS_SERVERS
        before = len(nodes)
        nodes = [n for n in nodes
                 if str((n.get("outbound") or {}).get("server", "")).strip() not in bogus]
        if before != len(nodes):
            log(f"dropped {before - len(nodes)} bogus endpoints (8.8.8.8 / 1.1.1.1 ...)")
        nodes.sort(key=lambda n: n.get("tcp_ms") or 9999)
        if args.cap and len(nodes) > args.cap:
            # 2026-12-12 21:50：按 TCP 延迟取前 N 会严重偏向「离你最近」的节点，
            # 而那批往往正是最拥堵的廉价机房。晚高峰实测：17945 个可达节点取最快
            # 800 个，只有 2 个通过探测；随机抽 800 个反而能找到能用的。
            # DEEP_SAMPLE=random 时改成随机抽样。
            import random as _random
            if os.environ.get("DEEP_SAMPLE") == "random":
                _random.shuffle(nodes)
                log(f"capping {len(nodes)} -> {args.cap} by RANDOM sample")
            else:
                log(f"capping {len(nodes)} -> {args.cap} by tcp latency")
            nodes = nodes[: args.cap]
        else:
            log(f"no cap: all {len(nodes)} reachable nodes enter the delay test"
                + (f" (budget {args.budget:.0f}s)" if args.budget else ""))
        # delay test in one instance
        nodes = sorted(nodes, key=lambda n: (n.get("tcp_ms") or 1e9))[:1500]
        path, nodes = prepare(nodes, 2160, 2161, 9089)
        log(f"config ok with {len(nodes)} outbounds")
        proc = start_singbox(path, extra=9)
        try:
            if not asyncio.run(wait_api(9089, proc)):
                log("aggregate sing-box failed to start")
                return 3
            N.API = "http://127.0.0.1:9089"
            tags = [n["outbound"]["tag"] for n in nodes]
            log(f"delay-testing {len(tags)} nodes")
            # 2026-12-15：延迟阶段原来拿走了**全部**预算（18,803 颗 × 预算 420s），
            # 结果深测阶段只剩 0 秒，node_deep.json 写出 0 行 —— 用户重扫完等于没有
            # 任何速度数据，配置只能退回静态偏好。现在延迟阶段只拿 45% 预算，
            # 且只测前 1500 颗（按 TCP 延迟排序里最快的那些）。
            _delay_budget = (args.budget * 0.45) if args.budget else 0
            _deadline = (time.time() + _delay_budget) if args.budget else None
            delays = N.delay_batched(tags, 8000, 120, deadline=_deadline)
            alive = []
            for n in nodes:
                d = delays.get(n["outbound"]["tag"])
                if d:
                    alive.append({"tag": n["outbound"]["tag"], "delay_ms": d,
                                  "proto": n["meta"]["proto"],
                                  "server": n["outbound"]["server"],
                                  "port": n["outbound"]["server_port"],
                                  "net": n["meta"]["net"], "tls": n["meta"]["tls"],
                                  "tcp_ms": n.get("tcp_ms"),
                                  "uri": n["uri"], "uri_short": n["uri"][:300]})
            alive.sort(key=lambda r: r["delay_ms"])
            with open(ALIVE, "w", encoding="utf-8", newline="\n") as f:
                json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           "total": len(nodes), "alive": alive}, f, indent=1)
            log(f"alive {len(alive)} -> {ALIVE}")
        finally:
            try:
                proc.terminate()
                proc.wait(4)
            except Exception:
                pass
        if args.stage in ("filter", "delay"):
            log(f"done in {time.time()-t0:.0f}s")
            return 0

    # ---- deep stage ----
    nodes = load_alive()
    top = nodes[: args.deep_k]
    log(f"deep-testing top {len(top)} of {len(nodes)} alive nodes with {args.workers} workers")
    results = []
    procs = []
    # 总预算从进程启动算起（含前面的 delay 阶段），留 30 秒收尾余量。
    deep_deadline = (t0 + args.budget - 30) if args.budget else None

    def flush(rows):
        try:
            with open(OUT, "w", encoding="utf-8", newline="\n") as fh:
                json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                           "deep_k": len(top), "partial": True,
                           "rows": sorted(rows, key=lambda r: -(r.get("dl_kbps") or 0))},
                          fh, indent=1, ensure_ascii=False)
        except OSError:
            pass
    # interleave so each worker sees a spread of protocols/latencies
    subsets = [[] for _ in range(args.workers)]
    for i, n in enumerate(top):
        subsets[i % args.workers].append(n)
    asyncio.run(start_workers(subsets, results, args.timeout, deep_deadline, flush))
    results.sort(key=lambda r: (-(r.get("dl_kbps") or 0)))
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        json.dump({"generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "deep_k": len(top), "partial": bool(deep_deadline and time.time() >= deep_deadline),
                   "rows": results}, f, indent=1, ensure_ascii=False)
    good = [r for r in results if r.get("chatgpt_ok")]
    log(f"\nchatgpt-ok exits: {len(good)}")
    for r in good[:10]:
        log(f"  {r['loc']} {r['proto']} {r['server']}:{r['port']} "
            f"dl={r.get('dl_kbps')} ul={r.get('ul_kbps')} cg_ttfb={r.get('cg_ttfb_ms')}ms")
    log(f"saved {OUT} in {time.time()-t0:.0f}s")
    return 0


async def start_workers(subsets, results, timeout, deadline=None, flush=None):
    await asyncio.gather(*(worker(i, subset, results, timeout, deadline, flush)
                           for i, subset in enumerate(subsets) if subset))


if __name__ == "__main__":
    raise SystemExit(main())
