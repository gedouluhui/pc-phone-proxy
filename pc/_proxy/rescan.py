# -*- coding: utf-8 -*-
"""Re-harvest public proxy sources, deep-test the survivors, rebuild the exits.

Only needed when every pinned node has died (weeks later, or on a very
different network). Takes 10-40 minutes. Bootstrap needs *some* working HTTP
proxy to reach the source lists: the currently running fast exit (2103) if it
is up, otherwise direct.
"""
import os
import urllib.request
import socket
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
import app_paths as A


def tun_actually_on():
    """隧道是否真的在截流：**看端口**，不只看标记。

    2026-12-13：维护窗口先 stop 隧道再扫，但rescan 只看 TUN_ACTIVE 标记 ——
    标记与进程一旦不同步（这一周出现过四次），它就会误判「TUN 还开着」，
    走降级路径、跳过深测、rc=1 退出，池子一颗新节点都没换到。
    只要 19092 有人在听，就按「隧道在」处理；只有端口空着才算直连。
    """
    if up(19092):
        return True
    return os.path.isfile(A.data("TUN_ACTIVE"))


def up(port):
    s = socket.socket()
    s.settimeout(0.4)
    try:
        return s.connect_ex(("127.0.0.1", port)) == 0
    finally:
        s.close()


BOOTSTRAP_PROBE = "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"


def proxy_reaches_sources(port, timeout=8.0):
    """2103 在监听 ≠ 出口还能上网。

    池子全死时 2103 照样 listen，于是 rescan 把 78 个源全塞进这个死代理，harvest
    一条都拿不到，最后只报「节点池维护失败」（2026-12-12 现场）。这里用一条真正
    要抓的源站验证一次；不通就退回直连，「端口开着但出口已死」不能再假装健康。
    """
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({"http": "http://127.0.0.1:%d" % port,
                                     "https": "http://127.0.0.1:%d" % port}))
    try:
        with opener.open(BOOTSTRAP_PROBE, timeout=timeout) as resp:
            return resp.status == 200 and len(resp.read(256)) > 0
    except Exception:
        return False


def run(script, *args, env=None):
    cmd = [sys.executable, os.path.join(HERE, script)] + list(args)
    print("\n$ " + " ".join(cmd[1:]), flush=True)
    return subprocess.call(cmd, cwd=HERE, env=env, creationflags=0x08000000)


# 大陆直连必然连不上的地址（Google / Facebook 的 443）。测速进程如果能连上它们，说明它的
# 流量其实被当前隧道转发了出去，这一轮深测会把「节点套节点」当成可用节点（2026-11-23 17:10
# 那次重扫就是这样：旧隧道没有直连规则，30 个「1.8~2 MB/s」的新出口切过去后全部连不上）。
CANARIES = [("142.250.80.46", 443), ("172.217.14.206", 443), ("31.13.82.36", 443)]


def canary_contaminated(results):
    """results: [bool 连上了吗, ...] -> True = 测速路径被转发污染（纯函数，tests_ci 覆盖）。

    两个以上被墙地址都连上才算污染：单个地址偶尔能通（运营商/地区差异）不误判。"""
    return sum(1 for r in results if r) >= 2


def direct_path_contaminated():
    """TUN 开着时用「测速同款」的 sing-box 直连 SOCKS 探一次被墙地址。

    返回 (污染?, 说明)。探不了（缺 sing-box / 端口起不来）时返回 (None, 原因)，由调用方决定。"""
    try:
        import asyncio
        import nodes as N
    except Exception as e:
        return None, "导入 nodes 失败: %r" % (e,)
    proc = None
    try:
        proc = N._start_direct_socks()
        if proc is None:
            return None, "直连 SOCKS 起不来"

        async def probe_all():
            async def one(ip, port):
                try:
                    return bool(await N.socks_connect(ip, port, 4.0))
                except Exception:
                    return False
            return await asyncio.gather(*[one(ip, port) for ip, port in CANARIES])

        res = asyncio.run(probe_all())
        return canary_contaminated(res), "被墙地址探测结果 %s" % (list(res),)
    except Exception as e:
        return None, "探测出错: %r" % (e,)
    finally:
        if proc is not None:
            try:
                proc.kill()
            except Exception:
                pass


def python_path_direct():
    """本进程（python）能不能真的直连：被墙地址应当**打不开**。

    2026-12-10：原来用临时 sing-box 探 canary，探的不是真正跑 harvest 的那个进程，
    所以 TUN 接管时照样判「直连」。这里直接问自己。
    """
    try:
        urllib.request.urlopen("https://www.google.com/generate_204", timeout=6)
        return False          # 通了 = 还在走隧道
    except Exception:
        return True


def main():
    if tun_actually_on():
        bad, why = direct_path_contaminated()
        print("TUN 开着，检查测速路径是否直连：%s" % why, flush=True)
        # 2026-12-10：canary 判定只看「是否被污染」，判不了「TUN 把全部流量接管了」。
        # 实测 bad=False 放行，然后 78 个源全走隧道，harvest 600 秒超时（用户看到的就是
        # 「[失败] 节点池维护失败: TimeoutExpired」）。TUN 开着又没 2103 时，
        # 根本没有「直连」这条路可走，直接拒绝比跑 10 分钟再失败有用。
        # 2026-12-10：判「有没有直连路径」要问真正跑 harvest 的那个进程。
        # 原来用临时 sing-box 探 canary，探的不是同一路径，TUN 接管时照样判「直连」，
        # 于是放行 → 78 个源全走隧道 → harvest 600 秒超时。
        # 注：不能用 process_name 规则给 python 开后门 —— stack=system 下它等于全局直连，
        # 2026-11-23 已经因此断网两次（tests_ci/test_singbox_configs 有守卫）。
        if up(2103):
            pass                      # 有分流代理当 bootstrap，可以走它
        elif bad is not False or not python_path_direct():
            # 2026-12-11：以前这里直接中止。结果是「TUN 一开就永远不扫」，池子越用越干
            # （节点 2194 KB/s → 88 KB/s → 0），而用户根本不知道发生了什么。
            # 现在改成精简模式：短超时、不重试，两三分钟出一部分结果，比不扫强。
            print("[注意] TUN 开着且没有分流代理：抓取源列表会走隧道，按时间预算截断。"
                  "想更快更全请先【关闭代理.bat】恢复直连。", flush=True)
            # 2026-12-13：不再强压 HARVEST_FAST —— 那把源列表砍掉一半，
            # 后面的深测扫再多节点也是白扫（用户看到的「重扫扫不到」）。
            os.environ.pop("HARVEST_FAST", None)
    if up(2103) and proxy_reaches_sources(2103):
        os.environ["BOOT_PROXY"] = "http://127.0.0.1:2103"
        print("bootstrap proxy: http://127.0.0.1:2103", flush=True)
    elif up(2103):
        os.environ.pop("BOOT_PROXY", None)
        print("bootstrap: direct (2103 在监听，但出口拿不到源站，本轮改用直连)", flush=True)
    else:
        os.environ.pop("BOOT_PROXY", None)
        print("bootstrap: direct (2103 not running)", flush=True)
    try:
        import maintenance
        config = maintenance.load_config(os.path.join(HERE, "maintenance.json"))
        result = maintenance.MaintenanceRunner(HERE, config).pool_refresh("manual")
    except Exception as error:
        print("[失败] 节点池维护失败: %s: %s" % (type(error).__name__, error), flush=True)
        return 1
    print("[OK] " + result.message, flush=True)
    if tun_actually_on():
        print("TUN 会在下一轮维护时先用新池验收再切换；坏配置不会生效。", flush=True)
    else:
        print("分流出口已按新池重建。", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
