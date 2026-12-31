# -*- coding: utf-8 -*-
"""Single-writer node pool snapshots, persistent scheduling and fail-closed refresh."""
import contextlib
import concurrent.futures
import json
import os
import re
import subprocess
import tempfile
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from config_transaction import TransactionError, write_lock
from shadow_probe import probe_node
from site_health import SITE_SPECS, classify


def _safe_console_stream():
    """Never abort a maintenance round with UnicodeEncodeError on cp1252 pipes."""
    import sys as _sys
    for _s in (getattr(_sys, "stdout", None), getattr(_sys, "stderr", None)):
        _rc = getattr(_s, "reconfigure", None)
        if callable(_rc):
            try:
                _rc(errors="replace")
            except Exception:
                pass


_safe_console_stream()


def _hidden_startupinfo():
    if os.name != "nt":
        return None
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    return startup


def _tail_lines(text, count=6, width=160):
    """子进程输出里最后几行有意义的内容（跳过空行）。

    2026-12-12：以前只报 "bestroute.py failed rc=1"，真实原因（门禁全部失败 /
    源站全超时）都留在子进程的 stderr 里被丢掉了，用户和我们都只能靠猜。
    """
    lines = [ln.strip() for ln in (text or "").splitlines() if ln.strip()]
    return "\n".join(ln[:width] for ln in lines[-count:])


@dataclass(frozen=True)
class Candidate:
    node_id: str
    outbound: dict
    provider_prefix: str
    site_verdicts: dict
    download_kbps: float
    upload_kbps: float
    measured_at: float
    latency_ms: float = 0.0
    fallback_unverified: bool = False
    browser_verified: bool = False
    browser_verified_at: float = 0.0


@dataclass(frozen=True)
class RefreshReport:
    generation: int
    candidates: tuple
    reason: str
    started_at: float
    finished_at: float
    error: str = ""


def _safe_error(error):
    text = "%s: %s" % (type(error).__name__, str(error))
    text = re.sub(r"[A-Za-z][A-Za-z0-9+.-]*://[^\s\"']+", "***", text)
    return text[-300:]


def _atomic_json(path, data):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + ".", suffix=".tmp",
                                     dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(data, stream, ensure_ascii=False, indent=1)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        try:
            os.remove(temporary)
        except OSError:
            pass


def _provider_prefix(server):
    value = str(server or "").lower()
    parts = value.split(".")
    if len(parts) == 4 and all(part.isdigit() for part in parts):
        return ".".join(parts[:3])
    return ".".join(parts[-2:]) if len(parts) >= 2 else value


class PoolManager:
    def __init__(self, root, config):
        self.root = Path(root)
        self.config = config
        self.candidate_path = self.root / "pool-candidate.json"
        self.state_path = self.root / "pool-state.json"

    @contextlib.contextmanager
    def lock(self):
        timeout = float(self.config.get("limits", {}).get("lock_wait", 90))
        deadline = time.time() + timeout
        while True:
            try:
                with write_lock(str(self.candidate_path)):
                    yield
                return
            except TransactionError:
                if time.time() >= deadline:
                    raise
                time.sleep(0.25)

    def state(self):
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("schema") == 1:
                return data
        except (OSError, ValueError, TypeError):
            pass
        return {"schema": 1, "generation": 0}

    def _save_state(self, state):
        _atomic_json(self.state_path, state)

    def due(self, now):
        """Whether a FULL pool refresh (harvest + deep_test) is due.

        2026-12-30 bug found in audit: ``due`` compared every reason (including
        ``candidate_probe``) against one shared ``last_success_at``, which
        ``candidate_probe`` itself refreshes every 15 minutes. Two consequences:
        ``harvest`` (6h) / ``deep_test`` (12h) NEVER became due after startup — the
        node pool was never re-harvested from public sources ("定期重扫全网");
        and ``candidate_probe`` itself maps to ``run_once("pool")`` (full harvest),
        so the intervals were both inverted.

        ``candidate_probe`` and ``browser_canary`` are scheduled separately by
        MaintenanceRunner.run_once ("candidate" / "browser" modes). This method
        only schedules full pool refreshes, tracked per reason.
        """
        state = self.state()
        if state.get("last_error"):
            index = int(state.get("backoff_index", 0) or 0)
            backoff = self.config.get("backoff_seconds", [10, 30, 60, 120, 300])
            delay = backoff[min(index, len(backoff) - 1)]
            # 用失败结束时间而不是开始时间算退避：一次深测失败跑了 20 分钟，
            # 若按 last_try_at 算，10s~300s 的退避在它失败那一刻就已经过期了。
            failed_at = float(state.get("last_fail_at") or state.get("last_try_at") or 0)
            if now < failed_at + delay:
                return None
        if not self.candidate_path.is_file():
            return "startup"
        intervals = self.config.get("intervals_seconds", {})
        per_reason = state.get("last_success_by_reason")
        last_success = float(state.get("last_success_at", 0) or 0)

        def last_for(reason):
            if isinstance(per_reason, dict) and per_reason.get(reason):
                return float(per_reason[reason] or 0)
            # Legacy state file (or a manual refresh which also harvests and deep-tests):
            # last_success_at is the timestamp of the last full pool refresh.
            return last_success

        for reason, key in (("harvest", "harvest"), ("deep_test", "deep_test")):
            interval = int(intervals.get(key, 0) or 0)
            if interval > 0 and now - last_for(reason) >= interval:
                return reason
        return None

    def load_snapshot(self):
        try:
            data = json.loads(self.candidate_path.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return ()
        if not isinstance(data, dict) or data.get("schema") != 1:
            return ()
        rows = data.get("candidates")
        if not isinstance(rows, list):
            return ()
        output = []
        for row in rows:
            try:
                output.append(Candidate(
                    node_id=row["node_id"], outbound=row["outbound"],
                    provider_prefix=row["provider_prefix"],
                    site_verdicts=dict(row["site_verdicts"]),
                    download_kbps=float(row.get("download_kbps", 0) or 0),
                    upload_kbps=float(row.get("upload_kbps", 0) or 0),
                    measured_at=float(row.get("measured_at", 0) or 0),
                    latency_ms=float(row.get("latency_ms", 0) or 0),
                    fallback_unverified=bool(row.get("fallback_unverified", False)),
                    browser_verified=bool(row.get("browser_verified", False)),
                    browser_verified_at=float(row.get("browser_verified_at", 0) or 0)))
            except (KeyError, TypeError, ValueError):
                continue
        return tuple(output)

    def _run_script(self, name, args, timeout, extra_env=None):
        env = dict(os.environ, PHONEPROXY_DATA_DIR=str(self.root),
                   PYTHONIOENCODING="utf-8")
        if extra_env:
            env.update(extra_env)
        result = subprocess.run([str(self.root.parent / "runtime/python/python.exe"),
                                 str(self.root / name)] + args,
                                cwd=str(self.root), env=env, capture_output=True,
                                text=True, encoding="utf-8", errors="replace",
                                timeout=timeout,
                                creationflags=0x08000000 if os.name == "nt" else 0,
                                startupinfo=_hidden_startupinfo())
        if result.returncode != 0:
            tail = _tail_lines((result.stderr or "") + "\n" + (result.stdout or ""))
            raise RuntimeError("%s failed rc=%d%s"
                               % (name, result.returncode,
                                  ("\n" + tail) if tail else ""))

    def _run_probe_pipeline(self, reason):
        import nodes
        # TUN 开着又没有 2103：harvest 只能走节点，用精简模式（短超时/不重试），
        # 把一轮控制在两三分钟内，而不是撞 600 秒超时让整轮失败。
        import socket as _socket
        tun_on = (self.root / "TUN_ACTIVE").is_file()
        probe = _socket.socket()
        try:
            bootstrap = probe.connect_ex(("127.0.0.1", 2103)) == 0
        finally:
            probe.close()
        # 2026-12-12：harvest 自己的预算必须比这里的超时短，否则子进程还在跑就被
        # TimeoutExpired 杀掉，整轮维护白做（用户看到的是「节点池维护失败」）。
        # 600s 上限里留 60s 给收尾，240s 精简模式里留 40s。
        fast_mode = tun_on and not bootstrap
        harvest_timeout = 240 if fast_mode else 600
        harvest_env = {"HARVEST_FAST": "1", "HARVEST_BUDGET": "200"} if fast_mode \
            else {"HARVEST_BUDGET": "540"}
        self._run_script("harvest.py", [], harvest_timeout, extra_env=harvest_env)
        if tun_on and not bootstrap:
            # 隧道里做深测等于「节点套节点」：测出来的速度是经过隧道的，不是节点本身，
            # 而且几百颗节点要跑十几分钟。只补充候选，深测留到有直连路径时再做。
            # 2026-12-14：这里原来 `return ()`，于是**用空列表覆盖了候选池文件**
            # （pool-candidate.json 变成 0 条、90 字节），之后每次重建配置都从空池取节点，
            # 深测扫到的 746 KB/s 节点永远进不来 —— 用户看到的就是「扫了还是一样慢」。
            # 隧道里不能做深测，但 node_deep.json 里已有的测量结果照样可用。
            print("  [部分完成] 隧道内不做深测，沿用上一次的测速结果生成出口。", flush=True)
        # deep_test.py 的临时 sing-box 已用 nodes.bypass_route() 绑物理网卡绕开 TUN，
        # 不存在「节点套节点」，因此 TUN 下也必须做深测——否则纯 TUN 用户的候选池
        # 永远只能用陈旧的 node_deep.json，定期抓取等于白抓。
        skip_deep = False
        window_mode = os.environ.get("RESCAN_WINDOW") == "1"
        # 2026-12-13：以前这里不传 --cap，用的是 deep_test 的默认值 9000 —— 看着很多，
        # 但今天 17353 个可达节点里只覆盖前 52%。用户反馈「总是扫不到能用的」，根子在这。
        # 现在改成 --cap 0（不限）+ 时间预算：按 TCP 延迟排序后从最快的开始测，
        # 一直测到预算用完为止，测到多少算多少，不再按节点数砍。
        if not skip_deep:
            self._run_script("deep_test.py",
                         ["--stage", "all", "--cap", "0",
                          "--budget", "900" if window_mode else "600",
                          "--deep-k", "24" if window_mode else "96",
                          "--workers", "4"],
                         # 2026-12-13：父进程的超时必须比 deep_test 自己的预算晚一点。
                         # 之前预算 1200 而父进程 1800 杀，深测当时没截止时间、只在跑完
                         # 后才写盘，于是一次超时把整轮结果全丢了（TimeoutExpired 之后
                         # 池子毫无变化，用户再开还是没网）。现在深测自己到点收尾并落盘，
                         # 父进程留 300 秒余量兜底。
                         (900 if window_mode else 600) + 180)
        try:
            rows = json.loads((self.root / "node_deep.json").read_text(encoding="utf-8"))["rows"]
        except (OSError, ValueError, KeyError, TypeError) as error:
            raise RuntimeError("deep_test output is invalid") from error
        prepared = []
        for index, row in enumerate(rows):
            outbound, _ = nodes.parse_uri(row.get("uri", ""))
            if not outbound:
                continue
            tag = "maint-%06d" % index
            outbound["tag"] = tag
            prepared.append((tag, outbound, row))
        if not prepared:
            return ()
        sing_box = self.root / "bin" / "sing-box.exe"
        timeout = float(self.config.get("limits", {}).get("site_timeout", 8))

        def probe(item):
            tag, outbound, row = item
            results = probe_node(outbound, list(SITE_SPECS), sing_box=sing_box, timeout=timeout)
            verdicts = {}
            for spec, result in zip(SITE_SPECS, results):
                verdicts[spec.key] = classify(spec, result)
            return Candidate(
                node_id=tag, outbound=outbound,
                provider_prefix=_provider_prefix(outbound.get("server")),
                site_verdicts=verdicts,
                download_kbps=float(row.get("dl_kbps", 0) or 0),
                upload_kbps=float(row.get("ul_kbps", 0) or 0),
                measured_at=time.time(),
                latency_ms=(sum(result.latency_ms for result in results) / len(results)
                            if results else 0.0))

        workers = int(self.config.get("limits", {}).get("probe_workers", 4))
        with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, workers)) as pool:
            return tuple(pool.map(probe, prepared))

    def refresh(self, reason):
        started = time.time()
        with self.lock():
            state = self.state()
            state["last_try_at"] = started
            state["last_reason"] = reason
            self._save_state(state)
            try:
                candidates = tuple(self._run_probe_pipeline(reason))
                generation = int(state.get("generation", 0) or 0) + 1
                if not candidates and self.candidate_path.exists():
                    # 2026-12-14：空池覆盖好池是这周最贵的 bug —— 一旦写进 0 条，
                    # 之后每次重建都没有节点可选。宁可保留上一次的结果。
                    print("[maintenance] 本轮没产出候选，保留旧候选池不覆盖", flush=True)
                    return RefreshReport(int(state.get("generation", 0) or 0),
                                         (), reason, started, time.time())
                payload = {"schema": 1, "generation": generation,
                           "created_at": started,
                           "candidates": [asdict(item) for item in candidates]}
                _atomic_json(self.candidate_path, payload)
                finished = time.time()
                per_reason = dict(state.get("last_success_by_reason") or {})
                per_reason["harvest"] = finished
                per_reason["deep_test"] = finished
                state.update(generation=generation, last_success_at=finished,
                             last_success_by_reason=per_reason, backoff_index=0)
                state.pop("last_error", None)
                self._save_state(state)
                return RefreshReport(generation, candidates, reason, started,
                                     time.time())
            except BaseException as error:
                index = int(state.get("backoff_index", 0) or 0) + 1
                state.update(last_error=_safe_error(error), backoff_index=index,
                             last_fail_at=time.time())
                self._save_state(state)
                raise
