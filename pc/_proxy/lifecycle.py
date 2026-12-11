# -*- coding: utf-8 -*-
"""隧道生命周期的一致性判定。

为什么单独抽一个纯函数模块：2026-12-10~12 之间，同一类问题以四种面孔出现过 ——

  1. 标记在、进程不在   -> 看门狗以为隧道活着，什么都不做（网断了没人管）；
  2. 标记不在、进程还在 -> 看门狗直接 return，从此零监管（12-12 04:10 那次）；
  3. 两个进程都在       -> 新隧道抢不到 19092，重建必然失败并删标记，回到 (2)；
  4. tun.pid 与实际占用端口的进程不是同一个 -> 停止/重启全部认错对象。

四种面孔的共因是：**「隧道是否在跑」被三份各自为政的状态（标记文件 / pid 文件 / 端口）
分别回答**。这里把它们收成一个判定，任何不一致都必须落在一个明确的动作上，
不允许存在「不知道怎么处理就 return」的分支。
"""
from typing import NamedTuple, Optional

# 判定结果 -> 应该做的事
OK = "ok"                    # 标记、pid、端口一致，正常
ADOPT = "adopt"              # 进程还在跑但标记丢了：接管，不重启
REPAIR_PID = "repair_pid"    # 端口被我们自己的进程占着，但 pid 文件不对：纠正 pid
STOP_DUP = "stop_dup"        # 端口被「不是 tun.pid 里那个」的进程占着：先杀它
CLEANUP = "cleanup"          # 标记还在但没有进程：清掉残留标记
START = "start"              # 什么都没在跑，但用户本意是开着：需要重建


class State(NamedTuple):
    action: str
    live_pid: Optional[int]     # 实际占用 19092 的进程（本安装的）
    recorded_pid: Optional[int] # tun.pid 里记的
    reason: str


def classify(marker: bool, port_pid: Optional[int], recorded_pid: Optional[int],
             recorded_alive: bool, ours) -> State:
    """给出唯一正确的动作。

    marker         TUN_ACTIVE 是否存在
    port_pid       正在监听 19092 的进程号（不是本安装的就是 None）
    recorded_pid   tun.pid 里的进程号
    recorded_alive recorded_pid 是否还活着
    ours(pid)      该进程是否属于本安装（可执行文件路径在安装目录内）
    """
    recorded = recorded_pid if recorded_alive else None

    # 端口被我们自己的进程占着：以它为准
    if port_pid and ours(port_pid):
        if recorded == port_pid:
            return State(OK if marker else ADOPT, port_pid, recorded_pid,
                         "标记与进程一致" if marker else "隧道在跑但标记丢失，接管")
        return State(REPAIR_PID, port_pid, recorded_pid,
                     "端口被 pid=%s 占着，tun.pid 写的是 %s" % (port_pid, recorded_pid))

    # 端口没人监听，但 pid 文件里的进程还活着：进程没起来或已半死
    if recorded:
        return State(STOP_DUP, None, recorded_pid,
                     "tun.pid 的进程 %s 还活着但没监听 19092（半死状态）" % recorded)

    # 标记在、进程不在
    if marker:
        return State(CLEANUP, None, recorded_pid, "标记还在，但隧道进程已经不在")

    return State(START, None, recorded_pid, "没有隧道在跑")


def describe(state):
    return "%s（%s）" % (state.action, state.reason)
