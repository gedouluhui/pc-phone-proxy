package com.luhui.phoneproxy;

import android.content.Context;
import android.util.Log;

import java.net.InetAddress;
import java.net.ServerSocket;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/**
 * 用真实 Xray 出站抓 AI 页面正文做地区闸门（Android 运行时桥接层）。
 *
 * <p>做法：一批最多 6 个候选节点共用一个临时 {@link CoreController}，每个候选分到一个
 * 独立的 127.0.0.1 回环 SOCKS 入站（由 {@link RegionGate#buildProbeConfig} 生成一一对应
 * 的路由规则）。然后 6 个线程各自经自己的 SOCKS 端口抓 ChatGPT / Claude / Gemini /
 * AI Studio / YouTube 真页面，检查状态码、跳转 URL、正文封锁文案与 GL 国家码。
 *
 * <p>安全约束：
 * <ul>
 *   <li>绝不触碰 VPN 主控制器 controller，也不传 TUN fd（startLoop(config, 0)）；</li>
 *   <li>App 在 VPN 建立时已被 addDisallowedApplication 排除，本进程出站天然直连物理网络；</li>
 *   <li>用完在 finally 里 stopLoop 并关闭线程池；任何异常都返回全 false，绝不外抛导致崩溃。</li>
 * </ul>
 */
public final class RegionProbeRunner {

    private static final String TAG = "RegionProbe";
    public static final int BATCH_SIZE = 6;
    public static final int DEFAULT_FETCH_TIMEOUT_MS = 11000;

    private RegionProbeRunner() {}

    /** 一个节点的三站闸门结果：[chatgpt, claude, googleAI]。 */
    public static final class Verdict {
        public final boolean chatgpt;
        public final boolean claude;
        public final boolean google;

        public Verdict(boolean chatgpt, boolean claude, boolean google) {
            this.chatgpt = chatgpt;
            this.claude = claude;
            this.google = google;
        }

        public static final Verdict NONE = new Verdict(false, false, false);
    }

    public static List<Verdict> probeBatch(Context ctx, List<ConfigBuilder.Node> batch,
                                           Cancellation cancel, long budgetMs) {
        final List<Verdict> none = new ArrayList<>();
        if (batch != null) for (int i = 0; i < batch.size(); i++) none.add(Verdict.NONE);
        if (ctx == null || batch == null || batch.isEmpty()) return none;

        // 1) 先挑一批互不相同的空闲回环端口
        final int n = Math.min(BATCH_SIZE, batch.size());
        final int[] ports = allocatePorts(n);
        if (ports == null || ports.length < n) return none;
        final List<ConfigBuilder.Node> slice = new ArrayList<>(batch.subList(0, n));
        final List<Verdict> out = new ArrayList<>();
        for (int i = 0; i < slice.size(); i++) out.add(Verdict.NONE);

        CoreController core = null;
        ExecutorService pool = Executors.newFixedThreadPool(n);
        try {
            Libv2ray.initCoreEnv(ctx.getApplicationContext().getFilesDir().getAbsolutePath(), "");
            List<org.json.JSONObject> obs = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                org.json.JSONObject ob = new org.json.JSONObject(
                        slice.get(i).outbound.toString());
                obs.add(ob);
            }
            final String cfgJson = RegionGate.buildProbeConfig(obs, ports);
            core = Libv2ray.newCoreController(new CoreCallbackHandler() {
                @Override public long startup() { return 0; }
                @Override public long shutdown() { return 0; }
                @Override public long onEmitStatus(long code, String msg) {
                    Log.i(TAG, "probe core status " + code + ": " + msg);
                    return 0;
                }
            });
            core.startLoop(cfgJson, 0);
            if (!core.getIsRunning()) {
                Log.w(TAG, "probe core failed to start");
                return out;
            }
            // 给本地 SOCKS 监听 socket 一点就绪时间
            Thread.sleep(350);

            final long deadline = System.currentTimeMillis() + Math.max(30000L, budgetMs);
            final List<Future<Verdict>> futures = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                final int port = ports[i];
                futures.add(pool.submit(() -> {
                    if (cancel != null && cancel.isCancelled()) return Verdict.NONE;
                    return probeOne(port, cancel);
                }));
            }
            for (int i = 0; i < n; i++) {
                long left = deadline - System.currentTimeMillis();
                if (left <= 0 || (cancel != null && cancel.isCancelled())) {
                    futures.get(i).cancel(true);
                    continue;
                }
                try {
                    Verdict v = futures.get(i).get(left, TimeUnit.MILLISECONDS);
                    if (v != null) out.set(i, v);
                } catch (Throwable t) {
                    futures.get(i).cancel(true);
                }
            }
            return out;
        } catch (Throwable t) {
            Log.w(TAG, "probeBatch failed: " + t);
            return out;
        } finally {
            pool.shutdownNow();
            if (core != null) {
                try { core.stopLoop(); } catch (Throwable ignored) {}
            }
        }
    }

    private static Verdict probeOne(int socksPort, Cancellation cancel) {
        // 单候选总预算 40 秒：传输层连续失败立即止损，不在死节点上连等五个超时。
        final long deadline = System.currentTimeMillis() + 40000L;
        try {
            if (cancel != null && cancel.isCancelled()) return Verdict.NONE;
            int b1 = fetchBudget(deadline, 10000);
            RegionGate.FetchResult cg = b1 > 0
                    ? RegionGate.fetchViaSocks(socksPort, "https://chatgpt.com/", b1)
                    : new RegionGate.FetchResult(0, "", "");
            boolean chatgpt = "ok".equals(RegionGate.classify("chatgpt", cg.status, cg.finalUrl, cg.body));
            boolean cgTransportDead = cg.status == 0;

            if (cancel != null && cancel.isCancelled()) return new Verdict(chatgpt, false, false);
            int b2 = fetchBudget(deadline, 10000);
            RegionGate.FetchResult cc = b2 > 0
                    ? RegionGate.fetchViaSocks(socksPort, "https://claude.ai/", b2)
                    : new RegionGate.FetchResult(0, "", "");
            boolean claude = "ok".equals(RegionGate.classify("claude", cc.status, cc.finalUrl, cc.body));

            // 两个站都在 TCP/TLS 传输层没拿到任何 HTTP 响应：节点链路本身不通，直接跳过 Google 抓取。
            if (cgTransportDead && cc.status == 0) {
                return new Verdict(chatgpt, claude, false);
            }

            if (cancel != null && cancel.isCancelled()) return new Verdict(chatgpt, claude, false);
            int b3 = fetchBudget(deadline, 10000);
            RegionGate.FetchResult gem = b3 > 0
                    ? RegionGate.fetchViaSocks(socksPort, "https://gemini.google.com/app", b3)
                    : new RegionGate.FetchResult(0, "", "");
            String gemV = RegionGate.classify("gemini", gem.status, gem.finalUrl, gem.body);
            // Gemini 已明确判地区封锁：不再抓 AI Studio 或 YouTube，立即定 bad。
            if ("bad".equals(gemV)) return new Verdict(chatgpt, claude, false);

            int b4 = fetchBudget(deadline, 8000);
            String gl = "";
            if (b4 > 0) {
                RegionGate.FetchResult yt = RegionGate.fetchViaSocks(
                        socksPort, "https://www.youtube.com/?hl=en", b4);
                gl = RegionGate.extractGl(yt.body);
            }
            Boolean countryOk = RegionGate.countryOk(gl);
            if (countryOk != null && !countryOk) return new Verdict(chatgpt, claude, false);
            // Gemini 真页面 ok + Google 服务端国家码合格：证据已充分，不再多抓一页。
            if ("ok".equals(gemV) && countryOk != null && countryOk) {
                return new Verdict(chatgpt, claude, true);
            }

            String aiV = "err";
            int b5 = fetchBudget(deadline, 9000);
            if (b5 >= 4000) {
                RegionGate.FetchResult ai = RegionGate.fetchViaSocks(
                        socksPort, "https://aistudio.google.com/welcome", b5);
                aiV = RegionGate.classify("aistudio", ai.status, ai.finalUrl, ai.body);
            }
            boolean google = "ok".equals(RegionGate.combineGoogle(gemV, aiV, gl));
            return new Verdict(chatgpt, claude, google);
        } catch (Throwable t) {
            return Verdict.NONE;
        }
    }

    private static int fetchBudget(long deadline, int cap) {
        long left = deadline - System.currentTimeMillis();
        if (left < 2500) return 0;
        return (int) Math.min((long) cap, left);
    }

    static int[] allocatePorts(int n) {
        List<Integer> chosen = new ArrayList<>();
        Set<Integer> used = new HashSet<>();
        List<ServerSocket> held = new ArrayList<>();
        try {
            // 同时持有直到全部挑完，避免两个端口在分配间隙被别人抢走
            while (chosen.size() < n) {
                ServerSocket ss = new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
                int p = ss.getLocalPort();
                if (used.add(p)) {
                    chosen.add(p);
                    held.add(ss);
                } else {
                    ss.close();
                }
            }
            for (ServerSocket ss : held) {
                try { ss.close(); } catch (Exception ignored) {}
            }
            int[] out = new int[chosen.size()];
            for (int i = 0; i < out.length; i++) out[i] = chosen.get(i);
            return out;
        } catch (Throwable t) {
            for (ServerSocket ss : held) {
                try { ss.close(); } catch (Exception ignored) {}
            }
            return null;
        }
    }
}
