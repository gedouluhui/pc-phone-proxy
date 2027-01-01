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
 * <p>一批最多 {@link #BATCH_SIZE} 个候选共用一个临时 {@link CoreController}（无 TUN fd），
 * 每个候选独立一个 127.0.0.1 SOCKS5 入站。App 已被 addDisallowedApplication 排除在 VPN 外，
 * 因此探测流量直连物理网络，绝不触碰主控制器和用户正在用的 selector。
 *
 * <p>v4.2 改进：
 * <ul>
 *   <li>ChatGPT / Claude / Google 三组探测任务并行跑，各自独立超时预算 —— 不再因为
 *       ChatGPT 卡住 20 秒把排在后面的 Gemini 时间挤光而误判失败。</li>
 *   <li>返回三态判据（ok / bad / err）：ok=真页面可用，bad=明确地区拒绝，err=超时/限流/挑战。
 *       err 由上层保证绝不撤销白名单。</li>
 *   <li>支持 onlySite 模式只测指定站（给钉选守护复验当前 pin 用，不白测无关站点）。</li>
 * </ul>
 */
public final class RegionProbeRunner {

    private static final String TAG = "RegionProbe";
    public static final int BATCH_SIZE = 6;

    private RegionProbeRunner() {}

    /** 三态结果：字符串 verdict 为 ok/bad/err，布尔字段保持兼容旧 UI。 */
    public static final class Verdict {
        public final boolean chatgpt;
        public final boolean claude;
        public final boolean google;
        public final String cgVerdict;
        public final String ccVerdict;
        public final String ggVerdict;

        public Verdict(String cgVerdict, String ccVerdict, String ggVerdict) {
            this.cgVerdict = norm(cgVerdict);
            this.ccVerdict = norm(ccVerdict);
            this.ggVerdict = norm(ggVerdict);
            this.chatgpt = "ok".equals(this.cgVerdict);
            this.claude = "ok".equals(this.ccVerdict);
            this.google = "ok".equals(this.ggVerdict);
        }

        public String verdictFor(String site) {
            if ("google".equals(site)) return ggVerdict;
            if ("chatgpt".equals(site)) return cgVerdict;
            if ("claude".equals(site)) return ccVerdict;
            return "err";
        }

        private static String norm(String v) {
            return ("ok".equals(v) || "bad".equals(v)) ? v : "err";
        }

        public static final Verdict NONE = new Verdict("err", "err", "err");
    }

    public static List<Verdict> probeBatch(Context ctx, List<ConfigBuilder.Node> batch,
                                           Cancellation cancel, long budgetMs) {
        return probeBatch(ctx, batch, cancel, budgetMs, null);
    }

    /**
     * @param onlySite null=测全部三站（AI 闸门）；或 google / chatgpt / claude 只测一站（钉选守护）。
     */
    public static List<Verdict> probeBatch(Context ctx, List<ConfigBuilder.Node> batch,
                                           Cancellation cancel, long budgetMs, String onlySite) {
        final List<Verdict> none = new ArrayList<>();
        if (batch != null) for (int i = 0; i < batch.size(); i++) none.add(Verdict.NONE);
        if (ctx == null || batch == null || batch.isEmpty()) return none;

        final int n = Math.min(BATCH_SIZE, batch.size());
        final int[] ports = allocatePorts(n);
        if (ports == null || ports.length < n) return none;
        final List<ConfigBuilder.Node> slice = new ArrayList<>(batch.subList(0, n));
        final String[] cgV = new String[n], ccV = new String[n], ggV = new String[n];
        for (int i = 0; i < n; i++) { cgV[i] = "err"; ccV[i] = "err"; ggV[i] = "err"; }

        CoreController core = null;
        final int threadsPerNode = onlySite == null ? 3 : 1;
        ExecutorService pool = Executors.newFixedThreadPool(Math.max(1, n * threadsPerNode));
        try {
            Libv2ray.initCoreEnv(ctx.getApplicationContext().getFilesDir().getAbsolutePath(), "");
            List<org.json.JSONObject> obs = new ArrayList<>();
            for (int i = 0; i < n; i++) {
                org.json.JSONObject ob = new org.json.JSONObject(slice.get(i).outbound.toString());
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
                return outOf(cgV, ccV, ggV);
            }
            Thread.sleep(350);

            final long deadline = System.currentTimeMillis() + Math.max(30000L, budgetMs);
            final List<Future<String>> cgF = new ArrayList<>();
            final List<Future<String>> ccF = new ArrayList<>();
            final List<Future<String>> ggF = new ArrayList<>();
            for (int i = 0; i < n; i++) cgF.add(null);
            for (int i = 0; i < n; i++) ccF.add(null);
            for (int i = 0; i < n; i++) ggF.add(null);

            for (int i = 0; i < n; i++) {
                final int port = ports[i];
                final int idx = i;
                if (onlySite == null || "chatgpt".equals(onlySite)) {
                    cgF.set(idx, pool.submit(() -> fetchSiteVerdict(port, "chatgpt", cancel)));
                }
                if (onlySite == null || "claude".equals(onlySite)) {
                    ccF.set(idx, pool.submit(() -> fetchSiteVerdict(port, "claude", cancel)));
                }
                if (onlySite == null || "google".equals(onlySite)) {
                    ggF.set(idx, pool.submit(() -> probeGoogle(port, cancel)));
                }
            }

            for (int i = 0; i < n; i++) {
                cgV[i] = await(cgF.get(i), deadline, cancel, cgV[i]);
                ccV[i] = await(ccF.get(i), deadline, cancel, ccV[i]);
                ggV[i] = await(ggF.get(i), deadline, cancel, ggV[i]);
            }
            return outOf(cgV, ccV, ggV);
        } catch (Throwable t) {
            Log.w(TAG, "probeBatch failed: " + t);
            return outOf(cgV, ccV, ggV);
        } finally {
            pool.shutdownNow();
            if (core != null) {
                try { core.stopLoop(); } catch (Throwable ignored) {}
            }
        }
    }

    private static List<Verdict> outOf(String[] cg, String[] cc, String[] gg) {
        List<Verdict> out = new ArrayList<>();
        for (int i = 0; i < cg.length; i++) out.add(new Verdict(cg[i], cc[i], gg[i]));
        return out;
    }

    private static String await(Future<String> f, long deadline, Cancellation cancel, String fallback) {
        if (f == null) return fallback;
        long left = deadline - System.currentTimeMillis();
        if (left <= 0 || (cancel != null && cancel.isCancelled())) {
            f.cancel(true);
            return fallback;
        }
        try {
            String v = f.get(left, TimeUnit.MILLISECONDS);
            return v == null ? fallback : v;
        } catch (Throwable t) {
            f.cancel(true);
            return fallback;
        }
    }

    private static String fetchSiteVerdict(int socksPort, String kind, Cancellation cancel) {
        try {
            if (cancel != null && cancel.isCancelled()) return "err";
            String url = "claude".equals(kind) ? "https://claude.ai/" : "https://chatgpt.com/";
            RegionGate.FetchResult r = RegionGate.fetchViaSocks(socksPort, url, 14000);
            return RegionGate.classify(kind, r.status, r.finalUrl, r.body);
        } catch (Throwable t) {
            return "err";
        }
    }

    /** Google AI 三态：Gemini 真页面 + YouTube GL 国家码 + AI Studio 综合判定。 */
    private static String probeGoogle(int socksPort, Cancellation cancel) {
        try {
            if (cancel != null && cancel.isCancelled()) return "err";
            RegionGate.FetchResult gem = RegionGate.fetchViaSocks(
                    socksPort, "https://gemini.google.com/app", 14000);
            String gemV = RegionGate.classify("gemini", gem.status, gem.finalUrl, gem.body);
            // Gemini 明确地区拒绝：直接判 bad，不再多烧请求
            if ("bad".equals(gemV)) return "bad";

            String gl = "";
            if (cancel == null || !cancel.isCancelled()) {
                RegionGate.FetchResult yt = RegionGate.fetchViaSocks(
                        socksPort, "https://www.youtube.com/?hl=en", 10000);
                gl = RegionGate.extractGl(yt.body);
            }
            Boolean countryOk = RegionGate.countryOk(gl);
            if (countryOk != null && !countryOk) return "bad";
            if ("ok".equals(gemV) && countryOk != null && countryOk) return "ok";

            String aiV = "err";
            if (cancel == null || !cancel.isCancelled()) {
                RegionGate.FetchResult ai = RegionGate.fetchViaSocks(
                        socksPort, "https://aistudio.google.com/welcome", 9000);
                aiV = RegionGate.classify("aistudio", ai.status, ai.finalUrl, ai.body);
            }
            return RegionGate.combineGoogle(gemV, aiV, gl);
        } catch (Throwable t) {
            return "err";
        }
    }

    /** 轻量复验单颗钉选节点在指定站点是否可用：只起 1 个出站、只测该站。 */
    public static String probeSingleSite(Context ctx, ConfigBuilder.Node node, String site,
                                         Cancellation cancel) {
        if (node == null) return "err";
        List<ConfigBuilder.Node> one = new ArrayList<>();
        one.add(node);
        List<Verdict> vs = probeBatch(ctx, one, cancel, 35000L, site);
        return vs.isEmpty() ? "err" : vs.get(0).verdictFor(site);
    }

    static int[] allocatePorts(int n) {
        List<Integer> chosen = new ArrayList<>();
        Set<Integer> used = new HashSet<>();
        List<ServerSocket> held = new ArrayList<>();
        try {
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
