package com.luhui.phoneproxy;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.os.ParcelFileDescriptor;
import android.util.Log;

import org.json.JSONArray;

import java.io.File;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import libv2ray.CoreCallbackHandler;
import libv2ray.CoreController;
import libv2ray.Libv2ray;

/**
 * 一键 VPN（v3.0）。
 *
 * <p>v3.0 的核心变化：**只把本机实测能连上的节点放进内核**。
 * <ol>
 *   <li>启动：30 分钟内实测可用的不足 6 个 → 先在本机网络实测整池（够 6 个就先连上）；</li>
 *   <li>一个都不可用 → 自动去公开源抓候选、实测、入池，再连；还是没有就明确报错、不建 VPN
 *       （以前会「已连接」但所有网页都打不开）；</li>
 *   <li>运行中：每 20 分钟后台复测，连续失败 3 次的导入节点删掉，可用不足 5 个自动补充，
 *       当前出口过半失效时自动重建内核。</li>
 * </ol>
 * 测速流量不走 VPN（App 自身 addDisallowedApplication），测的就是手机直连节点的真实情况。
 */
public class ProxyVpnService extends VpnService {

    public static final String ACTION_START = "com.luhui.phoneproxy.START";
    public static final String ACTION_STOP = "com.luhui.phoneproxy.STOP";
    public static final String ACTION_MEASURE = "com.luhui.phoneproxy.MEASURE";
    public static final String ACTION_GATE = "com.luhui.phoneproxy.GATE";
    public static final String EXTRA_NODE = "node"; // "auto" 或节点 tag
    public static final String EXTRA_FORCE = "force"; // true=即使选择未变也重启（导入新节点后生效）

    public static final int STATE_IDLE = 0;
    public static final int STATE_CONNECTING = 1;
    public static final int STATE_RUNNING = 2;

    /** UI 回调（单进程，静态引用即可）。 */
    public interface Listener {
        void onStateChanged(int state, String detail);
        void onLog(String line);
        void onTraffic(long upBps, long downBps, String activeTag);
        void onMeasure(String tag, long ms); // ms < 0 表示不可用
        void onNodesChanged();
        /** AI 闸门进度：done/total，ok 表示该节点通过了 ChatGPT+Claude 两个探针。 */
        void onGate(String tag, boolean ok, int done, int total);
    }

    public static volatile Listener listener;
    public static volatile int state = STATE_IDLE;
    public static volatile String runningNode = "";
    public static volatile String currentSelection = "auto";

    private static final String TAG = "PhoneProxy";
    private static final String CHANNEL = "vpn";
    /** 前台通知 ID（原来直接写死的 1）。 */
    private static final int FG_NOTIFICATION_ID = 1;

    /** 启动时至少要有这么多新鲜可用节点才跳过实测；实测时找到这么多就先连上。 */
    private static final int START_ENOUGH = 6;
    /** 上次成功连接用的节点 key，断开再启动时先直接探它。 */
    private static final String KEY_LAST_GOOD = "last_good_node";
    private static final long START_TEST_BUDGET_MS = 45000L;
    private static final long START_REFRESH_BUDGET_MS = 120000L;
    private static final long MEASURE_BUDGET_MS = 240000L;
    private static final long MAINT_FIRST_DELAY_MS = 3L * 60 * 1000;
    private static final long MAINT_INTERVAL_MS = 20L * 60 * 1000;
    private static final long MAINT_TEST_BUDGET_MS = 6L * 60 * 1000;
    private static final long MAINT_REFRESH_BUDGET_MS = 4L * 60 * 1000;
    private static final long RELOAD_MIN_GAP_MS = 8L * 60 * 1000;

    private final ExecutorService worker = Executors.newSingleThreadExecutor();
    /** STOP uses an independent channel so it never queues behind a blocking start. */
    private final ExecutorService stopper = Executors.newSingleThreadExecutor();
    private final Object coreLock = new Object();
    private final LifecycleState lifecycle = new LifecycleState();
    private final Set<TaskControl> tasks = Collections.synchronizedSet(new HashSet<TaskControl>());
    private final NetworkDebouncer networkDebouncer = new NetworkDebouncer();
    private final CoreRecoveryPolicy coreRecovery = new CoreRecoveryPolicy();
    private volatile TaskControl maintenanceControl;
    private volatile Network underlyingNetwork;
    private volatile Network fingerprintedNetwork;
    private volatile String networkFingerprint;
    private volatile boolean underlyingDown;
    /** 一次闸门最多验证多少个节点。 */
    private static final int GATE_MAX = 24;
    private volatile boolean gating = false;
    private CoreController controller;
    private ParcelFileDescriptor tunFd;
    private volatile boolean starting = false;
    private ConnectivityManager.NetworkCallback netCallback;
    private volatile boolean trafficPolling = false;
    private Thread trafficThread;

    /** 每次 startMaintenance 自增；旧维护线程看到代号变化就退出。 */
    private final AtomicInteger maintGen = new AtomicInteger();
    private volatile long lastReloadAt = 0;
    /** 隧道刚连通的时间点：之后 NETWORK_SETTLE_MS 内忽略网络变化重建。 */
    private volatile long vpnUpAt = 0;
    private static final long NETWORK_SETTLE_MS = 12000L;
    /** 本进程是否已经为「AI 出口已验证」强制重建过（只允许一次，防止闸门循环）。 */
    private volatile boolean aiReloadDone = false;
    /** 最近几次自动重建的时间戳。用来识别「重建 → 网络变化 → 再重建」的死循环。 */
    private final java.util.ArrayDeque<Long> reloadTimes = new java.util.ArrayDeque<>();
    private static final long LOOP_WINDOW_MS = 90L * 1000;
    private static final int LOOP_MAX_RELOADS = 3;
    /** 当前内核里的出口（Node.key），维护线程据此判断要不要重建。 */
    private final Set<String> memberKeys = Collections.synchronizedSet(new HashSet<String>());
    /** 当前配置的兜底出口（Node.key）与它当时的评分，测速后据此判断要不要换。 */
    private volatile String fallbackKey = "";
    private volatile long fallbackScore = Long.MAX_VALUE / 4;
    /** 当前配置里是否有 AI 合格出口（cg-balancer）。 */
    private volatile boolean configHasCg = false;
    /** 当前配置里各 AI 站各自的合格池是否存在（不再用「任一池有」代表全部）。 */
    private volatile boolean configHasChatgpt = false;
    private volatile boolean configHasClaude = false;
    private volatile boolean configHasGoogle = false;
    /** 定期全量抓取公开源的间隔（与 NodePool.REFRESH_MIN_GAP_MS 配合）。 */
    private static final long HARVEST_INTERVAL_MS = 90L * 60 * 1000;
    private static final String KEY_LAST_PUBLIC_HARVEST = "last_public_harvest_at";
    /** 单批（最多 6 个候选并发）真页面探测的时间预算。 */
    private static final long GATE_BATCH_BUDGET_MS = 75000L;
    /** 每轮测速最多测几个节点（Wi-Fi / 计费网络）。 */
    private static final int SPEED_TOP_WIFI = 10;
    private static final int SPEED_TOP_METERED = 4;
    /** 自动 AI 闸门验证的节点数（手动按钮仍是 24）。 */
    private static final int AUTO_GATE_MAX = 12;

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;
        // 用户主动启动 = 重置熔断计数：上一轮可能是「循环被暂停」的状态，
        // 不清掉的话用户再点启动也重建不了。
        if (ACTION_START.equals(action)) {
            reloadTimes.clear();
            aiReloadDone = false;
        }

        if (ACTION_STOP.equals(action)) {
            int session = lifecycle.stop();
            cancelAllTasks();
            stopMaintenance();
            stopper.submit(() -> stopVpn(session));
            return START_NOT_STICKY;
        }
        if (ACTION_MEASURE.equals(action)) {
            if (state != STATE_RUNNING && !startForegroundCompat()) {
                // 界面是用 startForegroundService() 拉起本服务的：系统要求 5~10 秒内必须进前台，
                // 否则判为「未调用 startForeground」并杀掉进程。这里既然进不去前台，
                // 就主动收摊并把原因写清楚，绝不留下会让系统杀进程的窗口。
                setState(STATE_IDLE, "系统拒绝了前台服务权限，请检查应用的通知/后台运行权限");
                stopSelf();
                return START_NOT_STICKY;
            }
            kickMeasureAll(state != STATE_RUNNING);
            return START_NOT_STICKY;
        }
        if (ACTION_GATE.equals(action)) {
            // 测节点不需要 VPN 在跑：measureOutboundDelay 自己起临时实例。
            if (state != STATE_RUNNING && !startForegroundCompat()) {
                setState(STATE_IDLE, "系统拒绝了前台服务权限，请检查应用的通知/后台运行权限");
                stopSelf();
                return START_NOT_STICKY;
            }
            // reloadOnSuccess=true：闸门验出合格出口后自动重建配置。
            // 以前是 false，用户必须自己断开再连一次，ChatGPT 才会生效。
            kickGate(state != STATE_RUNNING, true, GATE_MAX);
            return START_NOT_STICKY;
        }

        // 真正建 VPN 必须能常驻前台：进不去就直接报错退出，不要在半配置状态里继续。
        if (!startForegroundCompat()) {
            setState(STATE_IDLE, "无法启动前台服务：系统拒绝了权限，请检查应用的通知/后台运行权限");
            stopSelf();
            return START_NOT_STICKY;
        }
        String node = intent != null ? intent.getStringExtra(EXTRA_NODE) : "auto";
        final String sel = node == null || node.isEmpty() ? "auto" : node;
        final boolean force = intent != null && intent.getBooleanExtra(EXTRA_FORCE, false);

        synchronized (coreLock) {
            if (state == STATE_RUNNING && sel.equals(currentSelection) && !force) {
                log("已在运行中");
                return START_STICKY;
            }
            if (starting) {
                lifecycle.stop();
                cancelAllTasks();
            }
            final boolean switching = state == STATE_RUNNING;
            if (switching) stopMaintenance();
            final LifecycleState.Session session = lifecycle.begin();
            registerTask(session.control);
            starting = true;
            setState(STATE_CONNECTING, switching ? "正在切换节点…" : "正在连接…");
            worker.submit(() -> {
                if (switching) {
                    synchronized (coreLock) {
                        if (lifecycle.isCurrent(session)) teardownCore(false);
                    }
                }
                if (lifecycle.isCurrent(session)) startVpn(sel, session);
            });
        }
        return START_STICKY;
    }

    private static final class Cancelled extends Exception {
    }

    private void ensureCurrent(LifecycleState.Session session) throws Cancelled {
        if (!lifecycle.isCurrent(session)) throw new Cancelled();
    }

    private TaskControl registerTask(TaskControl control) {
        tasks.add(control);
        return control;
    }

    private void unregisterTask(TaskControl control) {
        tasks.remove(control);
    }

    private void cancelAllTasks() {
        synchronized (tasks) {
            for (TaskControl control : tasks) control.cancel();
        }
    }

    private void startVpn(String selection, LifecycleState.Session session) {
        try {
            ensureCurrent(session);
            log("初始化内核 " + Libv2ray.checkVersionX());
            copyGeoAssets();
            Libv2ray.initCoreEnv(getFilesDir().getAbsolutePath(), "");

            List<ConfigBuilder.Node> nodes = ConfigBuilder.loadNodes(this);
            logPool(nodes);

            // 1) 只信本机实测。**只要有一颗新鲜可用就先连上**，不再要求凑够 START_ENOUGH。
            //    2026-12-08 实测：断开再启动时这里要求 6 颗，凑不够就阻塞测 45 秒，
            //    测完还是 0 颗（网络刚切换时的抖动把整池判死）→ 又去公开源抓 1~3 分钟。
            //    用户看到的就是「重启要等两分钟」。先连上再后台补，才是对的顺序。
            List<ConfigBuilder.Node> alive = NodePool.aliveFresh(this, nodes);

            // 0) 一颗都不剩：先沿用上次连成功的那颗直接探一次（一次探测，几百毫秒），
            //    通了就不必重测整池、更不必重抓。断开再启动命中的就是这个分支。
            if (alive.isEmpty() && !nodes.isEmpty()) {
                String lastKey = getSharedPreferences(ConfigBuilder.PREFS, MODE_PRIVATE)
                        .getString(KEY_LAST_GOOD, "");
                if (!lastKey.isEmpty()) {
                    for (ConfigBuilder.Node n : nodes) {
                        if (!n.key.equals(lastKey)) continue;
                        long ms = NodeTester.coreProbe(n.outbound, session.control);
                        ensureCurrent(session);
                        if (ms > 0) {
                            NodeHealth.record(this, n.key, ms);
                            alive = NodePool.aliveFresh(this, nodes);
                            log("沿用上次连接的节点 " + n.name + "（" + ms + "ms）");
                        }
                        break;
                    }
                }
            }

            if (alive.isEmpty() && !nodes.isEmpty()) {
                setState(STATE_CONNECTING, "正在本机实测 " + nodes.size() + " 个节点…");
                log("在当前网络下实测节点（直连测，不经过代理）；找到 " + START_ENOUGH
                        + " 个可用就先连上，其余后台继续测…");
                NodeTester.run(this, nodes, START_TEST_BUDGET_MS, START_ENOUGH,
                        progress("实测"), this::notifyNodesChanged, session.control);
                ensureCurrent(session);
                alive = NodePool.aliveFresh(this, nodes);
                log("当前可用 " + alive.size() + " 个");
            }

            // 2) 一个都没有：自动去公开源补充
            if (alive.isEmpty()) {
                setState(STATE_CONNECTING, "现有节点都连不上，正在找新节点（1~3 分钟）…");
                log(nodes.isEmpty()
                        ? "节点池为空，自动从公开源抓取并实测…"
                        : "现有 " + nodes.size() + " 个节点在当前网络下都连不上，自动从公开源找新节点…");
                List<String> logs = new ArrayList<>();
                NodePool.refreshFromPublic(this, logs, START_REFRESH_BUDGET_MS, START_ENOUGH,
                        progress("新节点实测"), this::notifyNodesChanged, session.control);
                ensureCurrent(session);
                for (String l : logs) log("  · " + l);
                nodes = ConfigBuilder.loadNodes(this);
                alive = NodePool.aliveFresh(this, nodes);
                notifyNodesChanged();
            }

            // 3) 还是没有：不建 VPN。建了也只会「已连接但什么都打不开」，还断了用户的直连网络
            if (alive.isEmpty()) {
                throw new IllegalStateException("当前网络下没有找到能连上的节点。"
                        + "可以稍后重试、切换 Wi-Fi/流量，或导入自己的订阅");
            }

            List<ConfigBuilder.Node> members = NodePool.runtimeMembers(alive, nodes, selection);
            ConfigBuilder.Node best = alive.get(0);
            getSharedPreferences(ConfigBuilder.PREFS, MODE_PRIVATE).edit()
                    .putString(KEY_LAST_GOOD, best.key).apply();
            String fallback = "proxy-" + best.tag;

            int gated = 0, chatgptN = 0, claudeN = 0, grokN = 0, googleN = 0;
            for (ConfigBuilder.Node n : members) {
                if (n.cg) { gated++; chatgptN++; }
                if (n.cc) { gated++; claudeN++; }
                if (n.cr) { gated++; grokN++; }
                if (n.gg) googleN++;
            }
            if (gated == 0) {
                log("AI 出口还没验证：ChatGPT/Claude 先走通用出口，后台验证完成后自动切换。");
            } else {
                log("AI 出口：" + chatgptN + " 个 ChatGPT / " + claudeN + " 个 Claude / "
                        + googleN + " 个 Gemini / " + grokN + " 个 Grok+X 已验证节点，各站只走自己的池");
            }

            String config = ConfigBuilder.fullConfig(members, selection, fallback,
                    NodePool.costsFor(this, members));
            synchronized (coreLock) {
                ensureCurrent(session);
            tunFd = buildTun();
            if (tunFd == null) throw new IllegalStateException("VPN 建立失败（未授权？）");

            controller = newController();
            try {
                ensureCurrent(session);
                controller.startLoop(config, tunFd.getFd());
            } catch (Throwable startError) {
                ensureCurrent(session);
                // 内核是「整份配置要么全用、要么全不用」。错误原文必须先落地，不能吞掉。
                Log.e(TAG, "core rejected config", startError);
                log("内核拒绝了当前配置：" + startError.getMessage());
                new Thread(() -> {
                    int bad = ConfigBuilder.quarantineInvalidImports(getApplicationContext());
                    if (bad > 0) {
                        log("已标记 " + bad + " 个内核不兼容的导入节点，下次启动不再加载");
                    }
                }, "node-quarantine").start();

                // 不能拿同一个 tunFd 重试：libv2ray 失败清理时可能已经 close 过这个 fd。
                try { controller.stopLoop(); } catch (Throwable ignored) {}
                controller = null;
                closeTun();

                List<ConfigBuilder.Node> builtin = new ArrayList<>();
                for (ConfigBuilder.Node n : members) if (!n.imported) builtin.add(n);
                if (builtin.isEmpty() || builtin.size() == members.size()) throw startError;

                log("剔除 " + (members.size() - builtin.size()) + " 个导入节点，只用内置节点重试…");
                members = builtin;
                if (ConfigBuilder.find(members, selection) == null) selection = "auto";
                best = members.get(0);
                config = ConfigBuilder.fullConfig(members, selection, "proxy-" + best.tag,
                        NodePool.costsFor(this, members));

                tunFd = buildTun();
                if (tunFd == null) throw new IllegalStateException("VPN 重建失败");
                controller = newController();
                ensureCurrent(session);
                controller.startLoop(config, tunFd.getFd());
            }
            if (!controller.getIsRunning()) throw new IllegalStateException("内核启动失败");
            ensureCurrent(session);

            currentSelection = selection;
            synchronized (memberKeys) {
                memberKeys.clear();
                for (ConfigBuilder.Node n : members) memberKeys.add(n.key);
            }
            boolean anyCg = false, anyChatgpt = false, anyClaude = false, anyGoogle = false;
            for (ConfigBuilder.Node n : members) {
                if (n.cg) { anyCg = true; anyChatgpt = true; }
                if (n.cc) { anyCg = true; anyClaude = true; }
                if (n.cr) anyCg = true;
                if (n.gg) anyGoogle = true;
            }
            configHasCg = anyCg;
            configHasChatgpt = anyChatgpt;
            configHasClaude = anyClaude;
            configHasGoogle = anyGoogle;
            fallbackKey = best.key;
            fallbackScore = NodePool.score(NodeHealth.get(this, best.key), System.currentTimeMillis());
            ConfigBuilder.Node sel = ConfigBuilder.find(members, selection);
            if (sel != null && !sel.cg) {
                log("注意：固定节点 " + sel.name + " 没通过 AI 闸门，ChatGPT/Claude 可能 403");
            }
            if (sel != null && NodePool.msOf(this, sel) <= 0) {
                log("注意：固定节点 " + sel.name + " 最近实测不可用，打不开网页就切回「自动」");
            }
            runningNode = sel != null ? sel.name
                    : ("自动选线（" + members.size() + " 个可用节点）");
            setState(STATE_RUNNING, "已连接 · " + runningNode);
            vpnUpAt = System.currentTimeMillis();
            registerUnderlyingNetwork();
            log("VPN 已启动，国内外自动分流"
                    + ("auto".equals(selection)
                    ? "；首选 " + best.name + " " + NodePool.msOf(this, best) + "ms" + speedText(best)
                    : "，固定节点 " + runningNode));
            startTrafficPoll();
            startMaintenance();
            kickPostStart();
            }
        } catch (Cancelled cancelled) {
            // STOP or a newer session invalidated this start; never build state.
        } catch (Throwable e) {
            if (!lifecycle.isCurrent(session)) return;
            Log.e(TAG, "start failed", e);
            log("启动失败：" + e.getMessage());
            failStop(session);
        } finally {
            if (lifecycle.active() == session.control) starting = false;
            unregisterTask(session.control);
        }
    }

    private void logPool(List<ConfigBuilder.Node> nodes) {
        int imported = 0;
        for (ConfigBuilder.Node n : nodes) if (n.imported) imported++;
        log("节点池：" + nodes.size() + " 个"
                + (imported > 0 ? "（内置 " + (nodes.size() - imported) + " + 导入 " + imported + "）" : ""));
        try {
            List<String> skips = new ArrayList<>(ConfigBuilder.lastSkips);
            if (!skips.isEmpty()) {
                StringBuilder sb = new StringBuilder("跳过 ").append(skips.size()).append(" 个：");
                int shown = 0;
                for (String s : skips) {
                    if (shown++ >= 4) {
                        sb.append(" …");
                        break;
                    }
                    sb.append(s).append("；");
                }
                log(sb.toString());
            }
        } catch (Throwable ignored) {
            // lastSkips 可能正被另一个线程的 loadNodes 改写，诊断日志丢一次无所谓
        }
    }

    private NodeTester.Callback progress(final String label) {
        return (n, ms, done, total) -> {
            Listener l = listener;
            if (l != null) l.onMeasure(n.tag, ms);
            if (done == total || done % 25 == 0) log(label + " " + done + "/" + total);
        };
    }

    private void notifyNodesChanged() {
        Listener l = listener;
        if (l != null) l.onNodesChanged();
    }

    private String speedText(ConfigBuilder.Node n) {
        NodeHealth.Entry e = NodeHealth.get(this, n.key);
        if (e == null || e.kbps <= 0) return "";
        return e.kbps >= 1024 ? String.format(java.util.Locale.US, " · %.1f MB/s", e.kbps / 1024.0)
                : " · " + e.kbps + " KB/s";
    }

    private boolean metered() {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            return cm == null || cm.isActiveNetworkMetered();
        } catch (Throwable t) {
            return true;
        }
    }

    /**
     * v3.1：连上之后在后台做两件事，都不阻塞连接——
     * ① 对最快的几个节点测下行带宽（2 小时内测过的跳过），换算成 leastLoad 代价系数；
     *    测完发现明显更好的节点（评分好 1.8 倍以上）就重建一次出口；
     * ② 当前出口里一个 AI 合格节点都没有、且今天还没自动验证过，就自动跑一次 AI 闸门，
     *    验出合格节点后重建出口，ChatGPT/Claude 不用用户手动点就能走合格出口。
     */
    private void kickPostStart() {
        final int gen = maintGen.get();
        final TaskControl control = registerTask(new TaskControl());
        Thread t = new Thread(() -> {
            try {
                Thread.sleep(8000);
                if (control.isCancelled() || gen != maintGen.get() || state != STATE_RUNNING) return;
                speedAndMaybeReload(gen, "连接后测速", control);
                if (control.isCancelled() || gen != maintGen.get() || state != STATE_RUNNING) return;
                if ((!configHasChatgpt || !configHasGoogle || NodePool.autoGateDue(this))
                        && !gating && !control.isCancelled()) {
                    NodePool.markAutoGate(this);
                    log("自动验证 AI 地区闸门（抓真页面正文 + Google 国家码）…");
                    kickGate(false, true, AUTO_GATE_MAX, control);
                }
            } catch (Throwable e) {
                Log.w(TAG, "post-start", e);
            } finally {
                unregisterTask(control);
            }
        }, "post-start");
        t.setDaemon(true);
        t.start();
    }

    /** 测带宽；若发现评分明显更好的兜底节点就重建出口。返回是否已请求重建。 */
    private boolean speedAndMaybeReload(int gen, String label, Cancellation cancellation) {
        final Cancellation cancel = cancellation == null ? () -> false : cancellation;
        if (cancel.isCancelled() || !"auto".equals(currentSelection)) return false;
        List<ConfigBuilder.Node> nodes = ConfigBuilder.loadNodes(this);
        List<ConfigBuilder.Node> alive = NodePool.aliveFresh(this, nodes);
        boolean m = metered();
        List<ConfigBuilder.Node> todo = NodePool.speedCandidates(this, alive,
                m ? SPEED_TOP_METERED : SPEED_TOP_WIFI);
        if (todo.isEmpty()) return false;
        log(label + "：测 " + todo.size() + " 个节点的下行带宽（" + (m ? "移动数据，每个 128 KB" : "Wi-Fi，每个 256 KB") + "）…");
        int ok = NodeTester.speedTest(this, todo, m, cancel);
        if (cancel.isCancelled() || gen != maintGen.get() || state != STATE_RUNNING) return false;
        alive = NodePool.aliveFresh(this, nodes);
        notifyNodesChanged();
        if (alive.isEmpty()) return false;
        ConfigBuilder.Node top = alive.get(0);
        long topScore = NodePool.score(NodeHealth.get(this, top.key), System.currentTimeMillis());
        log("测速完成：" + ok + "/" + todo.size() + " 个下载成功；当前最优 " + top.name + speedText(top));
        if (!top.key.equals(fallbackKey) && (double) topScore * 1.8 < (double) fallbackScore) {
            requestReload("测速后找到明显更快的节点");
            return true;
        }
        // 评分变化不大：不打断连接，下次重建时新系数自然生效
        return false;
    }

    // ------------------------------------------------------------ 后台维护

    private void startMaintenance() {
        final int gen = maintGen.incrementAndGet();
        final TaskControl control = registerTask(new TaskControl());
        maintenanceControl = control;
        Thread t = new Thread(() -> {
            long next = System.currentTimeMillis() + MAINT_FIRST_DELAY_MS;
            while (gen == maintGen.get() && !control.isCancelled()) {
                if (System.currentTimeMillis() < next) {
                    try {
                        Thread.sleep(2000);
                    } catch (InterruptedException e) {
                        return;
                    }
                    continue;
                }
                try {
                    maintainOnce(gen, control);
                } catch (Throwable e) {
                    Log.w(TAG, "maintenance", e);
                }
                next = System.currentTimeMillis() + MAINT_INTERVAL_MS;
            }
        }, "pool-maint");
        t.setDaemon(true);
        t.start();
    }

    private void stopMaintenance() {
        maintGen.incrementAndGet();
        TaskControl control = maintenanceControl;
        maintenanceControl = null;
        if (control != null) {
            control.cancel();
            unregisterTask(control);
        }
    }

    private void maintainOnce(int gen, Cancellation cancellation) {
        final Cancellation cancel = cancellation == null ? () -> false : cancellation;
        if (cancel.isCancelled() || state != STATE_RUNNING || NodeTester.busy()) return;
        List<ConfigBuilder.Node> nodes = ConfigBuilder.loadNodes(this);
        NodeTester.run(this, nodes, MAINT_TEST_BUDGET_MS, 0, null, null, cancel);
        if (cancel.isCancelled() || gen != maintGen.get()) return;

        int pruned = NodePool.pruneDeadImports(this, NodeHealth.PRUNE_FAILS);
        if (pruned > 0) log("后台维护：清理 " + pruned + " 个连续失败的导入节点");
        NodePool.resort(this);
        nodes = ConfigBuilder.loadNodes(this);
        List<ConfigBuilder.Node> alive = NodePool.aliveFresh(this, nodes);

        boolean lowPool = alive.size() < NodePool.MIN_ALIVE_AUTOREFRESH;
        long sinceHarvest = System.currentTimeMillis() - getSharedPreferences(
                ConfigBuilder.PREFS, MODE_PRIVATE).getLong(KEY_LAST_PUBLIC_HARVEST, 0L);
        boolean scheduledHarvest = sinceHarvest >= HARVEST_INTERVAL_MS;
        if ((lowPool || scheduledHarvest) && NodePool.refreshAllowed(this)) {
            getSharedPreferences(ConfigBuilder.PREFS, MODE_PRIVATE).edit()
                    .putLong(KEY_LAST_PUBLIC_HARVEST, System.currentTimeMillis()).apply();
            log(lowPool ? ("后台维护：可用节点只剩 " + alive.size() + " 个，从公开源补充…")
                    : "后台维护：定期从公开源重扫全网新节点…");
            List<String> logs = new ArrayList<>();
            NodePool.refreshFromPublic(this, logs, MAINT_REFRESH_BUDGET_MS, 0, null,
                    this::notifyNodesChanged, cancel);
            if (cancel.isCancelled() || gen != maintGen.get()) return;
            for (String l : logs) log("  · " + l);
            nodes = ConfigBuilder.loadNodes(this);
            alive = NodePool.aliveFresh(this, nodes);
        }
        notifyNodesChanged();
        if (gen != maintGen.get() || state != STATE_RUNNING) return;

        Set<String> aliveKeys = new HashSet<>();
        for (ConfigBuilder.Node n : alive) aliveKeys.add(n.key);
        int live = 0;
        int dead = 0;
        synchronized (memberKeys) {
            for (String k : memberKeys) {
                if (aliveKeys.contains(k)) live++;
                else dead++;
            }
        }
        String why = null;
        if (live == 0 && !alive.isEmpty()) why = "当前出口全部失效";
        else if (dead > live && alive.size() > live) why = "过半出口失效";
        else if (live < 3 && alive.size() >= 3) why = "可用出口太少";
        if (why == null && !configHasCg) {
            for (ConfigBuilder.Node n : alive) {
                if (n.cg) {
                    why = "AI 出口已验证，接入 ChatGPT/Claude 专用出口";
                    break;
                }
            }
        }
        log("后台维护：可用 " + alive.size() + " 个，当前出口 " + live + "/" + (live + dead) + " 可用");
        if (why != null && "auto".equals(currentSelection)) {
            requestReload(why);
            return;
        }
        // 定期重验 AI 地区合格池（免费节点几小时就可能被改判地区，不能验一次管一天）
        if (gen == maintGen.get() && state == STATE_RUNNING && !gating
                && alive.size() >= 3 && NodePool.autoGateDue(this) && !cancel.isCancelled()) {
            NodePool.markAutoGate(this);
            log("后台维护：定期重验 AI 地区合格池（真页面正文 + 国家码）…");
            int[] gateRes = runGateInline(alive, AUTO_GATE_MAX, cancel);
            if (!cancel.isCancelled() && gen == maintGen.get() && state == STATE_RUNNING) {
                NodePool.markAutoGateResult(this, Math.max(gateRes[0], Math.max(gateRes[1], gateRes[2])));
                boolean gained = (!configHasChatgpt && gateRes[0] > 0)
                        || (!configHasClaude && gateRes[1] > 0)
                        || (!configHasGoogle && gateRes[2] > 0);
                if (gained && "auto".equals(currentSelection)) {
                    requestReload("AI 地区闸门找到新合格出口", false);
                    return;
                }
            }
        }
        // 出口都还健康：顺带补测过期的带宽（2 小时一次），有明显更优的才重建
        if (gen == maintGen.get() && state == STATE_RUNNING) speedAndMaybeReload(gen, "后台维护", cancel);
    }

    /** 用最新实测结果重建内核（短暂断流 1~2 秒）。只在维护线程判定需要时调用。 */
    private void requestReload(String why) {
        requestReload(why, false);
    }

    private void requestReload(String why, boolean force) {
        synchronized (coreLock) {
            if (starting || state != STATE_RUNNING) return;
            long now = System.currentTimeMillis();
            if (!force && now - lastReloadAt < RELOAD_MIN_GAP_MS) return;
            // 熔断：force 会绕过上面的最小间隔，而「自己的 VPN 网卡被当成底层网络变化」
            // 会让 startVpn -> onChange -> force reload -> startVpn 变成无限循环
            // （2026-12-08 用户手机就是一直「已连接 → 重建出口」）。
            // 90 秒内已经重建 3 次就不再自动重建，宁可停在当前出口也不要转圈。
            while (!reloadTimes.isEmpty() && now - reloadTimes.peekFirst() > LOOP_WINDOW_MS) {
                reloadTimes.pollFirst();
            }
            if (reloadTimes.size() >= LOOP_MAX_RELOADS) {
                log("检测到重建循环（90 秒内已重建 " + reloadTimes.size()
                        + " 次），暂停自动重建，保持当前出口");
                return;
            }
            reloadTimes.addLast(now);
            int expected = lifecycle.currentId();
            final LifecycleState.Session session = lifecycle.begin(expected);
            if (session == null) return; // STOP or a newer session won the race
            lastReloadAt = now;
            stopMaintenance();
            registerTask(session.control);
            starting = true;
            log("节点池有变化（" + why + "），重建出口…");
            setState(STATE_CONNECTING, "正在更新节点…");
            final String sel = currentSelection;
            worker.submit(() -> {
                synchronized (coreLock) {
                    if (lifecycle.isCurrent(session)) teardownCore(false);
                }
                if (lifecycle.isCurrent(session)) startVpn(sel, session);
            });
        }
    }

    // ------------------------------------------------------------ 测速 / 闸门

    /** 整池实测（独立线程，结果通过 Listener.onMeasure 回传，写入 NodeHealth）。 */
    private void kickMeasureAll(final boolean stopWhenIdle) {
        final TaskControl control = registerTask(new TaskControl());
        new Thread(() -> {
            try {
                if (control.isCancelled()) return;
                List<ConfigBuilder.Node> nodes = ConfigBuilder.loadNodes(this);
                if (nodes.isEmpty()) {
                    log("节点池为空：点「启动代理」会自动从公开源找节点，或先导入订阅");
                    if (stopWhenIdle && state != STATE_RUNNING) stopIdleMeasure();
                    return;
                }
                log("开始实测（" + nodes.size() + " 个节点，手机直连测，不经过代理）…");
                Map<String, Long> res = NodeTester.run(this, nodes, MEASURE_BUDGET_MS, 0,
                        progress("实测"), null, control);
                if (control.isCancelled()) return;
                int ok = 0;
                for (Long v : res.values()) if (v != null && v > 0) ok++;
                log("实测完成：可用 " + ok + "/" + nodes.size()
                        + (ok == 0 ? "。都连不上：点「导入节点 / 订阅 → 从公开源导入」找新节点" : ""));
                NodePool.resort(this);
                notifyNodesChanged();
                if (stopWhenIdle && state != STATE_RUNNING) stopIdleMeasure();
            } catch (Throwable e) {
                // 2026-12-10：这里原来只有 finally。后台维护抛异常时只会进 logcat，
                // 界面上什么都不显示 —— 用户看到的是「自动维护好像不存在」。
                // 电脑端同一天就是被一个未捕获的 curl 超时整轮打死、且无人知晓。
                log("自动维护失败：" + e.getClass().getSimpleName()
                        + (e.getMessage() == null ? "" : "（" + e.getMessage() + "）"));
            } finally {
                unregisterTask(control);
            }
        }, "measure-all").start();
    }

    /**
     * AI 出口闸门：对实测最快的 GATE_MAX 个节点各跑 chatgpt.com / claude.ai 两个探针。
     * libv2ray 的 measureInstDelay 只把 200/204 当成功，地区封锁是 403 → 返回 -1。
     */
    private void kickGate(final boolean stopWhenIdle) {
        kickGate(stopWhenIdle, false, GATE_MAX);
    }

    /** reloadOnSuccess：验出合格节点且当前配置没有 AI 出口时，重建出口让它们立刻生效。 */
    private void kickGate(final boolean stopWhenIdle, final boolean reloadOnSuccess, final int max) {
        kickGate(stopWhenIdle, reloadOnSuccess, max, null);
    }

    private void kickGate(final boolean stopWhenIdle, final boolean reloadOnSuccess, final int max,
                          final TaskControl parent) {
        if (parent != null && parent.isCancelled()) return;
        if (gating) {
            log("AI 闸门已经在跑了，等它出结果…");
            return;
        }
        final TaskControl control = parent != null ? parent : registerTask(new TaskControl());
        final boolean owned = parent == null;
        gating = true;
        NodePool.markAutoGate(this);
        new Thread(() -> {
            try {
                if (control.isCancelled()) return;
                List<ConfigBuilder.Node> nodes = ConfigBuilder.loadNodes(this);
                if (nodes.isEmpty()) {
                    log("没有节点可验证");
                    return;
                }
                List<ConfigBuilder.Node> cand = NodePool.aliveFresh(this, nodes);
                if (cand.isEmpty()) cand = NodePool.sortedForDisplay(this, nodes);
                final int total = Math.min(cand.size(), max);
                log("AI 地区闸门：" + total + "/" + nodes.size()
                        + " 个候选，抓取 ChatGPT / Claude / Gemini / AI Studio 真页面与 Google 国家码…");
                int[] res = runGateInline(cand, max, control);
                if (control.isCancelled()) return;
                NodePool.markAutoGateResult(this, Math.max(res[0], Math.max(res[1], res[2])));
                log("AI 地区闸门完成：ChatGPT 合格 " + res[0] + "，Claude 合格 " + res[1]
                        + "，Google AI 合格 " + res[2] + "（已验 " + res[3] + "/" + total + "）"
                        + ((res[0] + res[1] + res[2]) == 0
                        ? "。这批节点都过不了地区闸门，换节点源或换网络再试"
                        : "。各站只走自己的合格池"));

                // 任一之前空缺的池这次验出了节点，才需要热切换生效；非 force，受 8 分钟
                // 最小间隔与 90 秒 3 次熔断约束，绝不会进入「验证→重建→再验证」死循环。
                boolean gained = (!configHasChatgpt && res[0] > 0)
                        || (!configHasClaude && res[1] > 0)
                        || (!configHasGoogle && res[2] > 0);
                if (state == STATE_RUNNING && "auto".equals(currentSelection) && gained) {
                    if (reloadOnSuccess) {
                        requestReload("AI 地区闸门找到新合格出口", false);
                    } else {
                        log("已刷新 AI 合格池；下次重连或维护时生效");
                    }
                }
            } catch (Throwable e) {
                if (!control.isCancelled()) {
                    Log.w(TAG, "ai gate failed", e);
                    log("AI 闸门失败：" + (e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage()));
                }
            } finally {
                gating = false;
                if (owned) unregisterTask(control);
                if (!control.isCancelled() && stopWhenIdle && state != STATE_RUNNING) stopIdleMeasure();
            }
        }, "ai-gate").start();
    }

    /**
     * 在当前线程顺序执行分批真页面探测（每批最多 6 个并发），结果实时写入 ConfigBuilder。
     * 返回 int[]{chatgptOk, claudeOk, googleOk, tested}。取消发生时立即收尾返回。
     */
    private int[] runGateInline(List<ConfigBuilder.Node> cand, int max, Cancellation cancel) {
        final Cancellation c = cancel == null ? () -> false : cancel;
        int total = Math.min(cand.size(), Math.max(1, max));
        int cgOk = 0, ccOk = 0, ggOk = 0, tested = 0;
        for (int start = 0; start < total; start += RegionProbeRunner.BATCH_SIZE) {
            if (c.isCancelled()) break;
            int end = Math.min(total, start + RegionProbeRunner.BATCH_SIZE);
            List<ConfigBuilder.Node> slice = new ArrayList<>(cand.subList(start, end));
            List<RegionProbeRunner.Verdict> verdicts = RegionProbeRunner.probeBatch(
                    this, slice, c, GATE_BATCH_BUDGET_MS);
            // Grok/X 的非地区延迟探针并行跑（原来串行测，死节点上要 6×20 秒 = 两分钟）
            final List<Future<Boolean>> grokFutures = new ArrayList<>();
            ExecutorService grokPool = Executors.newFixedThreadPool(Math.max(1, slice.size()));
            for (int i = 0; i < slice.size(); i++) {
                final ConfigBuilder.Node gn = slice.get(i);
                grokFutures.add(grokPool.submit(() -> probeOutboundDelay(gn, ConfigBuilder.GROK_PROBES, c)));
            }
            grokPool.shutdown();
            for (int i = 0; i < slice.size(); i++) {
                if (c.isCancelled()) break;
                ConfigBuilder.Node n = slice.get(i);
                RegionProbeRunner.Verdict v = i < verdicts.size()
                        ? verdicts.get(i) : RegionProbeRunner.Verdict.NONE;
                boolean grok = false;
                try {
                    grok = Boolean.TRUE.equals(grokFutures.get(i).get(14, TimeUnit.SECONDS));
                } catch (Throwable ignored) {}
                try { ConfigBuilder.saveGate(this, n.key, v.chatgpt); } catch (Throwable ignored) {}
                try { ConfigBuilder.saveClaudeGate(this, n.key, v.claude); } catch (Throwable ignored) {}
                try { ConfigBuilder.saveGrokGate(this, n.key, grok); } catch (Throwable ignored) {}
                try { ConfigBuilder.saveGoogleGate(this, n.key, v.google); } catch (Throwable ignored) {}
                if (v.chatgpt) cgOk++;
                if (v.claude) ccOk++;
                if (v.google) ggOk++;
                tested++;
                Listener l = listener;
                if (l != null) l.onGate(n.tag, v.chatgpt || v.claude || v.google, tested, total);
            }
            log("  · 地区闸门进度 " + tested + "/" + total + "：ChatGPT " + cgOk
                    + " · Claude " + ccOk + " · Google AI " + ggOk);
            notifyNodesChanged();
        }
        return new int[]{cgOk, ccOk, ggOk, tested};
    }

    /** 非地区敏感的站点（Grok/X）沿用内核 HTTP 状态码探测。 */
    private static boolean probeOutboundDelay(ConfigBuilder.Node n, String[] probes,
                                              Cancellation cancellation) {
        if (cancellation != null && cancellation.isCancelled()) return false;
        String cfg;
        try { cfg = ConfigBuilder.measureConfig(n); } catch (Throwable t) { return false; }
        for (String url : probes) {
            if (cancellation != null && cancellation.isCancelled()) return false;
            try {
                if (Libv2ray.measureOutboundDelay(cfg, url) <= 0) return false;
            } catch (Throwable t) {
                return false;
            }
        }
        return cancellation == null || !cancellation.isCancelled();
    }

    private void stopIdleMeasure() {
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    // ------------------------------------------------------------ 流量统计

    private void startTrafficPoll() {
        stopTrafficPoll();
        trafficPolling = true;
        trafficThread = new Thread(() -> {
            long prevT = System.currentTimeMillis();
            while (trafficPolling) {
                String raw = null;
                CoreController c = controller;
                boolean running = false;
                try {
                    if (c != null) {
                        raw = c.queryAllOutboundTrafficStats();
                        running = c.getIsRunning();
                    }
                } catch (Throwable ignored) {}
                long now = System.currentTimeMillis();
                double dt = Math.max(0.5, (now - prevT) / 1000.0);
                prevT = now;
                if (c != null && !running) {
                    if (coreRecovery.onPoll(false, now)) {
                        log("内核已退出，自动恢复（最多 3 次）…");
                        requestReload("内核退出", true);
                    }
                } else if (running) {
                    coreRecovery.onPoll(true, now);
                }
                String networkChange = networkDebouncer.due(now);
                if (networkChange != null && state == STATE_RUNNING
                        && now - vpnUpAt < NETWORK_SETTLE_MS) {
                    // 刚建好隧道的那几秒，系统会补发一堆网络能力回调。
                    // 这个窗口内一律不重建：真机上的自触发循环就是从这里进来的。
                    log("刚连接，忽略一次网络变化");
                } else if (networkChange != null && state == STATE_RUNNING) {
                    if (NetworkDebouncer.LOST.equals(networkChange)) {
                        log("底层网络已断开，等待网络恢复后重建…");
                    } else {
                        requestReload("底层网络变化", true);
                    }
                }

                long up = 0, down = 0, activeMax = 0;
                String active = "";
                if (raw != null && !raw.isEmpty()) {
                    for (String part : raw.split(";")) {
                        part = part.trim();
                        if (part.isEmpty()) continue;
                        String[] f = part.split(",");
                        if (f.length < 3) continue;
                        String tag = f[0].trim();
                        // 自动模式的实际流量记在 balancer / cg-balancer 上，
                        // 固定模式记在 proxy-<tag> 上，两者都要算进来。
                        boolean counted = tag.startsWith("proxy-") || tag.startsWith("cg-")
                                || "balancer".equals(tag) || "cg-balancer".equals(tag);
                        if (!counted) continue;
                        long v;
                        try {
                            v = Long.parseLong(f[2].trim());
                        } catch (Exception e) {
                            continue;
                        }
                        boolean isUp = "uplink".equalsIgnoreCase(f[1].trim());
                        if (isUp) up += v; else down += v;
                        if (v > activeMax) {
                            activeMax = v;
                            active = tag.startsWith("proxy-") ? tag.substring(6)
                                    : tag.startsWith("cg-") ? tag.substring(3) : tag;
                        }
                    }
                }
                Listener l = listener;
                if (l != null && trafficPolling) {
                    l.onTraffic((long) (up / dt), (long) (down / dt), active);
                }
                try {
                    Thread.sleep(1500);
                } catch (InterruptedException e) {
                    break;
                }
            }
        }, "traffic-poll");
        trafficThread.setDaemon(true);
        trafficThread.start();
    }

    private void stopTrafficPoll() {
        trafficPolling = false;
        Thread t = trafficThread;
        trafficThread = null;
        if (t != null) {
            try { t.join(300); } catch (InterruptedException ignored) {}
        }
    }

    // ------------------------------------------------------------ 启停

    private void stopVpn(int session) {
        synchronized (coreLock) {
            if (session != lifecycle.currentId()) return;
            stopMaintenance();
            cancelAllTasks();
            teardownCore(true);
            unregisterUnderlyingNetwork();
            networkDebouncer.clear();
            underlyingNetwork = null;
            fingerprintedNetwork = null;
            networkFingerprint = null;
            underlyingDown = false;
            coreRecovery.onPoll(true, System.currentTimeMillis());
            setState(STATE_IDLE, "未连接");
            log("已断开");
        }
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    /** 停内核/关 TUN/停统计；notifyState=false 用于切换节点时避免闪“未连接”。 */
    private void teardownCore(boolean notifyState) {
        synchronized (coreLock) {
            stopTrafficPoll();
            try {
                if (controller != null) {
                    controller.stopLoop();
                    controller = null;
                }
            } catch (Throwable e) {
                Log.w(TAG, "stopLoop", e);
            }
            closeTun();
            unregisterUnderlyingNetwork();
            networkDebouncer.clear();
            if (notifyState) runningNode = "";
        }
    }

    /** VPN 网卡：双栈都接管，否则 IPv6 流量会绕过隧道泄漏真实地址。 */
    private ParcelFileDescriptor buildTun() throws Exception {
        Builder builder = new Builder()
                .setSession("手机代理")
                .addAddress("172.19.0.1", 30)
                .addRoute("0.0.0.0", 0)
                .addAddress("fd00::1", 126)
                .addRoute("::", 0)
                .addDnsServer("8.8.8.8")
                .addDnsServer("1.1.1.1")
                // 1400 不是随便定的：电脑端 TUN 就是 1400。VPN 要在每个 1500 字节的
                // 包里再套一层协议头，出口路径 MTU 只有 1400~1492 时大包会被黑洞，
                // 表现就是「握手成功、小页面能开、大响应一直转圈」。
                .setMtu(1400)
                .addDisallowedApplication(getPackageName());  // 内核出站与测速绕过 TUN，防回环
        String raw = SecureStore.get(this, "allowed_apps");
        if (raw != null) {
            JSONArray selected = new JSONArray(raw);
            if (selected.length() > 0) {
                for (int i = 0; i < selected.length(); i++) {
                    String packageName = selected.optString(i, "").trim();
                    if (!packageName.isEmpty()) builder.addAllowedApplication(packageName);
                }
            }
        }
        return builder.establish();
    }

    private CoreController newController() {
        return Libv2ray.newCoreController(new CoreCallbackHandler() {
            @Override public long startup() { return 0; }
            @Override public long shutdown() { return 0; }
            @Override public long onEmitStatus(long code, String msg) {
                Log.i(TAG, "core status " + code + ": " + msg);
                return 0;
            }
        });
    }

    private void failStop(LifecycleState.Session session) {
        if (!lifecycle.isCurrent(session)) return;
        lifecycle.stop();
        cancelAllTasks();
        stopMaintenance();
        teardownCore(true);
        setState(STATE_IDLE, "启动失败");
        stopForeground(STOP_FOREGROUND_REMOVE);
        stopSelf();
    }

    private void closeTun() {
        if (tunFd != null) {
            try { tunFd.close(); } catch (Exception ignored) {}
            tunFd = null;
        }
    }

    private void copyGeoAssets() throws Exception {
        for (String name : new String[]{"geoip.dat", "geosite.dat"}) {
            File dst = new File(getFilesDir(), name);
            InputStream in = getAssets().open(name);
            if (dst.exists() && dst.length() == in.available()) { in.close(); continue; }
            FileOutputStream out = new FileOutputStream(dst);
            byte[] buf = new byte[65536];
            int n;
            while ((n = in.read(buf)) > 0) out.write(buf, 0, n);
            out.close();
            in.close();
        }
    }

    /**
     * 进入前台并挂上常驻通知。返回 true 表示确实进去了。
     *
     * <p>以前这里直接 startForeground()，权限/机型异常会让异常冒到主线程，
     * 系统随即以「Service 启动失败」杀掉整个进程（Android 16 上缺
     * FOREGROUND_SERVICE_SPECIAL_USE 就是必崩）。现在所有失败都就地收口：
     * 写日志、返回 false，由调用方决定降级方式。
     *
     * <p>API 34+ 优先用带 serviceType 的三参重载，避免 specialUse 服务抛
     * MissingForegroundServiceTypeException（它是 RuntimeException 子类，
     * 且 API<34 没有这个类，所以只捕 RuntimeException、不 import 它）。
     */
    private boolean startForegroundCompat() {
        Notification n;
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (Build.VERSION.SDK_INT >= 26) {
                NotificationChannel ch = new NotificationChannel(CHANNEL, "代理状态",
                        NotificationManager.IMPORTANCE_LOW);
                nm.createNotificationChannel(ch);
            }
            Intent pi = new Intent(this, MainActivity.class);
            PendingIntent flags = PendingIntent.getActivity(this, 0, pi,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification.Builder b = Build.VERSION.SDK_INT >= 26
                    ? new Notification.Builder(this, CHANNEL)
                    : new Notification.Builder(this);
            n = b.setContentTitle("手机代理运行中")
                    .setContentText("国内外自动分流 · 点击打开")
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentIntent(flags)
                    .setOngoing(true)
                    .build();
        } catch (Throwable e) {
            // 部分 ROM 上 createNotificationChannel / build 会抛 SecurityException，
            // 这里失败不该影响 VPN 本身，但要如实告诉用户没有常驻通知。
            Log.w(TAG, "build foreground notification failed", e);
            log("无法创建前台服务通知（" + brief(e) + "）");
            return false;
        }
        if (Build.VERSION.SDK_INT >= 34) {
            try {
                startForeground(FG_NOTIFICATION_ID, n,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
                return true;
            } catch (RuntimeException typed) {
                // 不带类型会在 API 34+ 抛 MissingForegroundServiceTypeException，
                // 带类型又缺权限则抛 SecurityException：两种都退到两参版本再试一次。
                Log.w(TAG, "startForeground(typed) failed", typed);
                log("前台服务（specialUse 类型）启动被拒绝：" + brief(typed) + "，改用兼容模式重试");
            }
        }
        try {
            startForeground(FG_NOTIFICATION_ID, n);
            return true;
        } catch (SecurityException denied) {
            // 典型：没申请 FOREGROUND_SERVICE_SPECIAL_USE / 用户限制了后台运行。
            log("系统拒绝了前台服务权限（" + brief(denied) + "）：请在应用设置里允许通知与后台运行后重试");
            return false;
        } catch (IllegalArgumentException badNotification) {
            log("前台服务通知参数非法（" + brief(badNotification) + "）");
            return false;
        } catch (RuntimeException other) {
            log("前台服务启动失败（" + brief(other) + "）");
            return false;
        }
    }

    /** 异常摘要：只留类名，避免把系统异常里的包名/路径写进用户可见日志。 */
    private static String brief(Throwable e) {
        if (e == null) return "未知错误";
        String name = e.getClass().getSimpleName();
        if (name == null || name.isEmpty()) name = "异常";
        String msg = e.getMessage();
        if (msg == null || msg.isEmpty()) return name;
        msg = msg.trim();
        if (msg.length() > 120) msg = msg.substring(0, 120) + "…";
        return name + ": " + msg;
    }

    private void setState(int s, String detail) {
        state = s;
        Listener l = listener;
        if (l != null) l.onStateChanged(s, detail);
    }

    private void log(String line) {
        Log.i(TAG, line);
        Listener l = listener;
        if (l != null) l.onLog(line);
    }

    @Override
    public void onDestroy() {
        lifecycle.stop();
        cancelAllTasks();
        stopMaintenance();
        synchronized (coreLock) {
            teardownCore(true);
            state = STATE_IDLE;
            runningNode = "";
        }
        stopper.shutdownNow();
        worker.shutdownNow();
        super.onDestroy();
    }

    /**
     * 把真实的物理网络告诉系统。不做这件事时，Android 9+ 无法判断 VPN 下面
     * 是 Wi-Fi 还是计费网络，切换网络（Wi-Fi ↔ 蜂窝）后也容易把连接挂在旧网卡上。
     * 过滤器里排除 VPN 自身，否则会把自己的网卡当成底层网络。
     * v3.0：重建内核会再次调用，已注册时直接返回，避免重复注册回调。
     */
    private void registerUnderlyingNetwork() {
        if (netCallback != null) return;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm == null) return;
            NetworkRequest request = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();
            netCallback = new ConnectivityManager.NetworkCallback() {
                @Override public void onAvailable(Network network) {
                    applyUnderlying(network, null);
                }
                @Override public void onCapabilitiesChanged(Network network, NetworkCapabilities caps) {
                    applyUnderlying(network, caps);
                }
                @Override public void onLost(Network network) {
                    underlyingLost(network);
                }
            };
            cm.registerNetworkCallback(request, netCallback);
        } catch (Throwable e) {
            netCallback = null;
            Log.w(TAG, "registerNetworkCallback failed", e);
        }
    }

    /** 拿 NetworkCapabilities。onAvailable 只给 Network，不带能力，必须自己查。 */
    private NetworkCapabilities capsOf(Network network) {
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            return cm == null ? null : cm.getNetworkCapabilities(network);
        } catch (Throwable ignored) {
            return null;
        }
    }

    /** 这个 Network 是不是我们自己的隧道接口。 */
    private boolean isOwnVpn(Network network, NetworkCapabilities caps) {
        if (network == null) return false;
        NetworkCapabilities c = caps != null ? caps : capsOf(network);
        return c != null && c.hasTransport(NetworkCapabilities.TRANSPORT_VPN);
    }

    private void applyUnderlying(Network network, NetworkCapabilities caps) {
        if (network == null || state != STATE_RUNNING) return;
        // 自己的 VPN 网卡不是「底层网络」。这里必须自己查能力：onAvailable 传进来的
        // caps 是 null，上一版只在 caps != null 时判断，等于没判 —— 于是每次
        // startVpn 都被回调一次、算成「底层网络变化」，重建又一次把它拉起来，
        // 循环就是这么来的（2026-12-08 用户手机的日志）。
        if (caps == null) caps = capsOf(network);   // 统一：onAvailable 也补上能力
        if (isOwnVpn(network, caps)) return;
        // 指纹必须对同一个网络稳定。onAvailable 传 null caps、随后
        // onCapabilitiesChanged 带 wifi —— 如果只在有 caps 时才追加 ":wifi"，
        // 同一个网络会算出两个指纹，必然被当成「底层网络变化」，重建一次，
        // 重建又触发一轮（2026-12-08 真机就是每 3~5 秒一轮）。
        StringBuilder fingerprint = new StringBuilder(network.toString());
        if (caps != null) {
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) fingerprint.append(":wifi");
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR)) fingerprint.append(":cell");
            if (caps.hasTransport(NetworkCapabilities.TRANSPORT_ETHERNET)) fingerprint.append(":eth");
        }
        String next = fingerprint.toString();
        long now = System.currentTimeMillis();
        boolean sameNetwork = fingerprintedNetwork != null && fingerprintedNetwork.equals(network);
        if (fingerprintedNetwork == null && !underlyingDown) {
            networkDebouncer.applied(next, now);
        } else if (underlyingDown || !sameNetwork) {
            networkDebouncer.onChange(next, now);
        }
        // Capability callbacks enrich the fingerprint of the same Network; they
        // must not turn null-caps onAvailable into a fake network transition.
        networkFingerprint = next;
        fingerprintedNetwork = network;
        underlyingDown = false;
        underlyingNetwork = network;
        try { setUnderlyingNetworks(new Network[]{network}); } catch (Throwable ignored) {}
    }

    private void underlyingLost(Network network) {
        if (network == null || !network.equals(underlyingNetwork)) return;
        // 自己隧道的 onLost 也不是「底层网络断了」。
        if (isOwnVpn(network, null)) return;
        underlyingNetwork = null;
        fingerprintedNetwork = null;
        underlyingDown = true;
        networkDebouncer.onChange(null, System.currentTimeMillis());
        try { setUnderlyingNetworks(new Network[0]); } catch (Throwable ignored) {}
    }

    private void unregisterUnderlyingNetwork() {
        if (netCallback == null) return;
        try {
            ConnectivityManager cm = (ConnectivityManager) getSystemService(CONNECTIVITY_SERVICE);
            if (cm != null) cm.unregisterNetworkCallback(netCallback);
        } catch (Throwable ignored) {}
        netCallback = null;
    }

    @Override
    public void onRevoke() {
        log("VPN 授权被系统收回，正在清理内核与网卡");
        int session = lifecycle.stop();
        cancelAllTasks();
        stopMaintenance();
        stopper.submit(() -> stopVpn(session));
    }
}
