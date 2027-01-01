package com.luhui.phoneproxy;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONObject;

import java.util.HashSet;
import java.util.Iterator;
import java.util.Set;

/**
 * 各 AI 站当前「钉选出口」的持久化状态（SharedPreferences，跨进程/服务重启保留）。
 *
 * <p>为什么必须有它：以前手机端每次配置重建都按当时的通用延迟重新排节点、重新选兜底，
 * 闸门白名单又被一次 err 误删；结果就是「用着好好的，后台一维护就换节点/换地区」。
 * 现在每个 AI 站有自己的 pin（存节点内容 key，不受 tag 或排序影响），只有连续验证失败
 * 且新候选真页面验证 ok 才会改 pin。
 */
public final class AiPins {

    public static final String SITE_GOOGLE = "google";
    public static final String SITE_CHATGPT = "chatgpt";
    public static final String SITE_CLAUDE = "claude";
    public static final String SITE_GROK = "grok";
    public static final String[] SITES = {SITE_GOOGLE, SITE_CHATGPT, SITE_CLAUDE, SITE_GROK};

    private static final String PREFS = "ai_pins";
    private static final String KEY_JSON = "v1";
    private static final Object LOCK = new Object();

    private AiPins() {}

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static JSONObject root(Context ctx) {
        try {
            return new JSONObject(prefs(ctx).getString(KEY_JSON, "{}"));
        } catch (Exception e) {
            return new JSONObject();
        }
    }

    private static JSONObject sub(JSONObject root, String name) {
        JSONObject o = root.optJSONObject(name);
        if (o == null) {
            o = new JSONObject();
            try { root.put(name, o); } catch (Exception ignored) {}
        }
        return o;
    }

    private static void save(Context ctx, JSONObject root) {
        prefs(ctx).edit().putString(KEY_JSON, root.toString()).apply();
    }

    public static String getPinKey(Context ctx, String site) {
        synchronized (LOCK) {
            JSONObject p = sub(root(ctx), "pin");
            String k = p.optString(site, "");
            return k == null ? "" : k;
        }
    }

    public static void setPin(Context ctx, String site, String key) {
        if (ctx == null || site == null || key == null || key.isEmpty()) return;
        synchronized (LOCK) {
            JSONObject r = root(ctx);
            try {
                sub(r, "pin").put(site, key);
                sub(r, "fails").put(site, 0);
                sub(r, "checked").put(site, System.currentTimeMillis());
                JSONObject cf = sub(r, "candFail").optJSONObject(site);
                if (cf != null) cf.remove(key);
            } catch (Exception ignored) {
            }
            save(ctx, r);
        }
    }

    public static int getFails(Context ctx, String site) {
        synchronized (LOCK) {
            return sub(root(ctx), "fails").optInt(site, 0);
        }
    }

    /** 记一次当前 pin 的探测结论（ok 清零、bad +2、err +1），返回累计异常分。 */
    public static int recordPinCheck(Context ctx, String site, String verdict) {
        synchronized (LOCK) {
            JSONObject r = root(ctx);
            int next = PinPolicy.nextFails(sub(r, "fails").optInt(site, 0), verdict);
            try {
                sub(r, "fails").put(site, next);
                sub(r, "checked").put(site, System.currentTimeMillis());
            } catch (Exception ignored) {
            }
            save(ctx, r);
            return next;
        }
    }

    public static void markChecked(Context ctx, String site) {
        synchronized (LOCK) {
            JSONObject r = root(ctx);
            try { sub(r, "checked").put(site, System.currentTimeMillis()); } catch (Exception ignored) {}
            save(ctx, r);
        }
    }

    public static long lastChecked(Context ctx, String site) {
        synchronized (LOCK) {
            return sub(root(ctx), "checked").optLong(site, 0L);
        }
    }

    public static boolean isCandidateCooled(Context ctx, String site, String key, long now) {
        if (key == null || key.isEmpty()) return false;
        synchronized (LOCK) {
            JSONObject siteObj = sub(root(ctx), "candFail").optJSONObject(site);
            if (siteObj == null) return false;
            long at = siteObj.optLong(key, 0L);
            return at > 0 && now - at >= 0 && now - at < PinPolicy.CANDIDATE_COOLDOWN_MS;
        }
    }

    public static void markCandidateFailed(Context ctx, String site, String key) {
        if (ctx == null || key == null || key.isEmpty()) return;
        long now = System.currentTimeMillis();
        synchronized (LOCK) {
            JSONObject r = root(ctx);
            JSONObject candFail = sub(r, "candFail");
            JSONObject siteObj = candFail.optJSONObject(site);
            if (siteObj == null) {
                siteObj = new JSONObject();
                try { candFail.put(site, siteObj); } catch (Exception ignored) {}
            }
            try { siteObj.put(key, now); } catch (Exception ignored) {}
            // 上限 60 条：删最老的，防止长期使用无限膨胀
            if (siteObj.length() > 60) {
                String oldestKey = null;
                long oldest = Long.MAX_VALUE;
                Iterator<String> it = siteObj.keys();
                while (it.hasNext()) {
                    String k = it.next();
                    long t = siteObj.optLong(k, 0L);
                    if (t < oldest) { oldest = t; oldestKey = k; }
                }
                if (oldestKey != null) siteObj.remove(oldestKey);
            }
            save(ctx, r);
        }
    }

    /** 当前所有钉选节点的内容 key 集合（用于禁止后台清理把它们删掉）。 */
    public static Set<String> allPinKeys(Context ctx) {
        Set<String> out = new HashSet<>();
        synchronized (LOCK) {
            JSONObject p = sub(root(ctx), "pin");
            Iterator<String> it = p.keys();
            while (it.hasNext()) {
                String v = p.optString(it.next(), "");
                if (v != null && !v.isEmpty()) out.add(v);
            }
        }
        return out;
    }
}
