package com.luhui.phoneproxy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Arrays;
import java.util.List;
import java.util.HashSet;
import java.util.Set;

/**
 * v4.0 证明：Gemini / AI Studio 必须走「Google 专用合格池」，不能交给默认 balancer。
 *
 * 2026-12-02 的真实现象：PC 端把 AI 站点交给按延迟选的组，选中的恰恰是被 Google
 * 判「地区不支持」的节点；手机端更彻底 —— RoutingPolicy.GOOGLE_AI_DOMAINS 生成了，
 * 但从来没接进路由，Gemini/AI Studio 走的是全部节点求最快的默认 balancer。
 */
public final class AiBalancerPoc {

    private static int cases = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        List<JSONObject> proxies = Arrays.asList(
                node("proxy-g0"), node("proxy-g1"), node("proxy-g2"));

        // 1) 有 Google 合格节点：Google AI 走 gg-balancer，且生成了 gg- 副本
        String cfg = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", null, null,
                new HashSet<>(Arrays.asList("g1")));
        check("gg 副本存在", cfg.contains("\"gg-g1\""));
        check("gg-balancer 存在", cfg.contains("\"gg-balancer\""));
        check("google ai 走 gg-balancer", googleRule(cfg).contains("gg-balancer"));
        check("ChatGPT 仍走 cg-balancer", aiRule(cfg).contains("cg-balancer"));

        // 2) 没有 Google 合格节点：退回默认 balancer，而不是整片封掉
        String noGg = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", null, null, null);
        check("没有 gg 时不生成 gg-balancer", !noGg.contains("gg-balancer"));
        check("google ai 退回默认 balancer",
                googleRule(noGg).contains("\"balancer\"") && !googleRule(noGg).contains("gg-"));

        // 3) 一颗 ChatGPT 合格节点都没有时：走默认出口，绝不能是 ai-block（blackhole）。
        //    原来封掉的结果是「装好就连，ChatGPT 永远转圈」，而闸门要一两分钟才出结果。
        String noCg = NodeConfigCodec.fullConfig(proxies, null, "auto", null, null, null);
        check("ChatGPT 无合格节点时退默认出口", aiRule(noCg).contains("\"balancer\""));
        check("ChatGPT 无合格节点时不封死", !rulesTo(noCg, "ai-block"));

        // 3.5) 2026-12-09：Claude 独立成组，只过 Claude 的节点不会被派去跑 ChatGPT，反之亦然
        String split = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", null, null, null,
                new HashSet<>(Arrays.asList("g2")), new HashSet<>(Arrays.asList("g1")));
        check("claude 独立成组", split.contains("\"cc-balancer\"") && split.contains("\"cc-g2\""));
        check("claude 规则指向自己的组", ruleWithDomain(split, "domain:claude.ai").contains("cc-balancer"));
        check("chatgpt 仍走自己的组", ruleWithDomain(split, "domain:chatgpt.com").contains("cg-balancer"));
        check("grok 走自己的组", ruleWithDomain(split, "domain:grok.com").contains("cr-balancer"));

        // 4) 手动固定节点模式不受影响
        String manual = NodeConfigCodec.fullConfig(proxies, new HashSet<>(Arrays.asList("g0")),
                "g2", null, null, new HashSet<>(Arrays.asList("g1")));
        check("手动模式仍固定到所选节点", manual.contains("\"proxy-g2\""));

        System.out.println("{\"cases\":" + cases + ",\"failed\":" + failed + "}");
        if (failed > 0) System.exit(1);
    }

    private static JSONObject node(String tag) {
        return new JSONObject().put("tag", tag).put("protocol", "vless")
                .put("settings", new JSONObject().put("vnext", new JSONArray()
                        .put(new JSONObject().put("address", "1.2.3.4").put("port", 443)
                                .put("users", new JSONArray().put(
                                        new JSONObject().put("id", "x").put("encryption", "none"))))));
    }

    private static String googleRule(String cfg) {
        return ruleWithDomain(cfg, "domain:aistudio.google.com");
    }

    private static String aiRule(String cfg) {
        return ruleWithDomain(cfg, "domain:chatgpt.com");
    }

    /** 是否还有规则把流量丢给某个出站（只看 rules，不看 outbounds 定义）。 */
    private static boolean rulesTo(String cfg, String outboundTag) {
        JSONArray rules = new JSONObject(cfg).getJSONObject("routing").getJSONArray("rules");
        for (int i = 0; i < rules.length(); i++) {
            if (outboundTag.equals(rules.getJSONObject(i).optString("outboundTag"))) return true;
        }
        return false;
    }

    /** 取出 domain 列表里含某个域名的规则原文（够用即可，不做完整解析）。 */
    private static String ruleWithDomain(String cfg, String domain) {
        JSONObject root = new JSONObject(cfg);
        JSONArray rules = root.getJSONObject("routing").getJSONArray("rules");
        for (int i = 0; i < rules.length(); i++) {
            JSONObject r = rules.getJSONObject(i);
            JSONArray domains = r.optJSONArray("domain");
            if (domains == null) continue;
            for (int j = 0; j < domains.length(); j++) {
                if (domain.equals(domains.optString(j))) return r.toString();
            }
        }
        return "";
    }

    private static void check(String name, boolean ok) {
        cases++;
        if (!ok) failed++;
        System.out.println((ok ? "PASS " : "FAIL ") + name);
    }
}
