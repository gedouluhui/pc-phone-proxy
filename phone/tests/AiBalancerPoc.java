package com.luhui.phoneproxy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/**
 * v4.2 证明：AI 站点固定到单一具体出站，不再交给按延迟跳的 balancer，也不黑洞用户选择。
 *
 * <p>判据不是「字符串里有没有某段字」，而是按 routing.rules 的实际先后顺序模拟一次域名匹配，
 * 检查 Gemini / ChatGPT / Claude / Grok 最终路由到的 outboundTag。
 */
public final class AiBalancerPoc {

    private static int cases = 0;
    private static int failed = 0;

    public static void main(String[] args) throws Exception {
        List<JSONObject> proxies = Arrays.asList(
                node("proxy-g0"), node("proxy-g1"), node("proxy-g2"));

        // 1) 有 Google 合格节点且无显式 pin：Google 走第一个 gg 具体出站（proxy-g1），不是 balancer
        String cfg = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", "proxy-g0", null,
                new HashSet<>(Arrays.asList("g1")));
        check("google 直达具体出站 proxy-g1", "proxy-g1".equals(routeFor(cfg, "gemini.google.com")));
        check("AI Studio 同样直达 proxy-g1", "proxy-g1".equals(routeFor(cfg, "aistudio.google.com")));
        check("google 登录鉴权 accounts 同出口", "proxy-g1".equals(routeFor(cfg, "accounts.google.com")));
        check("ChatGPT 走自己的具体出站 proxy-g0", "proxy-g0".equals(routeFor(cfg, "chatgpt.com")));
        check("普通网页仍走通用 balancer", "balancer".equals(routeFor(cfg, "example.org")));
        check("不生成 gg-/cg- 副本出站", !cfg.contains("\"gg-g1\"") && !cfg.contains("\"cg-g0\""));

        JSONObject root = new JSONObject(cfg);
        JSONObject obs = root.getJSONObject("burstObservatory");
        check("observatory 只探测 proxy- 具体节点不重复探测副本",
                obs.getJSONArray("subjectSelector").length() == 1
                        && "proxy-".equals(obs.getJSONArray("subjectSelector").getString(0)));

        // 2) 显式 pin 优先于白名单第一个（粘性钉选，不因别人顺序靠前/更快而换走）
        Map<String, String> pins = new HashMap<>();
        pins.put("google", "g0");
        pins.put("chatgpt", "g2");
        String pinned = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", "proxy-g0", null,
                new HashSet<>(Arrays.asList("g1")), null, null, pins);
        check("google 钉选 pin 覆盖默认顺序", "proxy-g0".equals(routeFor(pinned, "gemini.google.com")));
        check("chatgpt 钉选 pin g2 生效", "proxy-g2".equals(routeFor(pinned, "chatgpt.com")));

        // 3) 没有 Google 合格节点时：退回「单个具体兜底节点」保持会话同 IP，而不是多节点 balancer 或黑洞
        String noGg = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", "proxy-g2", null, null);
        check("无 gg 时不退回通用 balancer", !"balancer".equals(routeFor(noGg, "gemini.google.com")));
        check("无 gg 时退回具体兜底 proxy-g2", "proxy-g2".equals(routeFor(noGg, "gemini.google.com")));
        check("无 gg 时也绝不 ai-block", !rulesTo(noGg, "ai-block"));

        // 4) Claude 与 Grok 各自独立（不因为只过了 ChatGPT 就被混用）
        String split = NodeConfigCodec.fullConfig(proxies,
                new HashSet<>(Arrays.asList("g0")), "auto", "proxy-g0", null, null,
                new HashSet<>(Arrays.asList("g2")), new HashSet<>(Arrays.asList("g1")));
        check("claude 走自己的合格 tag g2", "proxy-g2".equals(routeFor(split, "claude.ai")));
        check("grok 走自己的合格 tag g1", "proxy-g1".equals(routeFor(split, "grok.com")));
        check("chatgpt 仍走 g0", "proxy-g0".equals(routeFor(split, "chatgpt.com")));

        // 5) 手动固定未过闸门的节点：所有 AI 都走用户选择的节点，绝不黑洞
        String manual = NodeConfigCodec.fullConfig(proxies, new HashSet<>(Arrays.asList("g0")),
                "g2", null, null, new HashSet<>(Arrays.asList("g1")));
        check("手动模式下 chatgpt 走用户选定节点", "proxy-g2".equals(routeFor(manual, "chatgpt.com")));
        check("手动模式下 gemini 也走用户选定节点", "proxy-g2".equals(routeFor(manual, "gemini.google.com")));
        check("手动模式下绝不出现 ai-block", !rulesTo(manual, "ai-block"));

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

    /** 按 routing.rules 顺序模拟一次 TCP/443 域名匹配，返回最终 outboundTag 或 balancerTag。 */
    static String routeFor(String cfg, String host) throws Exception {
        JSONArray rules = new JSONObject(cfg).getJSONObject("routing").getJSONArray("rules");
        for (int i = 0; i < rules.length(); i++) {
            JSONObject r = rules.getJSONObject(i);
            if (r.has("port")) {
                String p = r.optString("port");
                if (p.contains("80") && !p.contains("443")) continue;
                if (p.contains("53") || p.contains("853")) continue;
            }
            if (r.has("ip") || r.has("inboundTag")) continue;
            if ("udp".equals(r.optString("network"))) continue; // 模拟 TCP
            JSONArray domains = r.optJSONArray("domain");
            if (domains != null) {
                for (int j = 0; j < domains.length(); j++) {
                    String d = domains.getString(j);
                    if (d.startsWith("domain:")) {
                        String suffix = d.substring(7);
                        if (host.equals(suffix) || host.endsWith("." + suffix)) {
                            return r.optString("outboundTag", r.optString("balancerTag", ""));
                        }
                    }
                }
                continue; // 有 domain 列表但没匹配上就不算命中
            }
            if (r.has("balancerTag") || r.has("outboundTag")) {
                return r.optString("outboundTag", r.optString("balancerTag", ""));
            }
        }
        return "";
    }

    private static boolean rulesTo(String cfg, String outboundTag) {
        JSONArray rules = new JSONObject(cfg).getJSONObject("routing").getJSONArray("rules");
        for (int i = 0; i < rules.length(); i++) {
            if (outboundTag.equals(rules.getJSONObject(i).optString("outboundTag"))) return true;
        }
        return false;
    }

    private static void check(String name, boolean ok) {
        cases++;
        if (!ok) failed++;
        System.out.println((ok ? "PASS " : "FAIL ") + name);
    }
}
