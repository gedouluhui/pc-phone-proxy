import com.luhui.phoneproxy.NodeConfigCodec;
import org.json.JSONArray;
import org.json.JSONObject;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;

/** JVM proof for canonical node identity and predictable, non-blackholing AI routing. */
public final class NodeTrustHarness {
    public static void main(String[] args) throws Exception {
        JSONObject a = NodeConfigCodec.parseUri(
                "trojan://one@1.2.3.4:443?security=tls&sni=a.example.com#a");
        JSONObject b = NodeConfigCodec.parseUri(
                "trojan://two@1.2.3.4:443?security=tls&sni=a.example.com#b");
        a.put("tag", "proxy-a");
        JSONObject tagged = new JSONObject(a.toString());
        if (!NodeConfigCodec.outboundIdentity(a).equals(NodeConfigCodec.outboundIdentity(tagged))) {
            throw new AssertionError("tag changed node identity");
        }
        java.util.List<String> keys = new java.util.ArrayList<>();
        java.util.Iterator<String> iterator = a.keys();
        while (iterator.hasNext()) keys.add(iterator.next());
        java.util.Collections.reverse(keys);
        JSONObject reordered = new JSONObject();
        for (String key : keys) reordered.put(key, a.get(key));
        if (!NodeConfigCodec.outboundIdentity(a).equals(NodeConfigCodec.outboundIdentity(reordered))) {
            throw new AssertionError("JSON key order changed node identity");
        }
        if (NodeConfigCodec.outboundIdentity(a).equals(NodeConfigCodec.outboundIdentity(b))) {
            throw new AssertionError("credentials did not change node identity");
        }
        boolean hasStaticAi = false;
        for (String domain : com.luhui.phoneproxy.RoutingPolicy.AI_DOMAINS) {
            if ("oaistatic.com".equals(domain) || "oaiusercontent.com".equals(domain)) hasStaticAi = true;
        }
        if (!hasStaticAi) throw new AssertionError("shared AI policy lost static OpenAI domains");

        b.put("tag", "proxy-b");
        Set<String> cg = new HashSet<>();
        cg.add("b");
        JSONObject cfg = new JSONObject(NodeConfigCodec.fullConfig(
                Arrays.asList(a, b), cg, "auto", "proxy-a", null));
        // ChatGPT 走自己过闸门的 b（proxy-b），不退回未验证的通用代理
        if (!"proxy-b".equals(routeFor(cfg, "chatgpt.com"))) {
            throw new AssertionError("ChatGPT did not use its gate-verified concrete pin: " + cfg);
        }
        // 没有 Google 合格节点时走单个具体兜底 proxy-a（会话同 IP），不走随机 balancer
        if (!"proxy-a".equals(routeFor(cfg, "gemini.google.com"))) {
            throw new AssertionError("unverified google did not use single concrete fallback: " + cfg);
        }

        JSONObject noCg = new JSONObject(NodeConfigCodec.fullConfig(
                Arrays.asList(a, b), Collections.emptySet(), "auto", "proxy-a", null));
        JSONArray outs = noCg.getJSONArray("outbounds");
        for (int i = 0; i < outs.length(); i++) {
            if ("ai-block".equals(outs.getJSONObject(i).optString("tag"))) {
                throw new AssertionError("ai-block outbound must no longer exist");
            }
        }
        if (!"proxy-a".equals(routeFor(noCg, "chatgpt.com"))) {
            throw new AssertionError("ungated ChatGPT should use single concrete fallback");
        }

        // 手动固定未过闸门的节点 a：尊重用户选择，绝不把 AI 域名黑洞
        JSONObject fixedUngated = new JSONObject(NodeConfigCodec.fullConfig(
                Arrays.asList(a, b), cg, "a", "proxy-a", null));
        if (!"proxy-a".equals(routeFor(fixedUngated, "chatgpt.com"))
                || !"proxy-a".equals(routeFor(fixedUngated, "claude.ai"))
                || !"proxy-a".equals(routeFor(fixedUngated, "gemini.google.com"))) {
            throw new AssertionError("manual user-selected node was overridden or AI-blocked");
        }

        System.out.println("node trust OK");
    }

    private static String routeFor(JSONObject cfg, String host) {
        JSONArray rules = cfg.getJSONObject("routing").getJSONArray("rules");
        for (int i = 0; i < rules.length(); i++) {
            JSONObject r = rules.getJSONObject(i);
            if (r.has("port") || r.has("ip") || r.has("inboundTag")) continue;
            if ("udp".equals(r.optString("network"))) continue;
            JSONArray domains = r.optJSONArray("domain");
            if (domains != null) {
                for (int j = 0; j < domains.length(); j++) {
                    String d = domains.optString(j);
                    if (d.startsWith("domain:")) {
                        String suffix = d.substring(7);
                        if (host.equals(suffix) || host.endsWith("." + suffix)) {
                            return r.optString("outboundTag", r.optString("balancerTag", ""));
                        }
                    }
                }
                continue;
            }
            if (r.has("outboundTag") || r.has("balancerTag")) {
                return r.optString("outboundTag", r.optString("balancerTag", ""));
            }
        }
        return "";
    }
}
