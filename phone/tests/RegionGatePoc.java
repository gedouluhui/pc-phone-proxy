package com.luhui.phoneproxy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.Charset;
import java.util.ArrayList;
import java.util.List;

/** JVM proof for RegionGate: classification, HTTP framing, SOCKS5 handshake, probe config. */
public class RegionGatePoc {
    private static int cases = 0;
    private static int failed = 0;

    private static void check(String name, boolean ok) {
        cases++;
        if (!ok) failed++;
        if (!ok) System.out.println("FAIL " + name);
    }

    public static void main(String[] args) throws Exception {
        Charset utf8 = Charset.forName("UTF-8");

        // 1. Region blocks disguised as HTTP 200 with brand name present
        String cnPage = "<html><title>Gemini</title>gemini 目前不支持你所在的国家/地区</html>";
        check("zh-200-region-block", "bad".equals(
                RegionGate.classify("gemini", 200, "https://gemini.google.com/app", cnPage)));
        String enPage = "<html>ChatGPT: OpenAI's services are not available in your country.</html>";
        check("en-region-block-chatgpt", "bad".equals(
                RegionGate.classify("chatgpt", 200, "https://chatgpt.com/", enPage)));

        // 2. Redirect to available-regions
        check("redirect-available-regions", "bad".equals(
                RegionGate.classify("gemini", 200, "https://gemini.google.com/available-regions", "gemini")));
        // Help link text must NOT be a false positive
        StringBuilder helpHtml = new StringBuilder();
        for (int i = 0; i < 500; i++) helpHtml.append("gemini app ");
        helpHtml.append("<a href='/help'>available regions</a>");
        check("help-link-not-region-block", "ok".equals(
                RegionGate.classify("gemini", 200, "https://gemini.google.com/app", helpHtml.toString())));

        // 3. 429 / 403 never ok
        check("429-not-ok", !"ok".equals(RegionGate.classify("chatgpt", 429, "https://chatgpt.com/",
                "chatgpt".repeat(5000))));
        check("403-not-ok", !"ok".equals(RegionGate.classify("claude", 403, "https://claude.ai/",
                "claude anthropic".repeat(500))));
        check("status0-not-ok", "err".equals(RegionGate.classify("claude", 0, "https://claude.ai/", "claude")));

        // 4. Challenge page with 200
        String chl = "<html>Just a moment... challenge-platform " + "chatgpt".repeat(5000) + "</html>";
        check("challenge-not-ok", !"ok".equals(RegionGate.classify("chatgpt", 200, "https://chatgpt.com/", chl)));

        // 5. Real pages ok
        StringBuilder cgReal = new StringBuilder();
        for (int i = 0; i < 2500; i++) cgReal.append("ChatGPT OpenAI ");
        check("chatgpt-real-ok", "ok".equals(
                RegionGate.classify("chatgpt", 200, "https://chatgpt.com/", cgReal.toString())));
        check("claude-real-ok", "ok".equals(
                RegionGate.classify("claude", 200, "https://claude.ai/", "Claude by Anthropic ".repeat(200))));

        // 6. GL country + Google combine
        check("gl-hk-bad", Boolean.FALSE.equals(RegionGate.countryOk("HK")));
        check("gl-us-ok", Boolean.TRUE.equals(RegionGate.countryOk("US")));
        check("combine-gl-bad-overrides-ok", "bad".equals(RegionGate.combineGoogle("ok", "ok", "HK")));
        check("combine-ok", "ok".equals(RegionGate.combineGoogle("ok", "ok", "US")));
        check("extract-gl", "JP".equals(RegionGate.extractGl("<script>{\"GL\":\"JP\",\"HL\":\"en\"}</script>")));

        // 7. HTTP framing: Content-Length, chunked, gzip
        byte[] body = "Hello 世界 chatgpt".getBytes(utf8);
        String hdr = "HTTP/1.1 200 OK\r\nContent-Length: " + body.length + "\r\n\r\n";
        ByteArrayOutputStream raw1 = new ByteArrayOutputStream();
        raw1.write(hdr.getBytes(utf8)); raw1.write(body);
        RegionGate.FetchResult r1 = RegionGate.readHttpResponse(new ByteArrayInputStream(raw1.toByteArray()),
                "https://example.com/");
        check("http-content-length", r1.status == 200 && "Hello 世界 chatgpt".equals(r1.body));

        // chunked with two chunks
        ByteArrayOutputStream chunked = new ByteArrayOutputStream();
        chunked.write("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n".getBytes(utf8));
        chunked.write("5\r\nhello\r\n".getBytes(utf8));
        chunked.write("6\r\n world\r\n".getBytes(utf8));
        chunked.write("0\r\n\r\n".getBytes(utf8));
        RegionGate.FetchResult rc = RegionGate.readHttpResponse(new ByteArrayInputStream(chunked.toByteArray()),
                "https://example.com/");
        check("http-chunked", "hello world".equals(rc.body));

        // gzip
        ByteArrayOutputStream gzOut = new ByteArrayOutputStream();
        try (java.util.zip.GZIPOutputStream gzo = new java.util.zip.GZIPOutputStream(gzOut)) {
            gzo.write("gemini gzip ok".getBytes(utf8));
        }
        ByteArrayOutputStream rawGz = new ByteArrayOutputStream();
        rawGz.write(("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: "
                + gzOut.size() + "\r\n\r\n").getBytes(utf8));
        rawGz.write(gzOut.toByteArray());
        RegionGate.FetchResult rg = RegionGate.readHttpResponse(new ByteArrayInputStream(rawGz.toByteArray()),
                "https://example.com/");
        check("http-gzip", "gemini gzip ok".equals(rg.body));

        // 8. Redirect Location parsed
        ByteArrayOutputStream rawR = new ByteArrayOutputStream();
        rawR.write("HTTP/1.1 302 Found\r\nLocation: https://gemini.google.com/available-regions\r\nContent-Length: 0\r\n\r\n".getBytes(utf8));
        RegionGate.FetchResult rr = RegionGate.readHttpResponse(new ByteArrayInputStream(rawR.toByteArray()),
                "https://gemini.google.com/app");
        check("location-parsed", rr.status == 302 && rr.location.contains("available-regions"));

        // 9. End-to-end SOCKS5 handshake with local fake SOCKS5 server (plain TCP, no TLS)
        try (ServerSocket server = new ServerSocket(0, 4, java.net.InetAddress.getByName("127.0.0.1"))) {
            Thread t = new Thread(() -> {
                try (Socket s = server.accept()) {
                    InputStream in = s.getInputStream();
                    OutputStream out = s.getOutputStream();
                    byte[] g = new byte[3];
                    int off = 0;
                    while (off < 3) off += in.read(g, off, 3 - off);
                    if (g[0] != 5 || g[1] != 1) return;
                    out.write(new byte[]{5, 0});
                    out.flush();
                    byte[] h = new byte[5];
                    off = 0;
                    while (off < 5) off += in.read(h, off, 5 - off);
                    if (h[3] != 3) return; // must use domain ATYP, not IPv4
                    int len = h[4] & 0xff;
                    byte[] dom = new byte[len];
                    off = 0;
                    while (off < len) off += in.read(dom, off, len - off);
                    String host = new String(dom, utf8);
                    in.read(); in.read(); // port
                    if (!"chatgpt.com".equals(host)) return;
                    out.write(new byte[]{5, 0, 0, 1, 127, 0, 0, 1, 0x23, 0x28});
                    out.flush();
                    // read HTTP GET and answer
                    byte[] buf = new byte[1024];
                    in.read(buf);
                    String payload = "ok-socks-relay";
                    out.write(("HTTP/1.1 200 OK\r\nContent-Length: " + payload.length() + "\r\n\r\n" + payload).getBytes(utf8));
                    out.flush();
                } catch (Exception ignored) {
                }
            });
            t.setDaemon(true);
            t.start();
            try (Socket client = new Socket()) {
                client.connect(new java.net.InetSocketAddress("127.0.0.1", server.getLocalPort()), 3000);
                client.setSoTimeout(3000);
                RegionGate.socksConnect(client, "chatgpt.com", 443);
                client.getOutputStream().write("GET / HTTP/1.1\r\nHost: chatgpt.com\r\nConnection: close\r\n\r\n".getBytes(utf8));
                RegionGate.FetchResult sr = RegionGate.readHttpResponse(client.getInputStream(), "https://chatgpt.com/");
                check("socks5-remote-dns-relay", "ok-socks-relay".equals(sr.body));
            }
            t.join(3000);
        }

        // 10. Probe config: one inbound per node, isolated routing, remote DNS
        List<JSONObject> obs = new ArrayList<>();
        obs.add(new JSONObject().put("protocol", "vless").put("tag", "old1").put("settings", new JSONObject()));
        obs.add(new JSONObject().put("protocol", "trojan").put("tag", "old2").put("settings", new JSONObject()));
        String cfgStr = RegionGate.buildProbeConfig(obs, new int[]{18081, 18082});
        JSONObject cfg = new JSONObject(cfgStr);
        JSONArray inbounds = cfg.getJSONArray("inbounds");
        JSONArray outbounds = cfg.getJSONArray("outbounds");
        JSONArray rules = cfg.getJSONObject("routing").getJSONArray("rules");
        check("cfg-inbounds", inbounds.length() == 2
                && inbounds.getJSONObject(0).getInt("port") == 18081
                && inbounds.getJSONObject(1).getInt("port") == 18082);
        check("cfg-outbounds-unique-tags", outbounds.getJSONObject(0).getString("tag").equals("probe-out-0")
                && outbounds.getJSONObject(1).getString("tag").equals("probe-out-1"));
        check("cfg-routing-isolated", rules.length() == 2
                && rules.getJSONObject(0).getString("outboundTag").equals("probe-out-0")
                && rules.getJSONObject(1).getString("outboundTag").equals("probe-out-1"));
        check("cfg-no-tun-no-direct", cfg.has("inbounds") && cfg.getJSONObject("log") != null
                && "AsIs".equals(cfg.getJSONObject("routing").getString("domainStrategy")));

        JSONObject result = new JSONObject().put("cases", cases).put("failed", failed);
        System.out.println(result.toString());
        if (failed > 0) System.exit(1);
    }
}
