package com.luhui.phoneproxy;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.Charset;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.zip.GZIPInputStream;

import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * AI 地区闸门判据与真页面抓取（纯 Java，无 Android 依赖，可在普通 JVM 上做单测）。
 *
 * <p>为什么不能用 libv2ray.measureOutboundDelay 判 AI 地区：
 * 它只看 HTTP 状态码（200/204 算成功），而 Google 的「目前不支持你所在的国家/地区」
 * 页面常常就是 HTTP 200；ChatGPT 的 /cdn-cgi/trace、Claude 的 /robots.txt 更是在
 * 地区不支持时也返回 200。「有反应」不等于「能用」。本类直接抓真实页面正文、跳转 URL
 * 与 YouTube GL 国家码，按内容判 ok / bad / err。
 *
 * <p>判据语义（与 PC 端 region_rules.py 对齐）：
 * <ul>
 *   <li>{@code ok}：真页面回来了（200、有站点特征标记、无地区封锁文案、非挑战页、非 429）；</li>
 *   <li>{@code bad}：明确的地区拒绝证据（重定向到 available-regions / 正文地区封锁文案 / GL 国家被拒）；</li>
 *   <li>{@code err}：传输失败、429/403 限流、挑战页、证据不足。err 永远不会被当成好节点。</li>
 * </ul>
 */
public final class RegionGate {

    private RegionGate() {}

    private static final Charset UTF8 = Charset.forName("UTF-8");

    private static final String[] URL_REGION = {
            "available-regions", "available_regions", "location=unsupported",
            "unsupported_country", "not-available-in", "region-not-supported",
            "region_not_supported", "not_available_in_your_country",
    };

    /** 中英文地区封锁文案。刻意不收宽松的 "available regions"（帮助链接文案会误伤好节点）。 */
    private static final String[] BODY_REGION = {
            "not available in your country",
            "not available in your region",
            "not available in your area",
            "isn't currently supported in your country",
            "is not currently supported in your country",
            "isn't available in your country",
            "is not available in your country",
            "unavailable in your country",
            "not supported in your country",
            "unsupported_country",
            "unsupported region",
            "service is not available in your region",
            "目前不支持你所在的国家/地区",
            "目前不支持你所在的",
            "在你所在的国家/地区不可用",
            "在你所在的国家/地区无法使用",
            "无法在你所在的国家/地区使用",
            "不支持你所在的地区",
            "你所在的国家/地区不可用",
            "国家/地区不可用",
            "国家/地区无法使用",
            "在你所在的地区不可用",
    };

    private static final String[] CHALLENGE = {
            "just a moment", "challenge-platform", "cf-chl-", "__cf_chl",
            "attention required", "checking your browser",
    };

    /** Google Gemini / AI Studio 不开放的地区（与 PC google_gate.UNSUPPORTED 一致）。 */
    private static final String[] GOOGLE_BAD_COUNTRIES = {
            "CN", "HK", "MO", "IR", "KP", "SY", "CU", "RU", "BY",
    };

    public static boolean looksRegionUrl(String url) {
        String u = url == null ? "" : url.toLowerCase(Locale.US);
        for (String m : URL_REGION) if (u.contains(m)) return true;
        return false;
    }

    public static boolean looksRegionBlocked(String body) {
        String b = body == null ? "" : body.toLowerCase(Locale.ROOT);
        for (String m : BODY_REGION) if (b.contains(m)) return true;
        return false;
    }

    public static boolean looksChallenge(String body) {
        String b = body == null ? "" : body.toLowerCase(Locale.ROOT);
        for (String m : CHALLENGE) if (b.contains(m)) return true;
        return false;
    }

    /** YouTube GL 国家码 -> true 合格 / false 不支持 / null 未知。 */
    public static Boolean countryOk(String gl) {
        if (gl == null || gl.trim().isEmpty()) return null;
        String g = gl.trim().toUpperCase(Locale.US);
        for (String bad : GOOGLE_BAD_COUNTRIES) if (bad.equals(g)) return false;
        return true;
    }

    /** 从 YouTube HTML 的 ytcfg 里提取 GL 国家码（找不到返回 ""）。 */
    public static String extractGl(String html) {
        if (html == null || html.isEmpty()) return "";
        java.util.regex.Matcher m = java.util.regex.Pattern
                .compile("\"GL\"\\s*:\\s*\"([A-Z]{2})\"").matcher(html);
        return m.find() ? m.group(1) : "";
    }

    /**
     * 按页面内容判一个站点的单次抓取结果 -> ok / bad / err。
     * kind: chatgpt / claude / gemini / aistudio
     */
    public static String classify(String kind, int status, String finalUrl, String body) {
        if (status <= 0) return "err";
        String url = finalUrl == null ? "" : finalUrl;
        String raw = body == null ? "" : body;
        String low = raw.toLowerCase(Locale.ROOT);
        if (looksRegionUrl(url) || looksRegionBlocked(raw)) return "bad";
        if (status != 200) return "err"; // 403/429/5xx 都不算能用（429 是限流不是好节点）
        if (looksChallenge(raw)) return "err";
        String host = hostOf(url);
        if (kind == null) return "err";
        switch (kind) {
            case "chatgpt":
                // ChatGPT 未登录首页是 100KB+ 的 Next.js HTML；地区拒绝页已在上面拦截。
                if ((low.contains("chatgpt") || low.contains("openai")) && raw.length() >= 12000) {
                    return "ok";
                }
                return "err";
            case "claude":
                if ((low.contains("claude") || low.contains("anthropic")) && raw.length() >= 1500) {
                    return "ok";
                }
                return "err";
            case "gemini":
                if (!host.isEmpty() && !host.contains("google")) return "err";
                return low.contains("gemini") && raw.length() >= 2000 ? "ok" : "err";
            case "aistudio":
                if (!host.isEmpty() && !host.contains("google")) return "err";
                if (low.contains("aistudio") || low.contains("ai studio") || low.contains("makersuite")) {
                    return "ok";
                }
                return "err";
            default:
                return "err";
        }
    }

    /** Google AI（Gemini + AI Studio + GL 国家）综合判定 -> ok / bad / err。 */
    public static String combineGoogle(String geminiVerdict, String aistudioVerdict, String gl) {
        Boolean c = countryOk(gl);
        if (c != null && !c) return "bad";
        if ("bad".equals(geminiVerdict) || "bad".equals(aistudioVerdict)) return "bad";
        if ("ok".equals(geminiVerdict) && "ok".equals(aistudioVerdict)) return "ok";
        // AI Studio 页面拿不到（例如超时）但 Gemini 真页面已确认 ok 且 GL 国家明确合格：
        // 给 ok，因为 Gemini 页面本身已证明链路能通且无地区封锁；GL 缺失时要求两面都 ok。
        if ("ok".equals(geminiVerdict) && c != null && c) return "ok";
        return "err";
    }

    // ------------------------------------------------------------ 探针配置

    /**
     * 构造一个临时 Xray 配置：每个候选节点一个独立回环 SOCKS5 入站（ports[i]），
     * 一一对应到第 i 个出站，互不串线。
     */
    public static String buildProbeConfig(List<JSONObject> nodeOutbounds, int[] ports) throws Exception {
        if (nodeOutbounds == null || nodeOutbounds.isEmpty()) throw new IllegalArgumentException("empty batch");
        if (ports == null || ports.length != nodeOutbounds.size()) {
            throw new IllegalArgumentException("ports length mismatch");
        }
        JSONObject cfg = new JSONObject();
        cfg.put("log", new JSONObject().put("loglevel", "warning"));
        JSONArray inbounds = new JSONArray();
        JSONArray outbounds = new JSONArray();
        JSONArray rules = new JSONArray();
        for (int i = 0; i < ports.length; i++) {
            String inTag = "probe-in-" + i;
            String outTag = "probe-out-" + i;
            inbounds.put(new JSONObject()
                    .put("protocol", "socks")
                    .put("listen", "127.0.0.1")
                    .put("port", ports[i])
                    .put("tag", inTag)
                    .put("settings", new JSONObject().put("auth", "noauth").put("udp", false)));
            JSONObject ob = new JSONObject(nodeOutbounds.get(i).toString());
            ob.put("tag", outTag);
            outbounds.put(ob);
            rules.put(new JSONObject()
                    .put("type", "field")
                    .put("inboundTag", new JSONArray().put(inTag))
                    .put("outboundTag", outTag));
        }
        cfg.put("inbounds", inbounds);
        cfg.put("outbounds", outbounds);
        // AsIs：域名不在本地解析，由远端节点解析，避免国内 DNS 污染 chatgpt/google 域名。
        cfg.put("routing", new JSONObject().put("domainStrategy", "AsIs").put("rules", rules));
        return cfg.toString();
    }

    // ------------------------------------------------------------ 经 SOCKS5 的 HTTPS 抓取

    public static final class FetchResult {
        public final int status;
        public final String finalUrl;
        public final String body;
        final String location;

        public FetchResult(int status, String finalUrl, String body) {
            this(status, finalUrl, body, "");
        }

        FetchResult(int status, String finalUrl, String body, String location) {
            this.status = status;
            this.finalUrl = finalUrl == null ? "" : finalUrl;
            this.body = body == null ? "" : body;
            this.location = location == null ? "" : location;
        }
    }

    /** 简单字节缓冲读取器（避免 BufferedReader 预读走 body 字节）。 */
    private static final class ByteReader {
        private final InputStream in;
        private final byte[] buf = new byte[8192];
        private int pos = 0;
        private int end = 0;

        ByteReader(InputStream in) { this.in = in; }

        int read() throws IOException {
            if (pos >= end) {
                end = in.read(buf);
                pos = 0;
                if (end <= 0) return -1;
            }
            return buf[pos++] & 0xff;
        }

        byte[] readExact(int n) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream(Math.min(n, 65536));
            while (n > 0) {
                int c = read();
                if (c < 0) break;
                out.write(c);
                n--;
            }
            return out.toByteArray();
        }

        String readLine(int maxBytes) throws IOException {
            ByteArrayOutputStream out = new ByteArrayOutputStream(128);
            int prev = -1;
            for (int i = 0; i < maxBytes; i++) {
                int c = read();
                if (c < 0) break;
                if (prev == '\r' && c == '\n') {
                    byte[] b = out.toByteArray();
                    return new String(b, 0, Math.max(0, b.length - 1), UTF8);
                }
                out.write(c);
                prev = c;
            }
            return out.toString("UTF-8");
        }
    }

    /**
     * 解析 HTTP/1.1 响应头与正文（支持 Content-Length / chunked / EOF 三种分帧，
     * 以及 Content-Encoding: gzip）。包级可见供 JVM 单测直接喂字节验证。
     */
    static FetchResult readHttpResponse(InputStream input, String requestUrl) throws IOException {
        ByteReader r = new ByteReader(input);
        String statusLine = r.readLine(8192);
        if (statusLine == null || !statusLine.startsWith("HTTP/")) {
            return new FetchResult(0, requestUrl, "");
        }
        int status = 0;
        String[] parts = statusLine.split(" ");
        if (parts.length >= 2) {
            try { status = Integer.parseInt(parts[1].trim()); } catch (NumberFormatException ignored) {}
        }
        String location = null;
        long contentLength = -1;
        boolean chunked = false;
        boolean gzip = false;
        int headerCount = 0;
        while (headerCount++ < 200) {
            String line = r.readLine(16384);
            if (line == null || line.isEmpty()) break;
            int colon = line.indexOf(':');
            if (colon <= 0) continue;
            String name = line.substring(0, colon).trim().toLowerCase(Locale.US);
            String val = line.substring(colon + 1).trim();
            if ("location".equals(name)) location = val;
            else if ("content-length".equals(name)) {
                try { contentLength = Long.parseLong(val.trim()); } catch (NumberFormatException ignored) {}
            } else if ("transfer-encoding".equals(name)) {
                if (val.toLowerCase(Locale.US).contains("chunked")) chunked = true;
            } else if ("content-encoding".equals(name)) {
                if (val.toLowerCase(Locale.US).contains("gzip")) gzip = true;
            }
        }
        int maxBody = 600000; // 600 KB 足够装下 ChatGPT / Gemini 首页并判定标记
        ByteArrayOutputStream raw = new ByteArrayOutputStream(65536);
        if (status >= 100 && status < 200 || status == 204 || status == 304 || requestUrl.startsWith("HEAD")) {
            return new FetchResult(status, requestUrl, "");
        }
        if (chunked) {
            while (raw.size() < maxBody) {
                String sizeLine = r.readLine(128);
                if (sizeLine == null) break;
                int semi = sizeLine.indexOf(';');
                if (semi >= 0) sizeLine = sizeLine.substring(0, semi);
                int chunkSize;
                try {
                    chunkSize = Integer.parseInt(sizeLine.trim(), 16);
                } catch (Exception e) {
                    break;
                }
                if (chunkSize <= 0) break;
                int want = (int) Math.min(chunkSize, maxBody - raw.size());
                byte[] data = r.readExact(want);
                raw.write(data, 0, data.length);
                // 跳过 chunk 末尾的 CRLF（若 chunk 被 maxBody 截断就结束）
                if (want == chunkSize) {
                    r.read();
                    r.read();
                } else {
                    break;
                }
            }
        } else if (contentLength >= 0) {
            int want = (int) Math.min(contentLength, maxBody);
            byte[] data = r.readExact(want);
            raw.write(data, 0, data.length);
        } else {
            while (raw.size() < maxBody) {
                int c = r.read();
                if (c < 0) break;
                raw.write(c);
            }
        }
        byte[] bodyBytes = raw.toByteArray();
        if (gzip && bodyBytes.length > 2) {
            try {
                InputStream gz = new GZIPInputStream(new java.io.ByteArrayInputStream(bodyBytes));
                ByteArrayOutputStream out = new ByteArrayOutputStream();
                byte[] tmp = new byte[8192];
                int n;
                while (out.size() < maxBody && (n = gz.read(tmp)) > 0) {
                    out.write(tmp, 0, Math.min(n, maxBody - out.size()));
                }
                gz.close();
                bodyBytes = out.toByteArray();
            } catch (Exception ignored) {
                // 解压失败保留原始字节，由后续标记判断保守处理
            }
        }
        return new FetchResult(status, requestUrl, new String(bodyBytes, UTF8), location);
    }

    /** 建立到 127.0.0.1:socksPort 的 SOCKS5 隧道（ATYP=域名，由远端节点解析目标域名）。 */
    static void socksConnect(Socket socket, String targetHost, int targetPort) throws IOException {
        InputStream in = socket.getInputStream();
        OutputStream out = socket.getOutputStream();
        out.write(new byte[]{0x05, 0x01, 0x00});
        out.flush();
        byte[] resp = readN(in, 2);
        if (resp == null || resp.length != 2 || resp[0] != 0x05 || resp[1] != 0x00) {
            throw new IOException("SOCKS5 handshake rejected");
        }
        byte[] hostBytes = targetHost.getBytes(UTF8);
        if (hostBytes.length == 0 || hostBytes.length > 255) throw new IOException("bad host");
        ByteArrayOutputStream req = new ByteArrayOutputStream();
        req.write(0x05); req.write(0x01); req.write(0x00); req.write(0x03);
        req.write(hostBytes.length);
        req.write(hostBytes, 0, hostBytes.length);
        req.write((targetPort >> 8) & 0xff);
        req.write(targetPort & 0xff);
        out.write(req.toByteArray());
        out.flush();
        byte[] head = readN(in, 4);
        if (head == null || head.length != 4 || head[0] != 0x05 || head[1] != 0x00) {
            throw new IOException("SOCKS5 connect failed");
        }
        int atyp = head[3] & 0xff;
        if (atyp == 1) readN(in, 4);
        else if (atyp == 4) readN(in, 16);
        else if (atyp == 3) {
            byte[] len = readN(in, 1);
            if (len == null) throw new IOException("SOCKS5 reply truncated");
            readN(in, len[0] & 0xff);
        }
        readN(in, 2);
    }

    private static byte[] readN(InputStream in, int n) throws IOException {
        byte[] buf = new byte[n];
        int off = 0;
        while (off < n) {
            int r = in.read(buf, off, n - off);
            if (r < 0) return null;
            off += r;
        }
        return buf;
    }

    private static String hostOf(String url) {
        try {
            String h = new URL(url).getHost();
            return h == null ? "" : h.toLowerCase(Locale.US);
        } catch (Exception e) {
            return "";
        }
    }

    /** 经本机 SOCKS5 端口抓取 HTTPS 页面，跟随最多 4 次重定向，返回状态码/最终 URL/正文。 */
    public static FetchResult fetchViaSocks(int socksPort, String url, int timeoutMs) {
        String current = url;
        int budget = Math.max(3000, timeoutMs);
        long deadline = System.currentTimeMillis() + budget;
        for (int hop = 0; hop < 5; hop++) {
            int remain = (int) (deadline - System.currentTimeMillis());
            if (remain < 1500) return new FetchResult(0, current, "");
            Socket raw = new Socket();
            try {
                URL u = new URL(current);
                if (!"https".equalsIgnoreCase(u.getProtocol())) {
                    return new FetchResult(0, current, "");
                }
                String host = u.getHost();
                int port = u.getPort() > 0 ? u.getPort() : 443;
                String path = u.getFile();
                if (path == null || path.isEmpty()) path = "/";

                raw.connect(new InetSocketAddress("127.0.0.1", socksPort), Math.min(remain, 7000));
                raw.setSoTimeout(Math.min(remain, 12000));
                socksConnect(raw, host, port);

                SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
                SSLSocket ssl = (SSLSocket) factory.createSocket(raw, host, port, true);
                SSLParameters params = ssl.getSSLParameters();
                params.setEndpointIdentificationAlgorithm("HTTPS");
                params.setServerNames(Collections.singletonList(new javax.net.ssl.SNIHostName(host)));
                ssl.setSSLParameters(params);
                ssl.setSoTimeout(Math.min(remain, 12000));
                ssl.startHandshake();

                OutputStream out = ssl.getOutputStream();
                String req = "GET " + path + " HTTP/1.1\r\n"
                        + "Host: " + host + (port != 443 ? ":" + port : "") + "\r\n"
                        + "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 "
                        + "(KHTML, like Gecko) Chrome/131.0.0.0 Mobile Safari/537.36\r\n"
                        + "Accept: text/html,application/xhtml+xml,*/*;q=0.8\r\n"
                        + "Accept-Language: en-US,en;q=0.9\r\n"
                        + "Accept-Encoding: identity, gzip\r\n"
                        + "Cookie: SOCS=CAI; CONSENT=YES+1\r\n"
                        + "Connection: close\r\n\r\n";
                out.write(req.getBytes(UTF8));
                out.flush();
                FetchResult res = readHttpResponse(ssl.getInputStream(), current);
                try { ssl.close(); } catch (IOException ignored) {}
                if ((res.status == 301 || res.status == 302 || res.status == 303
                        || res.status == 307 || res.status == 308) && !res.location.isEmpty()) {
                    try {
                        current = new URL(new URL(current), res.location).toString();
                        continue;
                    } catch (Exception e) {
                        return res;
                    }
                }
                return res;
            } catch (Throwable t) {
                return new FetchResult(0, current, "");
            } finally {
                try { raw.close(); } catch (IOException ignored) {}
            }
        }
        return new FetchResult(0, current, "");
    }
}
