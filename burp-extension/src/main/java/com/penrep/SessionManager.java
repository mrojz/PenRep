package com.penrep;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

/**
 * Fresh sessions for retests. Replays a recorded login flow: cookies are carried from step to step, and values the server
 * issues (CSRF tokens, JWTs, OAuth codes) are found by comparing each new response with the recorded one, then substituted
 * wherever the recording reused them. The resulting session (or the newest one seen in Proxy history) is injected into a
 * saved request: Cookie values, the Bearer token and token-like headers (X-CSRF-Token, X-Auth-Token...) are replaced.
 * Messages are handled as ISO-8859-1 strings so bytes survive unchanged.
 */
final class SessionManager {
    private SessionManager() {
    }

    static final class Step {
        String url;
        byte[] request;
        byte[] response;
        String otp = "";
    }

    interface Sender {
        /** Sends the raw request and returns the raw response, or null when there is none. */
        byte[] send(String url, byte[] request) throws Exception;
    }

    interface OtpPrompt {
        /** The new one-time code for this step, or null to cancel. */
        String ask(int step, String url);
    }

    interface Log {
        void line(String text);
    }

    static final class FlowException extends Exception {
        private static final long serialVersionUID = 1L;

        FlowException(String message) {
            super(message);
        }
    }

    private static final class Cookie {
        final String domain;
        final boolean hostOnly;
        final String value;

        Cookie(String domain, boolean hostOnly, String value) {
            this.domain = domain;
            this.hostOnly = hostOnly;
            this.value = value;
        }

        boolean matches(String host) {
            return hostOnly ? host.equalsIgnoreCase(domain) : host.equalsIgnoreCase(domain) || host.toLowerCase(Locale.ROOT).endsWith("." + domain);
        }
    }

    static final class Session {
        private final Map<String, Cookie> jar = new LinkedHashMap<>();
        /** Token-like values by name: JSON fields, hidden inputs and response headers of the login, or request headers from Proxy. */
        final Map<String, String> values = new LinkedHashMap<>();
        /** Lower-case header name to full value, for the session token found by the AI (rule sendAs). */
        final Map<String, String> sendHeaders = new LinkedHashMap<>();
        String source = "";

        /** sendAs is "Header: prefix" (e.g. "Authorization: Bearer"): the token is sent as "prefix value" in that header. */
        void setHeader(String sendAs, String value) {
            int colon = sendAs.indexOf(':');
            String name = (colon < 0 ? sendAs : sendAs.substring(0, colon)).trim();
            String prefix = colon < 0 ? "" : sendAs.substring(colon + 1).trim();
            if (name.isEmpty()) return;
            String full = prefix.isEmpty() ? value : prefix + " " + value;
            sendHeaders.put(name.toLowerCase(Locale.ROOT), full);
            values.put(name, full);
        }

        boolean isEmpty() {
            return jar.isEmpty() && values.isEmpty();
        }

        void setCookie(String name, String value, String domain, boolean hostOnly) {
            String key = name + "@" + domain;
            if (value.isEmpty()) jar.remove(key);
            else jar.put(key, new Cookie(domain, hostOnly, value));
        }

        /** Cookies for a host; with any=true, also cookies set for other hosts of the flow (matched by name only). */
        Map<String, String> cookies(String host, boolean any) {
            Map<String, String> out = new LinkedHashMap<>();
            for (Map.Entry<String, Cookie> e : jar.entrySet()) {
                String name = e.getKey().substring(0, e.getKey().lastIndexOf('@'));
                if (e.getValue().matches(host)) out.put(name, e.getValue().value);
                else if (any) out.putIfAbsent(name, e.getValue().value);
            }
            return out;
        }

        int cookieCount() {
            return jar.size();
        }

        /** The new Bearer token: an Authorization value, a well-known token field, or else any JWT the login returned. */
        String bearer() {
            String auth = valueIgnoreCase("authorization");
            if (auth != null) return auth.regionMatches(true, 0, "Bearer ", 0, 7) ? auth.substring(7).trim() : auth;
            for (String want : new String[]{"accesstoken", "token", "idtoken", "jwt", "authtoken", "bearertoken", "sessiontoken"}) {
                for (Map.Entry<String, String> e : values.entrySet()) {
                    if (norm(e.getKey()).equals(want)) return e.getValue();
                }
            }
            for (String v : values.values()) {
                if (JWT.matcher(v).matches()) return v;
            }
            for (Cookie c : jar.values()) {
                if (JWT.matcher(c.value).matches()) return c.value;
            }
            return null;
        }

        /** The new value for a token-like request header such as X-CSRF-Token or X-XSRF-TOKEN. */
        String forHeader(String header, String host) {
            String h = norm(header);
            Map<String, String> all = new LinkedHashMap<>(values);
            all.putAll(cookies(host, true));
            for (Map.Entry<String, String> e : all.entrySet()) {
                if (norm(e.getKey()).equals(h)) return e.getValue();
            }
            for (String kw : new String[]{"csrf", "xsrf", "apikey", "session", "auth", "token"}) {
                if (!h.contains(kw)) continue;
                for (Map.Entry<String, String> e : all.entrySet()) {
                    if (norm(e.getKey()).contains(kw)) return e.getValue();
                }
            }
            return null;
        }

        private String valueIgnoreCase(String name) {
            for (Map.Entry<String, String> e : values.entrySet()) {
                if (e.getKey().equalsIgnoreCase(name)) return e.getValue();
            }
            return null;
        }
    }

    static final Pattern JWT = Pattern.compile("eyJ[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]*");
    private static final Pattern TOKEN_HEADER = Pattern.compile("(?i).*(token|csrf|xsrf|auth|session|api-?key).*");
    private static final Pattern JSON_FIELD = Pattern.compile("\"([A-Za-z0-9_.\\-]{1,64})\"\\s*:\\s*\"([^\"\\\\]{4,8000})\"");
    private static final Pattern INPUT = Pattern.compile("(?is)<input\\b[^>]*>");
    private static final Pattern META = Pattern.compile("(?is)<meta\\b[^>]*>");
    private static final Pattern ATTR = Pattern.compile("(?is)\\b(name|value|content)\\s*=\\s*(\"([^\"]*)\"|'([^']*)')");

    // ---------- messages ----------
    static String str(byte[] b) {
        return b == null ? "" : new String(b, StandardCharsets.ISO_8859_1);
    }

    static byte[] bytes(String s) {
        return s.getBytes(StandardCharsets.ISO_8859_1);
    }

    private static int headEnd(String m) {
        int i = m.indexOf("\r\n\r\n");
        return i < 0 ? m.length() : i;
    }

    static List<String[]> headers(String m) {
        List<String[]> out = new ArrayList<>();
        String[] lines = m.substring(0, headEnd(m)).split("\r\n");
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c > 0) out.add(new String[]{lines[i].substring(0, c).trim(), lines[i].substring(c + 1).trim()});
        }
        return out;
    }

    static String header(String m, String name) {
        for (String[] h : headers(m)) {
            if (h[0].equalsIgnoreCase(name)) return h[1];
        }
        return null;
    }

    static int status(String response) {
        Matcher m = Pattern.compile("^HTTP/\\S+\\s+(\\d{3})").matcher(response);
        return m.find() ? Integer.parseInt(m.group(1)) : -1;
    }

    private static String withoutHeaders(String m, String... names) {
        int end = headEnd(m);
        String[] lines = m.substring(0, end).split("\r\n", -1);
        StringBuilder sb = new StringBuilder(lines[0]);
        outer:
        for (int i = 1; i < lines.length; i++) {
            for (String n : names) {
                if (lines[i].regionMatches(true, 0, n + ":", 0, n.length() + 1)) continue outer;
            }
            sb.append("\r\n").append(lines[i]);
        }
        return sb + m.substring(end);
    }

    private static String setHeader(String m, String name, String value) {
        int end = headEnd(m);
        String[] lines = m.substring(0, end).split("\r\n", -1);
        StringBuilder sb = new StringBuilder(lines[0]);
        boolean done = false;
        for (int i = 1; i < lines.length; i++) {
            if (!done && lines[i].regionMatches(true, 0, name + ":", 0, name.length() + 1)) {
                sb.append("\r\n").append(name).append(": ").append(value);
                done = true;
            } else {
                sb.append("\r\n").append(lines[i]);
            }
        }
        if (!done) sb.append("\r\n").append(name).append(": ").append(value);
        return sb + m.substring(end);
    }

    /** Keeps Content-Length right after values in the body changed length. */
    static String fixContentLength(String req) {
        int i = req.indexOf("\r\n\r\n");
        if (i < 0 || header(req, "Content-Length") == null) return req;
        return setHeader(req, "Content-Length", String.valueOf(req.length() - i - 4));
    }

    /** Response body as text: chunked transfer and gzip/deflate are decoded (Brotli is left as is). */
    static String body(String m) {
        int i = m.indexOf("\r\n\r\n");
        if (i < 0) return "";
        byte[] raw = bytes(m.substring(i + 4));
        String te = header(m, "Transfer-Encoding");
        if (te != null && te.toLowerCase(Locale.ROOT).contains("chunked")) raw = dechunk(raw);
        String ce = header(m, "Content-Encoding");
        if (ce != null) {
            String enc = ce.toLowerCase(Locale.ROOT);
            try (InputStream in = enc.contains("gzip") ? new GZIPInputStream(new ByteArrayInputStream(raw))
                    : enc.contains("deflate") ? new InflaterInputStream(new ByteArrayInputStream(raw)) : null) {
                if (in != null) raw = in.readAllBytes();
            } catch (IOException ignored) {
                // keep the raw bytes
            }
        }
        return str(raw);
    }

    private static byte[] dechunk(byte[] raw) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        String s = str(raw);
        int pos = 0;
        while (pos < s.length()) {
            int eol = s.indexOf("\r\n", pos);
            if (eol < 0) break;
            int size;
            try {
                size = Integer.parseInt(s.substring(pos, eol).split(";")[0].trim(), 16);
            } catch (NumberFormatException e) {
                return raw;
            }
            if (size == 0) break;
            int start = eol + 2;
            int end = Math.min(s.length(), start + size);
            out.writeBytes(bytes(s.substring(start, end)));
            pos = end + 2;
        }
        return out.toByteArray();
    }

    static String norm(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.startsWith("x-")) n = n.substring(2);
        return n.replaceAll("[^a-z0-9]", "");
    }

    // ---------- what the server issued ----------
    /** Values a response hands to the client: cookies, JSON string fields, form inputs, csrf meta tags, token headers, redirect parameters. */
    static Map<String, String> extract(String response) {
        Map<String, String> out = new LinkedHashMap<>();
        for (String[] h : headers(response)) {
            if (h[0].equalsIgnoreCase("Set-Cookie")) {
                String pair = h[1].split(";", 2)[0];
                int eq = pair.indexOf('=');
                if (eq > 0) out.put("cookie:" + pair.substring(0, eq).trim(), pair.substring(eq + 1).trim());
            } else if (h[0].equalsIgnoreCase("Location")) {
                int q = h[1].indexOf('?');
                if (q >= 0) {
                    for (String kv : h[1].substring(q + 1).split("[&#]")) {
                        int eq = kv.indexOf('=');
                        if (eq > 0) out.put(kv.substring(0, eq), kv.substring(eq + 1));
                    }
                }
            } else if (TOKEN_HEADER.matcher(h[0]).matches()) {
                out.put(h[0], h[1]);
            }
        }
        String body = body(response);
        Matcher m = JSON_FIELD.matcher(body);
        while (m.find()) out.put(m.group(1), m.group(2));
        for (Pattern tag : new Pattern[]{INPUT, META}) {
            Matcher t = tag.matcher(body);
            while (t.find()) {
                String name = null;
                String value = null;
                Matcher a = ATTR.matcher(t.group());
                while (a.find()) {
                    String v = a.group(3) != null ? a.group(3) : a.group(4);
                    if (a.group(1).equalsIgnoreCase("name")) name = v;
                    else value = v;
                }
                if (name != null && value != null && !value.isEmpty()) out.put(name, value);
            }
        }
        return out;
    }

    /**
     * Puts the fresh values in place of the recorded ones. In the query string and form bodies they are URL-encoded (a
     * recorded "abc" may come back as "a+b/c="); in headers, cookies and JSON bodies they are used as is.
     */
    static String substitute(String req, Map<String, String> subst) {
        if (subst.isEmpty()) return req;
        int end = headEnd(req);
        String head = end < 0 ? req : req.substring(0, end);
        String body = end < 0 ? "" : req.substring(end);
        int nl = head.indexOf("\r\n");
        String line = nl < 0 ? head : head.substring(0, nl);
        String headers = nl < 0 ? "" : head.substring(nl);
        String type = header(req, "Content-Type");
        boolean form = type != null && type.toLowerCase(Locale.ROOT).contains("x-www-form-urlencoded");
        return replaceAll(line, subst, true) + replaceAll(headers, subst, false) + replaceAll(body, subst, form);
    }

    private static String replaceAll(String text, Map<String, String> subst, boolean urlEncoded) {
        List<Map.Entry<String, String>> list = new ArrayList<>(subst.entrySet());
        list.sort((a, b) -> b.getKey().length() - a.getKey().length());
        for (Map.Entry<String, String> e : list) {
            String encOld = URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8);
            String encNew = URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8);
            if (!encOld.equals(e.getKey())) text = text.replace(encOld, encNew);
            text = text.replace(e.getKey(), urlEncoded ? encNew : e.getValue());
        }
        return text;
    }

    private static void learn(Map<String, String> subst, String old, String now) {
        if (old == null || now == null || old.equals(now) || old.length() < 4) return;
        subst.put(old, now);
    }

    private static String host(String url) {
        try {
            String h = URI.create(url).getHost();
            return h == null ? "" : h;
        } catch (IllegalArgumentException e) {
            return "";
        }
    }

    private static void storeCookies(Session s, String response, String host) {
        for (String[] h : headers(response)) {
            if (!h[0].equalsIgnoreCase("Set-Cookie")) continue;
            String[] parts = h[1].split(";");
            int eq = parts[0].indexOf('=');
            if (eq <= 0) continue;
            String domain = host;
            boolean hostOnly = true;
            boolean expired = false;
            for (int i = 1; i < parts.length; i++) {
                String p = parts[i].trim();
                String low = p.toLowerCase(Locale.ROOT);
                if (low.startsWith("domain=")) {
                    domain = p.substring(7).trim().replaceFirst("^\\.", "");
                    hostOnly = false;
                } else if (low.equals("max-age=0") || low.startsWith("max-age=-")) {
                    expired = true;
                }
            }
            String value = parts[0].substring(eq + 1).trim();
            s.setCookie(parts[0].substring(0, eq).trim(), expired ? "" : value, domain, hostOnly);
        }
    }

    private static String withCookies(String req, Map<String, String> fresh, boolean addMissing) {
        String current = header(req, "Cookie");
        Map<String, String> pairs = new LinkedHashMap<>();
        if (current != null) {
            for (String kv : current.split(";")) {
                int eq = kv.indexOf('=');
                if (eq > 0) pairs.put(kv.substring(0, eq).trim(), kv.substring(eq + 1).trim());
            }
        }
        boolean changed = false;
        for (Map.Entry<String, String> e : fresh.entrySet()) {
            if (pairs.containsKey(e.getKey()) || addMissing) {
                changed |= !e.getValue().equals(pairs.put(e.getKey(), e.getValue()));
            }
        }
        if (!changed) return req;
        StringBuilder sb = new StringBuilder();
        for (Map.Entry<String, String> e : pairs.entrySet()) {
            if (sb.length() > 0) sb.append("; ");
            sb.append(e.getKey()).append('=').append(e.getValue());
        }
        return setHeader(req, "Cookie", sb.toString());
    }

    // ---------- replay ----------
    static Session replay(List<Step> steps, Sender sender, OtpPrompt otp, Log log) throws FlowException {
        return replay(steps, null, sender, otp, log);
    }

    /**
     * Replays the flow. rules: the values carried between steps (null = detect them from the recording, for flows saved
     * before rules existed). The older name-based matching of the responses still runs as a fallback.
     */
    static Session replay(List<Step> steps, List<Correlation.Rule> rules, Sender sender, OtpPrompt otp, Log log) throws FlowException {
        List<Correlation.Rule> active = new ArrayList<>();
        for (Correlation.Rule r : rules != null ? rules : Correlation.detect(steps)) {
            if (r.enabled) active.add(r);
        }
        List<Correlation.Rule> missing = new ArrayList<>();
        Session s = new Session();
        Map<String, String> subst = new LinkedHashMap<>();
        for (int i = 0; i < steps.size(); i++) {
            Step step = steps.get(i);
            String host = host(step.url);
            String req = substitute(str(step.request), subst);
            req = withoutHeaders(req, "If-None-Match", "If-Modified-Since", "Accept-Encoding");
            req = withCookies(req, s.cookies(host, false), true);
            if (step.otp != null && !step.otp.isEmpty() && req.contains(step.otp)) {
                String code = otp.ask(i + 1, step.url);
                if (code == null || code.trim().isEmpty()) throw new FlowException("Cancelled: no one-time code entered for step " + (i + 1) + ".");
                req = req.replace(step.otp, code.trim());
            }
            req = fixContentLength(req);
            String line = req.substring(0, Math.max(0, req.indexOf("\r\n"))).replaceFirst("\\s+HTTP/[\\d.]+$", "");
            byte[] raw;
            try {
                raw = sender.send(step.url, bytes(req));
            } catch (Exception e) {
                throw new FlowException("Step " + (i + 1) + " (" + line + ") failed: " + e.getMessage());
            }
            if (raw == null || raw.length == 0) throw new FlowException("Step " + (i + 1) + " (" + line + ") got no response.");
            String resp = str(raw);
            String recorded = str(step.response);
            int got = status(resp);
            int want = status(recorded);
            log.line("Step " + (i + 1) + ": " + line + " -> " + got + (want > 0 && want != got ? " (recorded " + want + ")" : ""));
            if (want > 0 && want < 400 && got >= 400) {
                StringBuilder why = new StringBuilder();
                for (Correlation.Rule r : missing) {
                    if (str(step.request).contains(r.recorded)) {
                        why.append(" Step ").append(r.from).append("'s response no longer contains \"").append(r.name).append("\" (")
                                .append(r.where).append("), which this step sends, so the recorded value was sent.");
                    }
                }
                throw new FlowException("Step " + (i + 1) + " returned " + got + " instead of " + want + "." + (why.length() > 0
                        ? why + " Fix or add the value's rule in \"Save as PenRep login flow\", or record the flow again."
                        : " The credentials, one-time code or flow may have changed; record the login flow again."));
            }
            storeCookies(s, resp, host);
            Map<String, String> before = extract(recorded);
            Map<String, String> after = extract(resp);
            for (Map.Entry<String, String> e : after.entrySet()) {
                learn(subst, before.get(e.getKey()), e.getValue());
                if (!e.getKey().startsWith("cookie:")) s.values.put(e.getKey(), e.getValue());
            }
            String text = null;
            for (Correlation.Rule r : active) {
                if (r.from != i + 1) continue;
                if (text == null) text = Correlation.searchable(resp);
                String fresh = Correlation.extract(r, text);
                if (fresh == null) {
                    missing.add(r);
                    log.line("  ! \"" + r.name + "\" not found in the response (" + r.where + ")"
                            + (r.usedIn.isEmpty() ? "" : "; " + r.usedIn + " will send the recorded value"));
                    continue;
                }
                if (!fresh.equals(r.recorded)) subst.put(r.recorded, fresh);
                s.values.put(r.name, fresh);
                if (r.sendAs != null && !r.sendAs.isEmpty()) s.setHeader(r.sendAs, fresh);
                log.line("  \"" + r.name + "\" = " + Correlation.mask(fresh) + " from " + r.where
                        + (r.usedIn.isEmpty() ? "" : " -> " + r.usedIn) + (fresh.equals(r.recorded) ? " (same as recorded)" : ""));
            }
        }
        for (Correlation.Rule r : missing) {
            if (!r.usedIn.isEmpty()) log.line("Warning: \"" + r.name + "\" was not refreshed; if the login did not work, check its rule.");
        }
        return s;
    }

    /** The session a request carries (the newest Proxy history request to the host, when no login flow is available). */
    static Session fromRequest(String request) {
        Session s = new Session();
        String host = header(request, "Host");
        host = host == null ? "" : host.replaceFirst(":\\d+$", "");
        for (String[] h : headers(request)) {
            if (h[0].equalsIgnoreCase("Cookie")) {
                for (String kv : h[1].split(";")) {
                    int eq = kv.indexOf('=');
                    if (eq > 0) s.setCookie(kv.substring(0, eq).trim(), kv.substring(eq + 1).trim(), host, true);
                }
            } else if (h[0].equalsIgnoreCase("Authorization") || TOKEN_HEADER.matcher(h[0]).matches()) {
                s.values.put(h[0], h[1]);
            }
        }
        return s;
    }

    static boolean carriesSession(String request) {
        for (String[] h : headers(request)) {
            if (h[0].equalsIgnoreCase("Cookie") || h[0].equalsIgnoreCase("Authorization") || TOKEN_HEADER.matcher(h[0]).matches()) return true;
        }
        return false;
    }

    /** The request without a session: Cookie, Authorization and token-like headers removed; their names go to removed. */
    static String stripSession(String request, List<String> removed) {
        List<String> names = new ArrayList<>();
        for (String[] h : headers(request)) {
            boolean session = h[0].equalsIgnoreCase("Cookie") || h[0].equalsIgnoreCase("Authorization") || TOKEN_HEADER.matcher(h[0]).matches();
            if (session && !names.contains(h[0])) names.add(h[0]);
        }
        removed.addAll(names);
        return names.isEmpty() ? request : withoutHeaders(request, names.toArray(new String[0]));
    }

    /** Puts the session into a saved request; returns what changed (empty list when nothing did). */
    static String apply(String request, String url, Session s, List<String> changes) {
        String host = host(url);
        String req = request;
        Map<String, String> cookies = s.cookies(host, true);
        String before = header(req, "Cookie");
        req = withCookies(req, cookies, false);
        if (before != null && !before.equals(header(req, "Cookie"))) changes.add("Cookie");
        Map<String, String> subst = new LinkedHashMap<>();
        for (String[] h : headers(req)) {
            String name = h[0];
            if (name.equalsIgnoreCase("Cookie") || name.equalsIgnoreCase("Host")) continue;
            String fresh = null;
            String old = h[1];
            String sent = s.sendHeaders.get(name.toLowerCase(Locale.ROOT));
            if (sent != null) {
                fresh = sent;
                int cut = fresh.lastIndexOf(' ') + 1;  // same prefix ("Bearer "): replace only the token, wherever it is sent
                if (cut > 0 && old.length() >= cut && old.substring(0, cut).equalsIgnoreCase(fresh.substring(0, cut))) {
                    old = old.substring(cut);
                    fresh = fresh.substring(cut);
                }
            } else if (name.equalsIgnoreCase("Authorization")) {
                if (!old.regionMatches(true, 0, "Bearer ", 0, 7)) continue;
                old = old.substring(7).trim();
                fresh = s.bearer();
            } else if (TOKEN_HEADER.matcher(name).matches()) {
                fresh = s.forHeader(name, host);
            }
            if (fresh != null && !fresh.isEmpty() && !fresh.equals(old) && old.length() >= 4) {
                subst.put(old, fresh);
                changes.add(name);
            }
        }
        return fixContentLength(substitute(req, subst));
    }

    // ---------- JWT expiry ----------
    static Long jwtExp(String jwt) {
        String[] parts = jwt.split("\\.");
        if (parts.length < 2) return null;
        try {
            String json = new String(Base64.getUrlDecoder().decode(parts[1]), StandardCharsets.UTF_8);
            Matcher m = Pattern.compile("\"exp\"\\s*:\\s*(\\d+)").matcher(json);
            return m.find() ? Long.parseLong(m.group(1)) : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** A warning when a JWT in the request's headers had expired at the given time (epoch seconds), else null. */
    static String expiredJwt(String request, long at) {
        Matcher m = JWT.matcher(request.substring(0, headEnd(request)));
        while (m.find()) {
            Long exp = jwtExp(m.group());
            if (exp != null && exp < at) {
                String when = ZonedDateTime.ofInstant(Instant.ofEpochSecond(exp), ZoneId.systemDefault())
                        .format(DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm"));
                long mins = (at - exp) / 60;
                String ago = mins < 120 ? mins + " min" : mins < 2880 ? (mins / 60) + " hours" : (mins / 1440) + " days";
                return "The JWT in this request expired at " + when + " (" + ago + " earlier)";
            }
        }
        return null;
    }

    /** Epoch seconds from the response's Date header (when the request was answered), or now. */
    static long answeredAt(String response) {
        String date = response == null ? null : header(response, "Date");
        if (date != null) {
            try {
                return ZonedDateTime.parse(date, DateTimeFormatter.RFC_1123_DATE_TIME).toEpochSecond();
            } catch (RuntimeException ignored) {
                // fall back to now
            }
        }
        return Instant.now().getEpochSecond();
    }
}
