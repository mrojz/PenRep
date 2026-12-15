package com.penrep;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Values a login step takes from an earlier response (CSRF tokens, nonces, state, IDs, JWTs), wherever they are: hidden
 * inputs, JavaScript, data attributes, JSON, headers, redirect URLs. When the flow is recorded, every value a request sends
 * is looked up in the earlier responses and the text just before it is kept as a rule (a regex with one capture group).
 * At replay the rule takes the fresh value from the same place in the new response.
 */
final class Correlation {
    private Correlation() {
    }

    static final int MIN_VALUE = 6;
    static final int MAX_RULES = 60;
    private static final int[] PREFIXES = {8, 12, 16, 24, 32, 48, 64};
    private static final Set<String> SKIP_HEADERS = Set.of("host", "content-length", "content-type", "user-agent", "accept",
            "accept-language", "accept-encoding", "connection", "origin", "referer", "cache-control", "pragma", "upgrade-insecure-requests",
            "te", "priority", "dnt", "if-none-match", "if-modified-since", "content-encoding", "transfer-encoding");
    private static final Pattern JSON_VALUE = Pattern.compile("\"([^\"\\\\]{1,64})\"\\s*:\\s*(?:\"((?:[^\"\\\\]|\\\\.)*)\"|(-?\\d+))");
    private static final Pattern ATTR_NAME = Pattern.compile("(?is)\\b(?:name|id)\\s*=\\s*[\"']?([^\"'\\s>]+)");
    private static final Pattern TOKEN_RUN = Pattern.compile("[A-Za-z0-9_\\-]{8,}");

    static final class Rule {
        /** 1-based step whose response gives the value. */
        int from;
        String name = "";
        String regex = "";
        /** The value in the recording, replaced by the fresh one wherever later steps send it. */
        String recorded = "";
        String where = "";
        String usedIn = "";
        boolean enabled = true;
        boolean manual;
        /** Found by the AI analysis (kept when the steps change, like manual rules). */
        boolean ai;
        /** The session token: after the login it is sent in this header, "Header: prefix" (e.g. "Authorization: Bearer"). */
        String sendAs = "";

        Map<String, Object> toJson() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("from_step", from);
            m.put("name", cap(name.isEmpty() ? "value" : name, 100));
            m.put("regex", regex);
            m.put("recorded", recorded);
            m.put("where", cap(where, 200));
            m.put("used_in", cap(usedIn, 1000));
            m.put("enabled", enabled);
            m.put("manual", manual);
            m.put("ai", ai);
            m.put("send_as", sendAs);
            return m;
        }

        static Rule fromJson(Map<String, Object> m) {
            Rule r = new Rule();
            Object f = m.get("from_step");
            r.from = f instanceof Number ? ((Number) f).intValue() : 0;
            r.name = Json.str(m.get("name"));
            r.regex = Json.str(m.get("regex"));
            r.recorded = Json.str(m.get("recorded"));
            r.where = Json.str(m.get("where"));
            r.usedIn = Json.str(m.get("used_in"));
            r.enabled = !Boolean.FALSE.equals(m.get("enabled"));
            r.manual = Boolean.TRUE.equals(m.get("manual"));
            r.ai = Boolean.TRUE.equals(m.get("ai"));
            r.sendAs = Json.str(m.get("send_as"));
            return r;
        }
    }

    /** A value a request sends, and where ("form field csrf"). */
    static final class Sent {
        final String name;
        final String label;
        final String value;

        Sent(String name, String label, String value) {
            this.name = name;
            this.label = label;
            this.value = value;
        }
    }

    // ---------- text ----------
    /** Response headers plus the decoded body: what rules are matched against, at recording and at replay. */
    static String searchable(String response) {
        if (response == null || response.isEmpty()) return "";
        int i = response.indexOf("\r\n\r\n");
        return i < 0 ? response : response.substring(0, i) + "\r\n\r\n" + SessionManager.body(response);
    }

    static String mask(String v) {
        if (v == null || v.isEmpty()) return "";
        return v.length() <= 8 ? v.charAt(0) + "..." : v.substring(0, 6) + "... (" + v.length() + " chars)";
    }

    private static String cap(String s, int max) {
        return s.length() <= max ? s : s.substring(0, max - 3) + "...";
    }

    private static String decode(String s) {
        try {
            return URLDecoder.decode(s, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return s;
        }
    }

    private static void params(String query, String kind, List<Sent> out) {
        for (String kv : query.split("&")) {
            int eq = kv.indexOf('=');
            if (eq <= 0) continue;
            String name = decode(kv.substring(0, eq));
            out.add(new Sent(name, kind + " " + name, decode(kv.substring(eq + 1))));
        }
    }

    /** Values a request sends: query and path, token-like headers, cookies, form fields and JSON values. */
    static List<Sent> sentValues(String request) {
        List<Sent> out = new ArrayList<>();
        int end = request.indexOf("\r\n\r\n");
        String head = end < 0 ? request : request.substring(0, end);
        String body = end < 0 ? "" : request.substring(end + 4);
        String[] lines = head.split("\r\n");
        String[] first = lines[0].split(" ");
        if (first.length >= 2) {
            String target = first[1];
            int q = target.indexOf('?');
            if (q >= 0) params(target.substring(q + 1), "query parameter", out);
            String path = q >= 0 ? target.substring(0, q) : target;
            for (String seg : path.split("/")) {
                if (!seg.isEmpty()) out.add(new Sent("path", "URL path", decode(seg)));
            }
        }
        for (int i = 1; i < lines.length; i++) {
            int c = lines[i].indexOf(':');
            if (c <= 0) continue;
            String name = lines[i].substring(0, c).trim();
            String value = lines[i].substring(c + 1).trim();
            String low = name.toLowerCase(Locale.ROOT);
            if (SKIP_HEADERS.contains(low) || low.startsWith("sec-")) continue;
            if (low.equals("cookie")) {
                for (String kv : value.split(";")) {
                    int eq = kv.indexOf('=');
                    if (eq > 0) out.add(new Sent(kv.substring(0, eq).trim(), "cookie " + kv.substring(0, eq).trim(), kv.substring(eq + 1).trim()));
                }
            } else if (low.equals("authorization")) {
                int sp = value.indexOf(' ');
                out.add(new Sent(name, "Authorization header", sp > 0 ? value.substring(sp + 1).trim() : value));
            } else {
                out.add(new Sent(name, "header " + name, value));
            }
        }
        String type = String.valueOf(SessionManager.header(request, "Content-Type")).toLowerCase(Locale.ROOT);
        if (type.contains("x-www-form-urlencoded")) {
            params(body, "form field", out);
        } else if (type.contains("json") || body.trim().startsWith("{")) {
            Matcher m = JSON_VALUE.matcher(body);
            while (m.find()) {
                String v = m.group(2) != null ? m.group(2).replace("\\/", "/") : m.group(3);
                out.add(new Sent(m.group(1), "JSON field " + m.group(1), v));
            }
        }
        return out;
    }

    // ---------- detection ----------
    /** Rules for every value a step sends that an earlier step's response issued (and the client did not send before). */
    static List<Rule> detect(List<SessionManager.Step> steps) {
        List<String> requests = new ArrayList<>();
        List<String> responses = new ArrayList<>();
        Set<String> otps = new LinkedHashSet<>();
        for (SessionManager.Step s : steps) {
            requests.add(SessionManager.str(s.request));
            responses.add(searchable(SessionManager.str(s.response)));
            if (s.otp != null && !s.otp.isEmpty()) otps.add(s.otp);
        }
        Map<String, Rule> byValue = new LinkedHashMap<>();
        for (int j = 1; j < steps.size(); j++) {
            for (Sent sent : sentValues(requests.get(j))) {
                String v = sent.value;
                if (v.length() < MIN_VALUE || v.length() > 8000 || v.contains("\n") || otps.contains(v)) continue;
                if (sent.label.equals("URL path") && v.length() < 16 && !v.matches(".*\\d.*")) continue; // /dashboard, not a token
                Rule known = byValue.get(v);
                if (known != null) {
                    addUse(known, j, sent);
                    continue;
                }
                for (int i = j - 1; i >= 0; i--) {
                    if (!responses.get(i).contains(v)) continue;
                    if (sentBefore(requests, i, v)) break;
                    if (sent.label.startsWith("cookie ") && setsCookie(responses.get(i), sent.name, v)) break; // the cookie jar does it
                    Rule r = rule(responses.get(i), v);
                    if (r != null) {
                        r.from = i + 1;
                        r.name = sent.name;
                        addUse(r, j, sent);
                        byValue.put(v, r);
                    }
                    break;
                }
                if (byValue.size() >= MAX_RULES) return new ArrayList<>(byValue.values());
            }
        }
        return new ArrayList<>(byValue.values());
    }

    private static boolean sentBefore(List<String> requests, int upTo, String v) {
        for (int k = 0; k <= upTo; k++) {
            String r = requests.get(k);
            if (r.contains(v) || decode(r).contains(v)) return true;
        }
        return false;
    }

    private static boolean setsCookie(String response, String name, String value) {
        for (String[] h : SessionManager.headers(response)) {
            if (h[0].equalsIgnoreCase("Set-Cookie") && h[1].startsWith(name + "=" + value)) return true;
        }
        return false;
    }

    private static void addUse(Rule r, int step, Sent sent) {
        String use = "step " + (step + 1) + " " + sent.label;
        if (r.usedIn.contains(use)) return;
        r.usedIn = r.usedIn.isEmpty() ? use : r.usedIn + ", " + use;
    }

    /** The shortest prefix before the value's first occurrence that finds it again, as a regex; null when none does. */
    static Rule rule(String text, String value) {
        int idx = text.indexOf(value);
        if (idx < 0) return null;
        int after = idx + value.length();
        String group;
        if (after >= text.length() || text.charAt(after) == '\r' || text.charAt(after) == '\n') {
            group = "([^\\r\\n]+)";
        } else {
            char c = text.charAt(after);
            group = !Character.isLetterOrDigit(c) && value.indexOf(c) < 0
                    ? "([^" + ("\\]^-[&".indexOf(c) >= 0 ? "\\" + c : String.valueOf(c)) + "\\r\\n]+)"
                    : "(.{" + value.length() + "})";
        }
        List<String> prefixes = new ArrayList<>();
        for (int k : PREFIXES) {
            int start = Math.max(0, idx - k);
            while (start > 0 && start < idx && isWord(text.charAt(start - 1)) && isWord(text.charAt(start))) start++;
            String prefix = text.substring(start, idx);
            // a prefix holding another per-session value (an earlier token) would not match at replay
            if (!prefix.isEmpty() && !tokenish(prefix) && !prefixes.contains(prefix)) prefixes.add(prefix);
            if (idx - k <= 0) break;
        }
        for (String prefix : prefixes) {
            String regex = Pattern.quote(prefix) + group;
            Matcher m = Pattern.compile(regex).matcher(text);
            if (m.find() && value.equals(m.group(1))) return newRule(regex, value, text, idx);
        }
        // the same markup appears earlier (e.g. two inputs named "token"): take its Nth occurrence, longest prefix first
        for (int p = prefixes.size() - 1; p >= 0; p--) {
            String prefix = prefixes.get(p);
            Matcher m = Pattern.compile(Pattern.quote(prefix) + group).matcher(text);
            int n = 0;
            while (m.find() && m.start(1) < idx) n++;
            String regex = "(?s)\\A(?:.*?" + Pattern.quote(prefix) + "){" + n + "}.*?" + Pattern.quote(prefix) + group;
            Matcher check = Pattern.compile(regex).matcher(text);
            if (check.find() && value.equals(check.group(1))) return newRule(regex, value, text, idx);
        }
        return null;
    }

    private static Rule newRule(String regex, String value, String text, int idx) {
        Rule r = new Rule();
        r.regex = regex;
        r.recorded = value;
        r.where = where(text, idx);
        return r;
    }

    private static boolean isWord(char c) {
        return Character.isLetterOrDigit(c) || c == '_' || c == '-';
    }

    private static boolean tokenish(String s) {
        Matcher m = TOKEN_RUN.matcher(s);
        while (m.find()) {
            String run = m.group();
            if (run.matches(".*\\d.*") && run.matches(".*[A-Za-z].*")) return true;
        }
        return false;
    }

    /** Where in the response the value sits, for people: "hidden input csrf", "JavaScript", "header X-Nonce"... */
    static String where(String text, int idx) {
        int headEnd = text.indexOf("\r\n\r\n");
        if (headEnd < 0 || idx < headEnd) {
            int ls = text.lastIndexOf("\r\n", idx) + 2;
            String line = text.substring(Math.max(0, ls), idx);
            int c = line.indexOf(':');
            String name = c > 0 ? line.substring(0, c).trim() : "";
            if (name.equalsIgnoreCase("Set-Cookie")) {
                String rest = line.substring(c + 1).trim();
                int eq = rest.indexOf('=');
                return "cookie " + (eq > 0 ? rest.substring(0, eq) : rest);
            }
            if (name.equalsIgnoreCase("Location")) return "redirect URL";
            return name.isEmpty() ? "status line" : "header " + name;
        }
        String before = text.substring(headEnd, idx);
        int lt = before.lastIndexOf('<');
        int gt = before.lastIndexOf('>');
        if (lt > gt) {
            String tag = before.substring(lt).toLowerCase(Locale.ROOT);
            Matcher n = ATTR_NAME.matcher(before.substring(lt));
            String named = n.find() ? " " + n.group(1) : "";
            if (tag.startsWith("<input")) return "form input" + named;
            if (tag.startsWith("<meta")) return "meta tag" + named;
            if (tag.startsWith("<form")) return "form action URL";
            if (tag.startsWith("<a")) return "link URL";
            return "HTML attribute (" + tag.split("[\\s>]", 2)[0].substring(1) + named + ")";
        }
        String low = before.toLowerCase(Locale.ROOT);
        if (low.lastIndexOf("<script") > low.lastIndexOf("</script")) return "JavaScript";
        String body = text.substring(headEnd + 4).trim();
        if (body.startsWith("{") || body.startsWith("[")) {
            Matcher k = Pattern.compile("\"([^\"\\\\]{1,64})\"\\s*:\\s*\"?$").matcher(before);
            return k.find() ? "JSON field " + k.group(1) : "JSON";
        }
        return "response body";
    }

    // ---------- manual rules and replay ----------
    /** A rule the tester wrote; it must match the recorded response of its step. */
    static Rule manual(String name, int from, String regex, String recordedResponse) {
        if (name == null || name.trim().isEmpty()) throw new IllegalArgumentException("Give the value a name, e.g. csrf.");
        Pattern p;
        try {
            p = Pattern.compile(regex);
        } catch (PatternSyntaxException e) {
            throw new IllegalArgumentException("Invalid regex: " + e.getDescription());
        }
        String text = searchable(recordedResponse);
        Matcher m = p.matcher(text);
        if (!m.find()) throw new IllegalArgumentException("The regex does not match step " + from + "'s recorded response.");
        String v = m.groupCount() >= 1 ? m.group(1) : m.group();
        if (v == null || v.isEmpty()) throw new IllegalArgumentException("The regex matches, but its capture group is empty.");
        Rule r = new Rule();
        r.from = from;
        r.name = name.trim();
        r.regex = regex;
        r.recorded = v;
        r.where = "custom regex";
        r.manual = true;
        return r;
    }

    /** Fills in where the recorded value of a (manual) rule is sent by the later steps. */
    static void findUses(Rule r, List<SessionManager.Step> steps) {
        r.usedIn = "";
        for (int j = r.from; j < steps.size(); j++) {
            for (Sent sent : sentValues(SessionManager.str(steps.get(j).request))) {
                if (sent.value.equals(r.recorded)) addUse(r, j, sent);
            }
        }
    }

    /** The fresh value from a new response, or null when the rule no longer finds it. */
    static String extract(Rule r, String searchableResponse) {
        try {
            Matcher m = Pattern.compile(r.regex).matcher(searchableResponse);
            if (!m.find()) return null;
            String v = m.groupCount() >= 1 ? m.group(1) : m.group();
            return v == null || v.isEmpty() ? null : v;
        } catch (PatternSyntaxException e) {
            return null;
        }
    }
}
