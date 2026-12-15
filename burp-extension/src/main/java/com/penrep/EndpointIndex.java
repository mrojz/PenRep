package com.penrep;

import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Endpoints of a project's findings (affected assets and saved requests), to highlight matching Proxy traffic.
 * A request matches a finding on the same host when its path is the same, or the same once ID-like segments
 * (numbers, UUIDs, long hex or tokens) are ignored: /api/customers/8/cards matches /api/customers/7/cards.
 */
final class EndpointIndex {
    static final String TAG = "PenRep: ";
    private static final Pattern NUMERIC = Pattern.compile("\\d+");
    private static final Pattern UUID = Pattern.compile("(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern HEX = Pattern.compile("(?i)(?=.*\\d)[0-9a-f]{12,}");
    private static final Pattern TOKEN = Pattern.compile("(?=.*\\d)(?=.*[A-Za-z])[A-Za-z0-9_-]{20,}");
    private static final String[] RANK = {"critical", "high", "medium", "low", "info"};

    static final class Finding {
        String id = "";
        String ref = "";
        String title = "";
        String severity = "";
        String status = "";
        boolean open;
    }

    static final class Hit {
        final Finding finding;
        final boolean exact;

        Hit(Finding finding, boolean exact) {
            this.finding = finding;
            this.exact = exact;
        }
    }

    private static final class Entry {
        String hostPort;
        String path;
        String pattern;
        String method;
        Finding finding;
    }

    private final List<Entry> entries = new ArrayList<>();
    private int findings;

    int size() {
        return entries.size();
    }

    int findings() {
        return findings;
    }

    /** From GET /api/burp/projects/{id}/endpoints: [{id, ref, title, severity, status, open, urls[], requests[{method, url}]}]. */
    static EndpointIndex from(List<Object> data) {
        EndpointIndex idx = new EndpointIndex();
        for (Object o : data) {
            Map<String, Object> m = Json.obj(o);
            Finding f = new Finding();
            f.id = Json.str(m.get("id"));
            f.ref = Json.str(m.get("ref"));
            f.title = Json.str(m.get("title"));
            f.severity = Json.str(m.get("severity"));
            f.status = Json.str(m.get("status"));
            f.open = Boolean.TRUE.equals(m.get("open"));
            int before = idx.entries.size();
            for (Object u : Json.list(m.get("urls"))) idx.add(Json.str(u), "", f);
            for (Object r : Json.list(m.get("requests"))) {
                Map<String, Object> req = Json.obj(r);
                idx.add(Json.str(req.get("url")), Json.str(req.get("method")), f);
            }
            if (idx.entries.size() > before) idx.findings++;
        }
        return idx;
    }

    private void add(String url, String method, Finding f) {
        String[] hp = split(url.trim().split("\\s+", 2)[0]);
        if (hp == null) return;
        for (Entry e : entries) {
            if (e.finding == f && e.hostPort.equals(hp[0]) && e.path.equals(hp[1]) && e.method.equals(method.toUpperCase(Locale.ROOT))) return;
        }
        Entry e = new Entry();
        e.hostPort = hp[0];
        e.path = hp[1];
        e.pattern = pattern(hp[1]);
        e.method = method.toUpperCase(Locale.ROOT);
        e.finding = f;
        entries.add(e);
    }

    /** "host:port" (lower case, default ports dropped) and the path without query or trailing slash; null when not a URL. */
    static String[] split(String url) {
        try {
            URI u = URI.create(url);
            String scheme = u.getScheme() == null ? "" : u.getScheme().toLowerCase(Locale.ROOT);
            if (!scheme.equals("http") && !scheme.equals("https") || u.getHost() == null) return null;
            int port = u.getPort();
            boolean dflt = port < 0 || scheme.equals("http") && port == 80 || scheme.equals("https") && port == 443;
            String path = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            if (path.length() > 1 && path.endsWith("/")) path = path.substring(0, path.length() - 1);
            return new String[]{u.getHost().toLowerCase(Locale.ROOT) + (dflt ? "" : ":" + port), path};
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The path with ID-like segments replaced by {id}. */
    static String pattern(String path) {
        String[] parts = path.split("/", -1);
        for (int i = 0; i < parts.length; i++) {
            String p = parts[i];
            if (NUMERIC.matcher(p).matches() || UUID.matcher(p).matches() || HEX.matcher(p).matches() || TOKEN.matcher(p).matches()) parts[i] = "{id}";
        }
        return String.join("/", parts).toLowerCase(Locale.ROOT);
    }

    /** Findings whose endpoints match the request, one hit per finding (exact path preferred). */
    List<Hit> match(String method, String url) {
        String[] hp = split(url);
        if (hp == null) return List.of();
        String m = method == null ? "" : method.toUpperCase(Locale.ROOT);
        String pat = null;
        Map<Finding, Hit> out = new LinkedHashMap<>();
        for (Entry e : entries) {
            if (!e.hostPort.equals(hp[0]) || !e.method.isEmpty() && !e.method.equals(m)) continue;
            boolean exact = e.path.equals(hp[1]);
            if (!exact) {
                if (pat == null) pat = pattern(hp[1]);
                if (!e.pattern.equals(pat) || !e.pattern.contains("{id}")) continue;
            }
            Hit prev = out.get(e.finding);
            if (prev == null || exact && !prev.exact) out.put(e.finding, new Hit(e.finding, exact));
        }
        List<Hit> hits = new ArrayList<>(out.values());
        hits.sort((a, b) -> Integer.compare(rank(a.finding), rank(b.finding)));
        return hits;
    }

    private static int rank(Finding f) {
        for (int i = 0; i < RANK.length; i++) {
            if (RANK[i].equalsIgnoreCase(f.severity)) return (f.open ? 0 : 10) + i;
        }
        return f.open ? 9 : 19;
    }

    /** "PenRep: RP-001 IDOR... [high, open]; RP-004 ... [low, closed, similar endpoint]". */
    static String note(List<Hit> hits) {
        StringBuilder sb = new StringBuilder(TAG);
        for (int i = 0; i < hits.size(); i++) {
            Hit h = hits.get(i);
            if (i > 0) sb.append("; ");
            sb.append(h.finding.ref).append(' ').append(h.finding.title).append(" [").append(h.finding.severity).append(", ")
                    .append(h.finding.status.replace('_', ' ')).append(h.exact ? "" : ", similar endpoint").append(']');
        }
        return sb.toString();
    }

    /** Burp highlight colour name: by the worst open severity; GREEN when all matching findings are closed. */
    static String color(List<Hit> hits) {
        boolean anyOpen = false;
        boolean anyClosed = false;
        int worst = RANK.length;
        for (Hit h : hits) {
            if (h.finding.open) {
                anyOpen = true;
                for (int i = 0; i < RANK.length; i++) {
                    if (RANK[i].equalsIgnoreCase(h.finding.severity)) worst = Math.min(worst, i);
                }
            } else if ("closed".equals(h.finding.status)) {
                anyClosed = true;
            }
        }
        if (anyOpen) return worst <= 1 ? "RED" : worst == 2 ? "ORANGE" : worst == 3 ? "YELLOW" : "CYAN";
        return anyClosed ? "GREEN" : "GRAY";
    }

    /** Existing notes with any previous PenRep part replaced by the new one (or removed when note is empty). */
    static String mergeNotes(String existing, String note) {
        String rest = stripNote(existing);
        if (note == null || note.isEmpty()) return rest;
        return rest.isEmpty() ? note : rest + " | " + note;
    }

    static String stripNote(String existing) {
        if (existing == null) return "";
        int i = existing.indexOf(TAG);
        if (i < 0) return existing.trim();
        String before = existing.substring(0, i).replaceFirst("\\s*\\|\\s*$", "");
        return before.trim();
    }

    static boolean ours(String existing) {
        return existing != null && existing.contains(TAG);
    }
}
