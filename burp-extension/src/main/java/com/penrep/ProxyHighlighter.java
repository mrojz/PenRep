package com.penrep;

import burp.api.montoya.MontoyaApi;
import burp.api.montoya.core.Annotations;
import burp.api.montoya.core.HighlightColor;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.proxy.ProxyHttpRequestResponse;
import burp.api.montoya.proxy.http.InterceptedResponse;
import burp.api.montoya.proxy.http.ProxyResponseHandler;
import burp.api.montoya.proxy.http.ProxyResponseReceivedAction;
import burp.api.montoya.proxy.http.ProxyResponseToBeSentAction;

import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;

/** Highlights and annotates Proxy traffic to endpoints that already have a finding in the chosen PenRep project. */
final class ProxyHighlighter implements ProxyResponseHandler {
    private static final long REFRESH_MS = 3 * 60 * 1000;

    private final MontoyaApi api;
    private final ExecutorService pool;
    private final Supplier<PenRepClient> client;
    private final Supplier<String> project;
    private final Supplier<Boolean> enabled;
    private final AtomicBoolean loading = new AtomicBoolean();
    private volatile EndpointIndex index;
    private volatile String indexFor = "";
    private volatile long loadedAt;

    ProxyHighlighter(MontoyaApi api, ExecutorService pool, Supplier<PenRepClient> client, Supplier<String> project, Supplier<Boolean> enabled) {
        this.api = api;
        this.pool = pool;
        this.client = client;
        this.project = project;
        this.enabled = enabled;
    }

    /** Loads the project's endpoints now (blocking). */
    EndpointIndex load() throws PenRepClient.PenRepException {
        String pid = project.get();
        EndpointIndex idx = EndpointIndex.from(Json.list(client.get().endpoints(pid).get("findings")));
        index = idx;
        indexFor = pid;
        loadedAt = System.currentTimeMillis();
        return idx;
    }

    /** Findings changed (e.g. a Send finished): reload in the background. */
    void invalidate() {
        loadedAt = 0;
        current();
    }

    /** The index for the chosen project; refreshed in the background when stale, never blocking the Proxy. */
    private EndpointIndex current() {
        String pid = project.get();
        if (!enabled.get() || pid.isEmpty()) return null;
        EndpointIndex idx = pid.equals(indexFor) ? index : null;
        if ((idx == null || System.currentTimeMillis() - loadedAt > REFRESH_MS) && loading.compareAndSet(false, true)) {
            pool.submit(() -> {
                try {
                    load();
                } catch (PenRepClient.PenRepException | RuntimeException e) {
                    loadedAt = System.currentTimeMillis();
                    api.logging().logToError("PenRep highlighting: could not load the project's endpoints: " + e.getMessage());
                } finally {
                    loading.set(false);
                }
            });
        }
        return idx;
    }

    /** Colours PenRep uses; any other colour (blue, pink, magenta...) was set by the tester and is never touched. */
    private static boolean ourColor(HighlightColor c) {
        return c == HighlightColor.RED || c == HighlightColor.ORANGE || c == HighlightColor.YELLOW || c == HighlightColor.CYAN
                || c == HighlightColor.GREEN || c == HighlightColor.GRAY;
    }

    /** Applies the PenRep note and colour; keeps highlights the tester set, but updates ones PenRep set before. */
    static boolean annotate(Annotations a, List<EndpointIndex.Hit> hits) {
        String notes = a.hasNotes() ? a.notes() : "";
        boolean ours = EndpointIndex.ours(notes);
        if (hits.isEmpty() && !ours) return false;
        a.setNotes(EndpointIndex.mergeNotes(notes, hits.isEmpty() ? "" : EndpointIndex.note(hits)));
        HighlightColor current = a.hasHighlightColor() ? a.highlightColor() : HighlightColor.NONE;
        boolean free = current == null || current == HighlightColor.NONE;
        boolean mine = ours && ourColor(current);
        if (hits.isEmpty()) {
            if (mine) a.setHighlightColor(HighlightColor.NONE);
        } else if (free || mine) {
            a.setHighlightColor(HighlightColor.valueOf(EndpointIndex.color(hits)));
        }
        return true;
    }

    @Override
    public ProxyResponseReceivedAction handleResponseReceived(InterceptedResponse response) {
        try {
            EndpointIndex idx = current();
            HttpRequest req = response.initiatingRequest();
            if (idx != null && req != null) {
                List<EndpointIndex.Hit> hits = idx.match(req.method(), req.url());
                if (!hits.isEmpty()) {
                    Annotations a = response.annotations();
                    annotate(a, hits);
                    return ProxyResponseReceivedAction.continueWith(response, a);
                }
            }
        } catch (RuntimeException e) {
            api.logging().logToError("PenRep highlighting: " + e);
        }
        return ProxyResponseReceivedAction.continueWith(response);
    }

    @Override
    public ProxyResponseToBeSentAction handleResponseToBeSent(InterceptedResponse response) {
        return ProxyResponseToBeSentAction.continueWith(response);
    }

    /** Annotates the existing Proxy history (clear=true removes PenRep notes and colours). Returns the items matched. */
    int annotateHistory(EndpointIndex idx, boolean clear) {
        int n = 0;
        for (ProxyHttpRequestResponse p : api.proxy().history()) {
            HttpRequest r = p.finalRequest() != null ? p.finalRequest() : p.request();
            if (r == null) continue;
            List<EndpointIndex.Hit> hits = clear || idx == null ? List.of() : idx.match(r.method(), r.url());
            if (annotate(p.annotations(), hits) && !hits.isEmpty()) n++;
        }
        return n;
    }
}
