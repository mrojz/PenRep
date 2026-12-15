package com.penrep;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Talks to the PenRep /api/burp endpoints with a personal API token. */
final class PenRepClient {
    static final class PenRepException extends Exception {
        private static final long serialVersionUID = 1L;

        PenRepException(String message) {
            super(message);
        }
    }

    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(10))
            .followRedirects(HttpClient.Redirect.NORMAL)
            .build();
    private final String baseUrl;
    private final String token;

    PenRepClient(String baseUrl, String token) {
        this.baseUrl = baseUrl.trim().replaceAll("/+$", "");
        this.token = token.trim();
    }

    String findingUrl(String path) {
        return baseUrl + path;
    }

    Map<String, Object> projects() throws PenRepException {
        return call("GET", "/api/burp/projects", null);
    }

    String send(Map<String, Object> payload) throws PenRepException {
        return Json.str(call("POST", "/api/burp/send", payload).get("job_id"));
    }

    Map<String, Object> job(String id) throws PenRepException {
        return call("GET", "/api/burp/jobs/" + id, null);
    }

    Map<String, Object> findings(String projectId) throws PenRepException {
        return call("GET", "/api/burp/projects/" + projectId + "/findings", null);
    }

    Map<String, Object> endpoints(String projectId) throws PenRepException {
        return call("GET", "/api/burp/projects/" + projectId + "/endpoints", null);
    }

    Map<String, Object> models() throws PenRepException {
        return call("GET", "/api/burp/models", null);
    }

    Map<String, Object> savedRequests(String findingId) throws PenRepException {
        return call("GET", "/api/burp/findings/" + findingId + "/requests", null);
    }

    Map<String, Object> loginFlows(String projectId) throws PenRepException {
        return call("GET", "/api/burp/projects/" + projectId + "/login-flows", null);
    }

    Map<String, Object> loginFlow(String flowId) throws PenRepException {
        return call("GET", "/api/burp/login-flows/" + flowId, null);
    }

    Map<String, Object> saveLoginFlow(String projectId, Map<String, Object> body) throws PenRepException {
        return call("PUT", "/api/burp/projects/" + projectId + "/login-flows", body);
    }

    /** Starts the AI analysis of a recorded login and returns the job id; poll it with job(). */
    String analyzeLoginFlow(Map<String, Object> body) throws PenRepException {
        return Json.str(call("POST", "/api/burp/login-flows/analyze", body).get("job_id"));
    }

    Map<String, Object> checklist(String projectId) throws PenRepException {
        return call("GET", "/api/burp/projects/" + projectId + "/checklist", null);
    }

    /** Starts a checklist job (run, evaluate or apply) and returns its id; poll it with job(). */
    String checklistJob(String action, Map<String, Object> body) throws PenRepException {
        return Json.str(call("POST", "/api/burp/checklist/" + action, body).get("job_id"));
    }

    private Map<String, Object> call(String method, String path, Map<String, Object> body) throws PenRepException {
        if (baseUrl.isEmpty() || token.isEmpty()) {
            throw new PenRepException("Set the PenRep URL and API token in the PenRep tab first.");
        }
        HttpRequest.Builder req;
        try {
            req = HttpRequest.newBuilder(URI.create(baseUrl + path));
        } catch (IllegalArgumentException e) {
            throw new PenRepException("Invalid PenRep URL: " + baseUrl);
        }
        req.timeout(Duration.ofSeconds(60))
                .header("Authorization", "Bearer " + token)
                .header("Accept", "application/json")
                .header("X-Requested-With", "penrep");
        if (body != null) {
            req.header("Content-Type", "application/json")
                    .method(method, HttpRequest.BodyPublishers.ofString(Json.write(body), StandardCharsets.UTF_8));
        } else {
            req.method(method, HttpRequest.BodyPublishers.noBody());
        }
        HttpResponse<String> resp;
        try {
            resp = http.send(req.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new PenRepException("Cannot reach PenRep at " + baseUrl + " (" + e.getMessage() + ")");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PenRepException("Interrupted");
        }
        Object parsed = null;
        try {
            parsed = Json.parse(resp.body());
        } catch (RuntimeException ignored) {
            // non-JSON body (e.g. proxy error page)
        }
        int code = resp.statusCode();
        if (code >= 200 && code < 300 && parsed instanceof Map) {
            return Json.obj(parsed);
        }
        Object detailValue = Json.obj(parsed).get("detail");
        String detail = detailValue instanceof List && !Json.list(detailValue).isEmpty() ? Json.str(Json.obj(Json.list(detailValue).get(0)).get("msg")) : Json.str(detailValue);
        if (code == 401) detail = "The API token is invalid, expired or revoked.";
        if (detail.isEmpty()) {
            String text = resp.body() == null ? "" : resp.body().trim();
            detail = "HTTP " + code + " from PenRep" + (text.isEmpty() ? "" : ": " + text.substring(0, Math.min(200, text.length())));
        }
        throw new PenRepException(detail);
    }
}
